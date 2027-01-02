-- The core's tables: the record of migrations, users, their ways in, sessions and refresh tokens,
-- tickets for a second step, the audit log. SQLite has no schemas: every table is named `auth_`.
--
-- An id is a UUID's 16 bytes (BLOB). A time is the microseconds since the epoch, in UTC (INTEGER): it
-- sorts and compares as the time does, whatever the host's time zone. JSON is TEXT.

-- Each step applied, by its owner (the core, a method) and number.
CREATE TABLE auth_migrations (
    owner TEXT NOT NULL,
    step INTEGER NOT NULL,
    applied_at INTEGER NOT NULL,
    PRIMARY KEY (owner, step)
) STRICT;

CREATE TABLE auth_users (
    id BLOB NOT NULL PRIMARY KEY,
    -- As the crate normalises it (lower-cased in Rust), and looked up by equality.
    email TEXT NOT NULL,
    -- When the address was confirmed.
    confirmed_at INTEGER,
    -- When an e-mail was last sent to the address, by any method: one in an interval.
    email_sent_at INTEGER,
    last_sign_in_at INTEGER,
    -- The language of the user's e-mails, a tag (RFC 5646) of one the host has texts in: learned at a sign-in,
    -- or chosen by the user. Null until then.
    language TEXT,
    user_metadata TEXT NOT NULL DEFAULT '{}',
    app_metadata TEXT NOT NULL DEFAULT '{}',
    -- Made by signing up, not by an admin: deleted if never confirmed.
    signed_up INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    -- Banned, until `banned_until` or with no end: the zero time (0) for a ban with no end, and for a
    -- user never banned. A timed ban run out bans no one.
    banned INTEGER NOT NULL DEFAULT 0,
    banned_until INTEGER NOT NULL DEFAULT 0
) STRICT;

-- One user to an address.
CREATE UNIQUE INDEX auth_users_email_key ON auth_users (email);

-- The users signed up and never confirmed, which `delete_expired` looks for.
CREATE INDEX auth_users_unconfirmed_sign_ups ON auth_users (COALESCE(email_sent_at, created_at))
    WHERE signed_up = 1 AND confirmed_at IS NULL;

-- A user's ways in, a row each. `kind` is whose: `email`, the core's, for the user's own address (its
-- `subject`), which both e-mail methods sign in by; any other is the name of the method that owns it (a
-- passkey's, a provider's). `subject` is what that method knows the way in by: a credential's id, an
-- account at a provider by its issuer and `sub` (OpenID Connect Core section 5.7).
CREATE TABLE auth_identities (
    id BLOB NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    -- A way in is one user's: an address, a passkey, an account at a provider.
    UNIQUE (kind, subject)
) STRICT;

CREATE INDEX auth_identities_user_id_idx ON auth_identities (user_id);

CREATE TABLE auth_sessions (
    id BLOB NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    -- How it was authenticated, a step each, newest first: [{"method", "amr", "at"}], `amr` the
    -- step's RFC 8176 value and `at` its time in seconds. A second factor adds a step.
    amr TEXT NOT NULL,
    -- The role its client named, told to the hook at every token of it.
    account_role TEXT CHECK (length(account_role) <= 64),
    created_at INTEGER NOT NULL,
    refreshed_at INTEGER,
    -- Where it was last used from, its sign-in or its latest renewal, each only if the host turned it
    -- on: a name for what it is on (a browser and a system, the crate's own words, never the client's
    -- text) and the client's address, whole, as text like the audit log's. What the client says of
    -- itself: shown to the user, and compared only to tell it of a sign-in from somewhere new.
    device_name TEXT CHECK (length(device_name) <= 64),
    address TEXT CHECK (length(address) <= 45)
) STRICT;

CREATE INDEX auth_sessions_user_id_idx ON auth_sessions (user_id);
-- The sessions past a limit of their age, which `delete_expired` looks for.
CREATE INDEX auth_sessions_created_at_idx ON auth_sessions (created_at);
CREATE INDEX auth_sessions_used_at_idx ON auth_sessions (COALESCE(refreshed_at, created_at));

-- The sessions that ended, by whatever step ended them: kept until the host's back ends are told
-- (OpenID Connect Back-Channel Logout 1.0), then deleted. A trigger writes the row, so that no step
-- that ends a session, nor a cascade, can forget to.
CREATE TABLE auth_ended_sessions (
    session_id BLOB NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL,
    -- How often telling of it was tried, and when last: by one server at a time, and not at once again.
    tries INTEGER NOT NULL DEFAULT 0,
    claimed_at INTEGER
) STRICT;

CREATE TRIGGER auth_sessions_ended AFTER DELETE ON auth_sessions
BEGIN
    INSERT INTO auth_ended_sessions (session_id, user_id) VALUES (OLD.id, OLD.user_id);
END;

-- A session's refresh tokens, the current one and those it replaced: reuse detection needs the revoked.
-- Only hashes are kept: whoever reads the table holds no token.
CREATE TABLE auth_refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- The token's SHA-256, in hex.
    token_hash TEXT NOT NULL UNIQUE,
    session_id BLOB NOT NULL REFERENCES auth_sessions ON DELETE CASCADE,
    -- The hash of the token this one replaced.
    parent_hash TEXT,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

CREATE INDEX auth_refresh_tokens_session_id_idx ON auth_refresh_tokens (session_id);
CREATE INDEX auth_refresh_tokens_revoked_at_idx ON auth_refresh_tokens (revoked_at) WHERE revoked_at IS NOT NULL;

-- What a first step leaves for the second, when the user has one: a ticket, not a session. Only the
-- hash of its token is kept. The second step's store deletes the row as it makes the session.
CREATE TABLE auth_second_step_tickets (
    -- The token's SHA-256, in hex.
    token_hash TEXT NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    -- The session both steps are added to, when the first was made while signed in.
    session_id BLOB REFERENCES auth_sessions ON DELETE CASCADE,
    -- The first step, as a session's `amr` keeps one.
    step TEXT NOT NULL,
    -- The role the first step's client named.
    account_role TEXT CHECK (length(account_role) <= 64),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_second_step_tickets_user_id_idx ON auth_second_step_tickets (user_id);
CREATE INDEX auth_second_step_tickets_session_id_idx ON auth_second_step_tickets (session_id);
CREATE INDEX auth_second_step_tickets_created_at_idx ON auth_second_step_tickets (created_at);

CREATE TABLE auth_audit_log_entries (
    id BLOB NOT NULL PRIMARY KEY,
    payload TEXT NOT NULL,
    -- The client's address, or empty.
    ip_address TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_audit_log_entries_created_at_idx ON auth_audit_log_entries (created_at);
