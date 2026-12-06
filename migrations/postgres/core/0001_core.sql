-- The core's tables: the record of migrations, users, their sessions and refresh tokens, the audit log.

-- Each step applied, by its owner (the core, a method) and number.
CREATE TABLE auth.migrations (
    owner text NOT NULL,
    step integer NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, step)
);

CREATE TABLE auth.users (
    id uuid PRIMARY KEY,
    -- As the crate normalises it (lower-cased in Rust), and looked up by equality: PostgreSQL's lower()
    -- follows the collation, and for some addresses would disagree with the crate's.
    email text NOT NULL,
    -- When the address was confirmed.
    confirmed_at timestamptz,
    -- When an e-mail was last sent to the address, by any method: one in an interval.
    email_sent_at timestamptz,
    last_sign_in_at timestamptz,
    user_metadata jsonb NOT NULL DEFAULT '{}',
    app_metadata jsonb NOT NULL DEFAULT '{}',
    banned_until timestamptz,
    -- Made by signing up, not by an admin: deleted if never confirmed.
    signed_up boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

-- One user to an address.
CREATE UNIQUE INDEX users_email_key ON auth.users (email);

-- The users signed up and never confirmed, which `delete_expired` looks for.
CREATE INDEX users_unconfirmed_sign_ups ON auth.users (COALESCE(email_sent_at, created_at))
    WHERE signed_up AND confirmed_at IS NULL;

-- A user's ways in, a row each. `kind` is whose: `email`, the core's, for the user's own address (its
-- `subject`), which both e-mail methods sign in by; any other is the name of the method that owns it (a
-- passkey's, a provider's). `subject` is what that method knows the way in by: a credential's id, an
-- account at a provider by its issuer and `sub` (OpenID Connect Core section 5.7).
CREATE TABLE auth.identities (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    kind text NOT NULL,
    subject text NOT NULL,
    created_at timestamptz NOT NULL,
    -- A way in is one user's: an address, a passkey, an account at a provider.
    UNIQUE (kind, subject)
);

CREATE INDEX identities_user_id_idx ON auth.identities (user_id);

CREATE TABLE auth.sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    -- How it was authenticated, a step each, newest first: [{"method", "amr", "at"}], `amr` the
    -- step's RFC 8176 value and `at` its time in seconds. A second factor adds a step.
    amr jsonb NOT NULL,
    -- The role its client named, told to the hook at every token of it.
    account_role text CHECK (char_length(account_role) <= 64),
    created_at timestamptz NOT NULL,
    refreshed_at timestamptz
);

CREATE INDEX sessions_user_id_idx ON auth.sessions (user_id);
-- The sessions past a limit of their age, which `delete_expired` looks for.
CREATE INDEX sessions_created_at_idx ON auth.sessions (created_at);
CREATE INDEX sessions_used_at_idx ON auth.sessions (COALESCE(refreshed_at, created_at));

-- The sessions that ended, by whatever step ended them: kept until the host's back ends are told
-- (OpenID Connect Back-Channel Logout 1.0), then deleted. A trigger writes the row, so that no step
-- that ends a session, nor a cascade, can forget to.
CREATE TABLE auth.ended_sessions (
    session_id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    -- How often telling of it was tried, and when last: by one server at a time, and not at once again.
    tries integer NOT NULL DEFAULT 0,
    claimed_at timestamptz
);

CREATE FUNCTION auth.session_ended() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO auth.ended_sessions (session_id, user_id) VALUES (OLD.id, OLD.user_id);
    RETURN OLD;
END
$$;

CREATE TRIGGER sessions_ended AFTER DELETE ON auth.sessions
    FOR EACH ROW EXECUTE FUNCTION auth.session_ended();

-- A session's refresh tokens, the current one and those it replaced: reuse detection needs the revoked.
-- Only hashes are kept: whoever reads the table holds no token.
CREATE TABLE auth.refresh_tokens (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The token's SHA-256, in hex.
    token_hash text NOT NULL UNIQUE,
    session_id uuid NOT NULL REFERENCES auth.sessions ON DELETE CASCADE,
    -- The hash of the token this one replaced.
    parent_hash text,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE INDEX refresh_tokens_session_id_idx ON auth.refresh_tokens (session_id);
CREATE INDEX refresh_tokens_revoked_at_idx ON auth.refresh_tokens (revoked_at) WHERE revoked_at IS NOT NULL;

CREATE TABLE auth.audit_log_entries (
    id uuid PRIMARY KEY,
    payload jsonb NOT NULL,
    -- The client's address, or empty.
    ip_address text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL
);

CREATE INDEX audit_log_entries_created_at_idx ON auth.audit_log_entries (created_at);
