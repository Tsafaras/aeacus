-- Signing in with a provider (OpenID Connect, or GitHub's OAuth 2.0): each flow, from the browser sent
-- to the provider to the trade of its code for a session. Hashes only (SHA-256): of the state, of the
-- key the browser keeps, of the code. The provider's tokens are never kept.
--
-- A user signed in links an account at a provider to itself by a flow of its own kind, which the
-- sign-in's statements never read, nor the link's a sign-in's. It is bound to the user and to the
-- session that started it, and goes with either.
CREATE TABLE auth_oidc_flows (
    id BLOB NOT NULL PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'sign_in' CHECK (kind IN ('sign_in', 'link')),
    -- A link's start, the browser not sent yet: the hash of the token the app sends it with.
    start_hash TEXT UNIQUE,
    -- Null once the provider has answered: a state is good once.
    state_hash TEXT UNIQUE,
    browser_hash TEXT,
    provider TEXT NOT NULL,
    -- The app's PKCE challenge (S256), which the code is traded against.
    code_challenge TEXT NOT NULL,
    redirect_to TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    -- Once the provider has answered: the code's hash, and the account it vouched for until the code is
    -- traded. A traded code is remembered until it would have run out, with the session it made, which
    -- its second use ends (RFC 6749 section 4.1.2).
    code_hash TEXT UNIQUE,
    code_issued_at INTEGER,
    subject TEXT,
    email TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0,
    code_used_at INTEGER,
    session_id BLOB,
    -- A link's user, and the session that started it.
    user_id BLOB REFERENCES auth_users ON DELETE CASCADE,
    link_session_id BLOB REFERENCES auth_sessions ON DELETE CASCADE,
    -- A sign-in's flow started to prove again a user who is signed in: its code adds a step to that
    -- user's session, and never makes a session of its own.
    again INTEGER NOT NULL DEFAULT 0,
    -- When the provider says the user authenticated, for a flow that proves a user again: the time of
    -- the step it adds, kept with the account until the code is traded.
    authenticated_at INTEGER,
    -- A flow is at one stage: started, sent to the provider, or answered.
    CONSTRAINT oidc_flows_stage
        CHECK ((start_hash IS NOT NULL) + (state_hash IS NOT NULL) + (code_hash IS NOT NULL) = 1),
    CONSTRAINT oidc_flows_browser CHECK (start_hash IS NOT NULL OR browser_hash IS NOT NULL),
    CONSTRAINT oidc_flows_link CHECK (
        (kind = 'link') = (user_id IS NOT NULL AND link_session_id IS NOT NULL)
        AND (start_hash IS NULL OR kind = 'link')
    )
) STRICT;

CREATE INDEX auth_oidc_flows_created_at_idx ON auth_oidc_flows (created_at);
CREATE INDEX auth_oidc_flows_user_id_idx ON auth_oidc_flows (user_id);
CREATE INDEX auth_oidc_flows_link_session_id_idx ON auth_oidc_flows (link_session_id);
