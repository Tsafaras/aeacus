-- Signing in with a provider (OpenID Connect, or GitHub's OAuth 2.0): each flow, from the browser sent
-- to the provider to the trade of its code for a session. Hashes only (SHA-256): of the state, of the
-- key the browser keeps, of the code. The provider's tokens are never kept.
--
-- A user signed in links an account at a provider to itself by a flow of its own kind, which the
-- sign-in's statements never read, nor the link's a sign-in's. It is bound to the user and to the
-- session that started it, and goes with either.
CREATE TABLE auth.oidc_flows (
    id uuid PRIMARY KEY,
    kind text NOT NULL DEFAULT 'sign_in' CHECK (kind IN ('sign_in', 'link')),
    -- A link's start, the browser not sent yet: the hash of the token the app sends it with.
    start_hash text UNIQUE,
    -- Null once the provider has answered: a state is good once.
    state_hash text UNIQUE,
    browser_hash text,
    provider text NOT NULL,
    -- The app's PKCE challenge (S256), which the code is traded against.
    code_challenge text NOT NULL,
    redirect_to text NOT NULL,
    created_at timestamptz NOT NULL,
    -- Once the provider has answered: the code's hash, and the account it vouched for until the code is
    -- traded. A traded code is remembered until it would have run out, with the session it made, which
    -- its second use ends (RFC 6749 section 4.1.2).
    code_hash text UNIQUE,
    code_issued_at timestamptz,
    subject text,
    email text,
    email_verified boolean NOT NULL DEFAULT false,
    code_used_at timestamptz,
    session_id uuid,
    -- A link's user, and the session that started it.
    user_id uuid REFERENCES auth.users ON DELETE CASCADE,
    link_session_id uuid REFERENCES auth.sessions ON DELETE CASCADE,
    -- A sign-in's flow started to prove again a user who is signed in: its code adds a step to that
    -- user's session, and never makes a session of its own.
    again boolean NOT NULL DEFAULT false,
    -- When the provider says the user authenticated, for a flow that proves a user again: the time of
    -- the step it adds, kept with the account until the code is traded.
    authenticated_at timestamptz,
    -- A flow is at one stage: started, sent to the provider, or answered.
    CONSTRAINT oidc_flows_stage CHECK (num_nonnulls(start_hash, state_hash, code_hash) = 1),
    CONSTRAINT oidc_flows_browser CHECK (start_hash IS NOT NULL OR browser_hash IS NOT NULL),
    CONSTRAINT oidc_flows_link CHECK (
        (kind = 'link') = (user_id IS NOT NULL AND link_session_id IS NOT NULL)
        AND (start_hash IS NULL OR kind = 'link')
    )
);

CREATE INDEX oidc_flows_created_at_idx ON auth.oidc_flows (created_at);
