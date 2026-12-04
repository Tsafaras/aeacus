-- Signing in with a provider (OpenID Connect, or GitHub's OAuth 2.0): each flow, from the browser sent
-- to the provider to the trade of its code for a session. Hashes only (SHA-256): of the state, of the
-- key the browser keeps, of the code. The provider's tokens are never kept.
CREATE TABLE auth.oidc_flows (
    id uuid PRIMARY KEY,
    -- Null once the provider has answered: a state is good once.
    state_hash text UNIQUE,
    browser_hash text NOT NULL,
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
    CHECK ((state_hash IS NULL) = (code_hash IS NOT NULL))
);

CREATE INDEX oidc_flows_created_at_idx ON auth.oidc_flows (created_at);
