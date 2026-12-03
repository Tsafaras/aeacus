-- Magic links: the PKCE flows a link's code is traded in, and the hash of a user's link token, one for
-- signing in and one for a confirmation.
CREATE TABLE auth.magic_link_flows (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    code_challenge text NOT NULL,
    created_at timestamptz NOT NULL,
    -- When the link was opened and the code given to the app: good from then on, for a while. Until
    -- then there is no code; after, only its SHA-256.
    auth_code_hash text UNIQUE,
    code_issued_at timestamptz
);

CREATE INDEX magic_link_flows_created_at_idx ON auth.magic_link_flows (created_at);

CREATE TABLE auth.magic_link_tokens (
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    confirmation boolean NOT NULL,
    token_hash text NOT NULL UNIQUE,
    -- A PKCE link's flow. A link whose flow is gone gives no code, and is not used up by trying.
    flow_id uuid REFERENCES auth.magic_link_flows ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, confirmation)
);

CREATE INDEX magic_link_tokens_created_at_idx ON auth.magic_link_tokens (created_at);
CREATE INDEX magic_link_tokens_flow_id_idx ON auth.magic_link_tokens (flow_id);
