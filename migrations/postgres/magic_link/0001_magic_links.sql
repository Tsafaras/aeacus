-- Magic links: the PKCE flows a link's code is traded in, and the hash of a link's token.
CREATE TABLE auth.magic_link_flows (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    code_challenge text NOT NULL,
    created_at timestamptz NOT NULL,
    -- When the link was opened and the code given to the app: good from then on, for a while. Until
    -- then there is no code; after, only its SHA-256.
    auth_code_hash text UNIQUE,
    code_issued_at timestamptz,
    -- When the code was used: traded, or tried with a wrong verifier. The row is kept until the code
    -- would have run out, so that a second use is told from a code nobody was given (RFC 6749 section
    -- 4.1.2).
    code_used_at timestamptz,
    -- The session the code made, ended if the code is used again (RFC 6749 section 4.1.2).
    session_id uuid,
    -- For a link to prove the user again: the session that asked for it, the only one its code is
    -- traded with.
    asked_by uuid
);

CREATE INDEX magic_link_flows_created_at_idx ON auth.magic_link_flows (created_at);
-- A user's deletion finds its flows by this, not by reading the table.
CREATE INDEX magic_link_flows_user_id_idx ON auth.magic_link_flows (user_id);

-- A link is found by its token alone, and a new one ends none: a stranger who asks for one to an address does
-- not take the user's away.
CREATE TABLE auth.magic_link_tokens (
    token_hash text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    confirmation boolean NOT NULL,
    -- A PKCE link's flow. A link whose flow is gone gives no code, and is not used up by trying.
    flow_id uuid REFERENCES auth.magic_link_flows ON DELETE SET NULL,
    created_at timestamptz NOT NULL
);

CREATE INDEX magic_link_tokens_created_at_idx ON auth.magic_link_tokens (created_at);
CREATE INDEX magic_link_tokens_flow_id_idx ON auth.magic_link_tokens (flow_id);
-- A link used ends all its user's, and a user's deletion finds them by this too.
CREATE INDEX magic_link_tokens_user_id_idx ON auth.magic_link_tokens (user_id);
