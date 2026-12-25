-- A link is found by its token alone, and a new one ends none: a stranger who asks for one to an address
-- takes the user's away no more. SQLite changes no primary key, so the table is made again, and a link that
-- waits is kept.
CREATE TABLE auth_magic_link_tokens_new (
    token_hash TEXT NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    confirmation INTEGER NOT NULL,
    -- A PKCE link's flow. A link whose flow is gone gives no code, and is not used up by trying.
    flow_id BLOB REFERENCES auth_magic_link_flows ON DELETE SET NULL,
    created_at INTEGER NOT NULL
) STRICT;
INSERT INTO auth_magic_link_tokens_new (token_hash, user_id, confirmation, flow_id, created_at)
    SELECT token_hash, user_id, confirmation, flow_id, created_at FROM auth_magic_link_tokens;
DROP TABLE auth_magic_link_tokens;
ALTER TABLE auth_magic_link_tokens_new RENAME TO auth_magic_link_tokens;

CREATE INDEX auth_magic_link_tokens_created_at_idx ON auth_magic_link_tokens (created_at);
CREATE INDEX auth_magic_link_tokens_flow_id_idx ON auth_magic_link_tokens (flow_id);
-- A link used ends all its user's, and a user's deletion finds them by this too.
CREATE INDEX auth_magic_link_tokens_user_id_idx ON auth_magic_link_tokens (user_id);
