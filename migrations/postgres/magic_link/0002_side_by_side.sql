-- A link is found by its token alone, and a new one ends none: a stranger who asks for one to an address
-- takes the user's away no more. A link that waits is kept.
ALTER TABLE auth.magic_link_tokens
    DROP CONSTRAINT magic_link_tokens_pkey,
    DROP CONSTRAINT magic_link_tokens_token_hash_key,
    DROP COLUMN again,
    ADD PRIMARY KEY (token_hash);

-- A link used ends all its user's, and a user's deletion finds them by this too.
CREATE INDEX magic_link_tokens_user_id_idx ON auth.magic_link_tokens (user_id);
