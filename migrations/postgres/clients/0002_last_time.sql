-- A client's end is held to the last time there is (9999-12-30T22:00:00Z), past which none is read back: one that
-- was taken before would fail its user's list, and could not be revoked.
UPDATE auth.clients SET expires_at = '9999-12-30T22:00:00Z' WHERE expires_at > '9999-12-30T22:00:00Z';
