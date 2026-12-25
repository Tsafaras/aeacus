-- A ban is held to the last time there is (9999-12-30T22:00:00Z), past which none is read back: one that was
-- taken before would fail each list its user is on.
UPDATE auth.users SET banned_until = '9999-12-30T22:00:00Z' WHERE banned_until > '9999-12-30T22:00:00Z';
