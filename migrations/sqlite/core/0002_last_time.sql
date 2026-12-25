-- A ban is held to the last time there is (9999-12-30T22:00:00Z), past which none is read back: one that was
-- taken before would fail each list its user is on.
UPDATE auth_users SET banned_until = 253402207200000000 WHERE banned_until > 253402207200000000;
