-- A ban with no end beside a timed one: `banned`, and `banned_until` the zero time (the epoch) for a
-- ban with no end. A user banned until a time stays banned until it (run out, it bans no one); a user
-- never banned is not banned.
ALTER TABLE auth.users ADD COLUMN banned boolean NOT NULL DEFAULT false;
UPDATE auth.users SET banned = true WHERE banned_until IS NOT NULL;
UPDATE auth.users SET banned_until = 'epoch' WHERE banned_until IS NULL;
ALTER TABLE auth.users ALTER COLUMN banned_until SET NOT NULL;
