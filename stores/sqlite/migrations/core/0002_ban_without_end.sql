-- A ban with no end beside a timed one: `banned`, and `banned_until` the zero time (0) for a ban with
-- no end. A user banned until a time stays banned until it (run out, it bans no one); a user never
-- banned is not banned. SQLite cannot make a column NOT NULL: a new one takes the old one's place.
ALTER TABLE auth_users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE auth_users ADD COLUMN ban_ends INTEGER NOT NULL DEFAULT 0;
UPDATE auth_users SET banned = 1, ban_ends = banned_until WHERE banned_until IS NOT NULL;
ALTER TABLE auth_users DROP COLUMN banned_until;
ALTER TABLE auth_users RENAME COLUMN ban_ends TO banned_until;
