-- A user holds no roles: who may do what in a host's app is the host's to keep, and an admin is
-- the host itself, by its admin key.
ALTER TABLE auth.users DROP COLUMN roles;
