-- Other clusters the key also reads, by their id in the UI's settings
-- (frontend.clusters). NULL: only this one.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS clusters TEXT[];
