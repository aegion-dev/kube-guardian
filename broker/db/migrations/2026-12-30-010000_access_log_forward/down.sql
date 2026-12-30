DROP INDEX IF EXISTS idx_access_log_to_forward;
ALTER TABLE access_log DROP COLUMN IF EXISTS sending, DROP COLUMN IF EXISTS forwarded;
