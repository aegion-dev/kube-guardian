-- How much of an entry's count was sent on, and how much is on its way
-- (src/access_log_forward.rs).
ALTER TABLE access_log
    ADD COLUMN IF NOT EXISTS forwarded BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sending   BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_access_log_to_forward ON access_log (id) WHERE count > forwarded;
