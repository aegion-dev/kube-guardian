-- The last backup that worked, for the Health page. Written by the chart's
-- backup job (charts/kguardian/files/db-backup.sh). One row.
CREATE TABLE IF NOT EXISTS db_backup (
    one BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
    file TEXT NOT NULL,
    bytes BIGINT NOT NULL,
    made_at TIMESTAMP NOT NULL
);
