ALTER TABLE alert_findings
    DROP COLUMN IF EXISTS delivered,
    DROP COLUMN IF EXISTS routed_at,
    DROP COLUMN IF EXISTS waiting;
