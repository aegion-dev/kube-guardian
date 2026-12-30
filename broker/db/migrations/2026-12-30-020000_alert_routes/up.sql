-- waiting: which destinations a finding still has to go to (src/alerts.rs), by
-- name; pending is true as long as there is one. routed_at: the queued_at that
-- waiting is for, so what an older Broker queued is recognised.
-- delivered: one of them got it, so it is no news when it comes back.
ALTER TABLE alert_findings
    ADD COLUMN IF NOT EXISTS waiting   TEXT[]    NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS routed_at TIMESTAMP NULL,
    ADD COLUMN IF NOT EXISTS delivered BOOLEAN   NOT NULL DEFAULT false;
