-- One row per UTC day for the cluster ('' namespace) and for each namespace:
-- how many workloads passed, failed, were accepted or unknown per framework
-- control (src/compliance_history.rs). Rewritten through the day, so a past
-- day holds its last pass. Pruned by age.
CREATE TABLE IF NOT EXISTS compliance_history (
    cluster_id     VARCHAR   NOT NULL,
    day            DATE      NOT NULL,
    namespace      VARCHAR   NOT NULL,
    taken_at       TIMESTAMP NOT NULL,
    broker_version VARCHAR   NOT NULL,   -- checks can change between releases
    total          INTEGER   NOT NULL,   -- running workloads
    evaluated      INTEGER   NOT NULL,   -- those with current evidence
    truncated      BOOLEAN   NOT NULL,
    -- {framework: {control: [pass, fail, accepted, unknown]}}
    controls       JSONB     NOT NULL,
    PRIMARY KEY (cluster_id, namespace, day)
);
CREATE INDEX IF NOT EXISTS idx_compliance_history_day ON compliance_history (day);
