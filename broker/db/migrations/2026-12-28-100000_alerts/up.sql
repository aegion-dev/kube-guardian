-- Outbound alerts (src/alerts.rs): what each workload is already known to
-- have, so one message goes out per new finding and none per pass. Written
-- only while alerts are configured. Bounded by the workloads that exist: rows
-- of a workload that left workload_profile_latest are deleted.

-- One row. learning_until: findings seen before it are recorded, not sent.
-- last_pass: a gap over a day (alerts were off) starts learning again.
CREATE TABLE IF NOT EXISTS alert_state (
    id             SMALLINT  PRIMARY KEY CHECK (id = 1),
    learning_until TIMESTAMP NOT NULL,
    last_pass      TIMESTAMP NOT NULL
);

-- silent: existed when learning began and has not been visited since, so its
-- first visit is recorded without alerts however late it comes.
CREATE TABLE IF NOT EXISTS alert_workloads (
    cluster_id    VARCHAR NOT NULL,
    pod_namespace VARCHAR NOT NULL,
    workload_kind VARCHAR NOT NULL,
    workload_name VARCHAR NOT NULL,
    silent        BOOLEAN NOT NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name)
);

-- facts: hashes of the individual problems the finding covers (files, checks,
-- vulnerabilities); weight: their number where the profile lists only some.
-- Something new in either alerts again, at most hourly (alerted_at).
-- pending: not delivered yet. resolved_at: gone since then; kept for a day so
-- a flapping finding is quiet.
CREATE TABLE IF NOT EXISTS alert_findings (
    cluster_id    VARCHAR   NOT NULL,
    pod_namespace VARCHAR   NOT NULL,
    workload_kind VARCHAR   NOT NULL,
    workload_name VARCHAR   NOT NULL,
    finding_id    VARCHAR   NOT NULL,
    dimension     VARCHAR   NOT NULL,
    severity      VARCHAR   NOT NULL,
    tier          VARCHAR   NULL,
    title         VARCHAR   NOT NULL,
    detail        VARCHAR   NOT NULL,
    weight        BIGINT    NOT NULL,
    facts         TEXT[]    NOT NULL,
    pending       BOOLEAN   NOT NULL,
    queued_at     TIMESTAMP NOT NULL,
    alerted_at    TIMESTAMP NULL,
    resolved_at   TIMESTAMP NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_alert_findings_pending ON alert_findings (queued_at) WHERE pending;
