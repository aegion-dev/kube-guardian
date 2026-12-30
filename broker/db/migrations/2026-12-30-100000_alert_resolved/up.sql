-- What each alert destination was told and has not been told is gone
-- (src/alerts.rs). Only for destinations that want to know. One row per
-- severity: PagerDuty has an alert for each. title and the rest are as sent.
-- gone_since: the check behind the finding ran and did not find it, since then.
-- gone_at: the last time it still did not, an hour later or more, so that can be
-- said. saying_at: a message that says so may have arrived. dead_since: a node
-- that still reports has seen the last pod of the workload end.
CREATE TABLE IF NOT EXISTS alert_told (
    cluster_id    VARCHAR   NOT NULL,
    pod_namespace VARCHAR   NOT NULL,
    workload_kind VARCHAR   NOT NULL,
    workload_name VARCHAR   NOT NULL,
    finding_id    VARCHAR   NOT NULL,
    destination   VARCHAR   NOT NULL,
    severity      VARCHAR   NOT NULL,
    dimension     VARCHAR   NOT NULL,
    tier          VARCHAR   NULL,
    title         VARCHAR   NOT NULL,
    detail        VARCHAR   NOT NULL,
    queued_at     TIMESTAMP NOT NULL,
    gone_since    TIMESTAMP NULL,
    gone_at       TIMESTAMP NULL,
    saying_at     TIMESTAMP NULL,
    dead_since    TIMESTAMP NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, finding_id, destination, severity)
);
