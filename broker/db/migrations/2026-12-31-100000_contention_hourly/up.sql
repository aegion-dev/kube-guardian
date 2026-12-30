-- `pod_contention_history` after COMPUTE_HISTORY_MINUTE_HOURS, summed over
-- each hour (retention.rs, `fold_contention`). A minute row for every victim
-- and culprit, kept for a week, was more than half of a busy database.
-- `ts` is the start of the hour.
CREATE TABLE pod_contention_hourly (
    id                      BIGSERIAL PRIMARY KEY,
    ts                      TIMESTAMP NOT NULL,
    node                    TEXT NOT NULL,
    victim_container_uid    TEXT NOT NULL,
    victim_pod_uid          TEXT NOT NULL,
    victim_namespace        TEXT NOT NULL,
    culprit_cgroup_id       BIGINT NOT NULL,
    culprit_kind            TEXT NOT NULL,
    culprit_ref             TEXT NOT NULL,
    culprit_container_uid   TEXT,
    count                   BIGINT NOT NULL,
    wait_ns                 BIGINT NOT NULL
);
CREATE INDEX idx_pod_contention_hourly_node_ts ON pod_contention_hourly (node, ts DESC);
CREATE INDEX idx_pod_contention_hourly_ts ON pod_contention_hourly (ts);
