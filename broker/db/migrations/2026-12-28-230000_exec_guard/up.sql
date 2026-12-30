-- Programs a container started that its image did not ship, as the
-- controller's exec guard reports them (src/exec_guard.rs). One row per
-- program and per whether it was refused; counts add up. Pruned with the
-- runtime inventory.
CREATE TABLE IF NOT EXISTS exec_guard_events (
    cluster_id     VARCHAR   NOT NULL,
    pod_namespace  VARCHAR   NOT NULL,
    workload_kind  VARCHAR   NOT NULL,
    workload_name  VARCHAR   NOT NULL,
    container_name VARCHAR   NOT NULL,
    path           VARCHAR   NOT NULL,
    blocked        BOOLEAN   NOT NULL,
    by_loader      BOOLEAN   NOT NULL,
    origin         VARCHAR   NOT NULL,
    process        VARCHAR   NOT NULL,
    image_digest   VARCHAR   NOT NULL,
    last_pod_name  VARCHAR   NOT NULL,
    count          BIGINT    NOT NULL,
    first_seen     TIMESTAMP NOT NULL,
    last_seen      TIMESTAMP NOT NULL
);
-- A path can be longer than an index entry may be.
CREATE UNIQUE INDEX IF NOT EXISTS exec_guard_events_key ON exec_guard_events
    (cluster_id, pod_namespace, workload_kind, workload_name, container_name,
     md5(path), blocked, by_loader);
CREATE INDEX IF NOT EXISTS idx_exec_guard_events_last_seen
    ON exec_guard_events (last_seen);

-- How each node guards the workloads it runs: 'block', 'audit' or
-- 'unavailable'. Reported every five minutes; an old row says nothing.
-- more_at: when it last saw more programs than it reported.
CREATE TABLE IF NOT EXISTS exec_guard_modes (
    cluster_id    VARCHAR   NOT NULL,
    pod_namespace VARCHAR   NOT NULL,
    workload_kind VARCHAR   NOT NULL,
    workload_name VARCHAR   NOT NULL,
    node_name     VARCHAR   NOT NULL,
    mode          VARCHAR   NOT NULL,
    more_at       TIMESTAMP,
    updated_at    TIMESTAMP NOT NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, node_name)
);
CREATE INDEX IF NOT EXISTS idx_exec_guard_modes_updated_at
    ON exec_guard_modes (updated_at);
