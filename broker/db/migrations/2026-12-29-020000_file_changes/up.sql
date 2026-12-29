-- Changes containers made to watched files, as the controller's file changes
-- report them (src/file_changes.rs). One row per file and kind of change;
-- counts add up. Pruned with the runtime inventory.
CREATE TABLE IF NOT EXISTS file_changes (
    cluster_id     VARCHAR   NOT NULL,
    pod_namespace  VARCHAR   NOT NULL,
    workload_kind  VARCHAR   NOT NULL,
    workload_name  VARCHAR   NOT NULL,
    container_name VARCHAR   NOT NULL,
    path           VARCHAR   NOT NULL,
    change         VARCHAR   NOT NULL,
    kind           VARCHAR   NOT NULL,
    process        VARCHAR   NOT NULL,
    image_digest   VARCHAR   NOT NULL,
    last_pod_name  VARCHAR   NOT NULL,
    count          BIGINT    NOT NULL,
    first_seen     TIMESTAMP NOT NULL,
    last_seen      TIMESTAMP NOT NULL
);
-- A path can be longer than an index entry may be.
CREATE UNIQUE INDEX IF NOT EXISTS file_changes_key ON file_changes
    (cluster_id, pod_namespace, workload_kind, workload_name, container_name,
     md5(path), change);
CREATE INDEX IF NOT EXISTS idx_file_changes_last_seen
    ON file_changes (last_seen);

-- How each node watches the workloads it runs: 'on', 'writesOnly' or
-- 'unavailable'. As exec_guard_modes.
CREATE TABLE IF NOT EXISTS file_change_modes (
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
CREATE INDEX IF NOT EXISTS idx_file_change_modes_updated_at
    ON file_change_modes (updated_at);
