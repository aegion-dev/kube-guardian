-- Names workloads looked up and the addresses they got, as the controller's
-- DNS names report them (src/dns_names.rs). Pruned with the runtime inventory.
CREATE TABLE IF NOT EXISTS dns_names (
    cluster_id    VARCHAR   NOT NULL,
    pod_namespace VARCHAR   NOT NULL,
    workload_kind VARCHAR   NOT NULL,
    workload_name VARCHAR   NOT NULL,
    name          VARCHAR   NOT NULL,
    address       VARCHAR   NOT NULL,
    first_seen    TIMESTAMP NOT NULL,
    last_seen     TIMESTAMP NOT NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, name, address)
);
CREATE INDEX IF NOT EXISTS idx_dns_names_last_seen ON dns_names (last_seen);

-- How each node watches the workloads it runs: 'on' or 'unavailable'. As
-- exec_guard_modes.
CREATE TABLE IF NOT EXISTS dns_name_modes (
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
CREATE INDEX IF NOT EXISTS idx_dns_name_modes_updated_at ON dns_name_modes (updated_at);
