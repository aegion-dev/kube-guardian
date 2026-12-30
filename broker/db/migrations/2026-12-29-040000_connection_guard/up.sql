-- Connections no guarded policy allows, as the controller's connection guard
-- refused or reported them (src/connection_guard.rs). One row per container,
-- address and port; counts add up. Pruned with the runtime inventory.
CREATE TABLE IF NOT EXISTS connection_guard_events (
    cluster_id     VARCHAR   NOT NULL,
    pod_namespace  VARCHAR   NOT NULL,
    workload_kind  VARCHAR   NOT NULL,
    workload_name  VARCHAR   NOT NULL,
    container_name VARCHAR   NOT NULL,
    -- Empty for packets with a header of their own, whose address is not known.
    address        VARCHAR   NOT NULL,
    port           INTEGER   NOT NULL,
    protocol       VARCHAR   NOT NULL,
    blocked        BOOLEAN   NOT NULL,
    process        VARCHAR   NOT NULL,
    image_digest   VARCHAR   NOT NULL,
    last_pod_name  VARCHAR   NOT NULL,
    -- Who had the address when it was last tried; null when kguardian does not
    -- know. peer_kind: 'pod', 'node' or 'service'.
    peer_kind      VARCHAR,
    peer_namespace VARCHAR,
    peer_workload_kind VARCHAR,
    peer_name      VARCHAR,
    count          BIGINT    NOT NULL,
    first_seen     TIMESTAMP NOT NULL,
    last_seen      TIMESTAMP NOT NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, container_name,
                 address, port, protocol, blocked)
);
CREATE INDEX IF NOT EXISTS idx_connection_guard_events_last_seen
    ON connection_guard_events (last_seen);

-- How each node guards the workloads it runs: 'block', 'audit', 'noPolicy' or
-- 'unavailable'. As exec_guard_modes.
CREATE TABLE IF NOT EXISTS connection_guard_modes (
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
CREATE INDEX IF NOT EXISTS idx_connection_guard_modes_updated_at
    ON connection_guard_modes (updated_at);
