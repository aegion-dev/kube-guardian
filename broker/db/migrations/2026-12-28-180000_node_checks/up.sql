-- What the last report of each node's kubelet and control plane checks said
-- (src/node_checks.rs). `results` is {check: {status, detail}}.
CREATE TABLE IF NOT EXISTS node_checks (
    cluster_id VARCHAR   NOT NULL,
    node_name  VARCHAR   NOT NULL,
    components JSONB     NOT NULL,
    results    JSONB     NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    PRIMARY KEY (cluster_id, node_name)
);
