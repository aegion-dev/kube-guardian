-- Which running pods an applied network policy restricts, one row per
-- namespace, posted by the evaluator (src/netpolicy_inventory.rs):
--   groups: [{ "pods": [names],
--              "ingress": { "state": "restricted|open|unknown", "policies": [], "reason": "" },
--              "egress":  { ... } }]
-- A pod missing here was not reported on, which reads as unknown, never as
-- unprotected or protected. Rows are replaced in place and pruned with the
-- image inventory once no longer refreshed.
CREATE TABLE IF NOT EXISTS network_policy_coverage (
    cluster_id VARCHAR   NOT NULL,
    namespace  VARCHAR   NOT NULL,
    groups     JSONB     NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    PRIMARY KEY (cluster_id, namespace)
);
CREATE INDEX IF NOT EXISTS idx_network_policy_coverage_updated_at
    ON network_policy_coverage (updated_at);
