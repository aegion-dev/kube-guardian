-- How the running pods can be reached from outside the cluster, one row per
-- namespace, posted by the evaluator (src/outside_access.rs):
--   groups: [{ "pods": [names], "state": "open|none|unknown", "reason": "",
--              "ways": [{ "kind": "LoadBalancer", "name": "Service/web", ... }] }]
-- "none" means no way in was found, not that there is none. A pod missing here
-- was not reported on. Rows are replaced in place and pruned with the image
-- inventory once no longer refreshed.
CREATE TABLE IF NOT EXISTS outside_access (
    cluster_id VARCHAR   NOT NULL,
    namespace  VARCHAR   NOT NULL,
    groups     JSONB     NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    PRIMARY KEY (cluster_id, namespace)
);
CREATE INDEX IF NOT EXISTS idx_outside_access_updated_at ON outside_access (updated_at);
