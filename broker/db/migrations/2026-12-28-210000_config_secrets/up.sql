-- Where the ConfigMaps of running pods hold secrets, one row per namespace,
-- posted by the evaluator (src/config_secrets.rs):
--   groups: [{ "pods": [names], "found": ["ConfigMap app: DB_PASSWORD"] }]
-- Names only, never a value. A pod missing here was not reported on, which
-- reads as unknown. Rows are replaced in place and pruned with the image
-- inventory once no longer refreshed.
CREATE TABLE IF NOT EXISTS config_secrets (
    cluster_id VARCHAR   NOT NULL,
    namespace  VARCHAR   NOT NULL,
    groups     JSONB     NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    PRIMARY KEY (cluster_id, namespace)
);
CREATE INDEX IF NOT EXISTS idx_config_secrets_updated_at
    ON config_secrets (updated_at);
