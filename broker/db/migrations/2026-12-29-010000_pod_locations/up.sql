-- Where each pod runs, from the evaluator, which reads it from the API server.
-- The agents' own /pod/spec cannot say this: it is what is being checked. A pod
-- that moved keeps its earlier node until the row is an hour old.
CREATE TABLE IF NOT EXISTS pod_locations (
    namespace VARCHAR   NOT NULL,
    name      VARCHAR   NOT NULL,
    node      VARCHAR   NOT NULL,
    seen_at   TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    PRIMARY KEY (namespace, name, node)
);
CREATE INDEX IF NOT EXISTS idx_pod_locations_name ON pod_locations (name);
CREATE INDEX IF NOT EXISTS idx_pod_locations_seen_at ON pod_locations (seen_at);
