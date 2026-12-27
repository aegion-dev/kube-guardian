-- RBAC over-permission inventory (#1533, rbac dimension).
--
-- The controller resolves, per ServiceAccount a workload runs as, the roles
-- bound to it (its RoleBindings + ClusterRoleBindings, and the Roles /
-- ClusterRoles they name) and posts them to /rbac/spec. The broker stores one
-- row per (cluster, namespace, ServiceAccount); the rbac dimension reads the
-- row for the workload's ServiceAccount and runs the pure over-permission
-- analyser (rbac_analysis.rs) over it.
--
-- bound_roles is the sanitised payload as the analyser consumes it:
--   [{ "kind":"role|clusterRole", "role":..., "binding":..., "clusterWide":bool,
--      "rules":[{ "apiGroups":[], "resources":[], "verbs":[],
--                 "resourceNames":[], "nonResourceUrls":[] }] }]
-- An empty array is a real, evaluable result (the ServiceAccount has no bound
-- roles); a missing row means RBAC was not reported for that ServiceAccount
-- (the dimension is then `unknown`, never a false `ok`).
--
-- Growth is bounded by the number of ServiceAccounts referenced by workloads,
-- not by time: the controller re-posts periodically, upserting in place, and
-- retention.rs prunes rows not refreshed within IMAGE_INVENTORY_RETENTION_DAYS.
--
-- cluster_id: 'primary' until multi-cluster ingest lands, matching
-- workload_containers.
-- truncated: the ingest sanitiser dropped roles, rules or list entries that
-- exceeded the stored bounds, so the row is an incomplete view of the
-- ServiceAccount's grants. The dimension never reports a truncated row as a
-- clean `ok`: a dropped verb or resource could hide a dangerous grant, so a
-- truncated row that would otherwise be `ok` is reported `unknown` instead.
CREATE TABLE IF NOT EXISTS rbac_service_account_permissions (
    cluster_id       VARCHAR   NOT NULL DEFAULT 'primary',
    namespace        VARCHAR   NOT NULL,
    service_account  VARCHAR   NOT NULL,
    bound_roles      JSONB     NOT NULL DEFAULT '[]'::jsonb,
    truncated        BOOLEAN   NOT NULL DEFAULT false,
    updated_at       TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    PRIMARY KEY (cluster_id, namespace, service_account)
);

-- The dimension reads by primary key; retention prunes by age.
CREATE INDEX IF NOT EXISTS idx_rbac_sa_perms_updated_at
    ON rbac_service_account_permissions (updated_at);
