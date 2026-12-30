-- A pod is its namespace and its name. Both tables were keyed by the name
-- alone, so two pods of one name (a StatefulSet of the same name in two
-- namespaces) overwrote each other's record and list of system calls.

-- In the order in which a running Broker takes them. It is tried again when
-- the Broker starts again.
SET LOCAL lock_timeout = '5s';
LOCK TABLE pod_syscalls, pod_details IN ACCESS EXCLUSIVE MODE;

-- A record without a namespace is of no pod that can be named. A pod that runs
-- is reported again within a minute.
DELETE FROM pod_details WHERE pod_namespace IS NULL;
ALTER TABLE pod_details DROP CONSTRAINT pod_details_pkey;
ALTER TABLE pod_details ADD PRIMARY KEY (pod_namespace, pod_name);
CREATE INDEX idx_pod_details_pod_name ON pod_details (pod_name);

-- Controllers before 1.18.0 sent '' for the namespace. The names are still
-- unique here, so each has one pod at most.
UPDATE pod_syscalls s SET pod_namespace = d.pod_namespace
    FROM pod_details d WHERE d.pod_name = s.pod_name AND s.pod_namespace = '';
DELETE FROM pod_syscalls WHERE pod_namespace = '';
ALTER TABLE pod_syscalls DROP CONSTRAINT pod_syscalls_pkey;
ALTER TABLE pod_syscalls ADD PRIMARY KEY (pod_namespace, pod_name);
