-- One record for each name again: of the pod that runs, else the newest.
DELETE FROM pod_syscalls s USING (
    SELECT s.pod_namespace, s.pod_name, row_number() OVER (
        PARTITION BY s.pod_name
        ORDER BY COALESCE(d.is_dead, true), s.time_stamp DESC, s.pod_namespace) AS n
    FROM pod_syscalls s
    LEFT JOIN pod_details d ON d.pod_namespace = s.pod_namespace AND d.pod_name = s.pod_name
) r WHERE r.n > 1 AND r.pod_namespace = s.pod_namespace AND r.pod_name = s.pod_name;
DELETE FROM pod_details d USING (
    SELECT pod_namespace, pod_name, row_number() OVER (
        PARTITION BY pod_name ORDER BY is_dead, time_stamp DESC, pod_namespace) AS n
    FROM pod_details
) r WHERE r.n > 1 AND r.pod_namespace = d.pod_namespace AND r.pod_name = d.pod_name;

ALTER TABLE pod_syscalls DROP CONSTRAINT pod_syscalls_pkey;
ALTER TABLE pod_syscalls ADD PRIMARY KEY (pod_name);
-- As the older Broker looks for it: it would add a second row, and be refused.
UPDATE pod_syscalls SET pod_namespace = '';

DROP INDEX idx_pod_details_pod_name;
ALTER TABLE pod_details DROP CONSTRAINT pod_details_pkey;
ALTER TABLE pod_details ADD PRIMARY KEY (pod_name);
ALTER TABLE pod_details ALTER COLUMN pod_namespace DROP NOT NULL;
