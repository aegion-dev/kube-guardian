-- kg_runtime_coverage for claims about programs only, such as "no known
-- malware has run": libraries need not be tracked (mode exec). Otherwise the
-- same, so its reasons are the ones libraries_not_tracked would hide. A test
-- compares the two; change them together.
CREATE OR REPLACE FUNCTION kg_runtime_exec_coverage(
    p_cluster text, p_ns text, p_kind text, p_name text, p_container text, p_image text,
    p_window_hours integer)
RETURNS TABLE (covered boolean, observed_since timestamp, reason text)
LANGUAGE sql STABLE AS $fn$
WITH w AS (
    SELECT timezone('UTC', now()) AS now_,
           timezone('UTC', now()) - make_interval(hours => GREATEST(p_window_hours, 0)) AS start_
),
inst AS (
    SELECT c.exec_probe, (c.lib_probe AND c.mode = 'full') AS libs, c.tracking_since,
           c.covered_since, (c.last_drop_at IS NOT NULL AND c.last_drop_at >= w.start_) AS dropped,
           (c.unsent > 0 AND NOT c.ended) AS pending, c.incomplete,
           (c.ended OR c.last_heartbeat
               >= w.now_ - make_interval(secs => 3 * c.heartbeat_secs + 60)) AS on_time,
           (c.start_mode = 'start' AND c.covered_since = c.tracking_since) AS whole_life
    FROM runtime_coverage c, w
    WHERE c.cluster_id = p_cluster AND c.pod_namespace = p_ns AND c.workload_kind = p_kind
      AND c.workload_name = p_name AND c.container_name = p_container
      AND c.image_digest = p_image AND c.last_heartbeat >= w.start_
),
agg AS (
    SELECT count(*) AS n,
           COALESCE(bool_or(NOT exec_probe), false) AS no_exec,
           COALESCE(bool_or(NOT libs), false) AS no_libs,
           COALESCE(bool_or(dropped), false) AS dropped,
           COALESCE(bool_or(pending), false) AS pending,
           COALESCE(bool_or(incomplete), false) AS incomplete,
           COALESCE(bool_or(NOT on_time), false) AS late_beat,
           COALESCE(bool_or(NOT whole_life AND covered_since > (SELECT start_ FROM w)), false)
               AS gap_in_window,
           min(CASE WHEN whole_life THEN tracking_since ELSE covered_since END) AS since
    FROM inst
),
incomplete AS (
    SELECT EXISTS (
        SELECT 1 FROM runtime_executables e
        WHERE e.cluster_id = p_cluster AND e.pod_namespace = p_ns AND e.workload_kind = p_kind
          AND e.workload_name = p_name AND e.container_name = p_container
          AND e.image_digest = p_image AND NOT e.path_complete) AS any_
),
untracked AS (
    SELECT count(*) AS n
    FROM pod_details p, w
    WHERE NOT p.is_dead AND p.pod_namespace = p_ns
      AND COALESCE(p.workload_kind, 'Pod') = p_kind
      AND COALESCE(p.workload_name, p.pod_name) = p_name
      AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(
              COALESCE(p.pod_obj::jsonb -> 'spec' -> 'containers', '[]'::jsonb)) e
          WHERE e ->> 'name' = p_container)
      AND NOT EXISTS (
          SELECT 1 FROM runtime_coverage c
          WHERE c.cluster_id = p_cluster AND c.pod_namespace = p_ns
            AND c.pod_name = p.pod_name AND c.container_name = p_container AND NOT c.ended
            AND c.last_heartbeat >= w.now_ - make_interval(secs => 3 * c.heartbeat_secs + 60))
),
verdict AS (
    SELECT a.since,
        CASE
            WHEN a.n = 0 THEN 'no_runtime_data'
            WHEN a.no_exec THEN 'probes_missing'
            WHEN a.dropped THEN 'events_dropped'
            WHEN a.pending THEN 'events_pending'
            WHEN a.incomplete OR i.any_ THEN 'incomplete_paths'
            WHEN a.late_beat OR a.gap_in_window OR u.n > 0 OR a.since > w.start_
                THEN 'capture_gap'
        END AS reason
    FROM agg a, incomplete i, untracked u, w
)
SELECT (v.reason IS NULL) AS covered, v.since AS observed_since, v.reason
FROM verdict v
$fn$;
