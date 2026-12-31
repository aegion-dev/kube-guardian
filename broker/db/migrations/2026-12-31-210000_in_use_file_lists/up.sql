-- "Not in use" rests on a list of the package's files: none of them was run or
-- loaded. A list from Trivy Operator or a registry was taken as it came, so a
-- package that runs could be called unused, and its vulnerabilities went to the
-- lowest tier:
--   * the Broker keeps the first 16 files of a package, in alphabetical order.
--     Debian's openjdk-17-jre-headless has its first program at number 25;
--   * python3-urllib3 is a Debian package of scripts, which are read and never
--     run or loaded. Only the node catalog's lists said so;
--   * an SBOM whose signature was not checked may add findings and never take one
--     away (supplychain/README.md), and here it did.

-- What the lists of the other sources say of p_pkg: 'ok' when one of them can
-- support installed_not_observed, else why none can; NULL when none has files.
-- One of scripts counts whoever says so.
CREATE OR REPLACE FUNCTION kg_listed_files_reason(p_image text, p_pkg text)
RETURNS text LANGUAGE sql STABLE AS $fn$
SELECT r FROM (
    SELECT CASE
        -- The extensions are interpretedExts in cataloger/internal/scan/output.go.
        WHEN EXISTS (SELECT 1 FROM unnest(sc.file_paths) p WHERE p ~*
            ('\.(py|pyc|pyo|pyz|pl|pm|rb|js|mjs|cjs|ts|wasm|php|phar|lua|luac|tcl|r|sh|bash|'
             'zsh|ksh|csh|fish|awk|ps1|jar|class|groovy|beam|ex|exs|el|elc|scm|ss|xsl|xslt|dll)$'))
            THEN 'interpreted_content'
        WHEN s.sbom_trust IN ('unverified', 'attached-unbound') THEN 'sbom_unverified'
        -- supplychain::MAX_FILE_PATHS: there may be more.
        WHEN cardinality(sc.file_paths) >= 16 THEN 'sbom_incomplete'
        ELSE 'ok' END AS r
    FROM supplychain_image_links l
    JOIN image_sbom_components sc ON sc.digest = l.digest AND sc.source = l.source
        AND sc.name = p_pkg
    LEFT JOIN vuln_sources s ON s.digest = l.digest AND s.source = l.source AND s.kind = 'sbom'
    WHERE l.image_digest = p_image AND l.source <> 'node' AND cardinality(sc.file_paths) > 0
) x
ORDER BY array_position(ARRAY['interpreted_content', 'ok', 'sbom_incomplete', 'sbom_unverified'], r)
LIMIT 1
$fn$;

-- kg_pkg_in_use (2026-10-04-100000) with both kinds of list held to a standard.
-- What was seen to run or load is unchanged. For the rest one good list is
-- enough, the node catalog's or another's, unless either shows scripts.
CREATE OR REPLACE FUNCTION kg_pkg_in_use(
    p_cluster text, p_ns text, p_kind text, p_name text, p_container text,
    p_image text, p_pkg text, p_observable boolean
) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        (SELECT CASE WHEN bool_or(u.state = 'executed') THEN 'executed' ELSE 'loaded' END
         FROM runtime_package_use u
         WHERE u.cluster_id = p_cluster AND u.pod_namespace = p_ns
           AND u.workload_kind = p_kind AND u.workload_name = p_name
           AND u.container_name = p_container AND u.image_digest = p_image
           AND u.pkg_name = p_pkg
         HAVING count(*) > 0),
        (SELECT CASE
            WHEN c.covered IS NOT TRUE
                THEN 'unknown:' || COALESCE(c.reason, 'no_runtime_data')
            WHEN NOT p_observable THEN 'unknown:language_package'
            ELSE (
                SELECT CASE
                    WHEN f.node IS NULL AND f.other IS NULL THEN 'unknown:no_package_files'
                    WHEN 'interpreted_content' IN (f.node, f.other)
                        THEN 'unknown:interpreted_content'
                    WHEN 'ok' IN (f.node, f.other) THEN 'installed_not_observed'
                    ELSE 'unknown:' || COALESCE(f.node, f.other) END
                FROM (SELECT
                    CASE WHEN EXISTS (
                        SELECT 1 FROM supplychain_image_links l
                        JOIN image_sbom_components sc ON sc.digest = l.digest
                            AND sc.source = l.source AND sc.name = p_pkg
                        WHERE l.image_digest = p_image AND l.source = 'node'
                          AND cardinality(sc.file_paths) > 0)
                    THEN COALESCE(
                        kg_node_sbom_guard(p_cluster, p_ns, p_kind, p_name, p_container,
                            p_image, c.window_hours),
                        kg_node_pkg_flags(p_image, p_pkg), 'ok') END AS node,
                    kg_listed_files_reason(p_image, p_pkg) AS other) f)
         END
         FROM (SELECT (SELECT covered FROM runtime_in_use_coverage cv
                       WHERE cv.cluster_id = p_cluster AND cv.pod_namespace = p_ns
                         AND cv.workload_kind = p_kind AND cv.workload_name = p_name
                         AND cv.container_name = p_container AND cv.image_digest = p_image)
                          AS covered,
                      (SELECT reason FROM runtime_in_use_coverage cv
                       WHERE cv.cluster_id = p_cluster AND cv.pod_namespace = p_ns
                         AND cv.workload_kind = p_kind AND cv.workload_name = p_name
                         AND cv.container_name = p_container AND cv.image_digest = p_image)
                          AS reason,
                      (SELECT window_hours FROM runtime_in_use_coverage cv
                       WHERE cv.cluster_id = p_cluster AND cv.pod_namespace = p_ns
                         AND cv.workload_kind = p_kind AND cv.workload_name = p_name
                         AND cv.container_name = p_container AND cv.image_digest = p_image)
                          AS window_hours) c)
    )
$$;
