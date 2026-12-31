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

-- Interpreted() in cataloger/internal/scan/output.go, for a list that does not
-- say which files are executable: one that may be counts as well. The Broker's
-- tests run this over the cataloger's own examples.
CREATE OR REPLACE FUNCTION kg_path_interpreted(p text)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $fn$
SELECT p ~* ('\.(py|pyc|pyo|pyz|pl|pm|rb|js|mjs|cjs|ts|wasm|php|phar|lua|luac|tcl|r|sh|bash|'
        'zsh|ksh|csh|fish|awk|ps1|jar|class|groovy|beam|ex|exs|el|elc|scm|ss|xsl|xslt|dll)$')
    OR p ~* '(^|/)polkit-1/(.*/)?[^/]*\.rules$'
    OR p ~* '(^|/)guile/(.*/)?[^/]*\.go$'
    -- What a shell reads when it starts.
    OR p ~ ('^/?etc/(profile|bash\.bashrc|bash_completion|zsh/(zshrc|zprofile|zshenv|zlogin|zlogout)|'
        'csh\.cshrc|csh\.login|(profile\.d|bash_completion\.d|X11/Xsession\.d|default)/.+|'
        'skel/\.[^/]*)$')
    OR p ~ '(\.bashrc|\.profile|\.zshrc)$'
    -- What something else may load, unless it is known to be data.
    OR (p ~ '^/?(usr/(local/)?libexec|(usr/)?lib(64|32)?|usr/libx32|usr/local/lib|usr/(local/)?share)/'
        AND p !~ '\.so(\.[^/]*)?$'
        AND p !~* '\.(a|la|pc|h)$'
        AND p !~ '/(gconv/gconv-modules(\.cache)?|gconv-modules\.d/[^/]*\.conf)$'
        AND p !~ ('^/?usr/(local/)?share/(doc|man|info|locale|licenses|lintian|doc-base|'
            'common-licenses|menu|bug/[^/]+/(control|presubj)|zoneinfo|terminfo|mime|xml|icons|'
            'pixmaps|applications|metainfo|pkgconfig|polkit-1/actions|dbus-1|'
            'debianutils/shells\.d|binfmts)(/|$)')
        AND p !~ ('^/?((usr/)?lib(64|32)?|usr/libx32|usr/local/lib)/(terminfo|locale|tmpfiles\.d|'
            'sysctl\.d|sysusers\.d|modprobe\.d|modules-load\.d|binfmt\.d|environment\.d|'
            'udev/rules\.d|udev/hwdb\.d|udev/hwdb\.bin|systemd/system|systemd/user|'
            'systemd/network|systemd/[^/]*-preset|systemd/catalog|kernel/install\.conf|'
            'os-release|mime/packages)(/|$)'))
$fn$;

-- What the lists of the other sources say of p_pkg: 'ok' when one of them can
-- support installed_not_observed, else why none can; NULL when none has files.
-- One of scripts counts whoever says so. A source may list a name more than once
-- (another version, another architecture), and what was run could belong to any
-- of them, so all of its lists have to be good.
CREATE OR REPLACE FUNCTION kg_listed_files_reason(p_image text, p_pkg text)
RETURNS text LANGUAGE sql STABLE AS $fn$
SELECT r FROM (
    SELECT CASE
        WHEN bool_or(EXISTS (SELECT 1 FROM unnest(sc.file_paths) p WHERE kg_path_interpreted(p)))
            THEN 'interpreted_content'
        WHEN max(s.sbom_trust) IN ('unverified', 'attached-unbound') THEN 'sbom_unverified'
        -- supplychain::MAX_FILE_PATHS: there may be more.
        WHEN max(cardinality(sc.file_paths)) >= 16 OR min(cardinality(sc.file_paths)) = 0
            THEN 'sbom_incomplete'
        ELSE 'ok' END AS r
    FROM supplychain_image_links l
    JOIN image_sbom_components sc ON sc.digest = l.digest AND sc.source = l.source
        AND sc.name = p_pkg
    LEFT JOIN vuln_sources s ON s.digest = l.digest AND s.source = l.source AND s.kind = 'sbom'
    WHERE l.image_digest = p_image AND l.source <> 'node'
    GROUP BY l.digest, l.source
    HAVING max(cardinality(sc.file_paths)) > 0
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
                    WHEN f.other = 'interpreted_content' THEN 'unknown:interpreted_content'
                    WHEN f.node = 'ok' THEN 'installed_not_observed'
                    -- The node saw scripts, however good its list is otherwise.
                    WHEN f.other = 'ok'
                        AND kg_node_pkg_flags(p_image, p_pkg) = 'interpreted_content'
                        THEN 'unknown:interpreted_content'
                    WHEN f.other = 'ok' THEN 'installed_not_observed'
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
