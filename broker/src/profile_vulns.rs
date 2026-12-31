//! Vulnerabilities of one workload's current images, for the profile's
//! `images` dimension (contract v1.13, section 2.6).
//!
//! The tier of a finding is the one `GET /images/{digest}/vulnerabilities`
//! gives (`kg_vuln_tier`), evaluated for this workload only: its own
//! runtime use of the package and its own observed exposure, not the worst
//! over everything that runs the image.
//!
//! What can make the dimension `ok` is deliberately narrow, because a
//! missing vulnerability is only as good as the package list behind it. A
//! digest no source reported on, a report older than
//! [`MAX_SCAN_AGE_DAYS`], one matched only by repository and tag (it may
//! describe another build), one matched from an SBOM the publisher supplied
//! and nobody verified, and one matched from an incomplete node catalog all
//! leave it `unknown`. Findings count wherever they come from.

use crate::in_use::TierSettings;
use crate::supplychain::NODE_SOURCE;
use crate::workload_profile::{
    bound_statement, is_statement_timeout, mk_finding, reason, Finding, Key, Reason,
};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{
    Array, BigInt, Bool, Double, Integer, Jsonb, Nullable, SmallInt, Text, Timestamp,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A report older than this no longer vouches for an image: advisories
/// published since are missing from it. Its findings still count.
pub const MAX_SCAN_AGE_DAYS: i64 = 30;
/// P0/P1 vulnerabilities named per (container, digest).
pub const TOP_PER_IMAGE: i64 = 5;
/// Bytes charged per (container, digest) row: the counts plus
/// [`TOP_PER_IMAGE`] entries of clipped text, as parsed JSON.
pub const ROW_COST_BYTES: u64 = 12 * 1_024;

/// `supplychain_image_links.join_rank` of a repository:tag match.
const TAG_JOIN_RANK: i16 = 3;
/// The source that scans images itself rather than matching an SBOM.
const DIRECT_SCANNER: &str = "trivy-operator";

/// `PROFILE_VULNERABILITY_READ_TIMEOUT_MS`: statement timeout of the
/// vulnerability aggregate (default 5 s, 0 = only the pool's backstop,
/// max 10 min). Past it the profile is served with images `unknown`.
pub fn read_timeout_ms() -> u64 {
    parse_timeout(
        std::env::var("PROFILE_VULNERABILITY_READ_TIMEOUT_MS")
            .ok()
            .as_deref(),
    )
}

fn parse_timeout(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .map(|v| v.clamp(0, 600_000) as u64)
        .unwrap_or(5_000)
}

/// The report used for one (image digest, source).
#[derive(Debug, Clone, QueryableByName, PartialEq)]
pub struct ScanRow {
    #[diesel(sql_type = Text)]
    pub image_digest: String,
    #[diesel(sql_type = Text)]
    pub source: String,
    #[diesel(sql_type = Text)]
    pub report_digest: String,
    #[diesel(sql_type = SmallInt)]
    pub join_rank: i16,
    #[diesel(sql_type = Timestamp)]
    pub scanned_at: NaiveDateTime,
    /// The SBOM source(s) a matcher used; empty for a direct scanner.
    #[diesel(sql_type = Array<Text>)]
    pub sbom_sources: Vec<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub sbom_trust: Option<String>,
    /// The node catalog SBOM of the report's digest is complete, is the one
    /// its claim describes, and was made for the platform of every node this
    /// workload ran the image on or has a live pod on, tracked or not (one
    /// digest can be a multi-platform index). The rule of
    /// `kg_node_sbom_guard`; no known node, or a node whose platform is not
    /// known, is a mismatch.
    #[diesel(sql_type = Bool)]
    pub node_full: bool,
    /// The image is one manifest, not an index, so any report about exactly
    /// it covers what runs. A report on one manifest of an index, or on an
    /// index, does not say which platform it read. An index listing one
    /// platform is no exception: entries without a usable platform are
    /// dropped before they are stored, so there may be others.
    #[diesel(sql_type = Bool)]
    pub single_platform: bool,
    /// When the vulnerability database it was matched with was made; not every
    /// source says.
    #[diesel(sql_type = Nullable<Timestamp>)]
    pub db_updated_at: Option<NaiveDateTime>,
    /// The distribution's release is past its end of life.
    #[diesel(sql_type = Bool)]
    pub os_eosl: bool,
    /// Packages it could not look up; `None` when the source does not say.
    #[diesel(sql_type = Nullable<BigInt>)]
    pub not_compared: Option<i64>,
}

impl ScanRow {
    /// How far this report can vouch for the image. Weakest reason first.
    fn state(&self, oldest: DateTime<Utc>) -> &'static str {
        if self.join_rank == TAG_JOIN_RANK {
            return "tag_match";
        }
        let has = |s: &str| self.sbom_sources.iter().any(|x| x == s);
        // Trivy Operator scans the image itself and states no SBOM. Any
        // other report is as good as its SBOM; no stated trust is none.
        let direct = self.source == DIRECT_SCANNER && self.sbom_sources.is_empty();
        if !direct && !matches!(self.sbom_trust.as_deref(), Some("scanned" | "verified")) {
            return "unverified_sbom";
        }
        if has(NODE_SOURCE) && !has(DIRECT_SCANNER) && !self.node_full {
            return "partial_sbom";
        }
        // The node catalog names the platform only of a report made from it.
        let platform_matched = has(NODE_SOURCE) && self.node_full;
        if !self.single_platform && !platform_matched {
            return "platform_unknown";
        }
        // A scan of today with a database of last year knows nothing newer.
        if utc(self.scanned_at) < oldest || self.db_updated_at.is_some_and(|t| utc(t) < oldest) {
            return "stale";
        }
        // Nobody writes advisories for it any more: the list no longer grows.
        if self.os_eosl {
            return "os_unsupported";
        }
        "scanned"
    }
}

/// Order of [`ImageVulnView::state`], best first.
const STATES: [&str; 8] = [
    "scanned",
    "os_unsupported",
    "stale",
    "platform_unknown",
    "partial_sbom",
    "unverified_sbom",
    "tag_match",
    "not_scanned",
];

/// Distinct vulnerability ids by their worst tier. `container` and
/// `digest` are both NULL on the workload total.
#[derive(Debug, Clone, QueryableByName, PartialEq)]
pub struct CountRow {
    #[diesel(sql_type = Nullable<Text>)]
    pub container: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub digest: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub p0: i64,
    #[diesel(sql_type = BigInt)]
    pub p1: i64,
    #[diesel(sql_type = BigInt)]
    pub p2: i64,
    #[diesel(sql_type = BigInt)]
    pub background: i64,
    #[diesel(sql_type = BigInt)]
    pub p0_fixable: i64,
    #[diesel(sql_type = BigInt)]
    pub p1_fixable: i64,
    #[diesel(sql_type = BigInt)]
    pub likely_exploited: i64,
    #[diesel(sql_type = BigInt)]
    pub exploited_not_in_use: i64,
    #[diesel(sql_type = Jsonb)]
    pub top: Value,
}

/// What the database knows about the current images' vulnerabilities.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum VulnRead {
    /// No source has ever reported vulnerabilities to this broker.
    #[default]
    NotConfigured,
    /// The aggregate ran out of time: says nothing about the images.
    Unread(String),
    Read {
        scans: Vec<ScanRow>,
        counts: Vec<CountRow>,
    },
}

/// Same choice as `supplychain_read::RESOLVE_SQL`: per source, the best
/// join, then the newest scan.
const SCANS_SQL: &str = "\
WITH cand AS ( \
    SELECT l.image_digest, l.source, l.digest, l.join_rank FROM supplychain_image_links l \
    WHERE l.image_digest = ANY($1) \
    UNION ALL \
    SELECT vs.digest, vs.source, vs.digest, 4::smallint FROM vuln_sources vs \
    WHERE vs.digest = ANY($1) AND vs.kind = 'vulnerabilities' \
) \
SELECT DISTINCT ON (c.image_digest, c.source) c.image_digest, c.source, \
    c.digest AS report_digest, c.join_rank, vs.scanned_at, vs.sbom_sources, vs.sbom_trust, \
    vs.db_updated_at, vs.os_eosl, (vs.not_compared->>'total')::bigint AS not_compared, \
    EXISTS (SELECT 1 FROM node_catalog_claims n JOIN vuln_sources sb \
        ON sb.digest = n.inventory_digest AND sb.source = 'node' AND sb.kind = 'sbom' \
        WHERE n.inventory_digest = c.digest AND n.completeness = 'full' \
          AND n.content_hash IS NOT DISTINCT FROM sb.content_hash \
          AND (SELECT bool_and(p.platform IS NOT DISTINCT FROM n.platform \
                    AND n.platform IS NOT NULL) \
               FROM (SELECT rc.node_name AS node FROM runtime_coverage rc \
                     WHERE rc.cluster_id = $2 AND rc.pod_namespace = $3 AND rc.workload_kind = $4 \
                       AND rc.workload_name = $5 AND rc.image_digest = c.image_digest \
                       AND rc.last_heartbeat \
                           >= timezone('UTC', now()) - make_interval(hours => $6) \
                     UNION \
                     SELECT d.node_name FROM pod_details d \
                     WHERE NOT d.is_dead AND d.pod_namespace = $3 \
                       AND COALESCE(d.workload_kind, 'Pod') = $4 \
                       AND COALESCE(d.workload_name, d.pod_name) = $5) r \
               LEFT JOIN node_catalog_platforms p ON p.node = r.node) \
        ) AS node_full, \
    (c.digest = c.image_digest AND vs.digest_kind = 'manifest') AS single_platform \
FROM cand c JOIN vuln_sources vs ON vs.digest = c.digest AND vs.source = c.source \
    AND vs.kind = 'vulnerabilities' \
ORDER BY c.image_digest, c.source, c.join_rank, vs.scanned_at DESC";

/// The per-finding tier of `supplychain_read::IMAGE_VULNS_SQL`, for one
/// workload's (container, digest) pairs, then one row per pair and one for
/// the workload. Findings are grouped the way the image page groups them.
const COUNTS_SQL: &str = "\
WITH cur AS ( \
    SELECT DISTINCT container, digest FROM unnest($1::text[], $2::text[]) AS t(container, digest) \
), eff AS ( \
    SELECT * FROM unnest($3::text[], $4::text[], $5::text[]) AS t(image_digest, digest, source) \
), g0 AS ( \
    SELECT e.image_digest, v.vuln_id, v.pkg_name, v.installed_version, \
        max(v.severity_rank) AS sr, bool_or(v.fixed_version IS NOT NULL) AS fx, \
        bool_or(v.kev) AS kev, max(v.epss) AS ep, \
        bool_or(kg_pkg_observable(v.pkg_type, v.class)) AS obs \
    FROM eff e JOIN image_vulnerabilities v ON v.digest = e.digest AND v.source = e.source \
    GROUP BY e.image_digest, v.vuln_id, v.pkg_name, v.installed_version \
), g AS MATERIALIZED ( \
    SELECT g0.image_digest, g0.vuln_id, g0.pkg_name, g0.sr, g0.fx, \
        kg_kev_merge(f.kev, g0.kev) AS kev, GREATEST(f.epss, g0.ep) AS ep, g0.obs \
    FROM g0 LEFT JOIN vuln_cve_facts f ON f.vuln_id = g0.vuln_id \
), iu AS MATERIALIZED ( \
    SELECT p.container, p.digest, p.pkg_name, p.obs, \
        split_part(kg_pkg_in_use($6, $7, $8, $9, p.container, p.digest, p.pkg_name, p.obs), \
            ':', 1) AS st \
    FROM (SELECT DISTINCT cur.container, cur.digest, g.pkg_name, g.obs \
          FROM cur JOIN g ON g.image_digest = cur.digest) p \
), t AS MATERIALIZED ( \
    SELECT cur.container, cur.digest, g.vuln_id, \
        min(kg_vuln_tier(iu.st, g.sr, g.kev, g.ep, \
            (SELECT x.exposed FROM workload_network_exposure x WHERE x.cluster_id = $6 \
                AND x.pod_namespace = $7 AND x.workload_kind = $8 AND x.workload_name = $9), \
            g.fx, $10, $11)) AS tier, \
        max(g.sr) AS sr, bool_or(g.fx) AS fx, bool_or(g.kev) AS kev, max(g.ep) AS ep, \
        (array_agg(DISTINCT left(g.pkg_name, 128)))[1:3] AS pkgs \
    FROM cur JOIN g ON g.image_digest = cur.digest \
    JOIN iu ON iu.container = cur.container AND iu.digest = cur.digest \
        AND iu.pkg_name = g.pkg_name AND iu.obs = g.obs \
    GROUP BY cur.container, cur.digest, g.vuln_id \
), r AS ( \
    SELECT t.*, row_number() OVER (PARTITION BY container, digest \
        ORDER BY tier, kev DESC NULLS LAST, sr DESC, ep DESC NULLS LAST, vuln_id) AS rn \
    FROM t \
), w AS ( \
    SELECT vuln_id, min(tier) AS tier, bool_or(fx) AS fx, \
        bool_or(kev) AS kev, max(ep) AS ep FROM t GROUP BY vuln_id \
) \
SELECT container, digest, \
    count(*) FILTER (WHERE tier = 0) AS p0, count(*) FILTER (WHERE tier = 1) AS p1, \
    count(*) FILTER (WHERE tier = 2) AS p2, count(*) FILTER (WHERE tier = 3) AS background, \
    count(*) FILTER (WHERE tier = 0 AND fx) AS p0_fixable, \
    count(*) FILTER (WHERE tier = 1 AND fx) AS p1_fixable, \
    count(*) FILTER (WHERE tier <= 1 AND (kev OR ep >= $10)) AS likely_exploited, \
    count(*) FILTER (WHERE tier = 3 AND kev) AS exploited_not_in_use, \
    COALESCE(jsonb_agg(jsonb_build_object('id', left(vuln_id, 128), 'tier', 'P' || tier, \
        'severity', CASE sr WHEN 5 THEN 'CRITICAL' WHEN 4 THEN 'HIGH' WHEN 3 THEN 'MEDIUM' \
            WHEN 2 THEN 'LOW' WHEN 1 THEN 'NONE' ELSE 'UNKNOWN' END, \
        'packages', to_jsonb(pkgs), 'kev', kev, 'epss', ep, 'fixable', fx) ORDER BY rn) \
        FILTER (WHERE rn <= $12 AND tier <= 1), '[]'::jsonb) AS top \
FROM r GROUP BY container, digest \
UNION ALL \
SELECT NULL, NULL, count(*) FILTER (WHERE tier = 0), count(*) FILTER (WHERE tier = 1), \
    count(*) FILTER (WHERE tier = 2), count(*) FILTER (WHERE tier = 3), \
    count(*) FILTER (WHERE tier = 0 AND fx), count(*) FILTER (WHERE tier = 1 AND fx), \
    count(*) FILTER (WHERE tier <= 1 AND (kev OR ep >= $10)), \
    count(*) FILTER (WHERE tier = 3 AND kev), \
    '[]'::jsonb FROM w";

/// Read the reports and tier counts for `pairs` (container, digest).
pub fn load(
    conn: &mut PgConnection,
    cluster: &str,
    key: &Key,
    pairs: &[(String, String)],
    timeout_ms: u64,
) -> QueryResult<VulnRead> {
    let mut bounded = false;
    let out = conn.transaction(|conn| {
        bounded = bound_statement(conn, timeout_ms)?;
        let digests: Vec<&str> = pairs
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let t = TierSettings::from_env();
        let scans: Vec<ScanRow> = sql_query(SCANS_SQL)
            .bind::<Array<Text>, _>(&digests)
            .bind::<Text, _>(cluster)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Integer, _>(t.min_window_hours as i32)
            .load(conn)?;
        if scans.is_empty() {
            #[derive(QueryableByName)]
            struct Any {
                #[diesel(sql_type = Bool)]
                any: bool,
            }
            let any = sql_query(
                "SELECT EXISTS (SELECT 1 FROM vuln_sources WHERE kind = 'vulnerabilities') AS any",
            )
            .get_result::<Any>(conn)?
            .any;
            return Ok(if any {
                VulnRead::Read {
                    scans,
                    counts: Vec::new(),
                }
            } else {
                VulnRead::NotConfigured
            });
        }
        let col = |f: fn(&ScanRow) -> &str| scans.iter().map(f).collect::<Vec<&str>>();
        let counts: Vec<CountRow> = sql_query(COUNTS_SQL)
            .bind::<Array<Text>, _>(pairs.iter().map(|p| p.0.as_str()).collect::<Vec<_>>())
            .bind::<Array<Text>, _>(pairs.iter().map(|p| p.1.as_str()).collect::<Vec<_>>())
            .bind::<Array<Text>, _>(col(|s| &s.image_digest))
            .bind::<Array<Text>, _>(col(|s| &s.report_digest))
            .bind::<Array<Text>, _>(col(|s| &s.source))
            .bind::<Text, _>(cluster)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Double, _>(t.epss_threshold)
            .bind::<Bool, _>(t.unknown_exposure_as_exposed)
            .bind::<BigInt, _>(TOP_PER_IMAGE)
            .load(conn)?;
        Ok(VulnRead::Read { scans, counts })
    });
    match out {
        Err(e) if is_statement_timeout(&e) => Ok(VulnRead::Unread(if bounded {
            format!("vulnerabilities were not read: the query exceeded its {timeout_ms} ms bound")
        } else {
            "vulnerabilities were not read: the query exceeded the database's statement timeout"
                .into()
        })),
        r => r,
    }
}

// ---------------------------------------------------------------------
// View
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TierCounts {
    pub p0: i64,
    pub p1: i64,
    pub p2: i64,
    pub background: i64,
    pub p0_fixable: i64,
    pub p1_fixable: i64,
    /// Known or likely to be exploited, in software not shown to be unused,
    /// whether or not traffic from outside was seen.
    pub likely_exploited: i64,
    /// Known to be exploited, in software not seen running. In `background`.
    pub exploited_not_in_use: i64,
}

impl From<&CountRow> for TierCounts {
    fn from(r: &CountRow) -> Self {
        TierCounts {
            p0: r.p0,
            p1: r.p1,
            p2: r.p2,
            background: r.background,
            p0_fixable: r.p0_fixable,
            p1_fixable: r.p1_fixable,
            likely_exploited: r.likely_exploited,
            exploited_not_in_use: r.exploited_not_in_use,
        }
    }
}

/// One current (container, digest).
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImageVulnView {
    pub container: String,
    pub digest: String,
    /// The best of its reports, one of [`STATES`]. Only `scanned` can
    /// support an `ok`.
    pub state: &'static str,
    pub sources: Vec<String>,
    /// The newest report's scan time; `null` when not scanned.
    pub scanned_at: Option<DateTime<Utc>>,
    /// `null` when not scanned: unknown, not zero.
    pub counts: Option<TierCounts>,
    /// A current report says which of them are exploited. Trivy's never does,
    /// so without one a zero in `likely_exploited` says nothing.
    #[serde(skip)]
    pub rated: bool,
    /// Packages no report could look up: their absence from the findings says
    /// nothing. `null` when no report says.
    pub not_compared: Option<i64>,
    /// The worst P0/P1 vulnerabilities, at most [`TOP_PER_IMAGE`].
    pub top: Value,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VulnView {
    /// `complete` (every image `scanned`) | `partial` | `not_scanned`.
    pub status: &'static str,
    /// Distinct vulnerabilities over the scanned images; `null` when none
    /// is scanned.
    pub counts: Option<TierCounts>,
    pub images: Vec<ImageVulnView>,
}

/// The one that knows KEV and EPSS.
const RATING_SCANNER: &str = "grype";

/// What the images dimension takes from the vulnerability read.
pub struct Outcome {
    pub view: Option<VulnView>,
    pub reason: Reason,
    /// Some image has a report, so findings decide the status.
    pub any: bool,
    /// Every image has a current report about exactly that digest.
    pub complete: bool,
}

fn utc(t: NaiveDateTime) -> DateTime<Utc> {
    DateTime::from_naive_utc_and_offset(t, Utc)
}

fn plural(n: i64) -> &'static str {
    if n == 1 {
        "vulnerability"
    } else {
        "vulnerabilities"
    }
}

/// `CVE-2026-1 (openssl; known exploited; fix available)`.
fn describe(v: &Value) -> String {
    let mut facts: Vec<String> = Vec::new();
    let pkgs: Vec<&str> = v["packages"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !pkgs.is_empty() {
        facts.push(pkgs.join(", "));
    }
    if v["kev"] == true {
        facts.push("known exploited".into());
    }
    if v["fixable"] == true {
        facts.push("fix available".into());
    }
    format!("{} ({})", v["id"].as_str().unwrap_or("?"), facts.join("; "))
}

/// Judge `pairs` (the current container/digest pairs) and add one finding
/// per image and tier for P0 (critical, so `risk`) and P1 (medium, so
/// `warn`). P2 and Background are counted, never findings. `truncated`:
/// the workload has more container rows than were read, so `pairs` may be
/// missing a running image and the answer is never complete.
pub fn assess(
    read: &VulnRead,
    pairs: &[(String, String)],
    truncated: bool,
    now: DateTime<Utc>,
    findings: &mut Vec<Finding>,
) -> Outcome {
    let pairs: BTreeSet<(&str, &str)> = pairs
        .iter()
        .map(|(c, d)| (c.as_str(), d.as_str()))
        .collect();
    let digests: BTreeSet<&str> = pairs.iter().map(|p| p.1).collect();
    let containers: BTreeSet<&str> = pairs.iter().map(|p| p.0).collect();
    let running = format!(
        "{} running digest(s) across {} container(s)",
        digests.len(),
        containers.len()
    );
    let unknown = |code, message: String| Outcome {
        view: None,
        reason: reason(code, message),
        any: false,
        complete: false,
    };
    let (scans, counts) = match read {
        VulnRead::NotConfigured => {
            return unknown(
                "vulnerabilities_not_configured",
                format!("{running}; vulnerability data not configured"),
            )
        }
        VulnRead::Unread(why) => return unknown("vulnerabilities_unread", why.clone()),
        VulnRead::Read { .. } if pairs.is_empty() => {
            return unknown(
                "no_running_images",
                "No running image to look up vulnerabilities for".into(),
            )
        }
        VulnRead::Read { scans, counts } => (scans, counts),
    };
    let mut by_digest: BTreeMap<&str, Vec<&ScanRow>> = BTreeMap::new();
    for s in scans {
        by_digest.entry(&s.image_digest).or_default().push(s);
    }
    let oldest = now - Duration::days(MAX_SCAN_AGE_DAYS);
    let images: Vec<ImageVulnView> = pairs
        .iter()
        .map(|&(container, digest)| {
            let Some(rs) = by_digest.get(digest) else {
                return ImageVulnView {
                    container: container.into(),
                    digest: digest.into(),
                    state: "not_scanned",
                    sources: Vec::new(),
                    scanned_at: None,
                    counts: None,
                    rated: false,
                    not_compared: None,
                    top: Value::Array(Vec::new()),
                };
            };
            let state = STATES
                .into_iter()
                .find(|s| rs.iter().any(|r| r.state(oldest) == *s))
                .unwrap_or("not_scanned");
            // The end of a release is a fact about the image: one report that
            // does not mention it does not undo it.
            let state =
                if state == "scanned" && rs.iter().any(|r| r.state(oldest) == "os_unsupported") {
                    "os_unsupported"
                } else {
                    state
                };
            // No row = the reports list no vulnerability.
            let row = counts.iter().find(|r| {
                r.container.as_deref() == Some(container) && r.digest.as_deref() == Some(digest)
            });
            ImageVulnView {
                container: container.into(),
                digest: digest.into(),
                state,
                sources: rs.iter().map(|r| r.source.clone()).collect(),
                scanned_at: rs.iter().map(|r| r.scanned_at).max().map(utc),
                counts: Some(row.map(TierCounts::from).unwrap_or_default()),
                rated: rs
                    .iter()
                    .any(|r| r.source == RATING_SCANNER && r.state(oldest) == "scanned"),
                not_compared: rs.iter().filter_map(|r| r.not_compared).min(),
                top: row.map_or_else(|| Value::Array(Vec::new()), |r| r.top.clone()),
            }
        })
        .collect();

    for i in &images {
        let Some(c) = &i.counts else { continue };
        // A container on two digests gets one finding for each.
        let mixed = images.iter().filter(|x| x.container == i.container).count() > 1;
        let short = i.digest.get(..19).unwrap_or(&i.digest);
        let suffix = if mixed {
            format!("{}@{short}", i.container)
        } else {
            i.container.clone()
        };
        let image = if mixed {
            format!("Container {} ({short})", i.container)
        } else {
            format!("Container {}", i.container)
        };
        for (tier, severity, n, fixable, why) in [
            (
                "P0",
                "critical",
                c.p0,
                c.p0_fixable,
                "Known or likely to be exploited, in software not shown to be unused, in a workload that is exposed or whose exposure is unknown.",
            ),
            (
                "P1",
                "medium",
                c.p1,
                c.p1_fixable,
                "Exploited or likely to be but not exposed, or critical/high severity in software not shown to be unused.",
            ),
        ] {
            if n == 0 {
                continue;
            }
            let named: Vec<String> = i
                .top
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| v["tier"] == tier)
                .map(describe)
                .collect();
            let rest = n - named.len() as i64;
            let mut detail = String::from(why);
            if !named.is_empty() {
                detail.push_str(&format!(" {}", named.join(", ")));
                if rest > 0 {
                    detail.push_str(&format!(", and {rest} more"));
                }
                detail.push('.');
            }
            match i.state {
                "tag_match" => detail.push_str(
                    " The report was matched by repository and tag, so it may describe another build.",
                ),
                "stale" => detail.push_str(&format!(
                    " The report, or the vulnerability database it was made with, is more than {MAX_SCAN_AGE_DAYS} days old."
                )),
                "os_unsupported" => detail.push_str(
                    " The image's operating system release is past its end of life, so newer vulnerabilities are missing from this list.",
                ),
                _ => {}
            }
            let mut f = mk_finding(
                "images",
                format!("images.vulnerabilities{tier}/{suffix}"),
                severity,
                Some(i.container.clone()),
                format!("{image} has {n} {tier} {}, {fixable} with a fix", plural(n)),
                detail,
            );
            // The vulnerability's own tier, not the one its severity implies.
            f.tier = Some(tier);
            findings.push(f);
        }
    }

    // Digests, not (container, digest) pairs, so the numbers match `running`.
    let with = |state: &str| {
        images
            .iter()
            .filter(|i| i.state == state)
            .map(|i| i.digest.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    let any = with("not_scanned") < digests.len();
    let complete = with("scanned") == digests.len() && !truncated;
    let total = any.then(|| {
        counts
            .iter()
            .find(|r| r.container.is_none())
            .map(TierCounts::from)
            .unwrap_or_default()
    });
    let mut message = running;
    if let Some(t) = &total {
        message.push_str(&format!(
            ": {} P0, {} P1, {} P2, {} background",
            t.p0, t.p1, t.p2, t.background
        ));
    }
    for (state, what) in [
        ("not_scanned", "not scanned".to_string()),
        (
            "stale",
            format!("last scanned over {MAX_SCAN_AGE_DAYS} days ago, or with a vulnerability database that old"),
        ),
        (
            "os_unsupported",
            "with an operating system past its end of life, for which no new advisories are written".into(),
        ),
        (
            "platform_unknown",
            "scanned for a platform that may not be the one running".into(),
        ),
        (
            "partial_sbom",
            "matched from a package list that may be incomplete".into(),
        ),
        (
            "unverified_sbom",
            "matched from an SBOM nobody verified".into(),
        ),
        ("tag_match", "matched only by tag".into()),
    ] {
        let n = with(state);
        if n > 0 {
            message.push_str(&format!("; {n} {what}"));
        }
    }
    let left: i64 = images
        .iter()
        .filter_map(|i| Some((i.digest.as_str(), i.not_compared?)))
        .collect::<BTreeMap<_, _>>()
        .values()
        .sum();
    if left > 0 {
        message.push_str(&format!("; {left} package(s) could not be looked up"));
    }
    if truncated {
        message.push_str("; more container rows exist than were read");
    }
    let (status, code) = match (any, complete) {
        (false, _) => ("not_scanned", "vulnerabilities_not_scanned"),
        (true, false) => ("partial", "vulnerabilities_partial"),
        (true, true) => ("complete", "vulnerabilities"),
    };
    Outcome {
        view: Some(VulnView {
            status,
            counts: total,
            images,
        }),
        reason: reason(code, message),
        any,
        complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap()
    }

    fn dg(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn scan(c: char, join_rank: i16, age_days: i64) -> ScanRow {
        ScanRow {
            image_digest: dg(c),
            source: "grype".into(),
            report_digest: dg(c),
            join_rank,
            scanned_at: (now() - Duration::days(age_days)).naive_utc(),
            sbom_sources: vec!["registry".into()],
            sbom_trust: Some("verified".into()),
            node_full: false,
            single_platform: true,
            db_updated_at: None,
            os_eosl: false,
            not_compared: None,
        }
    }

    fn count(at: Option<(&str, char)>, p0: i64, p1: i64, p2: i64) -> CountRow {
        CountRow {
            container: at.map(|a| a.0.into()),
            digest: at.map(|a| dg(a.1)),
            p0,
            p1,
            p2,
            background: 0,
            p0_fixable: p0,
            p1_fixable: 0,
            likely_exploited: p0,
            exploited_not_in_use: 0,
            top: json!([]),
        }
    }

    fn pairs(p: &[(&str, char)]) -> Vec<(String, String)> {
        p.iter().map(|(c, d)| (c.to_string(), dg(*d))).collect()
    }

    fn run(read: &VulnRead, p: &[(&str, char)]) -> (Outcome, Vec<Finding>) {
        let mut f = Vec::new();
        let o = assess(read, &pairs(p), false, now(), &mut f);
        (o, f)
    }

    #[test]
    fn p0_is_critical_and_p1_is_medium_but_keeps_its_own_tier() {
        let mut row = count(Some(("app", 'a')), 1, 7, 40);
        row.top = json!([
            {"id": "CVE-2026-1", "tier": "P0", "packages": ["openssl"], "kev": true, "fixable": true},
            {"id": "CVE-2026-2", "tier": "P1", "packages": ["zlib"], "kev": null, "fixable": false},
        ]);
        let read = VulnRead::Read {
            scans: vec![scan('a', 1, 1)],
            counts: vec![row, count(None, 1, 7, 40)],
        };
        let (o, f) = run(&read, &[("app", 'a')]);
        assert!(o.any && o.complete);
        assert_eq!(o.reason.code, "vulnerabilities");
        assert_eq!(
            o.reason.message,
            "1 running digest(s) across 1 container(s): 1 P0, 7 P1, 40 P2, 0 background"
        );
        let got: Vec<_> = f
            .iter()
            .map(|f| (f.id.as_str(), f.severity, f.tier))
            .collect();
        assert_eq!(
            got,
            [
                ("images.vulnerabilitiesP0/app", "critical", Some("P0")),
                ("images.vulnerabilitiesP1/app", "medium", Some("P1")),
            ]
        );
        assert_eq!(
            f[0].title,
            "Container app has 1 P0 vulnerability, 1 with a fix"
        );
        assert!(f[0]
            .detail
            .ends_with("CVE-2026-1 (openssl; known exploited; fix available)."));
        assert!(
            f[1].detail.contains("CVE-2026-2 (zlib), and 6 more."),
            "{}",
            f[1].detail
        );
    }

    #[test]
    fn lower_tiers_are_counted_but_never_findings() {
        let read = VulnRead::Read {
            scans: vec![scan('a', 1, 1)],
            counts: vec![count(Some(("app", 'a')), 0, 0, 12), count(None, 0, 0, 12)],
        };
        let (o, f) = run(&read, &[("app", 'a')]);
        assert!(f.is_empty() && o.complete);
        assert_eq!(o.view.unwrap().counts.unwrap().p2, 12);
    }

    #[test]
    fn a_report_with_no_vulnerabilities_is_zero_and_no_report_is_null() {
        let read = VulnRead::Read {
            scans: vec![scan('a', 1, 1)],
            counts: vec![count(None, 0, 0, 0)],
        };
        let (o, _) = run(&read, &[("app", 'a'), ("sidecar", 'b')]);
        assert!(o.any && !o.complete);
        assert_eq!(o.reason.code, "vulnerabilities_partial");
        assert!(
            o.reason.message.ends_with("; 1 not scanned"),
            "{}",
            o.reason.message
        );
        let v = serde_json::to_value(o.view.unwrap()).unwrap();
        assert_eq!(v["status"], "partial");
        assert_eq!(v["images"][0]["state"], "scanned");
        assert_eq!(v["images"][0]["counts"]["p0"], 0);
        assert_eq!(v["images"][1]["state"], "not_scanned");
        assert!(v["images"][1]["counts"].is_null());
    }

    #[test]
    fn stale_and_tag_matched_reports_give_findings_but_never_complete() {
        for (s, state, say) in [
            (scan('a', 1, MAX_SCAN_AGE_DAYS + 1), "stale", "days old"),
            (scan('a', TAG_JOIN_RANK, 1), "tag_match", "another build"),
        ] {
            let read = VulnRead::Read {
                scans: vec![s],
                counts: vec![count(Some(("app", 'a')), 1, 0, 0), count(None, 1, 0, 0)],
            };
            let (o, f) = run(&read, &[("app", 'a')]);
            assert!(o.any && !o.complete, "{state}");
            assert_eq!(o.view.unwrap().images[0].state, state);
            assert!(f[0].detail.contains(say), "{}", f[0].detail);
        }
        // An exact fresh report beside a tag match is what counts.
        let mut tag = scan('a', TAG_JOIN_RANK, 1);
        tag.source = "trivy-operator".into();
        let read = VulnRead::Read {
            scans: vec![scan('a', 4, MAX_SCAN_AGE_DAYS), tag],
            counts: vec![],
        };
        assert!(run(&read, &[("app", 'a')]).0.complete);
    }

    /// Clean today by a list that ended years ago, or by an old database, is not
    /// clean; what could not be looked up is said.
    #[test]
    fn an_image_nobody_writes_advisories_for_is_not_clean() {
        let old_db = ScanRow {
            db_updated_at: Some((now() - Duration::days(MAX_SCAN_AGE_DAYS + 1)).naive_utc()),
            ..scan('a', 1, 0)
        };
        let ended = ScanRow {
            os_eosl: true,
            ..scan('a', 1, 0)
        };
        let trivy = |os_eosl| ScanRow {
            source: "trivy-operator".into(),
            sbom_sources: vec![],
            os_eosl,
            ..scan('a', 1, 0)
        };
        for (scans, want) in [
            (vec![old_db.clone()], "stale"),
            (vec![ended.clone()], "os_unsupported"),
            // One that does not mention it does not undo it.
            (vec![ended.clone(), trivy(false)], "os_unsupported"),
            (vec![scan('a', 1, 0), trivy(true)], "os_unsupported"),
            // Matched only by tag, it may be another build that is that old.
            (
                vec![
                    scan('a', 1, 0),
                    ScanRow {
                        join_rank: 3,
                        ..trivy(true)
                    },
                ],
                "scanned",
            ),
            (vec![old_db, trivy(false)], "scanned"),
        ] {
            let read = VulnRead::Read {
                scans,
                counts: vec![],
            };
            let o = run(&read, &[("app", 'a')]).0;
            assert_eq!(o.complete, want == "scanned", "{want}");
            assert_eq!(o.view.unwrap().images[0].state, want);
        }
        let some = |n| ScanRow {
            not_compared: Some(n),
            ..scan('a', 1, 0)
        };
        let read = VulnRead::Read {
            scans: vec![some(3)],
            counts: vec![],
        };
        // Two containers of one image are one image's packages.
        let o = run(&read, &[("app", 'a'), ("sidecar", 'a')]).0;
        assert!(o.complete);
        assert!(
            o.reason
                .message
                .ends_with("; 3 package(s) could not be looked up"),
            "{}",
            o.reason.message
        );
        assert_eq!(o.view.unwrap().images[0].not_compared, Some(3));
        let read = VulnRead::Read {
            scans: vec![some(0)],
            counts: vec![],
        };
        assert!(!run(&read, &[("app", 'a')])
            .0
            .reason
            .message
            .contains("looked up"));
    }

    /// A publisher can leave a package out of its own SBOM, and a partial
    /// node catalog misses packages: neither can say an image is clean.
    #[test]
    fn only_a_trusted_complete_package_list_can_vouch() {
        let row = |source: &str, sboms: &[&str], trust: Option<&str>, node_full: bool| ScanRow {
            source: source.into(),
            sbom_sources: sboms.iter().map(|s| s.to_string()).collect(),
            sbom_trust: trust.map(Into::into),
            node_full,
            ..scan('a', 1, 1)
        };
        for (r, want) in [
            (row("trivy-operator", &[], None, false), "scanned"),
            (
                row("grype", &["registry"], Some("verified"), false),
                "scanned",
            ),
            (
                row("grype", &["registry"], Some("unverified"), false),
                "unverified_sbom",
            ),
            (
                row("grype", &["registry"], Some("attached-unbound"), false),
                "unverified_sbom",
            ),
            (row("grype", &["registry"], None, false), "unverified_sbom"),
            (row("grype", &[], None, false), "unverified_sbom"),
            (row("grype", &["node"], Some("scanned"), true), "scanned"),
            (
                row("grype", &["node"], Some("scanned"), false),
                "partial_sbom",
            ),
            (
                row("grype", &["node", "trivy-operator"], Some("scanned"), false),
                "scanned",
            ),
            (row("grype", &["node"], None, true), "unverified_sbom"),
        ] {
            let label = format!("{r:?}");
            let read = VulnRead::Read {
                scans: vec![r],
                counts: vec![count(Some(("app", 'a')), 1, 0, 0), count(None, 1, 0, 0)],
            };
            let (o, f) = run(&read, &[("app", 'a')]);
            assert_eq!(o.view.unwrap().images[0].state, want, "{label}");
            assert_eq!(o.complete, want == "scanned", "{label}");
            assert_eq!(f.len(), 1, "its findings still count: {label}");
        }
        // One platform of a multi-platform image: only a node catalog can
        // say it is the one running, and only for a report made from it.
        for (source, sboms, trust, node_full, want) in [
            ("trivy-operator", vec![], None, false, "platform_unknown"),
            ("trivy-operator", vec![], None, true, "platform_unknown"),
            (
                "grype",
                vec!["registry"],
                Some("verified"),
                true,
                "platform_unknown",
            ),
            ("grype", vec!["node"], Some("scanned"), true, "scanned"),
        ] {
            let r = ScanRow {
                single_platform: false,
                ..row(source, &sboms, trust, node_full)
            };
            let read = VulnRead::Read {
                scans: vec![r],
                counts: vec![],
            };
            let o = run(&read, &[("app", 'a')]).0;
            assert_eq!(o.view.unwrap().images[0].state, want);
            assert_eq!(o.complete, want == "scanned");
        }
        // A scanner's own report beside a publisher's SBOM vouches.
        let read = VulnRead::Read {
            scans: vec![
                row("grype", &["registry"], Some("unverified"), false),
                row("trivy-operator", &[], None, false),
            ],
            counts: vec![],
        };
        assert!(run(&read, &[("app", 'a')]).0.complete);
    }

    #[test]
    fn a_cut_container_list_is_never_complete() {
        let read = VulnRead::Read {
            scans: vec![scan('a', 1, 1)],
            counts: vec![],
        };
        let o = assess(&read, &pairs(&[("app", 'a')]), true, now(), &mut Vec::new());
        assert!(o.any && !o.complete);
        assert_eq!(o.reason.code, "vulnerabilities_partial");
        assert!(
            o.reason.message.ends_with("than were read"),
            "{}",
            o.reason.message
        );
    }

    #[test]
    fn nothing_read_is_unknown_with_the_reason() {
        for (read, code) in [
            (VulnRead::NotConfigured, "vulnerabilities_not_configured"),
            (VulnRead::Unread("slow".into()), "vulnerabilities_unread"),
        ] {
            let (o, f) = run(&read, &[("app", 'a')]);
            assert!(!o.any && !o.complete && o.view.is_none() && f.is_empty());
            assert_eq!(o.reason.code, code);
        }
        let read = VulnRead::Read {
            scans: vec![],
            counts: vec![],
        };
        let (o, _) = run(&read, &[("app", 'a')]);
        assert_eq!(o.reason.code, "vulnerabilities_not_scanned");
        assert!(!o.any && !o.complete && o.view.unwrap().counts.is_none());
        let (o, _) = run(&read, &[]);
        assert_eq!(o.reason.code, "no_running_images");
        assert!(!o.complete);
    }

    /// A rollout: one container on two digests keeps distinct finding ids.
    #[test]
    fn two_digests_of_a_container_have_distinct_findings() {
        let read = VulnRead::Read {
            scans: vec![scan('a', 1, 1), scan('b', 1, 1)],
            counts: vec![
                count(Some(("app", 'a')), 2, 0, 0),
                count(Some(("app", 'b')), 1, 0, 0),
                count(None, 2, 0, 0),
            ],
        };
        let (_, f) = run(&read, &[("app", 'a'), ("app", 'b')]);
        assert_eq!(f.len(), 2);
        assert_ne!(f[0].id, f[1].id);
        assert!(f[0].id.starts_with("images.vulnerabilitiesP0/app@sha256:"));
    }

    #[test]
    fn timeout_parses_and_clamps() {
        assert_eq!(parse_timeout(None), 5_000);
        assert_eq!(parse_timeout(Some("nope")), 5_000);
        assert_eq!(parse_timeout(Some(" 0 ")), 0);
        assert_eq!(parse_timeout(Some("-3")), 0);
        assert_eq!(parse_timeout(Some("99999999")), 600_000);
    }
}
