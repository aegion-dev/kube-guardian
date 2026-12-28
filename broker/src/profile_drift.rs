//! Workload profile drift (#1533 P2-5, the parts that need no exec
//! tracking). Pure detection over data the profile already loads, plus the
//! export record that anchors "drift since the last export".
//!
//! Three kinds, each a finding with dimension `drift` and an entry in the
//! profile's `drift.items`:
//!
//! - `tagMoved`: one container's image reference (a tag, not `@digest`)
//!   has resolved to more than one digest in the inventory. The tag was
//!   re-pointed (or nodes resolved it differently); what runs is no longer
//!   what the tag meant when it was first seen.
//! - `imageChangedSinceExport`: a current container runs a digest that the
//!   last exported profile did not contain (or the container is new since
//!   the export). Needs an export record; without one the check is not
//!   evaluated and says so.
//! - `securityContextRegression`: a Pod Security Standards check that
//!   passed in the baseline fails now. The baseline is the last export
//!   when there is one (what the operator accepted), else the newest
//!   stored profile version whose podSecurity content differs from the
//!   live one (the previous state).
//!
//! - `unshippedExecutable`: a current container ran an executable or
//!   loaded a library its image did not ship as it ran: written to the
//!   container's writable layer, run from a memfd, or deleted while
//!   running (the runtime inventory's "unshipped" origins, #1683). Needs
//!   the runtime inventory and its capture coverage: a container with no
//!   inventory or not covered is listed in `notEvaluated`, never read as
//!   "no drift". A row seen is reported whatever the coverage.
//!
//! Drift is not a core posture dimension (it never sets posture status);
//! its findings join `findings` / `attention`, and the snapshotter's list
//! summary carries counts that the `/metrics` gauge is built from.

use crate::image_inventory::{ContainerSecurity, PodSecurity, DEFAULT_CLUSTER_ID};
use crate::pod_security::{self, ContainerInput, Level};
use crate::workload_profile::{mk_finding, utc, Finding, ImageContainerView, Key};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Integer, Jsonb, Nullable, Text, Timestamp};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Stored versions read for the securityContext baseline.
pub const RECENT_VERSIONS: i64 = 10;
/// Export records kept per workload (older ones are trimmed on write).
pub const EXPORTS_MAX_PER_WORKLOAD: i64 = 20;

/// Failing PSS checks keyed `(container or "" for pod level, check id)`.
type FailingSet = BTreeMap<(String, String), Level>;

/// PSS checks a snapshot could not evaluate, keyed `(container or "" for a
/// workload-wide gap, check id)`.
type UnevaluatedSet = BTreeSet<(String, String)>;

/// Re-analysed posture of one snapshot: level, failing checks, and the checks
/// it could not evaluate.
type Posture = Option<(Option<Level>, FailingSet, UnevaluatedSet)>;

/// True when `(container, check)` is undecidable given `uneval` — either
/// workload-wide (the `""` container key) or for that exact container.
fn is_unevaluated(uneval: &UnevaluatedSet, container: &str, check: &str) -> bool {
    uneval.contains(&(String::new(), check.to_string()))
        || uneval.contains(&(container.to_string(), check.to_string()))
}

/// The failing set restricted to checks that are decidable given `uneval`, so
/// two snapshots are compared only on checks both could actually evaluate.
fn evaluable_only(fail: &FailingSet, uneval: &UnevaluatedSet) -> FailingSet {
    fail.iter()
        .filter(|((c, check), _)| !is_unevaluated(uneval, c, check))
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

/// Whether a candidate baseline's posture differs from live on the checks both
/// could evaluate. A pure snapshot-schema difference (a check one side could
/// not evaluate) is **not** a difference, so such a version is not chosen as
/// the baseline — choosing it would compare live against a semantically
/// equivalent snapshot and mask a real regression from an older version.
fn evaluable_posture_differs(cand: &Posture, live: &Posture) -> bool {
    match (cand, live) {
        (Some((_, cf, cu)), Some((_, lf, lu))) => {
            let union: UnevaluatedSet = cu.union(lu).cloned().collect();
            evaluable_only(cf, &union) != evaluable_only(lf, &union)
        }
        // One side has containers and the other does not: a real difference.
        (c, l) => c.is_some() != l.is_some(),
    }
}

/// One `kguardian_workload_drift` series: namespace, kind, workload, type,
/// value.
pub type DriftSeries = (String, String, String, String, i64);

/// The latest export record of a workload.
#[derive(Debug, Clone, QueryableByName, PartialEq)]
pub struct ExportBaseline {
    #[diesel(sql_type = BigInt)]
    pub id: i64,
    #[diesel(sql_type = Nullable<Integer>)]
    pub revision: Option<i32>,
    #[diesel(sql_type = Text)]
    pub content_hash: String,
    #[diesel(sql_type = Text)]
    pub mode: String,
    #[diesel(sql_type = Array<Text>)]
    pub artifacts: Vec<String>,
    /// `{ "images": <snapshot.images>, "podSecurity": <snapshot.podSecurity> }`
    /// at export time, so the baseline survives version trimming.
    #[diesel(sql_type = Jsonb)]
    pub baseline: Value,
    #[diesel(sql_type = Timestamp)]
    pub exported_at: NaiveDateTime,
}

/// One stored version's podSecurity part.
#[derive(Debug, Clone, QueryableByName, PartialEq)]
pub struct RecentVersion {
    #[diesel(sql_type = Integer)]
    pub revision: i32,
    #[diesel(sql_type = Timestamp)]
    pub created_at: NaiveDateTime,
    #[diesel(sql_type = Nullable<Text>)]
    pub pod_security_hash: Option<String>,
    #[diesel(sql_type = Jsonb)]
    pub pod_security: Value,
}

const LAST_EXPORT_SQL: &str = "\
SELECT id, revision, content_hash, mode, artifacts, baseline, exported_at \
FROM workload_profile_exports \
WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
ORDER BY exported_at DESC, id DESC LIMIT 1";

const RECENT_VERSIONS_SQL: &str = "\
SELECT revision, created_at, dimension_hashes->>'podSecurity' AS pod_security_hash, \
       coalesce(snapshot->'podSecurity', 'null'::jsonb) AS pod_security \
FROM workload_profile_versions \
WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
ORDER BY revision DESC LIMIT $5";

/// Both baselines for one workload; two bounded, indexed reads.
pub fn load_baselines(
    conn: &mut PgConnection,
    key: &Key,
) -> Result<(Option<ExportBaseline>, Vec<RecentVersion>), DbError> {
    let last: Option<ExportBaseline> = sql_query(LAST_EXPORT_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .get_result(conn)
        .optional()?;
    let recent: Vec<RecentVersion> = sql_query(RECENT_VERSIONS_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<BigInt, _>(RECENT_VERSIONS)
        .load(conn)?;
    Ok((last, recent))
}

/// Record that a bundle was handed out, as the "last exported profile"
/// baseline for drift. Trims the workload's records beyond
/// [`EXPORTS_MAX_PER_WORKLOAD`]; `retention.rs` ages the rest out.
#[allow(clippy::too_many_arguments)]
pub fn record_export(
    conn: &mut PgConnection,
    key: &Key,
    revision: Option<i32>,
    content_hash: &str,
    mode: &str,
    artifacts: &[String],
    snapshot: &Value,
) -> Result<i64, DbError> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = BigInt)]
        id: i64,
    }
    let baseline = json!({
        "images": snapshot.get("images").cloned().unwrap_or(Value::Null),
        "podSecurity": snapshot.get("podSecurity").cloned().unwrap_or(Value::Null),
    });
    conn.transaction::<_, DbError, _>(|conn| {
        let id: Id = sql_query(
            "INSERT INTO workload_profile_exports \
             (cluster_id, pod_namespace, workload_kind, workload_name, revision, content_hash, \
              mode, artifacts, baseline) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Nullable<Integer>, _>(revision)
        .bind::<Text, _>(content_hash)
        .bind::<Text, _>(mode)
        .bind::<Array<Text>, _>(artifacts)
        .bind::<Jsonb, _>(baseline)
        .get_result(conn)?;
        sql_query(
            "DELETE FROM workload_profile_exports WHERE id IN ( \
               SELECT id FROM workload_profile_exports \
               WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 \
                 AND workload_name = $4 \
               ORDER BY exported_at DESC, id DESC OFFSET $5)",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<BigInt, _>(EXPORTS_MAX_PER_WORKLOAD)
        .execute(conn)?;
        Ok(id.id)
    })
}

// ---------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExportRef {
    pub revision: Option<i32>,
    pub content_hash: String,
    pub mode: String,
    pub artifacts: Vec<String>,
    pub exported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecurityContextBaseline {
    /// `export` | `previousVersion`.
    pub source: &'static str,
    /// The version revision the baseline came from (`null` for an export
    /// taken before any version was stored).
    pub revision: Option<i32>,
    pub since: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DriftBaselines {
    /// The last export, `null` when this workload was never exported.
    pub export: Option<ExportRef>,
    /// The securityContext baseline, `null` when there is none (no export
    /// and no earlier version with different podSecurity content).
    pub security_context: Option<SecurityContextBaseline>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DriftItem {
    /// `tagMoved` | `imageChangedSinceExport` | `securityContextRegression`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub finding_id: String,
    pub severity: &'static str,
    /// Container name; `null` for a pod-level regression.
    pub container: Option<String>,
    /// Type-specific facts (see the contract, section 2.8).
    pub detail: Value,
}

/// A check that could not be evaluated for one container (or the whole
/// workload), and why. Never "no drift".
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NotEvaluated {
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `null` = the whole workload.
    pub container: Option<String>,
    /// `no_inventory` | `no_runtime_data` | `capture_gap` | `truncated` |
    /// a reason the runtime coverage reports.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DriftView {
    pub baselines: DriftBaselines,
    /// Which checks ran for the whole workload: `tagMoved` always (when
    /// there is an inventory), `imageChangedSinceExport` only with an
    /// export, `securityContextRegression` only with a baseline, and
    /// `unshippedExecutable` only when every current container's capture
    /// covered it.
    pub evaluated: Vec<&'static str>,
    /// Per container, the checks that could not run and why (v1.7).
    pub not_evaluated: Vec<NotEvaluated>,
    /// Why program starts alone cannot be vouched for. Libraries need not be
    /// tracked, unlike for `unshippedExecutable`.
    #[serde(skip)]
    pub programs_not_evaluated: Vec<NotEvaluated>,
    pub items: Vec<DriftItem>,
}

// ---------------------------------------------------------------------
// Runtime input (unshippedExecutable)
// ---------------------------------------------------------------------

/// Unshipped files listed per current (container, digest); `filesTotal`
/// counts them all.
pub const UNSHIPPED_PATHS_PER_ITEM: usize = 20;
/// Current (container, digest) pairs read per workload.
pub const UNSHIPPED_PAIRS_MAX: usize = 32;
/// Worst-case bytes of one unshipped row: a PATH_MAX path plus the rest.
const UNSHIPPED_ROW_COST_BYTES: u64 = 4_608;

/// The unshipped files of one current (container, digest), newest first,
/// at most [`UNSHIPPED_PATHS_PER_ITEM`], and how many there are in all.
#[derive(Debug, Clone, Default)]
pub struct UnshippedPair {
    pub container: String,
    pub digest: String,
    pub total: i64,
    pub entries: Vec<crate::runtime_inventory::RuntimeEntry>,
}

/// What the `unshippedExecutable` check reads from the runtime inventory
/// (#1683): the unshipped files of the workload's CURRENT pairs and the
/// capture coverage.
#[derive(Debug, Clone, Default)]
pub struct RuntimeDriftInput {
    /// The controller has reported any runtime inventory for the workload.
    pub has_inventory: bool,
    /// Only pairs with at least one unshipped file.
    pub unshipped: Vec<UnshippedPair>,
    /// More current pairs than [`UNSHIPPED_PAIRS_MAX`]: the rest unread.
    pub pairs_truncated: bool,
    /// Per (container, digest) coverage over the default window.
    pub coverage: Vec<crate::runtime_inventory::CoverageView>,
    /// The runtime inventory's coverage function is missing from the
    /// database: coverage is unknowable (`coverage_unavailable`).
    pub coverage_unavailable: bool,
}

/// Unshipped files of the given current (container, digest) pairs: per
/// pair the count and the newest few, in one statement. Both lateral
/// reads are ranges of the runtime_executables primary key (cluster,
/// namespace, kind, name, container, digest), so the cost is bounded by
/// the current pairs, never by what old digests left behind.
const UNSHIPPED_PAIRS_SQL: &str = "\
WITH p AS ( \
    SELECT * FROM unnest($5::text[], $6::text[]) AS p(container_name, image_digest) \
) \
SELECT p.container_name, p.image_digest, t.total, r.kind, r.path, r.source, r.origin, \
    r.path_complete, r.first_seen, r.last_seen \
FROM p \
CROSS JOIN LATERAL ( \
    SELECT count(*) AS total FROM runtime_executables e \
    WHERE e.cluster_id = $1 AND e.pod_namespace = $2 AND e.workload_kind = $3 \
      AND e.workload_name = $4 AND e.container_name = p.container_name \
      AND e.image_digest = p.image_digest AND e.origin = ANY($7) \
) t \
CROSS JOIN LATERAL ( \
    SELECT e.kind, e.path, e.source, e.origin, e.path_complete, e.first_seen, e.last_seen \
    FROM runtime_executables e \
    WHERE e.cluster_id = $1 AND e.pod_namespace = $2 AND e.workload_kind = $3 \
      AND e.workload_name = $4 AND e.container_name = p.container_name \
      AND e.image_digest = p.image_digest AND e.origin = ANY($7) \
    ORDER BY e.last_seen DESC, e.path \
    LIMIT $8 \
) r \
ORDER BY p.container_name, p.image_digest, r.last_seen DESC, r.path";

#[derive(QueryableByName)]
struct UnshippedRow {
    #[diesel(sql_type = Text)]
    container_name: String,
    #[diesel(sql_type = Text)]
    image_digest: String,
    #[diesel(sql_type = BigInt)]
    total: i64,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    path: String,
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = Text)]
    origin: String,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    path_complete: bool,
    #[diesel(sql_type = Timestamp)]
    first_seen: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    last_seen: NaiveDateTime,
}

/// Load the runtime input of one workload for its current (container,
/// digest) pairs (bounded reads).
pub fn load_runtime(
    conn: &mut PgConnection,
    key: &Key,
    current: &[(String, String)],
) -> Result<RuntimeDriftInput, DbError> {
    use crate::runtime_inventory as ri;
    let has_inventory = ri::workload_has_inventory(conn, &key.namespace, &key.kind, &key.name)?;
    // Without the runtime inventory's coverage function (a database the
    // migration has not reached, or one a test left without it) nothing is
    // covered: every container is not evaluated (coverage_unavailable),
    // and the profile still builds.
    let coverage_unavailable = !crate::in_use_store::coverage_available(conn)?;
    let coverage = if !coverage_unavailable {
        ri::workload_coverage(
            conn,
            &key.namespace,
            &key.kind,
            &key.name,
            ri::DEFAULT_COVERAGE_WINDOW_HOURS,
        )?
    } else {
        Vec::new()
    };
    let mut pairs: Vec<(String, String)> = current
        .iter()
        .filter(|(_, d)| !d.is_empty())
        .cloned()
        .collect();
    pairs.sort();
    pairs.dedup();
    let pairs_truncated = pairs.len() > UNSHIPPED_PAIRS_MAX;
    pairs.truncate(UNSHIPPED_PAIRS_MAX);
    let mut unshipped: Vec<UnshippedPair> = Vec::new();
    if has_inventory && !pairs.is_empty() {
        let rows: Vec<UnshippedRow> = sql_query(UNSHIPPED_PAIRS_SQL)
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Array<Text>, _>(pairs.iter().map(|p| p.0.as_str()).collect::<Vec<_>>())
            .bind::<Array<Text>, _>(pairs.iter().map(|p| p.1.as_str()).collect::<Vec<_>>())
            .bind::<Array<Text>, _>(ri::UNSHIPPED_ORIGINS.to_vec())
            .bind::<BigInt, _>(UNSHIPPED_PATHS_PER_ITEM as i64)
            .load(conn)?;
        for r in rows {
            let entry = ri::RuntimeEntry {
                path: r.path,
                kind: r.kind,
                source: r.source,
                origin: r.origin,
                path_complete: r.path_complete,
                first_seen: r.first_seen,
                last_seen: r.last_seen,
            };
            match unshipped.last_mut() {
                Some(p) if p.container == r.container_name && p.digest == r.image_digest => {
                    p.entries.push(entry)
                }
                _ => unshipped.push(UnshippedPair {
                    container: r.container_name,
                    digest: r.image_digest,
                    total: r.total,
                    entries: vec![entry],
                }),
            }
        }
    }
    Ok(RuntimeDriftInput {
        has_inventory,
        unshipped,
        pairs_truncated,
        coverage,
        coverage_unavailable,
    })
}

/// Read-budget charge of [`load_runtime`]: every row it can return, at
/// the worst-case row size (a PATH_MAX path), plus the coverage groups.
pub fn runtime_charge_kib() -> u32 {
    crate::read_budget::cost_kib(
        (UNSHIPPED_PAIRS_MAX * UNSHIPPED_PATHS_PER_ITEM) as i64,
        UNSHIPPED_ROW_COST_BYTES,
    )
    .saturating_add(crate::read_budget::cost_kib(
        crate::runtime_inventory::MAX_COVERAGE_GROUPS,
        512,
    ))
}

/// Severity of an unshipped item: a file written into the container or
/// run from memory is high; a file deleted while running (an in-place
/// upgrade can do that too) is medium.
fn unshipped_severity(origins: &BTreeSet<&str>) -> &'static str {
    if origins.contains("writableLayer") || origins.contains("memfd") {
        "high"
    } else {
        "medium"
    }
}

/// The `unshippedExecutable` check. One item per current container with
/// unshipped files on a digest it runs now. `evaluated` only when every
/// current running container is covered; otherwise `notEvaluated`
/// entries (a workload with no running container is one, too). The last
/// list is those entries for programs alone.
fn unshipped_check(
    containers: &[ImageContainerView],
    rt: Option<&RuntimeDriftInput>,
) -> (bool, Vec<NotEvaluated>, Vec<DriftItem>, Vec<NotEvaluated>) {
    const T: &str = "unshippedExecutable";
    let whole = |reason: &str| NotEvaluated {
        kind: T,
        container: None,
        reason: reason.into(),
    };
    let current: Vec<&ImageContainerView> = containers
        .iter()
        .filter(|c| !c.stale && !c.running.is_empty())
        .collect();
    let Some(rt) = rt else {
        let not = vec![whole("no_inventory")];
        return (false, not.clone(), Vec::new(), not);
    };
    if current.is_empty() {
        let not = vec![whole("no_running_containers")];
        return (false, not.clone(), Vec::new(), not);
    }
    let mut items = Vec::new();
    let mut not = Vec::new();
    if rt.pairs_truncated {
        not.push(whole("truncated"));
    }
    let mut programs_not = not.clone();
    for c in &current {
        let digests: BTreeSet<&str> = c.running.iter().map(|d| d.digest.as_str()).collect();
        // Positive evidence first: this container's running digests.
        let pairs: Vec<&UnshippedPair> = rt
            .unshipped
            .iter()
            .filter(|p| p.container == c.name && digests.contains(p.digest.as_str()))
            .collect();
        let mut entries: Vec<(&str, &crate::runtime_inventory::RuntimeEntry)> = pairs
            .iter()
            .flat_map(|p| p.entries.iter().map(move |e| (p.digest.as_str(), e)))
            .collect();
        entries.sort_by(|a, b| {
            b.1.last_seen
                .cmp(&a.1.last_seen)
                .then(a.1.path.cmp(&b.1.path))
        });
        let total: i64 = pairs.iter().map(|p| p.total).sum();
        if !entries.is_empty() {
            let origins: BTreeSet<&str> = entries.iter().map(|(_, e)| e.origin.as_str()).collect();
            let files: Vec<Value> = entries
                .iter()
                .take(UNSHIPPED_PATHS_PER_ITEM)
                .map(|(d, e)| {
                    json!({
                        "path": e.path, "kind": e.kind, "origin": e.origin, "digest": d,
                        "pathComplete": e.path_complete, "firstSeen": utc(e.first_seen),
                        "lastSeen": utc(e.last_seen),
                    })
                })
                .collect();
            items.push(DriftItem {
                kind: T,
                finding_id: format!("drift.unshippedExecutable/{}", c.name),
                severity: unshipped_severity(&origins),
                container: Some(c.name.clone()),
                detail: json!({
                    "origins": origins,
                    "files": files,
                    "filesTotal": total,
                    "truncated": total > files.len() as i64,
                }),
            });
        }
        // Can "nothing unshipped" be claimed for this container?
        let reason = |answer: fn(
            &crate::runtime_inventory::CoverageView,
        ) -> (Option<bool>, &Option<String>)| {
            if !rt.has_inventory {
                return Some("no_inventory".to_string());
            }
            if rt.coverage_unavailable {
                return Some("coverage_unavailable".to_string());
            }
            digests.iter().find_map(|d| {
                let view = rt
                    .coverage
                    .iter()
                    .find(|v| v.container_name == c.name && v.image_digest == *d);
                match view.map(answer) {
                    Some((Some(true), _)) => None,
                    Some((_, r)) => Some(
                        r.clone()
                            .filter(|r| !r.is_empty())
                            .unwrap_or_else(|| "capture_gap".into()),
                    ),
                    None => Some("no_runtime_data".into()),
                }
            })
        };
        let gap = |reason| NotEvaluated {
            kind: T,
            container: Some(c.name.clone()),
            reason,
        };
        not.extend(reason(|v| (v.covered, &v.reason)).map(gap));
        programs_not.extend(reason(|v| (v.programs_covered, &v.programs_reason)).map(gap));
    }
    let evaluated = not.is_empty();
    (evaluated, not, items, programs_not)
}

// ---------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------

/// Failing PSS checks of a stored podSecurity snapshot, keyed
/// `(container or "", check)`, plus its level. `None` when the snapshot has
/// no containers. Re-runs the analyser, so the rules are exactly the live
/// ones.
fn failing_of(kind: &str, ps: &Value) -> Posture {
    let containers = ps.get("containers")?.as_object()?;
    if containers.is_empty() {
        return None;
    }
    let inputs: Vec<ContainerInput> = containers
        .iter()
        .map(|(name, c)| ContainerInput {
            name: name.clone(),
            kind: c
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("regular")
                .to_string(),
            source: "running",
            digest: String::new(),
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
            security: c
                .get("securityContext")
                .cloned()
                .and_then(|v| serde_json::from_value::<ContainerSecurity>(v).ok())
                .unwrap_or_default(),
        })
        .collect();
    let pod: Option<PodSecurity> = ps
        .get("pod")
        .filter(|p| p.get("known").and_then(Value::as_bool) != Some(false))
        .filter(|p| p.is_object())
        .and_then(|p| serde_json::from_value(p.clone()).ok());
    let a = pod_security::analyse(kind, pod.as_ref(), &inputs);
    let mut out = BTreeMap::new();
    for f in &a.pod.failing {
        out.insert((String::new(), f.check.to_string()), f.level);
    }
    for c in &a.containers {
        for f in &c.failing {
            out.insert((c.name.clone(), f.check.to_string()), f.level);
        }
    }
    // Checks the baseline could not evaluate (e.g. the controller did not
    // report volume types, or the snapshot predates a check): a later failure
    // of one of these is newly *evaluated*, not a regression, so the caller
    // skips it rather than raise a false alarm on the first post-upgrade diff.
    // Keyed by (container, check): a workload-wide gap uses "" (matches any
    // container), while runAsNonRoot / seccompRestricted are undecidable only
    // for the specific containers whose own field is unset under an unknown
    // pod block, and hostProbesLifecycle only for those that did not report it — so one container's gap must not mask another's regression.
    let mut unevaluated: UnevaluatedSet = a
        .unevaluated_checks
        .iter()
        .filter(|c| !["runAsNonRoot", "seccompRestricted", "hostProbesLifecycle"].contains(c))
        .map(|c| (String::new(), c.to_string()))
        .collect();
    for inp in &inputs {
        if inp.security.probe_hosts.is_none() {
            unevaluated.insert((inp.name.clone(), "hostProbesLifecycle".to_string()));
        }
    }
    if !a.pod.known {
        for inp in &inputs {
            if inp.security.run_as_non_root.is_none() {
                unevaluated.insert((inp.name.clone(), "runAsNonRoot".to_string()));
            }
            if inp.security.seccomp_profile_type.is_none() {
                unevaluated.insert((inp.name.clone(), "seccompRestricted".to_string()));
            }
        }
    }
    Some((a.level, out, unevaluated))
}

fn tag_moved(
    containers: &[ImageContainerView],
) -> Vec<(String, String, Vec<String>, DateTime<Utc>)> {
    let mut out = Vec::new();
    for c in containers.iter().filter(|c| !c.stale) {
        let mut by_ref: BTreeMap<&str, BTreeMap<&str, DateTime<Utc>>> = BTreeMap::new();
        for d in c.running.iter().chain(c.previous.iter()) {
            // Only a tag can move; a digest reference cannot.
            if d.image_ref.contains('@') {
                continue;
            }
            by_ref
                .entry(d.image_ref.as_str())
                .or_default()
                .insert(d.digest.as_str(), d.first_seen);
        }
        for (r, digests) in by_ref {
            if digests.len() > 1 {
                let since = digests.values().max().copied().expect("non-empty");
                out.push((
                    c.name.clone(),
                    r.to_string(),
                    digests.keys().map(|d| d.to_string()).collect(),
                    since,
                ));
            }
        }
    }
    out
}

/// Detect drift for one workload. `containers` are the images dimension's
/// containers; `snapshot` / `hashes` the live snapshot (see
/// `workload_profile::snapshot_of`).
pub fn detect(
    workload_kind: &str,
    containers: &[ImageContainerView],
    snapshot: &Value,
    hashes: &BTreeMap<&'static str, String>,
    s: &crate::workload_profile::Sources,
) -> (DriftView, Vec<Finding>) {
    let mut items: Vec<DriftItem> = Vec::new();
    let mut evaluated: Vec<&'static str> = Vec::new();

    // --- unshipped executables (runtime inventory) ---------------------------
    let (unshipped_ok, mut not_evaluated, unshipped_items, programs_not_evaluated) =
        unshipped_check(containers, s.runtime.as_ref());
    // Every check that does not run says so (never silently "no drift").
    let workload_gap = |kind: &'static str, reason: &str| NotEvaluated {
        kind,
        container: None,
        reason: reason.into(),
    };

    // --- tag moved ---------------------------------------------------
    if containers.is_empty() {
        not_evaluated.push(workload_gap("tagMoved", "no_image_inventory"));
    } else {
        evaluated.push("tagMoved");
        for (c, r, digests, since) in tag_moved(containers) {
            items.push(DriftItem {
                kind: "tagMoved",
                finding_id: format!("drift.tagMoved/{c}"),
                severity: "medium",
                container: Some(c),
                detail: json!({ "imageRef": r, "digests": digests, "since": since }),
            });
        }
    }

    // --- image changed since export ---------------------------------------
    let export = s.last_export.as_ref();
    match (export, containers.is_empty()) {
        (None, _) => not_evaluated.push(workload_gap("imageChangedSinceExport", "no_export")),
        (Some(_), true) => not_evaluated.push(workload_gap(
            "imageChangedSinceExport",
            "no_image_inventory",
        )),
        _ => {}
    }
    if let (Some(e), false) = (export, containers.is_empty()) {
        evaluated.push("imageChangedSinceExport");
        let base = e
            .baseline
            .get("images")
            .and_then(|i| i.get("containers"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for c in containers.iter().filter(|c| !c.stale) {
            let exported: BTreeSet<&str> = base
                .get(&c.name)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let running: BTreeSet<&str> = c.running.iter().map(|d| d.digest.as_str()).collect();
            let new: Vec<&str> = running.difference(&exported).copied().collect();
            if new.is_empty() {
                continue;
            }
            items.push(DriftItem {
                kind: "imageChangedSinceExport",
                finding_id: format!("drift.imageChangedSinceExport/{}", c.name),
                severity: "medium",
                container: Some(c.name.clone()),
                detail: json!({
                    "containerInExport": base.contains_key(&c.name),
                    "exportedDigests": exported,
                    "newDigests": new,
                }),
            });
        }
    }

    // --- securityContext regression ------------------------------------------
    let live_ps = snapshot.get("podSecurity").cloned().unwrap_or(Value::Null);
    let live_hash = hashes.get("podSecurity");
    let baseline: Option<(SecurityContextBaseline, Value)> = match export {
        Some(e) => e.baseline.get("podSecurity").map(|ps| {
            (
                SecurityContextBaseline {
                    source: "export",
                    revision: e.revision,
                    since: utc(e.exported_at),
                },
                ps.clone(),
            )
        }),
        None => {
            // Pick the newest earlier version whose *semantic posture* differs
            // from live on the checks both could evaluate — not whose stored
            // hash differs. After the snapshot schema gained fields, every
            // older version's hash differs from live purely by schema; the
            // raw-hash test would pick the newest such version even when its
            // decidable posture matches live, and a real regression from an
            // older version would be masked. Comparing only mutually-evaluable
            // checks (evaluable_posture_differs) normalises the schema away.
            let live = failing_of(workload_kind, &live_ps);
            s.recent_versions
                .iter()
                .find(|v| {
                    // Fast pre-filter: an identical stored hash means identical
                    // content and so an identical posture — skip re-analysing.
                    v.pod_security_hash.as_ref() != live_hash
                        && evaluable_posture_differs(
                            &failing_of(workload_kind, &v.pod_security),
                            &live,
                        )
                })
                .map(|v| {
                    (
                        SecurityContextBaseline {
                            source: "previousVersion",
                            revision: Some(v.revision),
                            since: utc(v.created_at),
                        },
                        v.pod_security.clone(),
                    )
                })
        }
    };
    let compared = baseline.as_ref().and_then(|(_, base_ps)| {
        Some((
            failing_of(workload_kind, base_ps)?,
            failing_of(workload_kind, &live_ps)?,
        ))
    });
    match (&baseline, &compared) {
        (None, _) => not_evaluated.push(workload_gap("securityContextRegression", "no_baseline")),
        (Some(_), None) => not_evaluated.push(workload_gap(
            "securityContextRegression",
            "no_container_data",
        )),
        _ => {}
    }
    if let Some((_, base_ps)) = &baseline {
        if let (Some((base_level, base_fail, base_uneval)), Some((live_level, live_fail, _))) = (
            failing_of(workload_kind, base_ps),
            failing_of(workload_kind, &live_ps),
        ) {
            evaluated.push("securityContextRegression");
            let base_containers: BTreeSet<String> = base_ps
                .get("containers")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            // New failures per container that existed in the baseline
            // (a brand-new container is not a regression of anything).
            let mut per: BTreeMap<String, Vec<(String, Level)>> = BTreeMap::new();
            let mut suppressed_unevaluated = false;
            for ((c, check), lv) in &live_fail {
                let known = c.is_empty() || base_containers.contains(c);
                if !known || base_fail.contains_key(&(c.clone(), check.clone())) {
                    // Unknown container, or already failing in the baseline:
                    // not a new failure.
                    continue;
                }
                // Undecidable in the baseline, either workload-wide ("") or for
                // this exact container: we cannot prove the live failure is a
                // regression (it may be newly *evaluated* — the common case
                // right after the snapshot schema or the controller gained the
                // check — or a genuine regression we cannot confirm). Do not
                // raise a (possibly false) regression, but do not silently
                // claim "no drift" either: surface it as not-evaluated below.
                if is_unevaluated(&base_uneval, c, check) {
                    suppressed_unevaluated = true;
                    continue;
                }
                per.entry(c.clone()).or_default().push((check.clone(), *lv));
            }
            if suppressed_unevaluated {
                not_evaluated.push(workload_gap(
                    "securityContextRegression",
                    "baseline_unevaluated",
                ));
            }
            for (c, checks) in per {
                let severity = if checks.iter().any(|(_, l)| *l == Level::Baseline) {
                    "high"
                } else {
                    "medium"
                };
                let label = if c.is_empty() {
                    "pod".to_string()
                } else {
                    c.clone()
                };
                items.push(DriftItem {
                    kind: "securityContextRegression",
                    finding_id: format!("drift.securityContextRegression/{label}"),
                    severity,
                    container: (!c.is_empty()).then_some(c),
                    detail: json!({
                        "newlyFailing": checks.iter().map(|(c, _)| c).collect::<Vec<_>>(),
                        "levelFrom": base_level,
                        "levelTo": live_level,
                    }),
                });
            }
        }
    }

    // Unshipped last, as the check was added last (v1.7).
    if unshipped_ok {
        evaluated.push("unshippedExecutable");
    }
    items.extend(unshipped_items);

    let findings = items
        .iter()
        .map(|i| {
            let who = i.container.as_deref().unwrap_or("pod spec");
            let (title, detail) = match i.kind {
                "tagMoved" => (
                    format!(
                        "Tag {} now resolves to a different digest ({who})",
                        i.detail["imageRef"].as_str().unwrap_or("")
                    ),
                    format!(
                        "Digests seen for this tag: {}. What runs is not what the tag pointed at when first seen; pin the digest.",
                        i.detail["digests"]
                            .as_array()
                            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default()
                    ),
                ),
                "unshippedExecutable" => (
                    format!(
                        "Container {who} ran files its image did not ship ({})",
                        i.detail["origins"]
                            .as_array()
                            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default()
                    ),
                    format!(
                        "{} file(s) executed or loaded from the container's writable layer, a memfd, or after being deleted, e.g. {}. \
                         An image does not change at runtime: find out what wrote them.",
                        i.detail["filesTotal"].as_u64().unwrap_or(0),
                        i.detail["files"]
                            .as_array()
                            .map(|a| a
                                .iter()
                                .take(3)
                                .filter_map(|f| f["path"].as_str())
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default()
                    ),
                ),
                "imageChangedSinceExport" => (
                    format!("Container {who} runs an image not in the last exported profile"),
                    format!(
                        "New digest(s): {}. Review it; if the change is expected, record a new export (POST .../export) as the baseline.",
                        i.detail["newDigests"]
                            .as_array()
                            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default()
                    ),
                ),
                _ => (
                    format!("securityContext regressed ({who})"),
                    format!(
                        "Now failing: {} (PSS level {} -> {}).",
                        i.detail["newlyFailing"]
                            .as_array()
                            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default(),
                        i.detail["levelFrom"].as_str().unwrap_or("unknown"),
                        i.detail["levelTo"].as_str().unwrap_or("unknown"),
                    ),
                ),
            };
            mk_finding(
                "drift",
                i.finding_id.clone(),
                i.severity,
                i.container.clone(),
                title,
                detail,
            )
        })
        .collect();

    (
        DriftView {
            baselines: DriftBaselines {
                export: export.map(|e| ExportRef {
                    revision: e.revision,
                    content_hash: e.content_hash.clone(),
                    mode: e.mode.clone(),
                    artifacts: e.artifacts.clone(),
                    exported_at: utc(e.exported_at),
                }),
                security_context: baseline.map(|(b, _)| b),
            },
            evaluated,
            not_evaluated,
            programs_not_evaluated,
            items,
        },
        findings,
    )
}

// ---------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------

/// Most drift series exposed on `/metrics`.
pub const MAX_DRIFT_SERIES: i64 = 5_000;

/// `kguardian_workload_drift` gauge series, rebuilt from
/// `workload_profile_latest` by [`spawn_metrics_refresh`]. The table is
/// the retention boundary: a workload whose read-model row is pruned drops
/// out of the gauge.
#[derive(Default)]
pub struct DriftMetrics {
    series: std::sync::RwLock<Vec<DriftSeries>>,
}

impl DriftMetrics {
    pub fn render(&self) -> String {
        let mut out = String::from(
            "# HELP kguardian_workload_drift Drift findings per workload and type in the latest profile snapshot (tagMoved, imageChangedSinceExport, securityContextRegression)\n\
             # TYPE kguardian_workload_drift gauge\n",
        );
        let esc = |v: &str| {
            v.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        };
        for (ns, kind, name, ty, n) in self.series.read().expect("drift metrics lock").iter() {
            out.push_str(&format!(
                "kguardian_workload_drift{{workload_namespace=\"{}\",workload_kind=\"{}\",workload=\"{}\",type=\"{}\"}} {n}\n",
                esc(ns),
                esc(kind),
                esc(name),
                esc(ty)
            ));
        }
        out
    }

    fn set(&self, s: Vec<DriftSeries>) {
        *self.series.write().expect("drift metrics lock") = s;
    }
}

#[derive(QueryableByName)]
struct DriftSeriesRow {
    #[diesel(sql_type = Text)]
    ns: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    ty: String,
    #[diesel(sql_type = BigInt)]
    n: i64,
}

/// Per-type counts from the stored list summaries. Bounded.
const DRIFT_SERIES_SQL: &str = "\
SELECT l.pod_namespace AS ns, l.workload_kind AS kind, l.workload_name AS name, t.ty, \
       t.n::bigint AS n \
FROM workload_profile_latest l \
CROSS JOIN LATERAL jsonb_each_text(coalesce(l.summary->'drift'->'byType', '{}'::jsonb)) AS t(ty, n) \
WHERE l.cluster_id = $1 \
ORDER BY 1, 2, 3, 4 LIMIT $2";

pub fn load_series(conn: &mut PgConnection) -> Result<Vec<DriftSeries>, DbError> {
    let rows: Vec<DriftSeriesRow> = sql_query(DRIFT_SERIES_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<BigInt, _>(MAX_DRIFT_SERIES)
        .load(conn)?;
    Ok(rows
        .into_iter()
        .map(|r| (r.ns, r.kind, r.name, r.ty, r.n))
        .collect())
}

/// Refresh the gauge every 60 s (the snapshotter's own cadence is slower).
pub fn spawn_metrics_refresh(
    pool: diesel::r2d2::Pool<diesel::r2d2::ConnectionManager<PgConnection>>,
    metrics: actix_web::web::Data<DriftMetrics>,
) {
    actix_web::rt::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(75)).await;
        loop {
            let p = pool.clone();
            match tokio::task::spawn_blocking(move || {
                let mut conn = p.get().map_err(|e| Box::new(e) as DbError)?;
                load_series(&mut conn)
            })
            .await
            {
                Ok(Ok(s)) => metrics.set(s),
                Ok(Err(e)) => tracing::warn!(error = %e, "drift metrics refresh failed"),
                Err(e) => tracing::warn!(error = %e, "drift metrics refresh panicked"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
}

#[cfg(test)]
mod live_tests {
    use crate::runtime_inventory as ri;
    use crate::workload_profile::{self as wp, Key};
    use diesel::connection::SimpleConnection;
    use diesel::prelude::*;
    use serde_json::json;

    const TEST_MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    const NS: &str = "drift-live";
    const D: &str = "sha256:0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";

    fn live_conn() -> PgConnection {
        use diesel_migrations::MigrationHarness;
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).expect("connect");
        conn.run_pending_migrations(TEST_MIGRATIONS)
            .expect("migrations");
        conn.batch_execute(&format!(
            "DELETE FROM runtime_executables WHERE pod_namespace = '{NS}'; \
             DELETE FROM runtime_coverage WHERE pod_namespace = '{NS}'; \
             DELETE FROM workload_containers WHERE pod_namespace = '{NS}'; \
             INSERT INTO images (digest, repository, tags, digest_kind) \
               VALUES ('{D}', 'ghcr.io/example/web', ARRAY['1'], 'repo') ON CONFLICT DO NOTHING; \
             INSERT INTO workload_containers (pod_namespace, workload_kind, workload_name, \
               container_name, container_kind, image_ref, image_digest, state, last_seen) \
             VALUES ('{NS}', 'Deployment', 'web', 'app', 'regular', 'ghcr.io/example/web:1', \
               '{D}', 'running', timezone('UTC', NOW()));"
        ))
        .expect("seed");
        conn
    }

    fn row(path: &str, origin: &str) -> serde_json::Value {
        row_on(D, path, origin)
    }

    fn row_on(digest: &str, path: &str, origin: &str) -> serde_json::Value {
        let now = chrono::Utc::now().naive_utc();
        json!({
            "pod_namespace": NS, "pod_name": "web-1", "workload_kind": "Deployment",
            "workload_name": "web", "container_name": "app", "image_digest": digest,
            "kind": "exec", "path": path, "path_complete": true, "source": "ebpf",
            "origin": origin, "first_seen": now - chrono::Duration::seconds(60), "last_seen": now
        })
    }

    fn heartbeat() -> ri::CoverageEntry {
        let now = chrono::Utc::now().naive_utc();
        let body = serde_json::to_vec(&json!([{
            "pod_namespace": NS, "pod_name": "web-1", "workload_kind": "Deployment",
            "workload_name": "web", "container_name": "app", "image_digest": D,
            "container_id": "drift-live-1", "node_name": "n1", "mode": "full",
            "exec_probe": true, "lib_probe": true, "start_mode": "start",
            "tracking_since": now - chrono::Duration::hours(30), "heartbeat_at": now,
            "heartbeat_secs": 300
        }]))
        .unwrap();
        ri::parse_coverage(&body)
            .expect("valid heartbeat")
            .remove(0)
    }

    fn profile(conn: &mut PgConnection) -> wp::Profile {
        let key = Key {
            namespace: NS.into(),
            kind: "Deployment".into(),
            name: "web".into(),
        };
        let s = wp::load_sources(conn, &key).unwrap();
        wp::build(&key, &s, chrono::Utc::now())
    }

    // A pod-level AppArmor / SELinux / hostProcess regression must survive the
    // snapshot round-trip in failing_of, which deserialises the pod view
    // straight back into a PodSecurity. The extended fields therefore have to
    // sit at the top of the view (not nested under securityContext) or they
    // are silently lost and the regression goes undetected (fail open).
    #[test]
    fn pod_level_extended_regressions_survive_the_snapshot_round_trip() {
        use crate::image_inventory::{ContainerSecurity, PodSecurity, SeLinuxOptions};
        use crate::pod_security::{self, ContainerInput};
        let bad = PodSecurity {
            app_armor_profile: Some("Unconfined".into()),
            host_process: Some(true),
            se_linux_options: Some(SeLinuxOptions {
                r#type: Some("container_runtime_t".into()),
                ..Default::default()
            }),
            volume_types: Some(vec![]),
            ..Default::default()
        };
        let input = ContainerInput {
            name: "app".into(),
            kind: "regular".into(),
            source: "running",
            digest: String::new(),
            security: ContainerSecurity::default(),
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
        };
        let a = pod_security::analyse("Deployment", Some(&bad), &[input]);
        // Build the snapshot exactly as workload_profile::snapshot_of does.
        let ps = json!({
            "pod": serde_json::to_value(&a.pod).unwrap(),
            "containers": { "app": {
                "kind": "regular",
                "securityContext": serde_json::to_value(&a.containers[0].security_context).unwrap(),
            }},
        });
        let (_, failing, unevaluated) =
            super::failing_of("Deployment", &ps).expect("has containers");
        let checks: std::collections::BTreeSet<&str> =
            failing.keys().map(|(_, c)| c.as_str()).collect();
        assert!(checks.contains("appArmor"), "{checks:?}");
        assert!(checks.contains("hostProcess"), "{checks:?}");
        assert!(checks.contains("seLinux"), "{checks:?}");
        // With the pod view fully populated, the extended checks are evaluated,
        // so they are reported as failing, not swallowed into unevaluated.
        assert!(
            !unevaluated.iter().any(|(_, c)| c == "appArmor"),
            "{unevaluated:?}"
        );
    }

    /// A check the baseline could not evaluate is newly *evaluated*, not a
    /// regression: an old snapshot with no volume data (extended checks
    /// unevaluated) compared against a live one that fails them must not raise
    /// a securityContextRegression, or every workload alarms once on upgrade.
    #[test]
    fn newly_evaluated_checks_are_not_reported_as_regressions() {
        use crate::image_inventory::{ContainerSecurity, PodSecurity};
        use crate::pod_security::{self, ContainerInput};
        let input = || ContainerInput {
            name: "app".into(),
            kind: "regular".into(),
            source: "running",
            digest: String::new(),
            security: ContainerSecurity::default(),
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
        };
        let snap = |pod: &PodSecurity| {
            let a = pod_security::analyse("Deployment", Some(pod), &[input()]);
            json!({
                "pod": serde_json::to_value(&a.pod).unwrap(),
                "containers": { "app": {
                    "kind": "regular",
                    "securityContext":
                        serde_json::to_value(&a.containers[0].security_context).unwrap(),
                }},
            })
        };
        // Baseline: no volume data reported -> extended checks unevaluated.
        let base_ps = snap(&PodSecurity::default());
        // Live: the controller now reports a hostPath volume and an Unconfined
        // AppArmor profile, so those checks evaluate and fail.
        let live_ps = snap(&PodSecurity {
            volume_types: Some(vec!["hostPath".into()]),
            app_armor_profile: Some("Unconfined".into()),
            ..Default::default()
        });
        let (_, _, base_uneval) = super::failing_of("Deployment", &base_ps).expect("containers");
        let uneval_check = |name: &str| base_uneval.iter().any(|(_, c)| c == name);
        assert!(
            uneval_check("appArmor") && uneval_check("volumeTypes"),
            "extended checks should be unevaluated in the volume-less baseline: {base_uneval:?}"
        );
        let (_, live_fail, _) = super::failing_of("Deployment", &live_ps).expect("containers");
        assert!(
            live_fail
                .keys()
                .any(|(_, c)| c == "appArmor" || c == "hostPathVolumes"),
            "live state should fail the now-evaluated checks: {live_fail:?}"
        );
        // detect() reports a live failure as a regression only when the check
        // was *not* unevaluated in the baseline (workload-wide "" or for the
        // exact container). Without that guard appArmor would alarm; with it,
        // the newly-evaluated check is suppressed.
        let reported: Vec<&String> = live_fail
            .keys()
            .filter(|(c, check)| {
                !base_uneval.contains(&(String::new(), check.clone()))
                    && !base_uneval.contains(&((*c).clone(), check.clone()))
            })
            .map(|(_, check)| check)
            .collect();
        assert!(
            !reported.iter().any(|c| c.as_str() == "appArmor"),
            "appArmor was unevaluated in the baseline, so it must not be a regression: {reported:?}"
        );
    }

    /// Per-(container,check) granularity: when the pod block is unknown and
    /// only one container leaves runAsNonRoot unset, that check is undecidable
    /// for that container alone — a regression in a sibling container that
    /// *does* set it (to false) must still be reported, not masked.
    #[test]
    fn one_containers_unevaluated_check_does_not_mask_a_siblings_regression() {
        use crate::image_inventory::ContainerSecurity;
        use crate::pod_security::{self, ContainerInput};
        let input = |name: &str, rnr: Option<bool>| ContainerInput {
            name: name.into(),
            kind: "regular".into(),
            source: "running",
            digest: String::new(),
            security: ContainerSecurity {
                run_as_non_root: rnr,
                ..Default::default()
            },
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
        };
        // No pod block (unknown): container "a" leaves runAsNonRoot unset (so
        // the check is undecidable for "a"); container "b" sets it to false.
        let inputs = [input("a", None), input("b", Some(false))];
        let a = pod_security::analyse("Deployment", None, &inputs);
        let ps = json!({
            "pod": serde_json::to_value(&a.pod).unwrap(),
            "containers": {
                "a": { "kind": "regular",
                    "securityContext": serde_json::to_value(&a.containers[0].security_context).unwrap() },
                "b": { "kind": "regular",
                    "securityContext": serde_json::to_value(&a.containers[1].security_context).unwrap() },
            },
        });
        let (_, _, uneval) = super::failing_of("Deployment", &ps).expect("containers");
        // Undecidable for "a" only, not for "b".
        assert!(
            uneval.contains(&("a".to_string(), "runAsNonRoot".to_string())),
            "{uneval:?}"
        );
        assert!(
            !uneval.contains(&("b".to_string(), "runAsNonRoot".to_string())),
            "runAsNonRoot is decidable for b (it sets the field): {uneval:?}"
        );
        // And it is not suppressed workload-wide either.
        assert!(
            !uneval.contains(&(String::new(), "runAsNonRoot".to_string())),
            "{uneval:?}"
        );
    }

    /// The first report of a probe host is not a regression against a version
    /// that never carried the field, but is against one that said "none".
    #[test]
    fn a_probe_host_is_a_regression_only_when_the_baseline_reported_the_field() {
        let failing = |hosts: serde_json::Value| {
            super::failing_of(
                "Deployment",
                &json!({
                    "pod": {"known": true, "volumeTypes": []},
                    "containers": {"app": {"kind": "regular",
                        "securityContext": {"probeHosts": hosts}}},
                }),
            )
            .unwrap()
        };
        let is_gap =
            |set: &super::UnevaluatedSet| super::is_unevaluated(set, "app", "hostProbesLifecycle");
        let (_, live, _) = failing(json!(["10.0.0.1"]));
        assert!(live.contains_key(&("app".to_string(), "hostProbesLifecycle".to_string())));
        assert!(is_gap(&failing(json!(null)).2));
        assert!(!is_gap(&failing(json!([])).2));
    }

    /// Baseline selection compares the re-analysed failing set, not the raw
    /// stored hash, so a version that differs from live only by snapshot schema
    /// (the extended fields were added) is not chosen as the baseline — it has
    /// the same posture, and choosing it would mask a real regression across
    /// the schema change. A genuinely different posture still differs.
    #[test]
    fn baseline_selection_ignores_a_schema_only_difference() {
        use crate::image_inventory::{ContainerSecurity, PodSecurity};
        use crate::pod_security::{self, ContainerInput};
        let priv_input = || ContainerInput {
            name: "app".into(),
            kind: "regular".into(),
            source: "running",
            digest: String::new(),
            security: ContainerSecurity {
                privileged: Some(true),
                ..Default::default()
            },
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
        };
        let snap = |pod: Option<&PodSecurity>| {
            let a = pod_security::analyse("Deployment", pod, &[priv_input()]);
            json!({
                "pod": serde_json::to_value(&a.pod).unwrap(),
                "containers": { "app": {
                    "kind": "regular",
                    "securityContext":
                        serde_json::to_value(&a.containers[0].security_context).unwrap(),
                }},
            })
        };
        let safe_snap = || {
            let a = pod_security::analyse(
                "Deployment",
                Some(&PodSecurity::default()),
                &[ContainerInput {
                    security: ContainerSecurity {
                        privileged: Some(false),
                        ..Default::default()
                    },
                    ..priv_input()
                }],
            );
            json!({
                "pod": serde_json::to_value(&a.pod).unwrap(),
                "containers": { "app": {
                    "kind": "regular",
                    "securityContext":
                        serde_json::to_value(&a.containers[0].security_context).unwrap(),
                }},
            })
        };
        let posture = |ps: &serde_json::Value| super::failing_of("Deployment", ps);
        // Live: new schema, privileged + a hostPath volume (hostPathVolumes and
        // volumeTypes now fail). Newest previous: same privileged container,
        // old schema with no volume data -> privileged fails, hostPathVolumes
        // and volumeTypes UNEVALUATED. Their serialisations differ, but their
        // *decidable* posture is identical, so the newest previous version must
        // NOT be chosen as the baseline (that would mask the privileged
        // regression from the older safe version).
        let live = snap(Some(&PodSecurity {
            volume_types: Some(vec!["hostPath".into()]),
            ..Default::default()
        }));
        let old_privileged = snap(Some(&PodSecurity::default()));
        assert_ne!(live, old_privileged, "serialised snapshots differ (schema)");
        assert!(
            !super::evaluable_posture_differs(&posture(&old_privileged), &posture(&live)),
            "a schema-only / unevaluated-only difference must not count as a baseline"
        );
        // The older safe version differs on a decidable check (privileged) and
        // so is the baseline that surfaces the regression.
        assert!(
            super::evaluable_posture_differs(&posture(&safe_snap()), &posture(&live)),
            "a real posture change (privileged) must count"
        );
    }

    /// Through the real reads: no inventory is not evaluated; an image-only
    /// inventory with coverage is evaluated and clean; a memfd exec is a
    /// high drift item and a drift finding, and posture does not move.
    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_database_unshipped_executables_are_drift_through_the_real_reads() {
        let mut conn = live_conn();
        let p = profile(&mut conn);
        assert!(!p.drift.evaluated.contains(&"unshippedExecutable"));
        assert_eq!(p.drift.not_evaluated[0].reason, "no_inventory");

        // Shipped files only, but nothing watching: still not evaluated.
        let ok = ri::prepare(&serde_json::to_vec(&json!([row("/usr/bin/web", "image")])).unwrap())
            .unwrap();
        ri::upsert_rows(&mut conn, &ok.rows).unwrap();
        let p = profile(&mut conn);
        assert_eq!(p.drift.not_evaluated[0].reason, "no_runtime_data");

        // Mode exec: files cannot be vouched for, programs can.
        let runtime_checks = |p: &crate::workload_profile::Profile| {
            let all = crate::compliance::evaluate(p);
            ["runtimeThreats", "unshippedPrograms"].map(|c| all[c].clone())
        };
        let mut exec = heartbeat();
        (exec.mode, exec.lib_probe) = ("exec".into(), false);
        ri::upsert_coverage(&mut conn, &[exec.clone()]).unwrap();
        let p = profile(&mut conn);
        assert_eq!(p.drift.not_evaluated[0].reason, "libraries_not_tracked");
        assert!(p.detections.evaluated, "{:?}", p.detections);
        use crate::compliance::Outcome;
        assert_eq!(runtime_checks(&p), [Outcome::Pass, Outcome::Pass]);
        // A gap the missing libraries would hide still counts.
        exec.heartbeat_at += chrono::Duration::seconds(1);
        exec.events_dropped = 1;
        ri::upsert_coverage(&mut conn, &[exec]).unwrap();
        let p = profile(&mut conn);
        assert_eq!(p.drift.not_evaluated[0].reason, "libraries_not_tracked");
        assert_eq!(p.detections.not_evaluated[0].reason, "events_dropped");
        for o in runtime_checks(&p) {
            assert!(
                matches!(&o, Outcome::Unknown(e) if e.contains("events were lost")),
                "{o:?}"
            );
        }
        super::sql_query("DELETE FROM runtime_coverage WHERE pod_namespace = $1")
            .bind::<super::Text, _>(NS)
            .execute(&mut conn)
            .unwrap();

        // Covered: evaluated, no drift.
        ri::upsert_coverage(&mut conn, &[heartbeat()]).unwrap();
        let clean = profile(&mut conn);
        assert!(
            clean.drift.evaluated.contains(&"unshippedExecutable"),
            "{:?}",
            clean.drift.not_evaluated
        );
        assert!(clean.drift.items.is_empty());

        // A binary run from a memfd.
        let bad =
            ri::prepare(&serde_json::to_vec(&json!([row("/memfd:x (deleted)", "memfd")])).unwrap())
                .unwrap();
        ri::upsert_rows(&mut conn, &bad.rows).unwrap();
        let p = profile(&mut conn);
        let items: Vec<_> = p
            .drift
            .items
            .iter()
            .filter(|i| i.kind == "unshippedExecutable")
            .collect();
        assert_eq!(items.len(), 1);
        assert_eq!(
            (items[0].severity, items[0].container.as_deref()),
            ("high", Some("app"))
        );
        assert_eq!(
            items[0].detail["files"][0]["path"],
            json!("/memfd:x (deleted)")
        );
        assert!(p
            .findings
            .iter()
            .any(|f| f.id == "drift.unshippedExecutable/app" && f.dimension == "drift"));
        assert_eq!(
            serde_json::to_value(&p.posture).unwrap(),
            serde_json::to_value(&clean.posture).unwrap(),
            "drift never sets posture"
        );
        conn.batch_execute(&format!(
            "DELETE FROM runtime_executables WHERE pod_namespace = '{NS}'; \
             DELETE FROM runtime_coverage WHERE pod_namespace = '{NS}'; \
             DELETE FROM workload_containers WHERE pod_namespace = '{NS}';"
        ))
        .unwrap();
    }

    /// The unshipped read is bounded by the CURRENT (container, digest)
    /// pairs: 600 unshipped rows left by an old digest never push the
    /// current digest's one memfd exec out of the read. And a current pair
    /// with more files than listed says how many there are.
    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_database_old_digest_rows_never_hide_a_current_unshipped_exec() {
        // Sorts BEFORE the current digest (sha256:0d...), so a read over
        // every digest ordered by (container, digest, ...) and cut at a row
        // limit fills up with the old digest's rows first.
        const OLD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert!(OLD < D);
        let mut conn = live_conn();
        ri::upsert_coverage(&mut conn, &[heartbeat()]).unwrap();
        // Old digest: 600 unshipped rows, more than the old 500-row read
        // held, sorting first by digest and newer by last_seen, so neither
        // ordering of an all-digests read would reach the current row.
        let old: Vec<_> = (0..600)
            .map(|i| row_on(OLD, &format!("/aaa/old{i:04}"), "writableLayer"))
            .collect();
        ri::upsert_rows(
            &mut conn,
            &ri::prepare(&serde_json::to_vec(&old).unwrap())
                .unwrap()
                .rows,
        )
        .unwrap();
        let cur = vec![row("/memfd:payload (deleted)", "memfd")];
        ri::upsert_rows(
            &mut conn,
            &ri::prepare(&serde_json::to_vec(&cur).unwrap())
                .unwrap()
                .rows,
        )
        .unwrap();
        conn.batch_execute(&format!(
            "UPDATE runtime_executables SET last_seen = last_seen + INTERVAL '1 hour' \
             WHERE pod_namespace = '{NS}' AND image_digest = '{OLD}'"
        ))
        .unwrap();
        let p = profile(&mut conn);
        let items: Vec<_> = p
            .drift
            .items
            .iter()
            .filter(|i| i.kind == "unshippedExecutable")
            .collect();
        assert_eq!(items.len(), 1, "{:?}", p.drift.not_evaluated);
        assert_eq!(items[0].severity, "high");
        assert_eq!(items[0].detail["filesTotal"], json!(1));
        assert_eq!(
            items[0].detail["files"][0]["path"],
            json!("/memfd:payload (deleted)")
        );
        assert_eq!(items[0].detail["files"][0]["digest"], json!(D));
        assert!(
            p.drift.evaluated.contains(&"unshippedExecutable"),
            "{:?}",
            p.drift.not_evaluated
        );

        // More current files than listed: 20 listed, all counted.
        let many: Vec<_> = (0..30)
            .map(|i| row(&format!("/tmp/w{i:02}"), "writableLayer"))
            .collect();
        ri::upsert_rows(
            &mut conn,
            &ri::prepare(&serde_json::to_vec(&many).unwrap())
                .unwrap()
                .rows,
        )
        .unwrap();
        let p = profile(&mut conn);
        let i = p
            .drift
            .items
            .iter()
            .find(|i| i.kind == "unshippedExecutable")
            .unwrap();
        assert_eq!(
            i.detail["files"].as_array().unwrap().len(),
            super::UNSHIPPED_PATHS_PER_ITEM
        );
        assert_eq!(i.detail["filesTotal"], json!(31));
        assert_eq!(i.detail["truncated"], json!(true));
        conn.batch_execute(&format!(
            "DELETE FROM runtime_executables WHERE pod_namespace = '{NS}'; \
             DELETE FROM runtime_coverage WHERE pod_namespace = '{NS}'; \
             DELETE FROM workload_containers WHERE pod_namespace = '{NS}';"
        ))
        .unwrap();
    }

    /// Without kg_runtime_coverage the profile still builds and the
    /// unshipped check is not evaluated (coverage_unavailable), never an
    /// error.
    /// Inside a transaction that rolls back, so the function comes back.
    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_database_drift_without_the_coverage_function_is_not_evaluated() {
        let mut conn = live_conn();
        crate::runtime_inventory::restore_coverage_function(&mut conn);
        let ok = ri::prepare(&serde_json::to_vec(&json!([row("/usr/bin/web", "image")])).unwrap())
            .unwrap();
        ri::upsert_rows(&mut conn, &ok.rows).unwrap();
        let r = conn.transaction::<(), diesel::result::Error, _>(|c| {
            c.batch_execute(
                "DROP FUNCTION kg_runtime_coverage(text, text, text, text, text, text, integer)",
            )?;
            let p = profile(c);
            assert!(!p.drift.evaluated.contains(&"unshippedExecutable"));
            assert!(p
                .drift
                .not_evaluated
                .iter()
                .any(|n| n.kind == "unshippedExecutable" && n.reason == "coverage_unavailable"));
            Err(diesel::result::Error::RollbackTransaction)
        });
        assert!(matches!(r, Err(diesel::result::Error::RollbackTransaction)));
        assert!(crate::in_use_store::coverage_available(&mut conn).unwrap());
        conn.batch_execute(&format!(
            "DELETE FROM runtime_executables WHERE pod_namespace = '{NS}'; \
             DELETE FROM workload_containers WHERE pod_namespace = '{NS}';"
        ))
        .unwrap();
    }
}
