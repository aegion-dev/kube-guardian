//! Image scans from CI: `kguardian images scan --record` posts what it found
//! before the image is deployed, and the UI lists it.
//!
//! These are a record, not evidence. They live in their own table, which no
//! tier, alert, posture or vulnerability list reads: an image that is not
//! running is neither in use nor exposed, and a pipeline's token must not be
//! able to add to or clear what kguardian says about a running one. The only
//! link is one way: a scan says whether its digest runs now.
//!
//! `POST /ci/scans` takes the `ci` token, which grants nothing else. Its
//! holder can post any result for any image name, so the API says who
//! claims it (the pipeline) and never presents it as kguardian's own.
//! Everything in a post is untrusted text: bounded, stripped of control
//! characters, and links are http(s) only.
//!
//! Bounds: the newest [`MAX_PER_REPOSITORY`] scans of a repository, and
//! [`MAX_TOTAL`] overall. At the total, a scan older than [`EVICT_AFTER_DAYS`]
//! makes room, from the repository that has most; when none is that old the
//! post is refused, so a flood of made-up names cannot wipe the history of
//! real ones. `CI_SCANS_RETENTION_DAYS` (default 90, 0 keeps them) applies in
//! the supply-chain pass.
//!
//! The `ci` token is the least trusted one and shares the ingest worker with
//! the trusted sources, so at most one CI scan is ever in its queue and at
//! most [`MAX_WAITING`] are held in memory.

use crate::auth::AuthConfig;
use crate::image_inventory::{is_valid_digest, running_sql, running_window_secs};
use crate::read_budget::ReadBudget;
use crate::supplychain::{
    bounded_vec, clean, clean_list, inflate_bounded, max_decompressed_bytes, normalise_repository,
    queue_full, read_ingest_body_limited, severity_rank, submit_ingest, PrepareError, Reject,
    MAX_COMPRESSED_BYTES, TOO_MANY_ITEMS,
};
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::NaiveDateTime;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Bool, Double, Integer, Jsonb, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const SCHEMA_VERSION: i64 = 1;
/// Findings read from one post; more is refused.
pub const MAX_FINDINGS: usize = 10_000;
/// Findings stored, worst first. The counts cover all of them.
pub const MAX_STORED_FINDINGS: usize = 1000;
pub const MAX_PER_REPOSITORY: i64 = 20;
pub const MAX_TOTAL: i64 = 1000;
const EVICT_AFTER_DAYS: i32 = 7;
const MAX_WAITING: usize = 8;
/// A post inflated: about four times what [`MAX_FINDINGS`] usual ones take.
const MAX_INFLATED_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_LIMIT: i64 = 50;
pub const MAX_LIMIT: i64 = 200;
const DEFAULT_RETENTION_DAYS: i32 = 90;

const LEN_IMAGE: usize = 512;
const LEN_SHORT: usize = 128;
const LEN_NAME: usize = 256;
const LEN_URL: usize = 1024;
const MAX_FIXED: usize = 8;
const MAX_ALIASES: usize = 4;

/// One list row, and one stored finding, serialised at their caps.
const ROW_COST: u64 = 6 * 1024;
const FINDING_COST: u64 = 6 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Post {
    schema_version: i64,
    report: WireReport,
    #[serde(default)]
    gate: Option<WireGate>,
    #[serde(default)]
    run: Option<WireRun>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireReport {
    image: String,
    digest: Option<String>,
    manifest_digest: Option<String>,
    platform: Option<String>,
    distro: Option<String>,
    // Required: leaving out that something was not checked is an error, not a "no".
    distro_end_of_life: bool,
    distro_unknown: bool,
    scanner: String,
    scanner_version: Option<String>,
    database_built: Option<String>,
    #[serde(default)]
    ignored: u32,
    #[serde(default)]
    not_fixed_left_out: u32,
    #[serde(deserialize_with = "de_findings")]
    findings: Vec<WireFinding>,
}

fn de_findings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<WireFinding>, D::Error> {
    bounded_vec(d, MAX_FINDINGS, true)
}

/// A finding's own lists: capped while parsing, the rest skipped unread.
fn de_short<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    bounded_vec(d, MAX_FIXED, false)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFinding {
    id: String,
    severity: String,
    package: String,
    #[serde(default, deserialize_with = "de_short")]
    aliases: Vec<String>,
    score: Option<f64>,
    #[serde(default)]
    kev: bool,
    epss: Option<f64>,
    version: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "de_short")]
    fixed_versions: Vec<String>,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGate {
    fail_on: String,
    result: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRun {
    url: Option<String>,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredFinding {
    id: String,
    aliases: Vec<String>,
    severity: String,
    score: Option<f64>,
    kev: bool,
    epss: Option<f64>,
    package: String,
    version: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    fixed_versions: Vec<String>,
    url: Option<String>,
}

#[derive(Debug)]
struct Scan {
    image: String,
    repository: String,
    report: WireReport,
    fail_on: Option<String>,
    gate: Option<String>,
    run: WireRun,
    /// Indexed by [`severity_rank`]: unknown, none, low, medium, high, critical.
    counts: [i32; 6],
    kev: i32,
    findings: serde_json::Value,
    omitted: i32,
}

fn reject(m: &str) -> PrepareError {
    PrepareError::Reject(Reject::Invalid(m.to_string()))
}

/// An http(s) link without credentials, or nothing.
fn link(s: Option<&str>) -> Option<String> {
    let s = s?.trim();
    if s.len() > LEN_URL || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let u = reqwest::Url::parse(s).ok()?;
    (matches!(u.scheme(), "https" | "http")
        && u.has_host()
        && u.username().is_empty()
        && u.password().is_none())
    .then(|| u.to_string())
}

/// The image without its tag, digest and scanner scheme, spelled as the
/// inventory spells `images.repository`.
fn repository_of(image: &str) -> Option<String> {
    let image = ["registry:", "docker:", "podman:", "containerd:"]
        .iter()
        .find_map(|p| image.strip_prefix(p))
        .unwrap_or(image);
    let image = image.split('@').next()?;
    let name = match (image.rfind(':'), image.rfind('/')) {
        (Some(c), Some(s)) if c < s => image,
        (Some(c), _) => &image[..c],
        _ => image,
    };
    normalise_repository(None, Some(name))
}

fn parse(raw: &[u8], gzip: bool) -> Result<Post, PrepareError> {
    let inflated;
    let body = if gzip {
        inflated = inflate_bounded(raw, max_decompressed_bytes().min(MAX_INFLATED_BYTES))
            .map_err(PrepareError::Body)?;
        &inflated[..]
    } else {
        raw
    };
    serde_json::from_slice(body).map_err(|e| {
        let m = e.to_string();
        if m.contains(TOO_MANY_ITEMS) {
            PrepareError::TooMany(format!("more than {MAX_FINDINGS} findings"))
        } else {
            PrepareError::Json(m)
        }
    })
}

fn prepare(raw: &[u8], gzip: bool) -> Result<Scan, PrepareError> {
    // The inflated text is gone before the rows are built.
    let mut post = parse(raw, gzip)?;
    if post.schema_version != SCHEMA_VERSION {
        return Err(reject(
            "unsupported schemaVersion: this broker reads version 1; use a kguardian CLI of its release",
        ));
    }
    let r = &mut post.report;
    let image = clean(Some(&r.image), LEN_IMAGE).ok_or_else(|| reject("report.image is empty"))?;
    let repository = repository_of(&image).ok_or_else(|| reject("report.image names no image"))?;
    for d in [&mut r.digest, &mut r.manifest_digest] {
        *d = d.take().filter(|d| !d.is_empty());
        if d.as_deref().is_some_and(|d| !is_valid_digest(d)) {
            return Err(reject(
                "a digest must be sha256:<64 hex> or sha512:<128 hex>",
            ));
        }
    }
    for s in [
        &mut r.platform,
        &mut r.distro,
        &mut r.scanner_version,
        &mut r.database_built,
    ] {
        *s = clean(s.as_deref(), LEN_SHORT);
    }
    r.scanner = clean(Some(&r.scanner), LEN_SHORT).ok_or_else(|| reject("scanner is empty"))?;
    let (fail_on, gate) = match &post.gate {
        None => (None, None),
        Some(g)
            if ["critical", "high", "medium", "low", "kev"].contains(&g.fail_on.as_str())
                && ["pass", "fail", "unknown"].contains(&g.result.as_str()) =>
        {
            (Some(g.fail_on.clone()), Some(g.result.clone()))
        }
        Some(_) => return Err(reject("gate: failOn or result has an unknown value")),
    };
    let run = post.run.unwrap_or_default();
    let run = WireRun {
        url: link(run.url.as_deref()),
        git_ref: clean(run.git_ref.as_deref(), LEN_NAME),
        commit: clean(run.commit.as_deref(), LEN_SHORT),
    };

    let mut counts = [0i32; 6];
    let mut kev = 0;
    let mut findings = Vec::with_capacity(r.findings.len());
    for f in std::mem::take(&mut r.findings) {
        let (severity, rank) = severity_rank(&f.severity);
        let (Some(id), Some(package)) = (
            clean(Some(&f.id), LEN_SHORT),
            clean(Some(&f.package), LEN_NAME),
        ) else {
            return Err(reject("a finding has no id or package"));
        };
        counts[rank as usize] += 1;
        kev += i32::from(f.kev);
        let unit = |x: Option<f64>, max: f64| x.filter(|x| (0.0..=max).contains(x));
        findings.push((
            rank,
            StoredFinding {
                id,
                aliases: clean_list(&f.aliases, MAX_ALIASES, LEN_SHORT),
                severity,
                score: unit(f.score, 10.0),
                kev: f.kev,
                epss: unit(f.epss, 1.0),
                package,
                version: clean(f.version.as_deref(), LEN_SHORT),
                kind: clean(f.kind.as_deref(), LEN_SHORT),
                fixed_versions: clean_list(&f.fixed_versions, MAX_FIXED, LEN_SHORT),
                url: link(f.url.as_deref()),
            },
        ));
    }
    // Known exploited first, then by severity; UNKNOWN sits below HIGH, so
    // it is not the first thing the cap drops.
    findings.sort_by_key(|(rank, f)| {
        let r = if *rank == 0 { 7 } else { *rank * 2 };
        (!f.kev, -r)
    });
    let omitted = findings.len().saturating_sub(MAX_STORED_FINDINGS) as i32;
    findings.truncate(MAX_STORED_FINDINGS);
    let findings: Vec<StoredFinding> = findings.into_iter().map(|(_, f)| f).collect();
    Ok(Scan {
        image,
        repository,
        fail_on,
        gate,
        run,
        counts,
        kev,
        findings: serde_json::to_value(findings).map_err(|e| PrepareError::Json(e.to_string()))?,
        omitted,
        report: post.report,
    })
}

#[derive(QueryableByName)]
struct IdRow {
    #[diesel(sql_type = BigInt)]
    id: i64,
}

/// The scan's id, or `None` when the list is full of recent scans.
fn store(conn: &mut PgConnection, s: &Scan) -> Result<Option<i64>, DbError> {
    store_within(conn, s, MAX_TOTAL)
}

fn store_within(conn: &mut PgConnection, s: &Scan, max: i64) -> Result<Option<i64>, DbError> {
    let r = &s.report;
    conn.transaction(|conn| {
        // One writer at a time, so two posts cannot both see room.
        sql_query("SELECT pg_advisory_xact_lock(hashtext('kguardian.ci_scans'))").execute(conn)?;
        // Room first: this repository's own oldest, then an old scan of the
        // repository with most.
        let own = sql_query(
            "DELETE FROM ci_scans WHERE id IN (SELECT id FROM ci_scans WHERE repository = $1 \
             ORDER BY id DESC OFFSET $2)",
        )
        .bind::<Text, _>(&s.repository)
        .bind::<BigInt, _>(MAX_PER_REPOSITORY - 1)
        .execute(conn)?;
        let total = sql_query("SELECT COUNT(*) AS id FROM ci_scans")
            .get_result::<IdRow>(conn)?
            .id;
        if total >= max {
            let evicted = sql_query(
                "DELETE FROM ci_scans WHERE id IN (SELECT id FROM (SELECT id, received_at, \
                 COUNT(*) OVER (PARTITION BY repository) AS n FROM ci_scans) s \
                 WHERE received_at < timezone('UTC', NOW()) - make_interval(days => $1) \
                 ORDER BY n DESC, id LIMIT $2)",
            )
            .bind::<Integer, _>(EVICT_AFTER_DAYS)
            .bind::<BigInt, _>(total - max + 1)
            .execute(conn)? as i64;
            if total - evicted >= max {
                return Ok(None);
            }
            info!(evicted, "CI scan list full: removed the oldest scans");
        }
        if own > 0 {
            debug!(repository = %s.repository, own, "older CI scans of the repository removed");
        }
        let id = sql_query(
            "INSERT INTO ci_scans (image, repository, digest, manifest_digest, platform, distro, \
             distro_eol, distro_unknown, scanner, scanner_version, database_built, ignored, \
             not_fixed, fail_on, gate, run_url, run_ref, run_commit, unknown, none, low, medium, \
             high, critical, kev, findings, findings_omitted) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,\
             $22,$23,$24,$25,$26,$27) RETURNING id",
        )
        .bind::<Text, _>(&s.image)
        .bind::<Text, _>(&s.repository)
        .bind::<Nullable<Text>, _>(&r.digest)
        .bind::<Nullable<Text>, _>(&r.manifest_digest)
        .bind::<Nullable<Text>, _>(&r.platform)
        .bind::<Nullable<Text>, _>(&r.distro)
        .bind::<Bool, _>(r.distro_end_of_life)
        .bind::<Bool, _>(r.distro_unknown)
        .bind::<Text, _>(&r.scanner)
        .bind::<Nullable<Text>, _>(&r.scanner_version)
        .bind::<Nullable<Text>, _>(&r.database_built)
        .bind::<BigInt, _>(i64::from(r.ignored))
        .bind::<BigInt, _>(i64::from(r.not_fixed_left_out))
        .bind::<Nullable<Text>, _>(&s.fail_on)
        .bind::<Nullable<Text>, _>(&s.gate)
        .bind::<Nullable<Text>, _>(&s.run.url)
        .bind::<Nullable<Text>, _>(&s.run.git_ref)
        .bind::<Nullable<Text>, _>(&s.run.commit)
        .bind::<Integer, _>(s.counts[0])
        .bind::<Integer, _>(s.counts[1])
        .bind::<Integer, _>(s.counts[2])
        .bind::<Integer, _>(s.counts[3])
        .bind::<Integer, _>(s.counts[4])
        .bind::<Integer, _>(s.counts[5])
        .bind::<Integer, _>(s.kev)
        .bind::<Jsonb, _>(&s.findings)
        .bind::<Integer, _>(s.omitted)
        .get_result::<IdRow>(conn)?
        .id;
        Ok(Some(id))
    })
}

/// Deletes scans past the retention age. Part of the supply-chain pass.
pub(crate) fn prune(conn: &mut PgConnection) -> QueryResult<usize> {
    let days = std::env::var("CI_SCANS_RETENTION_DAYS")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|d| *d >= 0)
        .unwrap_or(DEFAULT_RETENTION_DAYS);
    prune_older_than(conn, days)
}

fn prune_older_than(conn: &mut PgConnection, days: i32) -> QueryResult<usize> {
    if days == 0 {
        return Ok(0);
    }
    sql_query(
        "DELETE FROM ci_scans WHERE received_at < timezone('UTC', NOW()) - make_interval(days => $1)",
    )
    .bind::<Integer, _>(days)
    .execute(conn)
}

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRow {
    #[diesel(sql_type = BigInt)]
    pub id: i64,
    #[diesel(sql_type = Timestamp)]
    pub received_at: NaiveDateTime,
    #[diesel(sql_type = Text)]
    pub image: String,
    #[diesel(sql_type = Text)]
    pub repository: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub digest: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub platform: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub distro: Option<String>,
    #[diesel(sql_type = Bool)]
    pub distro_eol: bool,
    #[diesel(sql_type = Bool)]
    pub distro_unknown: bool,
    #[diesel(sql_type = Text)]
    pub scanner: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub scanner_version: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub database_built: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub ignored: i64,
    #[diesel(sql_type = BigInt)]
    pub not_fixed: i64,
    #[diesel(sql_type = Nullable<Text>)]
    pub fail_on: Option<String>,
    /// `pass` | `fail` | `unknown` as the pipeline reported it; `null`: no gate.
    #[diesel(sql_type = Nullable<Text>)]
    pub gate: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub run_url: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub run_ref: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub run_commit: Option<String>,
    #[diesel(sql_type = Integer)]
    pub critical: i32,
    #[diesel(sql_type = Integer)]
    pub high: i32,
    #[diesel(sql_type = Integer)]
    pub medium: i32,
    #[diesel(sql_type = Integer)]
    pub low: i32,
    #[diesel(sql_type = Integer)]
    pub none: i32,
    #[diesel(sql_type = Integer)]
    pub unknown: i32,
    #[diesel(sql_type = Integer)]
    pub kev: i32,
    /// Workload containers running this digest now. `null`: the scan has no
    /// digest to match (an image that was never pushed).
    #[diesel(sql_type = Nullable<BigInt>)]
    pub running_containers: Option<i64>,
}

const COLUMNS: &str = concat!(
    "s.id, s.received_at, s.image, s.repository, COALESCE(s.digest, s.manifest_digest) AS digest, \
     s.platform, s.distro, s.distro_eol, s.distro_unknown, s.scanner, s.scanner_version, \
     s.database_built, s.ignored, s.not_fixed, s.fail_on, s.gate, s.run_url, s.run_ref, \
     s.run_commit, s.critical, s.high, s.medium, s.low, s.none, s.unknown, s.kev, \
     CASE WHEN COALESCE(s.digest, s.manifest_digest) IS NULL THEN NULL ELSE \
     (SELECT COUNT(*) FROM workload_containers wc \
      WHERE wc.image_digest IN (s.digest, s.manifest_digest) AND ",
    running_sql!("$1"),
    ") END AS running_containers"
);

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub repository: Option<String>,
    pub limit: Option<i64>,
    /// Return scans older than this id (`nextBefore` of the last page).
    pub before: Option<i64>,
}

fn list(conn: &mut PgConnection, q: &ListQuery, limit: i64) -> QueryResult<Vec<ScanRow>> {
    sql_query(format!(
        "SELECT {COLUMNS} FROM ci_scans s WHERE ($2::text IS NULL OR s.repository = $2) \
         AND ($3::bigint IS NULL OR s.id < $3) ORDER BY s.id DESC LIMIT $4"
    ))
    .bind::<Double, _>(running_window_secs() as f64)
    .bind::<Nullable<Text>, _>(q.repository.as_deref().and_then(repository_of))
    .bind::<Nullable<BigInt>, _>(q.before)
    .bind::<BigInt, _>(limit)
    .load(conn)
}

#[derive(QueryableByName)]
struct FindingsRow {
    #[diesel(sql_type = Jsonb)]
    findings: serde_json::Value,
    #[diesel(sql_type = Integer)]
    findings_omitted: i32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDetail {
    #[serde(flatten)]
    pub scan: ScanRow,
    pub findings: serde_json::Value,
    /// Findings counted above but not stored.
    pub findings_omitted: i32,
}

fn detail(conn: &mut PgConnection, id: i64) -> QueryResult<Option<ScanDetail>> {
    let scan: Option<ScanRow> =
        sql_query(format!("SELECT {COLUMNS} FROM ci_scans s WHERE s.id = $2"))
            .bind::<Double, _>(running_window_secs() as f64)
            .bind::<BigInt, _>(id)
            .get_result(conn)
            .optional()?;
    let Some(scan) = scan else { return Ok(None) };
    let f: Option<FindingsRow> =
        sql_query("SELECT findings, findings_omitted FROM ci_scans WHERE id = $1")
            .bind::<BigInt, _>(id)
            .get_result(conn)
            .optional()?;
    Ok(f.map(|f| ScanDetail {
        scan,
        findings: f.findings,
        findings_omitted: f.findings_omitted,
    }))
}

/// Whether CI may post: only with a `ci` token configured, which the chart
/// does when `broker.ciScans.enabled`. With auth off, any pod could fill the
/// list.
fn enabled(req: &HttpRequest) -> bool {
    req.app_data::<web::Data<AuthConfig>>()
        .is_some_and(|c| c.enabled() && c.configured_by("BROKER_TOKEN_CI"))
}

/// Posts being handled, and the one that may be with the ingest worker.
fn slots() -> &'static (Arc<Semaphore>, Arc<Semaphore>) {
    static S: OnceLock<(Arc<Semaphore>, Arc<Semaphore>)> = OnceLock::new();
    S.get_or_init(|| {
        (
            Arc::new(Semaphore::new(MAX_WAITING)),
            Arc::new(Semaphore::new(1)),
        )
    })
}

fn too_many(m: &'static str, retry_after: &'static str) -> HttpResponse {
    HttpResponse::TooManyRequests()
        .insert_header(("Retry-After", retry_after))
        .body(m)
}

async fn post_scan(req: HttpRequest, body: web::Payload) -> HttpResponse {
    if !enabled(&req) {
        return HttpResponse::ServiceUnavailable().body(
            "recording CI scans is not enabled: set broker.ciScans.enabled=true in the chart and \
             add a ci key to the broker auth Secret (BROKER_TOKEN_CI)",
        );
    }
    // Before the body, so a flood is not held in memory.
    let Ok(_waiting) = slots().0.clone().try_acquire_owned() else {
        return too_many("too many CI scans at once; retry", "5");
    };
    let (raw, gzip) =
        match read_ingest_body_limited(&req, body, "ci scan", MAX_COMPRESSED_BYTES).await {
            Ok(b) => b,
            Err(resp) => return *resp,
        };
    let Some(pool) = req.app_data::<web::Data<DbPool>>().cloned() else {
        return HttpResponse::InternalServerError().finish();
    };
    enum Failed {
        Refused(PrepareError),
        Full,
        Db(DbError),
    }
    let Ok(turn) = slots().1.clone().acquire_owned().await else {
        return HttpResponse::InternalServerError().finish();
    };
    let work = move || -> Result<(i64, String), Failed> {
        // Held by the job, not the request: a client that hangs up does not
        // free the slot while its scan is still queued.
        let _turn = turn;
        let scan = prepare(&raw, gzip).map_err(Failed::Refused)?;
        drop(raw);
        let mut conn = pool.get().map_err(|e| Failed::Db(Box::new(e)))?;
        let id = store(&mut conn, &scan)
            .map_err(Failed::Db)?
            .ok_or(Failed::Full)?;
        Ok((id, scan.repository))
    };
    let Some(result) = submit_ingest(work, || Err(Failed::Db("ingest worker panicked".into())))
    else {
        return queue_full();
    };
    match result.await {
        Ok(Ok((id, repository))) => {
            info!(id, %repository, "CI scan recorded");
            HttpResponse::Created().json(serde_json::json!({ "id": id }))
        }
        Ok(Err(Failed::Refused(e))) => {
            warn!(error = ?e, "CI scan refused");
            e.into_response()
        }
        Ok(Err(Failed::Full)) => {
            warn!("CI scan refused: the list is full of scans from the last days");
            too_many("the CI scan list is full of recent scans", "3600")
        }
        Ok(Err(Failed::Db(e))) => {
            warn!(error = %e, "storing a CI scan failed");
            HttpResponse::InternalServerError().body("storing the scan failed")
        }
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

async fn get_scans(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    query: web::Query<ListQuery>,
) -> actix_web::Result<HttpResponse> {
    let q = query.into_inner();
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let _permit = match budget
        .acquire(crate::read_budget::cost_kib(limit + 1, ROW_COST))
        .await
    {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let mut items =
        web::block(move || -> Result<_, DbError> { Ok(list(&mut *pool.get()?, &q, limit + 1)?) })
            .await?
            .map_err(crate::db_error_response)?;
    let more = items.len() as i64 > limit;
    items.truncate(limit as usize);
    let next = more.then(|| items.last().map(|s| s.id)).flatten();
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "enabled": enabled(&req),
        "items": items,
        "nextBefore": next,
    })))
}

async fn get_scan(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    id: web::Path<i64>,
) -> actix_web::Result<HttpResponse> {
    let _permit = match budget
        .acquire(crate::read_budget::cost_kib(
            MAX_STORED_FINDINGS as i64,
            FINDING_COST,
        ))
        .await
    {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let id = id.into_inner();
    let found = web::block(move || -> Result<_, DbError> { Ok(detail(&mut *pool.get()?, id)?) })
        .await?
        .map_err(crate::db_error_response)?;
    Ok(match found {
        Some(d) => HttpResponse::Ok().json(d),
        None => HttpResponse::NotFound().body("no such CI scan"),
    })
}

/// `/ci/scans`: GET (read) + POST (ci).
pub fn scans_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/ci/scans")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(MAX_COMPRESSED_BYTES))
        .route(web::get().to(get_scans))
        .route(web::post().to(post_scan))
}

/// `/ci/scans/{id}`: one scan with its findings.
pub fn scan_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/ci/scans/{id}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(get_scan))
}

#[cfg(test)]
#[path = "ci_scans_tests.rs"]
mod tests;
