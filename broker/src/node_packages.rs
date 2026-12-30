//! Packages installed on the nodes themselves, and their known
//! vulnerabilities.
//!
//! The controller sends each node's package list
//! (`controller/src/node_packages.rs`). Supplychain reads the lists, compares
//! them with the vulnerability database and sends the findings back
//! (`supplychain/pkg/nodepackages`).
//!
//! A list nobody compared yet has no findings, which is not the same as having
//! none: `counts` is null until then. A package without a package URL cannot
//! be compared at all and is counted as `notCompared`.

use std::collections::HashMap;

use actix_web::{get, web, Error, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Bool, Double, Jsonb, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::AuthConfig;
use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::in_use::{tier, InUse, Tier, TierInput, TierSettings};
use crate::rbac_inventory::clamp;
use crate::supplychain::{self, PrepareError};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Controllers report at least every six hours. Two missed reports.
const STALE_SECS: i64 = 13 * 3600;
/// A node that has not reported for this long is taken to be gone.
const GONE_SECS: f64 = 2.0 * 86_400.0;
/// A list may be on its way in while another node's report cleans up.
const LIST_GRACE_SECS: f64 = 3600.0;
const MAX_NODES: i64 = 10_000;
/// The controller sends no more.
const MAX_PACKAGES: usize = 20_000;
const MAX_FINDINGS: usize = 20_000;
/// Findings listed for one node, the most urgent first.
const MAX_LISTED: usize = 1000;
const JSON_LIMIT: usize = 16 * 1024 * 1024;
const MAX_COMPRESSED: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Os {
    pub id: String,
    pub version: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node_name: String,
    #[serde(default)]
    pub os: Os,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reason: String,
    pub packages: Vec<Package>,
}

/// Clamps every string, and puts the packages in the order that makes equal
/// lists the same text.
fn sanitise(mut i: Ingest) -> Result<Ingest, &'static str> {
    i.node_name = i.node_name.trim().to_string();
    if i.node_name.is_empty() || i.node_name.len() > 253 {
        return Err("node_name must be 1 to 253 characters");
    }
    if i.packages.len() > MAX_PACKAGES {
        return Err("too many packages");
    }
    for s in [
        &mut i.os.id,
        &mut i.os.version,
        &mut i.os.name,
        &mut i.kernel,
        &mut i.source,
        &mut i.reason,
    ] {
        *s = clamp(s);
    }
    let before = i.packages.len();
    i.packages.retain(|p| !p.name.trim().is_empty());
    if i.packages.len() != before && i.status == "complete" {
        i.status = "partial".into();
        i.reason = "a package had no name".into();
    }
    for p in &mut i.packages {
        p.name = clamp(&p.name);
        p.version = clamp(&p.version);
        for s in [
            &mut p.purl,
            &mut p.kind,
            &mut p.src_name,
            &mut p.src_version,
        ] {
            *s = s.take().map(|s| clamp(&s)).filter(|s| !s.is_empty());
        }
    }
    i.packages.sort();
    i.packages.dedup();
    Ok(i)
}

fn store(conn: &mut PgConnection, i: &Ingest) -> Result<(), DbError> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = Text)]
        id: String,
    }
    let text = serde_json::to_string(&i.packages)?;
    conn.transaction(|conn| {
        // The update keeps a clean-up that runs now from deleting the row.
        let id = sql_query(
            "INSERT INTO node_package_lists (id, packages, total, not_compared, seen_at) \
             VALUES (encode(sha256(convert_to($1, 'UTF8')), 'hex'), $1::jsonb, $2, $3, \
                     timezone('UTC', NOW())) \
             ON CONFLICT (id) DO UPDATE SET seen_at = EXCLUDED.seen_at RETURNING id",
        )
        .bind::<Text, _>(&text)
        .bind::<BigInt, _>(i.packages.len() as i64)
        .bind::<BigInt, _>(i.packages.iter().filter(|p| p.purl.is_none()).count() as i64)
        .get_result::<Id>(conn)?
        .id;
        sql_query(
            "INSERT INTO node_packages (cluster_id, node_name, os, kernel, source, complete, \
                 reason, list_id, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, timezone('UTC', NOW())) \
             ON CONFLICT (cluster_id, node_name) DO UPDATE SET \
                 os = EXCLUDED.os, kernel = EXCLUDED.kernel, source = EXCLUDED.source, \
                 complete = EXCLUDED.complete, reason = EXCLUDED.reason, \
                 list_id = EXCLUDED.list_id, updated_at = EXCLUDED.updated_at",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&i.node_name)
        .bind::<Jsonb, _>(json!(i.os))
        .bind::<Text, _>(&i.kernel)
        .bind::<Text, _>(&i.source)
        .bind::<Bool, _>(i.status == "complete")
        .bind::<Text, _>(&i.reason)
        .bind::<Text, _>(&id)
        .execute(conn)?;
        Ok::<_, DbError>(())
    })?;
    sql_query(
        "DELETE FROM node_packages \
         WHERE updated_at < timezone('UTC', NOW()) - make_interval(secs => $1)",
    )
    .bind::<Double, _>(GONE_SECS)
    .execute(conn)?;
    sql_query(
        "DELETE FROM node_package_lists l \
         WHERE l.seen_at < timezone('UTC', NOW()) - make_interval(secs => $1) \
           AND NOT EXISTS (SELECT 1 FROM node_packages n WHERE n.list_id = l.id)",
    )
    .bind::<Double, _>(LIST_GRACE_SECS)
    .execute(conn)?;
    Ok(())
}

async fn add_node_packages(
    pool: web::Data<DbPool>,
    agent: crate::node_identity::Agent,
    body: web::Json<Ingest>,
) -> Result<HttpResponse, Error> {
    let i = match sanitise(body.into_inner()) {
        Ok(i) => i,
        Err(why) => return Ok(HttpResponse::BadRequest().body(why)),
    };
    agent
        .admit(&pool, || crate::node_identity::About::node(&i.node_name))
        .await?;
    web::block(move || store(&mut *pool.get()?, &i))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(()))
}

/// A list, for supplychain: whether it is due to be compared again.
#[derive(Debug, Serialize, QueryableByName)]
#[serde(rename_all = "camelCase")]
pub struct ListRef {
    #[diesel(sql_type = Text)]
    pub id: String,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "utc")]
    pub matched_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "utc")]
    pub db_built: Option<NaiveDateTime>,
}

fn utc<S: serde::Serializer>(t: &Option<NaiveDateTime>, s: S) -> Result<S::Ok, S::Error> {
    t.map(|t| t.and_utc()).serialize(s)
}

fn lists(conn: &mut PgConnection) -> Result<Vec<ListRef>, DbError> {
    Ok(sql_query(format!(
        "SELECT id, matched_at, db_built FROM node_package_lists l \
         WHERE EXISTS (SELECT 1 FROM node_packages n WHERE n.list_id = l.id) \
         ORDER BY matched_at NULLS FIRST, id LIMIT {MAX_NODES}"
    ))
    .load(conn)?)
}

#[get(
    "/node/package-lists",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
async fn get_node_package_lists(pool: web::Data<DbPool>) -> Result<HttpResponse, Error> {
    let items = web::block(move || lists(&mut *pool.get()?))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "items": items })))
}

#[derive(QueryableByName)]
struct Packages {
    #[diesel(sql_type = Jsonb)]
    packages: Value,
}

#[get(
    "/node/package-lists/{id}",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
async fn get_node_package_list(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let found = web::block(move || {
        Ok::<_, DbError>(
            sql_query("SELECT packages FROM node_package_lists WHERE id = $1")
                .bind::<Text, _>(id.into_inner())
                .get_result::<Packages>(&mut *pool.get()?)
                .optional()?,
        )
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(match found {
        Some(p) => HttpResponse::Ok().json(json!({ "components": p.packages })),
        None => HttpResponse::NotFound().body("no such list"),
    })
}

#[derive(Debug, Default, Deserialize)]
struct FindingPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize)]
struct WireFinding {
    id: String,
    package: FindingPackage,
    #[serde(default)]
    fixed_version: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    kev: bool,
    #[serde(default)]
    epss: Option<f64>,
    #[serde(default)]
    primary_url: String,
}

/// What supplychain found for one list.
#[derive(Debug, Deserialize)]
struct Findings {
    db_built: Option<DateTime<Utc>>,
    #[serde(default)]
    scanner: String,
    vulnerabilities: Vec<WireFinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub version: String,
    /// Empty when no fixed version is known.
    pub fixed_version: String,
    /// `critical`, `high`, `medium`, `low` or `unknown`.
    pub severity: String,
    /// Known to be used in attacks.
    pub kev: bool,
    pub epss: Option<f64>,
    pub url: String,
    /// P0 or P1 by the rule for images: used in attacks or likely to be,
    /// critical, or high with a fix. What a node exposes is not known.
    #[serde(default)]
    pub urgent: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unknown: usize,
    /// Known to be used in attacks, whatever the severity.
    pub kev: usize,
    /// Absent if stored before these were counted.
    #[serde(default)]
    pub urgent: Option<usize>,
}

fn is_urgent(f: &Finding) -> bool {
    let factors = TierInput {
        in_use: InUse::Unknown,
        severity_rank: 5 - rank(&f.severity) as i16,
        kev: f.kev,
        epss: f.epss,
        exposed: Some(false),
        fixable: !f.fixed_version.is_empty(),
    };
    tier(&factors, &TierSettings::from_env()) <= Tier::P1
}

fn rank(severity: &str) -> usize {
    ["critical", "high", "medium", "low"]
        .iter()
        .position(|s| *s == severity)
        .unwrap_or(4)
}

fn settle(found: Vec<WireFinding>) -> (Counts, Vec<Finding>) {
    let mut c = Counts::default();
    let mut out: Vec<Finding> = found
        .into_iter()
        .map(|f| {
            // `NONE` is a rating of its own: negligible.
            let severity = match f.severity.to_ascii_lowercase().as_str() {
                s @ ("critical" | "high" | "medium" | "low") => s.to_string(),
                "none" => "low".into(),
                _ => "unknown".into(),
            };
            let mut out = Finding {
                id: clamp(&f.id),
                package: clamp(&f.package.name),
                version: clamp(&f.package.version),
                fixed_version: clamp(&f.fixed_version),
                severity,
                kev: f.kev,
                epss: f.epss.filter(|e| (0.0..=1.0).contains(e)),
                url: Some(clamp(&f.primary_url))
                    .filter(|u| u.starts_with("https://"))
                    .unwrap_or_default(),
                urgent: false,
            };
            out.urgent = is_urgent(&out);
            out
        })
        .collect();
    out.sort_by(|a, b| {
        let key = |f: &Finding| (!f.kev, !f.urgent, rank(&f.severity));
        key(a)
            .cmp(&key(b))
            .then(b.epss.unwrap_or(0.0).total_cmp(&a.epss.unwrap_or(0.0)))
            .then_with(|| (&a.id, &a.package, &a.version).cmp(&(&b.id, &b.package, &b.version)))
    });
    out.dedup_by(|a, b| (&a.id, &a.package, &a.version) == (&b.id, &b.package, &b.version));
    let mut urgent = 0;
    for f in &out {
        *match rank(&f.severity) {
            0 => &mut c.critical,
            1 => &mut c.high,
            2 => &mut c.medium,
            3 => &mut c.low,
            _ => &mut c.unknown,
        } += 1;
        c.kev += usize::from(f.kev);
        urgent += usize::from(f.urgent);
    }
    c.urgent = Some(urgent);
    (c, out)
}

/// False when there is no such list any more.
fn store_findings(conn: &mut PgConnection, id: &str, f: Findings) -> Result<bool, DbError> {
    let (counts, findings) = settle(f.vulnerabilities);
    let n = sql_query(
        "UPDATE node_package_lists SET matched_at = timezone('UTC', NOW()), db_built = $2, \
             scanner = $3, counts = $4, findings = $5 WHERE id = $1",
    )
    .bind::<Text, _>(id)
    .bind::<Nullable<Timestamp>, _>(f.db_built.map(|t| t.naive_utc()))
    .bind::<Text, _>(clamp(&f.scanner))
    .bind::<Jsonb, _>(json!(counts))
    .bind::<Jsonb, _>(json!(findings))
    .execute(conn)?;
    Ok(n > 0)
}

async fn add_node_package_findings(
    req: HttpRequest,
    id: web::Path<String>,
    body: web::Payload,
) -> Result<HttpResponse, Error> {
    // With authentication off anyone could send a clean result.
    let auth = req.app_data::<web::Data<AuthConfig>>();
    if !supplychain::ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(supplychain::not_scoped("node package"));
    }
    let Some(pool) = req.app_data::<web::Data<DbPool>>().cloned() else {
        return Ok(HttpResponse::InternalServerError().finish());
    };
    let id = id.into_inner();
    let (raw, gzip) =
        match supplychain::read_ingest_body_limited(&req, body, &id, MAX_COMPRESSED).await {
            Ok(b) => b,
            Err(r) => return Ok(*r),
        };
    let f = match web::block(move || parse_findings(&raw, gzip)).await? {
        Ok(f) => f,
        Err(e) => return Ok(e.into_response()),
    };
    let found = web::block(move || store_findings(&mut *pool.get()?, &id, f))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(if found {
        HttpResponse::Ok().json(())
    } else {
        HttpResponse::NotFound().body("no such list")
    })
}

fn parse_findings(raw: &[u8], gzip: bool) -> Result<Findings, PrepareError> {
    let inflated;
    let body = if gzip {
        inflated = supplychain::inflate_bounded(raw, JSON_LIMIT).map_err(PrepareError::Body)?;
        &inflated[..]
    } else {
        raw
    };
    let f: Findings =
        serde_json::from_slice(body).map_err(|e| PrepareError::Json(e.to_string()))?;
    if f.vulnerabilities.len() > MAX_FINDINGS {
        return Err(PrepareError::TooMany("too many findings".into()));
    }
    Ok(f)
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Text)]
    node_name: String,
    #[diesel(sql_type = Jsonb)]
    os: Value,
    #[diesel(sql_type = Text)]
    kernel: String,
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = Bool)]
    complete: bool,
    #[diesel(sql_type = Text)]
    reason: String,
    #[diesel(sql_type = Text)]
    list_id: String,
    #[diesel(sql_type = Timestamp)]
    updated_at: NaiveDateTime,
    #[diesel(sql_type = Nullable<Timestamp>)]
    matched_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    db_built: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    counts: Option<Value>,
    #[diesel(sql_type = BigInt)]
    total: i64,
    #[diesel(sql_type = BigInt)]
    not_compared: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeView {
    pub name: String,
    pub os: Os,
    pub kernel: String,
    /// A newer kernel that is installed but not running: its fixes only apply
    /// after a restart, and the vulnerabilities of the one that runs may not be
    /// listed. Null when none is known.
    pub newer_kernel: Option<String>,
    pub source: String,
    /// False when the node may have packages that are not listed; `reason`
    /// says why.
    pub complete: bool,
    pub reason: String,
    pub updated_at: DateTime<Utc>,
    /// The node has not reported for over 13 hours.
    pub stale: bool,
    pub packages: i64,
    /// Packages that have no name advisories use.
    pub not_compared: i64,
    /// Null until the packages were compared.
    pub counts: Option<Counts>,
    pub matched_at: Option<DateTime<Utc>>,
    pub db_built: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub list_id: String,
}

/// A kernel release split into what orders it and what it is built for:
/// `6.1.0-28` and `cloud-amd64`. A number behind the first letter is not
/// compared, so a release that differs only there does not count as newer.
fn release(r: &str) -> (Vec<u64>, &str) {
    let at = r.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(r.len());
    let (version, build) = r.split_at(at);
    let numbers = version.split(|c: char| !c.is_ascii_digit());
    (numbers.filter_map(|n| n.parse().ok()).collect(), build)
}

/// The newest kernel among `installed`, as (package, version), when that is
/// newer than the one that runs. Debian and Ubuntu have the release in the
/// package's name, the others in its version.
fn newer_kernel(running: &str, installed: &[(String, String)]) -> Option<String> {
    let bare = running
        .trim_end_matches(".x86_64")
        .trim_end_matches(".aarch64");
    let mut newest = release(running).0;
    let build = release(running).1;
    // A variant of its own package, such as 64k pages or real time.
    let variant = bare.contains('+') || bare.contains(".rt");
    let mut found = None;
    if newest.len() < 3 {
        return None;
    }
    for (package, version) in installed {
        let name = package
            .strip_prefix("linux-image-unsigned-")
            .or_else(|| package.strip_prefix("linux-image-"));
        let other = match name {
            Some(r) if release(r).1 == build => r,
            Some(_) => continue,
            None if variant => continue,
            // Without the epoch.
            None => version.rsplit(':').next().unwrap_or_default(),
        };
        let numbers = release(other).0;
        if numbers.len() >= 3 && numbers > newest {
            newest = numbers;
            found = Some(other.to_string());
        }
    }
    found
}

/// The kernel packages of each list. SUSE is left out: the release of a kernel
/// there is not the version of its package.
fn installed_kernels(
    conn: &mut PgConnection,
    lists: Vec<&str>,
) -> QueryResult<HashMap<String, Vec<(String, String)>>> {
    #[derive(QueryableByName)]
    struct K {
        #[diesel(sql_type = Text)]
        id: String,
        #[diesel(sql_type = Text)]
        name: String,
        #[diesel(sql_type = Text)]
        version: String,
    }
    let rows: Vec<K> = sql_query(
        "SELECT l.id, p->>'name' AS name, COALESCE(p->>'version', '') AS version \
         FROM node_package_lists l, jsonb_array_elements(l.packages) p \
         WHERE l.id = ANY($1) \
           AND p->>'name' ~ '^(linux-image-(unsigned-)?[0-9]|kernel(-core|[0-9.]+)?$)'",
    )
    .bind::<diesel::sql_types::Array<Text>, _>(lists)
    .load(conn)?;
    let mut by: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for k in rows {
        by.entry(k.id).or_default().push((k.name, k.version));
    }
    Ok(by)
}

pub fn read(
    conn: &mut PgConnection,
    node: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Vec<NodeView>, DbError> {
    let rows: Vec<Row> = sql_query(format!(
        "SELECT n.node_name, n.os, n.kernel, n.source, n.complete, n.reason, n.list_id, \
                n.updated_at, l.matched_at, l.db_built, l.counts, l.total, l.not_compared \
         FROM node_packages n JOIN node_package_lists l ON l.id = n.list_id \
         WHERE n.cluster_id = $1 AND ($2 IS NULL OR n.node_name = $2) \
           AND n.updated_at >= timezone('UTC', NOW()) - make_interval(secs => $3) \
         ORDER BY n.node_name LIMIT {MAX_NODES}"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Text>, _>(node)
    .bind::<Double, _>(GONE_SECS)
    .load(conn)?;
    let mut lists: Vec<&str> = rows.iter().map(|r| r.list_id.as_str()).collect();
    lists.sort_unstable();
    lists.dedup();
    let kernels = installed_kernels(conn, lists)?;
    rows.into_iter()
        .map(|r| {
            let installed = kernels.get(&r.list_id).map_or(&[][..], Vec::as_slice);
            Ok(NodeView {
                newer_kernel: newer_kernel(&r.kernel, installed),
                name: r.node_name,
                os: serde_json::from_value(r.os)?,
                kernel: r.kernel,
                source: r.source,
                complete: r.complete,
                reason: r.reason,
                updated_at: r.updated_at.and_utc(),
                stale: (now.naive_utc() - r.updated_at).num_seconds() > STALE_SECS,
                packages: r.total,
                not_compared: r.not_compared,
                counts: r.counts.map(serde_json::from_value).transpose()?,
                matched_at: r.matched_at.map(|t| t.and_utc()),
                db_built: r.db_built.map(|t| t.and_utc()),
                list_id: r.list_id,
            })
        })
        .collect()
}

async fn get_node_packages(pool: web::Data<DbPool>) -> Result<HttpResponse, Error> {
    let nodes = web::block(move || read(&mut *pool.get()?, None, Utc::now()))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "nodes": nodes })))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    #[serde(flatten)]
    pub node: NodeView,
    /// The most urgent first, up to a limit.
    pub findings: Vec<Finding>,
    pub total_findings: usize,
    /// `name version` of the packages that could not be compared.
    pub not_compared_packages: Vec<String>,
}

pub fn detail(
    conn: &mut PgConnection,
    node: &str,
    now: DateTime<Utc>,
) -> Result<Option<Detail>, DbError> {
    #[derive(QueryableByName)]
    struct L {
        #[diesel(sql_type = Jsonb)]
        packages: Value,
        #[diesel(sql_type = Nullable<Jsonb>)]
        findings: Option<Value>,
    }
    let Some(node) = read(conn, Some(node), now)?.pop() else {
        return Ok(None);
    };
    let l = sql_query("SELECT packages, findings FROM node_package_lists WHERE id = $1")
        .bind::<Text, _>(&node.list_id)
        .get_result::<L>(conn)?;
    let packages: Vec<Package> = serde_json::from_value(l.packages)?;
    let mut findings: Vec<Finding> = match l.findings {
        Some(f) => serde_json::from_value(f)?,
        None => vec![],
    };
    let total_findings = findings.len();
    findings.truncate(MAX_LISTED);
    let mut missing: Vec<String> = packages
        .iter()
        .filter(|p| p.purl.is_none())
        .map(|p| format!("{} {}", p.name, p.version).trim().to_string())
        .collect();
    missing.truncate(MAX_LISTED);
    Ok(Some(Detail {
        node,
        findings,
        total_findings,
        not_compared_packages: missing,
    }))
}

#[get(
    "/node/packages/{node}",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
async fn get_node_package_detail(
    pool: web::Data<DbPool>,
    node: web::Path<String>,
) -> Result<HttpResponse, Error> {
    let found = web::block(move || detail(&mut *pool.get()?, &node, Utc::now()))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(match found {
        Some(d) => HttpResponse::Ok().json(d),
        None => HttpResponse::NotFound().body("this node has not reported its packages"),
    })
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("/node/packages")
            .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
            .app_data(web::JsonConfig::default().limit(JSON_LIMIT))
            .route(web::get().to(get_node_packages))
            .route(web::post().to(add_node_packages)),
    )
    .service(
        web::resource("/node/package-lists/{id}/vulnerabilities")
            .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
            .route(web::post().to(add_node_package_findings)),
    )
    .service(get_node_package_detail)
    .service(get_node_package_lists)
    .service(get_node_package_list);
}

#[cfg(test)]
#[path = "node_packages_tests.rs"]
mod tests;
