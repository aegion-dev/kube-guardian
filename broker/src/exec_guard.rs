//! What the controllers' exec guard refused or reported: programs a container
//! started that its image did not ship (`controller.execGuard`).
//!
//! `POST /runtime/guard` (ingest scope) takes the programs, and how each
//! workload is guarded on a node. The workload profile shows both as
//! `execGuard`, with a finding per container. A refused program never reaches
//! the runtime inventory, so this is the only place it is seen; one that was
//! only reported is usually there too, and one that `drift.unshippedExecutable`
//! lists gets no second finding.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::profile_drift::DriftItem;
use crate::rbac_inventory::clamp;
use crate::workload_profile::{mk_finding, utc, Finding, Key};
use actix_web::{web, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tracing::warn;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const BODY_LIMIT_BYTES: usize = 8 << 20;
const MAX_ENTRIES: usize = 1_000;
const MAX_PATH_LEN: usize = 1024;
const MAX_COUNT: u64 = 1 << 40;
/// Programs kept per container, those refused and those reported each: the
/// first ones and the latest. A container can make up any number of names, but
/// not push out the first ones with them.
const KEPT_FIRST: i64 = 30;
const KEPT_LATEST: i64 = 70;
const READ_ROWS: i64 = 400;
/// Controllers report modes every five minutes.
const MODE_FRESH_MINUTES: i32 = 15;
/// A finding stands while its program was tried within this many days.
const RECENT_DAYS: i64 = 7;
/// Programs in a profile; `programsTotal` counts them all.
const LISTED: usize = 20;
/// Read-budget charge for one workload.
pub const READ_COST_BYTES: u64 = READ_ROWS as u64 * 2 * 1024;

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Event {
    pub pod_namespace: String,
    pub pod_name: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub container_name: String,
    pub image_digest: String,
    pub path: String,
    pub origin: String,
    pub process: String,
    pub by_loader: bool,
    pub blocked: bool,
    pub count: u64,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Guarded {
    pub pod_namespace: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub mode: String,
    /// It saw more programs than it reported.
    pub more: bool,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node: String,
    pub guarded: Vec<Guarded>,
    pub events: Vec<Event>,
}

const ORIGINS: [&str; 5] = ["writableLayer", "memfd", "deleted", "dev", "ownMount"];
/// Weakest first.
const MODES: [&str; 3] = ["unavailable", "audit", "block"];

/// Paths and process names are the container's own words.
fn path(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let end = (0..=MAX_PATH_LEN.min(s.len()))
        .rev()
        .find(|i| s.is_char_boundary(*i));
    s[..end.unwrap_or(0)].to_string()
}

fn valid_event(e: Event) -> Option<Event> {
    let named = [
        &e.pod_namespace,
        &e.workload_kind,
        &e.workload_name,
        &e.path,
    ];
    if named.iter().any(|s| s.trim().is_empty())
        || e.count == 0
        || !ORIGINS.contains(&e.origin.as_str())
    {
        return None;
    }
    Some(Event {
        pod_namespace: clamp(&e.pod_namespace),
        pod_name: clamp(&e.pod_name),
        workload_kind: clamp(&e.workload_kind),
        workload_name: clamp(&e.workload_name),
        container_name: clamp(&e.container_name),
        image_digest: clamp(&e.image_digest),
        path: path(&e.path),
        process: clamp(&e.process),
        count: e.count.min(MAX_COUNT),
        first_seen: e.first_seen.min(e.last_seen),
        ..e
    })
}

fn valid_guarded(g: Guarded) -> Option<Guarded> {
    let named = [&g.pod_namespace, &g.workload_kind, &g.workload_name];
    if named.iter().any(|s| s.trim().is_empty()) || !MODES.contains(&g.mode.as_str()) {
        return None;
    }
    Some(Guarded {
        pod_namespace: clamp(&g.pod_namespace),
        workload_kind: clamp(&g.workload_kind),
        workload_name: clamp(&g.workload_name),
        mode: g.mode,
        more: g.more,
    })
}

type EventKey = (String, String, String, String, String, bool, bool);

/// One row per key: a statement may not touch a row twice.
fn merge(events: Vec<Event>) -> Vec<Event> {
    let mut by: BTreeMap<EventKey, Event> = BTreeMap::new();
    for e in events {
        let key = (
            e.pod_namespace.clone(),
            e.workload_kind.clone(),
            e.workload_name.clone(),
            e.container_name.clone(),
            e.path.clone(),
            e.blocked,
            e.by_loader,
        );
        by.entry(key)
            .and_modify(|m| {
                m.count = (m.count + e.count).min(MAX_COUNT);
                m.first_seen = m.first_seen.min(e.first_seen);
                m.last_seen = m.last_seen.max(e.last_seen);
            })
            .or_insert(e);
    }
    by.into_values().collect()
}

const EVENTS_SQL: &str = "\
INSERT INTO exec_guard_events AS r (cluster_id, pod_namespace, workload_kind, workload_name, \
    container_name, path, blocked, by_loader, origin, process, image_digest, last_pod_name, \
    count, first_seen, last_seen) \
SELECT $1, t.ns, t.wk, t.wn, t.cn, t.path, t.bl, t.ld, t.org, t.pr, t.dg, t.pod, t.n, \
    LEAST(t.fs, t.ls, timezone('UTC', NOW())), LEAST(t.ls, timezone('UTC', NOW())) \
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bool[], $8::bool[], \
    $9::text[], $10::text[], $11::text[], $12::text[], $13::bigint[], $14::timestamp[], $15::timestamp[]) \
    AS t(ns, wk, wn, cn, path, bl, ld, org, pr, dg, pod, n, fs, ls) \
ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, container_name, md5(path), \
    blocked, by_loader) \
DO UPDATE SET \
    count = LEAST(r.count + EXCLUDED.count, 1::bigint << 60), \
    first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
    last_seen = GREATEST(r.last_seen, EXCLUDED.last_seen), \
    origin = EXCLUDED.origin, process = EXCLUDED.process, \
    image_digest = EXCLUDED.image_digest, last_pod_name = EXCLUDED.last_pod_name";

const TRIM_SQL: &str = "\
DELETE FROM exec_guard_events r USING ( \
    SELECT e.ctid AS row, row_number() OVER (w ORDER BY e.first_seen, e.path) AS first, \
        row_number() OVER (w ORDER BY e.last_seen DESC, e.path) AS latest \
    FROM exec_guard_events e \
    JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::text[], $4::text[]) AS k(ns, wk, wn)) k \
      ON e.pod_namespace = k.ns AND e.workload_kind = k.wk AND e.workload_name = k.wn \
    WHERE e.cluster_id = $1 \
    WINDOW w AS (PARTITION BY e.pod_namespace, e.workload_kind, e.workload_name, \
        e.container_name, e.blocked)) old \
WHERE r.ctid = old.row AND old.first > $5 AND old.latest > $6";

const MODES_SQL: &str = "\
INSERT INTO exec_guard_modes AS r (cluster_id, pod_namespace, workload_kind, workload_name, node_name, \
    mode, more_at, updated_at) \
SELECT DISTINCT ON (t.ns, t.wk, t.wn) $1, t.ns, t.wk, t.wn, $2, t.mode, \
    CASE WHEN t.more THEN timezone('UTC', NOW()) END, timezone('UTC', NOW()) \
FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::bool[]) AS t(ns, wk, wn, mode, more) \
ORDER BY t.ns, t.wk, t.wn, t.mode \
ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, node_name) \
DO UPDATE SET mode = EXCLUDED.mode, more_at = COALESCE(EXCLUDED.more_at, r.more_at), updated_at = EXCLUDED.updated_at";

fn store(conn: &mut PgConnection, i: &Batch) -> Result<(), DbError> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        if !i.events.is_empty() {
            let col = |f: fn(&Event) -> &str| -> Vec<&str> { i.events.iter().map(f).collect() };
            let (ns, kind, name) = (
                col(|e| &e.pod_namespace),
                col(|e| &e.workload_kind),
                col(|e| &e.workload_name),
            );
            sql_query(EVENTS_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Array<Text>, _>(&ns)
                .bind::<Array<Text>, _>(&kind)
                .bind::<Array<Text>, _>(&name)
                .bind::<Array<Text>, _>(col(|e| &e.container_name))
                .bind::<Array<Text>, _>(col(|e| &e.path))
                .bind::<Array<Bool>, _>(i.events.iter().map(|e| e.blocked).collect::<Vec<_>>())
                .bind::<Array<Bool>, _>(i.events.iter().map(|e| e.by_loader).collect::<Vec<_>>())
                .bind::<Array<Text>, _>(col(|e| &e.origin))
                .bind::<Array<Text>, _>(col(|e| &e.process))
                .bind::<Array<Text>, _>(col(|e| &e.image_digest))
                .bind::<Array<Text>, _>(col(|e| &e.pod_name))
                .bind::<Array<BigInt>, _>(
                    i.events.iter().map(|e| e.count as i64).collect::<Vec<_>>(),
                )
                .bind::<Array<Timestamp>, _>(
                    i.events.iter().map(|e| e.first_seen).collect::<Vec<_>>(),
                )
                .bind::<Array<Timestamp>, _>(
                    i.events.iter().map(|e| e.last_seen).collect::<Vec<_>>(),
                )
                .execute(conn)?;
            sql_query(TRIM_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Array<Text>, _>(&ns)
                .bind::<Array<Text>, _>(&kind)
                .bind::<Array<Text>, _>(&name)
                .bind::<BigInt, _>(KEPT_FIRST)
                .bind::<BigInt, _>(KEPT_LATEST)
                .execute(conn)?;
        }
        if !i.guarded.is_empty() {
            let col = |f: fn(&Guarded) -> &str| -> Vec<&str> { i.guarded.iter().map(f).collect() };
            sql_query(MODES_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Text, _>(&i.node)
                .bind::<Array<Text>, _>(col(|g| &g.pod_namespace))
                .bind::<Array<Text>, _>(col(|g| &g.workload_kind))
                .bind::<Array<Text>, _>(col(|g| &g.workload_name))
                .bind::<Array<Text>, _>(col(|g| &g.mode))
                .bind::<Array<Bool>, _>(i.guarded.iter().map(|g| g.more).collect::<Vec<_>>())
                .execute(conn)?;
        }
        Ok(())
    })?;
    Ok(())
}

struct Batch {
    node: String,
    guarded: Vec<Guarded>,
    events: Vec<Event>,
    dropped: usize,
}

fn prepare(i: Ingest) -> Batch {
    let total = i.guarded.len() + i.events.len();
    let guarded: Vec<Guarded> = i.guarded.into_iter().filter_map(valid_guarded).collect();
    let events: Vec<Event> = i.events.into_iter().filter_map(valid_event).collect();
    let dropped = total - guarded.len() - events.len();
    Batch {
        node: clamp(&i.node),
        guarded,
        events: merge(events),
        dropped,
    }
}

async fn post_guard(
    pool: web::Data<DbPool>,
    body: web::Json<Ingest>,
) -> actix_web::Result<HttpResponse> {
    if body.guarded.len() > MAX_ENTRIES || body.events.len() > MAX_ENTRIES {
        return Ok(
            HttpResponse::PayloadTooLarge().body(format!("at most {MAX_ENTRIES} entries per list"))
        );
    }
    let batch = prepare(body.into_inner());
    let (accepted, dropped) = (batch.guarded.len() + batch.events.len(), batch.dropped);
    if dropped > 0 {
        warn!(dropped, "/runtime/guard entries malformed; dropped");
    }
    web::block(move || store(&mut *pool.get()?, &batch))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "accepted": accepted, "dropped": dropped })))
}

pub fn runtime_guard_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/runtime/guard")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT_BYTES))
        .route(web::post().to(post_guard))
}

#[derive(Debug, Clone, QueryableByName)]
pub struct Row {
    #[diesel(sql_type = Text)]
    pub container_name: String,
    #[diesel(sql_type = Text)]
    pub path: String,
    #[diesel(sql_type = Bool)]
    pub blocked: bool,
    #[diesel(sql_type = Bool)]
    pub by_loader: bool,
    #[diesel(sql_type = Text)]
    pub origin: String,
    #[diesel(sql_type = Text)]
    pub process: String,
    #[diesel(sql_type = BigInt)]
    pub count: i64,
    #[diesel(sql_type = Timestamp)]
    pub first_seen: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    pub last_seen: NaiveDateTime,
}

/// What was read for one workload.
#[derive(Debug, Clone, Default)]
pub struct Read {
    /// The modes nodes reported lately.
    pub modes: Vec<String>,
    /// A node lately saw more programs than it reported.
    pub more: bool,
    /// The last seen first.
    pub programs: Vec<Row>,
}

pub fn read(conn: &mut PgConnection, key: &Key) -> Result<Read, DbError> {
    #[derive(QueryableByName)]
    struct M {
        #[diesel(sql_type = Nullable<Array<Text>>)]
        modes: Option<Vec<String>>,
        #[diesel(sql_type = Bool)]
        more: bool,
    }
    let m: M = sql_query(
        "SELECT array_agg(DISTINCT mode::text) FILTER ( \
             WHERE updated_at > timezone('UTC', NOW()) - make_interval(mins => $5)) AS modes, \
             COALESCE(bool_or(more_at > timezone('UTC', NOW()) - make_interval(days => $6)), false) AS more \
         FROM exec_guard_modes \
         WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<Integer, _>(MODE_FRESH_MINUTES)
    .bind::<Integer, _>(RECENT_DAYS as i32)
    .get_result(conn)?;
    let mut programs: Vec<Row> = sql_query(
        "SELECT container_name, path, blocked, by_loader, origin, process, count, first_seen, last_seen \
         FROM exec_guard_events \
         WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
         ORDER BY blocked DESC, last_seen DESC, path LIMIT $5",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<BigInt, _>(READ_ROWS)
    .load(conn)?;
    programs.sort_by(|a, b| {
        b.last_seen
            .cmp(&a.last_seen)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(Read {
        modes: m.modes.unwrap_or_default(),
        more: m.more,
        programs,
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProgramView {
    /// Empty when it was gone before kguardian learned its name.
    pub container: String,
    pub path: String,
    /// `writableLayer` | `memfd` | `deleted` | `dev` | `ownMount`.
    pub origin: String,
    /// The process that started it, or tried to.
    pub process: String,
    /// Started as `ld.so <path>`.
    pub by_loader: bool,
    /// Refused; otherwise it ran.
    pub blocked: bool,
    /// At least this often.
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// `execGuard` in the profile.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `block`, `audit` or `unavailable`: the weakest of the nodes that
    /// reported in the last 15 minutes. Null when none did, so then an empty
    /// `programs` says nothing.
    pub mode: Option<&'static str>,
    pub programs: Vec<ProgramView>,
    pub programs_total: usize,
    /// False when there were more than kguardian keeps.
    pub programs_complete: bool,
    /// Finding id -> the paths behind it, for the alerts.
    #[serde(skip)]
    pub(crate) paths: BTreeMap<String, BTreeSet<String>>,
}

/// Null when the guard never said anything about the workload.
pub fn view(r: &Read, drift: &[DriftItem], now: DateTime<Utc>) -> Option<View> {
    let mode = MODES.into_iter().find(|m| r.modes.iter().any(|x| x == m));
    if mode.is_none() && r.programs.is_empty() {
        return None;
    }
    let programs = r.programs.iter().take(LISTED).map(|p| ProgramView {
        container: p.container_name.clone(),
        path: p.path.clone(),
        origin: p.origin.clone(),
        process: p.process.clone(),
        by_loader: p.by_loader,
        blocked: p.blocked,
        count: p.count,
        first_seen: utc(p.first_seen),
        last_seen: utc(p.last_seen),
    });
    let mut paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in to_find(r, drift, now) {
        let kind = if p.blocked { BLOCKED } else { REPORTED };
        let id = format!("{kind}{}", p.container_name);
        paths.entry(id).or_default().insert(p.path.clone());
    }
    let mut kept: BTreeMap<(&str, bool), i64> = BTreeMap::new();
    for p in &r.programs {
        *kept.entry((&p.container_name, p.blocked)).or_default() += 1;
    }
    let full = kept.values().any(|n| *n >= KEPT_FIRST + KEPT_LATEST)
        || r.programs.len() as i64 >= READ_ROWS;
    Some(View {
        mode,
        programs: programs.collect(),
        programs_total: r.programs.len(),
        programs_complete: !r.more && !full,
        paths,
    })
}

pub(crate) const BLOCKED: &str = "runtime.blockedProgram/";
pub(crate) const REPORTED: &str = "runtime.unshippedProgram/";

/// A program tried lately, for a finding or an alert.
fn recent(r: &Read, now: DateTime<Utc>) -> impl Iterator<Item = &Row> {
    let since = now.naive_utc() - chrono::Duration::days(RECENT_DAYS);
    r.programs.iter().filter(move |p| p.last_seen >= since)
}

/// The programs that deserve a finding: tried lately, and not one that ran and
/// that drift already names.
fn to_find<'a>(r: &'a Read, drift: &[DriftItem], now: DateTime<Utc>) -> Vec<&'a Row> {
    let named = |p: &Row| {
        drift
            .iter()
            .filter(|i| i.kind == "unshippedExecutable")
            .filter(|i| i.container.as_deref() == Some(&p.container_name))
            .flat_map(|i| i.detail["files"].as_array().into_iter().flatten())
            .any(|f| f["path"] == p.path.as_str())
    };
    recent(r, now).filter(|p| p.blocked || !named(p)).collect()
}

pub fn findings(r: &Read, drift: &[DriftItem], now: DateTime<Utc>) -> Vec<Finding> {
    let mut by: BTreeMap<(bool, &str), Vec<&Row>> = BTreeMap::new();
    for p in to_find(r, drift, now) {
        by.entry((p.blocked, &p.container_name))
            .or_default()
            .push(p);
    }
    let mut out = Vec::new();
    for ((blocked, container), rows) in by {
        // The first ones: a list of the latest would change all the time.
        let mut rows = rows;
        rows.sort_by(|a, b| (a.first_seen, &a.path).cmp(&(b.first_seen, &b.path)));
        let mut seen = BTreeSet::new();
        let paths: Vec<&str> = rows
            .iter()
            .map(|p| p.path.as_str())
            .filter(|p| seen.insert(*p))
            .collect();
        let more = match paths.len().saturating_sub(3) {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let named = paths[..paths.len().min(3)].join(", ");
        let who = if container.is_empty() {
            "A container".to_string()
        } else {
            format!("Container {container}")
        };
        let first = rows.iter().map(|p| p.first_seen).min().unwrap_or_default();
        let (id, title, detail) = if blocked {
            (BLOCKED, "was stopped from running a program its image does not have",
             "Find out who or what put it there. If the workload needs it, build it into the image.")
        } else {
            (
                REPORTED,
                "ran a program its image does not have",
                "Nothing was stopped: the exec guard only reports for this workload.",
            )
        };
        out.push(mk_finding(
            "runtime",
            format!("{id}{container}"),
            "high",
            (!container.is_empty()).then(|| container.to_string()),
            format!("{who} {title}: {named}{more}"),
            format!(
                "First seen {}. {detail}",
                first.format("%Y-%m-%d %H:%M UTC")
            ),
        ));
    }
    out
}

pub(crate) const EVENTS_PRUNE_SQL: &str = "WITH expired AS (\
         SELECT ctid AS row FROM exec_guard_events \
         WHERE last_seen < timezone('UTC', NOW()) - $1::interval ORDER BY last_seen LIMIT $2 \
     ) \
     DELETE FROM exec_guard_events r USING expired e WHERE r.ctid = e.row";

pub(crate) const MODES_PRUNE_SQL: &str = "WITH expired AS (\
         SELECT ctid AS row FROM exec_guard_modes \
         WHERE updated_at < timezone('UTC', NOW()) - $1::interval ORDER BY updated_at LIMIT $2 \
     ) \
     DELETE FROM exec_guard_modes r USING expired e WHERE r.ctid = e.row";

/// Programs container `app` was just refused.
#[cfg(test)]
pub(crate) fn test_read(paths: &[&str]) -> Read {
    let at = Utc::now().naive_utc();
    let row = |path: &&str| Row {
        container_name: "app".into(),
        path: path.to_string(),
        blocked: true,
        by_loader: false,
        origin: "memfd".into(),
        process: "sh".into(),
        count: 1,
        first_seen: at,
        last_seen: at,
    };
    Read {
        programs: paths.iter().map(row).collect(),
        ..Default::default()
    }
}

#[cfg(test)]
#[path = "exec_guard_tests.rs"]
mod tests;
