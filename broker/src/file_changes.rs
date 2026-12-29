//! Changes containers made to files that should stay as the image has them:
//! programs, logins, certificates and the like (`controller.fileChanges`).
//!
//! `POST /runtime/files` (ingest scope) takes the changes, and how each node
//! watches its workloads. The workload profile shows both as `fileChanges`,
//! with a finding per container and kind of file.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::clamp;
use crate::watch_modes::{self, container_words, Modes, Watched, RECENT_DAYS};
use crate::workload_profile::{mk_finding, newest_first, utc, Finding, Key};
use actix_web::{web, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tracing::warn;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const BODY_LIMIT_BYTES: usize = 8 << 20;
const MAX_ENTRIES: usize = 1_000;
const MAX_COUNT: u64 = 1 << 40;
/// Kept per container and kind of file: the first ones and the latest. Many
/// changes to one kind push out neither the first ones nor the other kinds.
const KEPT_FIRST: i64 = 30;
const KEPT_LATEST: i64 = 70;
const READ_ROWS: i64 = 500;
/// Changes in a profile; `changesTotal` counts them all.
const LISTED: usize = 20;
/// Read-budget charge for one workload.
pub const READ_COST_BYTES: u64 = READ_ROWS as u64 * 2 * 1024;

const MODES_TABLE: &str = "file_change_modes";
/// Weakest first. `writesOnly`: the node's kernel shows neither deletes and
/// renames nor permissions.
const MODES: [&str; 3] = ["unavailable", "writesOnly", "on"];
const CHANGES: [&str; 7] = [
    "write",
    "create",
    "delete",
    "rename",
    "replace",
    "permissions",
    "link",
];
/// Kind of file, and how a finding calls it. The most telling first.
const KINDS: [(&str, &str); 5] = [
    ("logins", "files that decide who may log in"),
    ("startup", "files that run by themselves"),
    ("programs", "its programs or libraries"),
    (
        "trust",
        "certificates or files that decide where names lead",
    ),
    (
        "other",
        "files you asked to watch, or folders that watched files are in",
    ),
];

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Event {
    pub pod_namespace: String,
    pub pod_name: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub container_name: String,
    pub image_digest: String,
    pub path: String,
    pub change: String,
    pub kind: String,
    pub process: String,
    pub count: u64,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node: String,
    pub watched: Vec<Watched>,
    pub events: Vec<Event>,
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
        || !CHANGES.contains(&e.change.as_str())
        || !KINDS.iter().any(|(k, _)| *k == e.kind)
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
        path: container_words(&e.path),
        process: clamp(&e.process),
        count: e.count.min(MAX_COUNT),
        first_seen: e.first_seen.min(e.last_seen),
        ..e
    })
}

type EventKey = (String, String, String, String, String, String);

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
            e.change.clone(),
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
INSERT INTO file_changes AS r (cluster_id, pod_namespace, workload_kind, workload_name, \
    container_name, path, change, kind, process, image_digest, last_pod_name, \
    count, first_seen, last_seen) \
SELECT $1, t.ns, t.wk, t.wn, t.cn, t.path, t.ch, t.kd, t.pr, t.dg, t.pod, t.n, \
    LEAST(t.fs, t.ls, timezone('UTC', NOW())), LEAST(t.ls, timezone('UTC', NOW())) \
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], \
    $9::text[], $10::text[], $11::text[], $12::bigint[], $13::timestamp[], $14::timestamp[]) \
    AS t(ns, wk, wn, cn, path, ch, kd, pr, dg, pod, n, fs, ls) \
ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, container_name, md5(path), \
    change) \
DO UPDATE SET \
    count = LEAST(r.count + EXCLUDED.count, 1::bigint << 60), \
    first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
    last_seen = GREATEST(r.last_seen, EXCLUDED.last_seen), \
    kind = EXCLUDED.kind, process = EXCLUDED.process, \
    image_digest = EXCLUDED.image_digest, last_pod_name = EXCLUDED.last_pod_name";

/// All changes to a file stay, or none: half of them would tell another story.
const TRIM_SQL: &str = "\
DELETE FROM file_changes r USING ( \
    SELECT f.row, rank() OVER (w ORDER BY f.first_seen, f.path) AS first, \
        rank() OVER (w ORDER BY f.last_seen DESC, f.path) AS latest \
    FROM (SELECT e.ctid AS row, e.pod_namespace, e.workload_kind, e.workload_name, \
            e.container_name, e.kind, e.path, \
            min(e.first_seen) OVER p AS first_seen, max(e.last_seen) OVER p AS last_seen \
        FROM file_changes e \
        JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::text[], $4::text[]) AS k(ns, wk, wn)) k \
          ON e.pod_namespace = k.ns AND e.workload_kind = k.wk AND e.workload_name = k.wn \
        WHERE e.cluster_id = $1 \
        WINDOW p AS (PARTITION BY e.pod_namespace, e.workload_kind, e.workload_name, \
            e.container_name, e.kind, e.path)) f \
    WINDOW w AS (PARTITION BY f.pod_namespace, f.workload_kind, f.workload_name, \
        f.container_name, f.kind)) old \
WHERE r.ctid = old.row AND old.first > $5 AND old.latest > $6";

struct Batch {
    node: String,
    watched: Vec<Watched>,
    events: Vec<Event>,
    dropped: usize,
}

fn store(conn: &mut PgConnection, b: &Batch) -> Result<(), DbError> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        if !b.events.is_empty() {
            let col = |f: fn(&Event) -> &str| -> Vec<&str> { b.events.iter().map(f).collect() };
            let at = |f: fn(&Event) -> NaiveDateTime| -> Vec<NaiveDateTime> {
                b.events.iter().map(f).collect()
            };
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
                .bind::<Array<Text>, _>(col(|e| &e.change))
                .bind::<Array<Text>, _>(col(|e| &e.kind))
                .bind::<Array<Text>, _>(col(|e| &e.process))
                .bind::<Array<Text>, _>(col(|e| &e.image_digest))
                .bind::<Array<Text>, _>(col(|e| &e.pod_name))
                .bind::<Array<BigInt>, _>(
                    b.events.iter().map(|e| e.count as i64).collect::<Vec<_>>(),
                )
                .bind::<Array<Timestamp>, _>(at(|e| e.first_seen))
                .bind::<Array<Timestamp>, _>(at(|e| e.last_seen))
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
        watch_modes::store(conn, MODES_TABLE, &b.node, &b.watched)
    })?;
    Ok(())
}

fn prepare(i: Ingest) -> Batch {
    let total = i.watched.len() + i.events.len();
    let valid = |w: Watched| w.valid(&MODES);
    let watched: Vec<Watched> = i.watched.into_iter().filter_map(valid).collect();
    let events: Vec<Event> = i.events.into_iter().filter_map(valid_event).collect();
    let dropped = total - watched.len() - events.len();
    Batch {
        node: clamp(&i.node),
        watched,
        events: merge(events),
        dropped,
    }
}

async fn post_files(
    pool: web::Data<DbPool>,
    body: web::Json<Ingest>,
) -> actix_web::Result<HttpResponse> {
    if body.watched.len() > MAX_ENTRIES || body.events.len() > MAX_ENTRIES {
        return Ok(
            HttpResponse::PayloadTooLarge().body(format!("at most {MAX_ENTRIES} entries per list"))
        );
    }
    let batch = prepare(body.into_inner());
    let (accepted, dropped) = (batch.watched.len() + batch.events.len(), batch.dropped);
    if dropped > 0 {
        warn!(dropped, "/runtime/files entries malformed; dropped");
    }
    web::block(move || store(&mut *pool.get()?, &batch))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "accepted": accepted, "dropped": dropped })))
}

pub fn runtime_files_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/runtime/files")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT_BYTES))
        .route(web::post().to(post_files))
}

#[derive(Debug, Clone, QueryableByName)]
pub struct Row {
    #[diesel(sql_type = Text)]
    pub container_name: String,
    #[diesel(sql_type = Text)]
    pub path: String,
    #[diesel(sql_type = Text)]
    pub change: String,
    #[diesel(sql_type = Text)]
    pub kind: String,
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
    pub modes: Modes,
    /// The last seen first.
    pub changes: Vec<Row>,
}

pub fn read(conn: &mut PgConnection, key: &Key) -> Result<Read, DbError> {
    let modes = watch_modes::read(conn, MODES_TABLE, key)?;
    // Where there are too many to read, some of each container and kind.
    let mut changes: Vec<Row> = sql_query(
        "SELECT container_name, path, change, kind, process, count, first_seen, last_seen \
         FROM (SELECT f.*, max(last_seen) OVER (PARTITION BY container_name, kind, path) AS latest \
             FROM file_changes f WHERE cluster_id = $1 AND pod_namespace = $2 \
                 AND workload_kind = $3 AND workload_name = $4) f \
         ORDER BY rank() OVER (PARTITION BY container_name, kind ORDER BY latest DESC, path), \
             container_name, kind, path LIMIT $5",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<BigInt, _>(READ_ROWS)
    .load(conn)?;
    // The last file may have been cut in half, which would tell another story.
    let more = changes.len() as i64 == READ_ROWS;
    if more {
        cut_last(&mut changes);
    }
    changes.sort_by(|a, b| {
        let last = b.last_seen.cmp(&a.last_seen);
        last.then_with(|| (&a.path, &a.change).cmp(&(&b.path, &b.change)))
    });
    let more = more || modes.more;
    Ok(Read {
        modes: Modes { more, ..modes },
        changes,
    })
}

fn cut_last(changes: &mut Vec<Row>) {
    let of = |r: &Row| (r.container_name.clone(), r.kind.clone(), r.path.clone());
    if let Some(last) = changes.last().map(of) {
        while changes.last().map(of).as_ref() == Some(&last) {
            changes.pop();
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ChangeView {
    /// Empty when it was gone before kguardian learned its name.
    pub container: String,
    pub path: String,
    /// `write` (opened for writing) | `create` | `replace` | `delete` |
    /// `rename` (moved away) | `permissions` | `link` (given a second name).
    pub change: String,
    /// `programs` | `logins` | `trust` | `startup` | `other`.
    pub kind: String,
    /// The process that did it.
    pub process: String,
    /// At least this often.
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// `fileChanges` in the profile.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `on`, `writesOnly` or `unavailable`: the weakest of the nodes that
    /// reported in the last 15 minutes. Null when none did, so then an empty
    /// `changes` says nothing.
    pub mode: Option<&'static str>,
    pub changes: Vec<ChangeView>,
    pub changes_total: usize,
    /// False when there were more than kguardian keeps, or some were lost.
    pub changes_complete: bool,
    /// Finding id -> the paths behind it, for the alerts.
    #[serde(skip)]
    pub(crate) paths: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) const FINDING: &str = "runtime.fileChange.";

fn finding_id(r: &Row) -> String {
    format!("{FINDING}{}/{}", r.kind, r.container_name)
}

fn recent(r: &Read, now: DateTime<Utc>) -> impl Iterator<Item = &Row> {
    let since = now.naive_utc() - chrono::Duration::days(RECENT_DAYS);
    r.changes.iter().filter(move |c| c.last_seen >= since)
}

/// What a change is news of: the path, or for a passing name its directory.
fn facts(r: &Read) -> impl Fn(&Row) -> String + '_ {
    // `sed -i` makes a file with a random name and moves it away, each time.
    // The news is that it happens in that directory, and only once.
    type Times = Option<(NaiveDateTime, NaiveDateTime)>;
    let mut names: BTreeMap<(&str, &str), (Times, Times)> = BTreeMap::new();
    for c in &r.changes {
        let n = names.entry((&c.container_name, &c.path)).or_default();
        let t = match c.change.as_str() {
            "create" => &mut n.0,
            "delete" | "rename" => &mut n.1,
            _ => continue,
        };
        let (first, last) = t.unwrap_or((c.first_seen, c.last_seen));
        *t = Some((first.min(c.first_seen), last.max(c.last_seen)));
    }
    // Made first and gone last. One that was there before, or is there again,
    // is not.
    let passing = move |c: &Row| match names[&(c.container_name.as_str(), c.path.as_str())] {
        (Some(made), Some(gone)) => made.0 <= gone.0 && gone.1 >= made.1,
        _ => false,
    };
    move |c| {
        let dir = c.path.rfind('/').filter(|_| passing(c));
        dir.map_or_else(|| c.path.clone(), |i| c.path[..=i].to_string())
    }
}

/// Null when the workload was never watched.
pub fn view(r: &Read, now: DateTime<Utc>) -> Option<View> {
    let mode = watch_modes::weakest(&MODES, &r.modes);
    if !r.modes.ever && r.changes.is_empty() {
        return None;
    }
    // One after the other of each container and kind: a busy one does not push
    // the rest off the list.
    let mut turn: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut listed: Vec<(usize, &Row)> = Vec::new();
    for c in &r.changes {
        let n = turn.entry((&c.container_name, &c.kind)).or_default();
        *n += 1;
        listed.push((*n, c));
    }
    listed.sort_by_key(|(n, _)| *n);
    listed.truncate(LISTED);
    listed.sort_by_key(|(_, c)| std::cmp::Reverse(c.last_seen));
    let changes = listed.iter().map(|(_, c)| c).map(|c| ChangeView {
        container: c.container_name.clone(),
        path: c.path.clone(),
        change: c.change.clone(),
        kind: c.kind.clone(),
        process: c.process.clone(),
        count: c.count,
        first_seen: utc(c.first_seen),
        last_seen: utc(c.last_seen),
    });
    let fact = facts(r);
    let mut paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in recent(r, now) {
        paths.entry(finding_id(c)).or_default().insert(fact(c));
    }
    let mut kept: BTreeMap<(&str, &str), i64> = BTreeMap::new();
    for c in &r.changes {
        *kept.entry((&c.container_name, &c.kind)).or_default() += 1;
    }
    // Some can be both among the first and the latest, so that fewer than the
    // two together are left after a trim.
    let full = kept.values().any(|n| *n >= KEPT_LATEST);
    Some(View {
        mode,
        changes: changes.collect(),
        changes_total: r.changes.len(),
        changes_complete: !r.modes.more && !full,
        paths,
    })
}

/// Many images install something when they start, which adds programs. Few
/// change one they already have, or who may log in.
fn severity(r: &Row) -> &'static str {
    let program = || {
        let own = r.path == "/etc/ld.so.cache" || r.path.contains("/__pycache__/");
        r.path == "/etc/ld.so.preload"
            || (!own && matches!(r.change.as_str(), "write" | "replace" | "link"))
    };
    match r.kind.as_str() {
        "logins" | "startup" => "high",
        "programs" if program() => "high",
        _ => "medium",
    }
}

fn did(change: &str) -> &'static str {
    match change {
        "write" => "opened for writing",
        "create" => "new",
        "replace" => "replaced",
        "delete" => "deleted",
        "rename" => "moved away",
        "permissions" => "mode or owner changed",
        _ => "given a second name",
    }
}

pub fn findings(r: &Read, now: DateTime<Utc>) -> Vec<Finding> {
    let mut by: BTreeMap<(usize, &str), Vec<&Row>> = BTreeMap::new();
    for c in recent(r, now) {
        let Some(kind) = KINDS.iter().position(|(k, _)| *k == c.kind) else {
            continue;
        };
        by.entry((kind, &c.container_name)).or_default().push(c);
    }
    let fact = facts(r);
    // Since when each is known, by all that is kept of it: the first of many
    // passing names ages out before the rest. A worse change to a file that is
    // known already is news again.
    let mut known: BTreeMap<(&str, &str, String, bool), NaiveDateTime> = BTreeMap::new();
    for c in &r.changes {
        let first = known
            .entry((&c.kind, &c.container_name, fact(c), severity(c) == "high"))
            .or_insert(c.first_seen);
        *first = c.first_seen.min(*first);
    }
    let mut out = Vec::new();
    for ((kind, container), mut rows) in by {
        // The worst first, and of those the first ones.
        rows.sort_by(|a, b| {
            let worst = (severity(a) != "high").cmp(&(severity(b) != "high"));
            worst.then_with(|| (a.first_seen, &a.path).cmp(&(b.first_seen, &b.path)))
        });
        // One for each piece of news, and the newest of those last.
        let mut seen = BTreeSet::new();
        let mut told: Vec<(NaiveDateTime, &Row)> = Vec::new();
        for c in &rows {
            if seen.insert(fact(c)) {
                let bad = severity(c) == "high";
                told.push((known[&(&*c.kind, &*c.container_name, fact(c), bad)], *c));
            }
        }
        let Some(i) = (0..told.len()).max_by_key(|i| (told[*i].0, &told[*i].1.path)) else {
            continue;
        };
        let last = told.remove(i);
        let newest = last.1;
        told.push(last);
        let said: Vec<String> = told
            .iter()
            .map(|(_, c)| format!("{} ({})", c.path, did(&c.change)))
            .collect();
        let named = newest_first(&said, "");
        let who = if container.is_empty() {
            "A container".to_string()
        } else {
            format!("Container {container}")
        };
        out.push(mk_finding(
            "runtime",
            finding_id(rows[0]),
            severity(rows[0]),
            (!container.is_empty()).then(|| container.to_string()),
            format!(
                "{who} changed {} while it ran: {named}",
                KINDS[kind].1
            ),
            format!(
                "{} was first seen {} and last done by {}. If the workload needs this, build it into the image and make the root filesystem read-only. If not, find out what did it.",
                newest.path,
                newest.first_seen.format("%Y-%m-%d %H:%M UTC"),
                if newest.process.is_empty() { "an unknown process" } else { &newest.process },
            ),
        ));
    }
    out
}

#[cfg(test)]
#[path = "file_changes_tests.rs"]
mod tests;
