//! What the controllers' connection guard refused or reported: connections a
//! container started that no guarded policy allows
//! (`controller.connectionGuard`).
//!
//! `POST /runtime/connections` (ingest scope) takes them, and how each
//! workload is guarded on a node. The workload profile shows both as
//! `connectionGuard`, with a finding per container. Who had an address is
//! looked up as it comes in: later it may be someone else's.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::peer::{self, PeerIdentity};
use crate::rbac_inventory::clamp;
use crate::watch_modes::{self, Modes, Watched as Guarded, RECENT_DAYS};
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
use std::net::IpAddr;
use tracing::warn;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const BODY_LIMIT_BYTES: usize = 8 << 20;
const MAX_ENTRIES: usize = 1_000;
const MAX_COUNT: u64 = 1 << 40;
/// Kept per container, those refused and those reported each: the first ones
/// and the latest. A scan can try any number of addresses, but not push out
/// the first ones with them.
const KEPT_FIRST: i64 = 30;
const KEPT_LATEST: i64 = 70;
const READ_ROWS: i64 = 400;
/// Programs that are news to addresses kguardian does not know, per container:
/// one can call itself something else each time.
const NEWS_PROGRAMS: usize = 5;
/// Connections in a profile; `connectionsTotal` counts them all.
const LISTED: usize = 20;
/// Read-budget charge for one workload.
pub const READ_COST_BYTES: u64 = READ_ROWS as u64 * 1024;

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Event {
    pub pod_namespace: String,
    pub pod_name: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub container_name: String,
    pub image_digest: String,
    /// None for packets with a header of their own.
    pub address: Option<IpAddr>,
    pub port: u16,
    pub protocol: String,
    pub blocked: bool,
    pub process: String,
    pub count: u64,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
}

impl Event {
    fn address(&self) -> String {
        self.address.map(|a| a.to_string()).unwrap_or_default()
    }
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node: String,
    pub guarded: Vec<Guarded>,
    pub events: Vec<Event>,
}

const MODES_TABLE: &str = "connection_guard_modes";
/// Weakest first. `noPolicy`: the guard is on, but no policy it may hold the
/// workload to selects it.
const MODES: [&str; 4] = ["unavailable", "noPolicy", "audit", "block"];

fn valid_event(e: Event) -> Option<Event> {
    let named = [
        &e.pod_namespace,
        &e.workload_kind,
        &e.workload_name,
        &e.protocol,
    ];
    if named.iter().any(|s| s.trim().is_empty()) || e.count == 0 {
        return None;
    }
    Some(Event {
        pod_namespace: clamp(&e.pod_namespace),
        pod_name: clamp(&e.pod_name),
        workload_kind: clamp(&e.workload_kind),
        workload_name: clamp(&e.workload_name),
        container_name: clamp(&e.container_name),
        image_digest: clamp(&e.image_digest),
        address: e.address.map(|a| a.to_canonical()),
        protocol: clamp(&e.protocol),
        // A container chooses the name.
        process: clamp(&watch_modes::container_words(&e.process)),
        count: e.count.min(MAX_COUNT),
        first_seen: e.first_seen.min(e.last_seen),
        ..e
    })
}

type EventKey = (
    (String, String, String, String),
    Option<IpAddr>,
    u16,
    String,
    bool,
);

/// One row per key: a statement may not touch a row twice.
fn merge(events: Vec<Event>) -> Vec<Event> {
    let mut by: BTreeMap<EventKey, Event> = BTreeMap::new();
    for e in events {
        let of = (
            e.pod_namespace.clone(),
            e.workload_kind.clone(),
            e.workload_name.clone(),
            e.container_name.clone(),
        );
        let key = (of, e.address, e.port, e.protocol.clone(), e.blocked);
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
INSERT INTO connection_guard_events AS r (cluster_id, pod_namespace, workload_kind, \
    workload_name, container_name, address, port, protocol, blocked, process, image_digest, \
    last_pod_name, peer_kind, peer_namespace, peer_workload_kind, peer_name, count, \
    first_seen, last_seen) \
SELECT $1, t.ns, t.wk, t.wn, t.cn, t.ad, t.po, t.pt, t.bl, t.pr, t.dg, t.pod, t.pk, t.pn, \
    t.pw, t.pm, t.n, LEAST(t.fs, t.ls, timezone('UTC', NOW())), \
    LEAST(t.ls, timezone('UTC', NOW())) \
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::int[], $8::text[], \
    $9::bool[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], \
    $16::text[], $17::bigint[], $18::timestamp[], $19::timestamp[]) \
    AS t(ns, wk, wn, cn, ad, po, pt, bl, pr, dg, pod, pk, pn, pw, pm, n, fs, ls) \
ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, container_name, address, \
    port, protocol, blocked) \
DO UPDATE SET \
    count = LEAST(r.count + EXCLUDED.count, 1::bigint << 60), \
    first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
    last_seen = GREATEST(r.last_seen, EXCLUDED.last_seen), \
    image_digest = EXCLUDED.image_digest, \
    last_pod_name = EXCLUDED.last_pod_name, \
    peer_kind = EXCLUDED.peer_kind, peer_namespace = EXCLUDED.peer_namespace, \
    peer_workload_kind = EXCLUDED.peer_workload_kind, peer_name = EXCLUDED.peer_name";

const TRIM_SQL: &str = "\
DELETE FROM connection_guard_events r USING ( \
    SELECT e.ctid AS row, \
        row_number() OVER (w ORDER BY e.first_seen, e.address, e.port, e.protocol) AS first, \
        row_number() OVER (w ORDER BY e.last_seen DESC, e.address, e.port, e.protocol) AS latest \
    FROM connection_guard_events e \
    JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::text[], $4::text[]) AS k(ns, wk, wn)) k \
      ON e.pod_namespace = k.ns AND e.workload_kind = k.wk AND e.workload_name = k.wn \
    WHERE e.cluster_id = $1 \
    WINDOW w AS (PARTITION BY e.pod_namespace, e.workload_kind, e.workload_name, \
        e.container_name, e.blocked)) old \
WHERE r.ctid = old.row AND old.first > $5 AND old.latest > $6";

/// Who has each event's address, as the traffic map would say.
fn peers(conn: &mut PgConnection, events: &[Event]) -> Result<Vec<Option<PeerIdentity>>, DbError> {
    let mut by: BTreeMap<String, peer::Candidates> = BTreeMap::new();
    let mut out = Vec::with_capacity(events.len());
    for e in events {
        let ip = e.address();
        if ip.is_empty() {
            out.push(None);
            continue;
        }
        if !by.contains_key(&ip) {
            by.insert(ip.clone(), peer::load_candidates(conn, &ip)?);
        }
        out.push(peer::choose(&by[&ip], e.last_seen));
    }
    Ok(out)
}

fn store(conn: &mut PgConnection, i: &Batch) -> Result<(), DbError> {
    let peers = peers(conn, &i.events)?;
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        if !i.events.is_empty() {
            let col = |f: fn(&Event) -> &str| -> Vec<&str> { i.events.iter().map(f).collect() };
            let of_peer = |f: fn(&PeerIdentity) -> Option<&str>| -> Vec<Option<&str>> {
                peers.iter().map(|p| p.as_ref().and_then(f)).collect()
            };
            let (ns, kind, name) = (
                col(|e| &e.pod_namespace),
                col(|e| &e.workload_kind),
                col(|e| &e.workload_name),
            );
            let times = |f: fn(&Event) -> NaiveDateTime| -> Vec<NaiveDateTime> {
                i.events.iter().map(f).collect()
            };
            sql_query(EVENTS_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Array<Text>, _>(&ns)
                .bind::<Array<Text>, _>(&kind)
                .bind::<Array<Text>, _>(&name)
                .bind::<Array<Text>, _>(col(|e| &e.container_name))
                .bind::<Array<Text>, _>(i.events.iter().map(Event::address).collect::<Vec<_>>())
                .bind::<Array<Integer>, _>(
                    i.events
                        .iter()
                        .map(|e| i32::from(e.port))
                        .collect::<Vec<_>>(),
                )
                .bind::<Array<Text>, _>(col(|e| &e.protocol))
                .bind::<Array<Bool>, _>(i.events.iter().map(|e| e.blocked).collect::<Vec<_>>())
                .bind::<Array<Text>, _>(col(|e| &e.process))
                .bind::<Array<Text>, _>(col(|e| &e.image_digest))
                .bind::<Array<Text>, _>(col(|e| &e.pod_name))
                .bind::<Array<Nullable<Text>>, _>(of_peer(|p| Some(&p.kind)))
                .bind::<Array<Nullable<Text>>, _>(of_peer(|p| p.namespace.as_deref()))
                .bind::<Array<Nullable<Text>>, _>(of_peer(|p| {
                    p.workload_name.as_ref().and(p.workload_kind.as_deref())
                }))
                .bind::<Array<Nullable<Text>>, _>(of_peer(|p| {
                    p.workload_name.as_deref().or(p.name.as_deref())
                }))
                .bind::<Array<BigInt>, _>(
                    i.events.iter().map(|e| e.count as i64).collect::<Vec<_>>(),
                )
                .bind::<Array<Timestamp>, _>(times(|e| e.first_seen))
                .bind::<Array<Timestamp>, _>(times(|e| e.last_seen))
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
        watch_modes::store(conn, MODES_TABLE, &i.node, &i.guarded)?;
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
    let guarded: Vec<Guarded> = i
        .guarded
        .into_iter()
        .filter_map(|g| g.valid(&MODES))
        .collect();
    let events: Vec<Event> = i.events.into_iter().filter_map(valid_event).collect();
    let dropped = total - guarded.len() - events.len();
    Batch {
        node: clamp(&i.node),
        guarded,
        events: merge(events),
        dropped,
    }
}

async fn post_connections(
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
        warn!(dropped, "/runtime/connections entries malformed; dropped");
    }
    web::block(move || store(&mut *pool.get()?, &batch))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "accepted": accepted, "dropped": dropped })))
}

pub fn runtime_connections_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/runtime/connections")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT_BYTES))
        .route(web::post().to(post_connections))
}

#[derive(Debug, Clone, QueryableByName)]
pub struct Row {
    #[diesel(sql_type = Text)]
    pub container_name: String,
    #[diesel(sql_type = Text)]
    pub address: String,
    #[diesel(sql_type = Integer)]
    pub port: i32,
    #[diesel(sql_type = Text)]
    pub protocol: String,
    #[diesel(sql_type = Bool)]
    pub blocked: bool,
    #[diesel(sql_type = Text)]
    pub process: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub peer_kind: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub peer_namespace: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub peer_workload_kind: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub peer_name: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub count: i64,
    #[diesel(sql_type = Timestamp)]
    pub first_seen: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    pub last_seen: NaiveDateTime,
}

impl Row {
    /// Who it went to, without the address: `None` when kguardian does not
    /// know, as of anything outside the cluster.
    fn peer(&self) -> Option<String> {
        let name = self.peer_name.as_ref()?;
        // Pods on a node's network share its address: any of them could be it.
        if self.peer_kind.as_deref() == Some(peer::PEER_KIND_NODE) {
            return Some("a node".into());
        }
        let kind = match self.peer_kind.as_deref() {
            Some(peer::PEER_KIND_SERVICE) => "Service",
            _ => self.peer_workload_kind.as_deref().unwrap_or("Pod"),
        };
        let ns = self.peer_namespace.as_deref().unwrap_or_default();
        Some(format!("{kind} {ns}/{name}"))
    }

    fn port(&self) -> String {
        match self.protocol.as_str() {
            "raw" => "raw packets".into(),
            p => format!("port {}/{p}", self.port),
        }
    }

    /// For a finding.
    fn said(&self) -> String {
        match (self.peer(), self.address.as_str()) {
            (Some(p), _) => format!("{p} ({})", self.port()),
            (None, "") => self.port(),
            (None, a) => format!("{a} ({})", self.port()),
        }
    }

    /// For an alert: what makes it news. An address outside the cluster is
    /// often one of many that a name stands for, so there it is the program
    /// that counts.
    fn news(&self) -> String {
        match self.peer() {
            Some(p) => format!("{p} {}", self.port()),
            None => format!("{} by {}", self.port(), self.process),
        }
    }
}

/// What was read for one workload.
#[derive(Debug, Clone, Default)]
pub struct Read {
    pub modes: Modes,
    /// The last seen first.
    pub connections: Vec<Row>,
}

pub fn read(conn: &mut PgConnection, key: &Key) -> Result<Read, DbError> {
    let modes = watch_modes::read(conn, MODES_TABLE, key)?;
    let mut connections: Vec<Row> = sql_query(
        "SELECT container_name, address, port, protocol, blocked, process, peer_kind, \
             peer_namespace, peer_workload_kind, peer_name, count, first_seen, last_seen \
         FROM connection_guard_events \
         WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
         ORDER BY blocked DESC, last_seen DESC, address, port LIMIT $5",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<BigInt, _>(READ_ROWS)
    .load(conn)?;
    connections.sort_by(|a, b| {
        let last = b.last_seen.cmp(&a.last_seen);
        last.then_with(|| (&a.address, a.port).cmp(&(&b.address, b.port)))
    });
    Ok(Read { modes, connections })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    /// `pod` | `node` | `service`.
    pub kind: String,
    pub namespace: Option<String>,
    /// Null for a Service, and for a pod that kguardian knows no workload of.
    pub workload_kind: Option<String>,
    /// The workload, else the pod, or the Service. For a node, one of the
    /// pods on its network.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    /// Empty when it was gone before kguardian learned its name.
    pub container: String,
    /// Null for packets with a header of their own.
    pub address: Option<String>,
    pub port: i32,
    /// `TCP` | `UDP` | `SCTP` | `raw` or a number.
    pub protocol: String,
    /// Who had the address then; null when kguardian does not know.
    pub peer: Option<PeerView>,
    /// The process that tried first.
    pub process: String,
    /// Refused; otherwise it was let through.
    pub blocked: bool,
    /// At least this often.
    pub count: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// `connectionGuard` in the profile.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `block`, `audit`, `noPolicy` or `unavailable`: the weakest of the nodes
    /// that reported in the last 15 minutes. Null when none did. An empty
    /// `connections` is only good news with one of the first two.
    pub mode: Option<&'static str>,
    pub connections: Vec<ConnectionView>,
    pub connections_total: usize,
    /// False when there were more than kguardian keeps, or some were lost.
    pub connections_complete: bool,
    /// Finding id -> what is behind it, for the alerts.
    #[serde(skip)]
    pub(crate) news: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) const BLOCKED: &str = "runtime.blockedConnection/";
pub(crate) const REPORTED: &str = "runtime.unallowedConnection/";

fn finding_id(r: &Row) -> String {
    let kind = if r.blocked { BLOCKED } else { REPORTED };
    format!("{kind}{}", r.container_name)
}

fn recent(r: &Read, now: DateTime<Utc>) -> impl Iterator<Item = &Row> {
    let since = now.naive_utc() - chrono::Duration::days(RECENT_DAYS);
    r.connections.iter().filter(move |c| c.last_seen >= since)
}

/// Null when the guard never said anything about the workload.
pub fn view(r: &Read, now: DateTime<Utc>) -> Option<View> {
    let mode = watch_modes::weakest(&MODES, &r.modes);
    if !r.modes.ever && r.connections.is_empty() {
        return None;
    }
    let connections = r.connections.iter().take(LISTED).map(|c| ConnectionView {
        container: c.container_name.clone(),
        address: (!c.address.is_empty()).then(|| c.address.clone()),
        port: c.port,
        protocol: c.protocol.clone(),
        peer: c
            .peer_kind
            .clone()
            .zip(c.peer_name.clone())
            .map(|(kind, name)| PeerView {
                kind,
                name,
                namespace: c.peer_namespace.clone(),
                workload_kind: c.peer_workload_kind.clone(),
            }),
        process: c.process.clone(),
        blocked: c.blocked,
        count: c.count,
        first_seen: utc(c.first_seen),
        last_seen: utc(c.last_seen),
    });
    let mut news: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut programs: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut rows: Vec<&Row> = recent(r, now).collect();
    rows.sort_by_key(|c| c.first_seen);
    for c in rows {
        let id = finding_id(c);
        let mut what = c.news();
        if c.peer().is_none() {
            let known = programs.entry(id.clone()).or_default();
            if known.len() >= NEWS_PROGRAMS && !known.contains(c.process.as_str()) {
                // Whoever it calls itself, a port not seen before is news.
                what = format!("{} by another program", c.port());
            } else {
                known.insert(&c.process);
            }
        }
        news.entry(id).or_default().insert(what);
    }
    let mut kept: BTreeMap<(&str, bool), i64> = BTreeMap::new();
    for c in &r.connections {
        *kept.entry((&c.container_name, c.blocked)).or_default() += 1;
    }
    // Some can be both among the first and the latest, so that fewer than the
    // two together are left after a trim.
    let full = kept.values().any(|n| *n >= KEPT_LATEST) || r.connections.len() as i64 >= READ_ROWS;
    Some(View {
        mode,
        connections: connections.collect(),
        connections_total: r.connections.len(),
        connections_complete: !r.modes.more && !full,
        news,
    })
}

pub fn findings(r: &Read, now: DateTime<Utc>) -> Vec<Finding> {
    let mut by: BTreeMap<(bool, &str), Vec<&Row>> = BTreeMap::new();
    for c in recent(r, now) {
        by.entry((c.blocked, &c.container_name))
            .or_default()
            .push(c);
    }
    let mut out = Vec::new();
    for ((blocked, container), mut rows) in by {
        // The first ones: a list of the latest would change all the time.
        rows.sort_by(|a, b| {
            let first = a.first_seen.cmp(&b.first_seen);
            first.then_with(|| (&a.address, a.port).cmp(&(&b.address, b.port)))
        });
        // Several pods of one workload are one destination.
        let mut seen = BTreeSet::new();
        let said: Vec<String> = rows
            .iter()
            .map(|c| c.said())
            .filter(|s| seen.insert(s.clone()))
            .collect();
        // An alert sends the title only, cut to a length, and it is sent for
        // the newest: that one goes first.
        let named = match said.as_slice() {
            [] => String::new(),
            [only] => only.clone(),
            [a, last] => format!("{last}, and before that to {a}"),
            [a, b, last] => format!("{last}, and before that to {a} and {b}"),
            [a, b, more @ .., last] => {
                let n = more.len();
                format!("{last}, and before that to {a}, {b} and {n} more")
            }
        };
        let who = if container.is_empty() {
            "A container".to_string()
        } else {
            format!("Container {container}")
        };
        let first = rows[0].first_seen.format("%Y-%m-%d %H:%M UTC");
        let (severity, title, detail) = if blocked {
            (
                "high",
                "was stopped from connecting to",
                "If the workload needs this, allow it in the policy: until then that part of it does not work. If not, find out what tried.",
            )
        } else {
            // Often the policy that is being tried out is not complete yet.
            (
                "medium",
                "connected to what no policy allows:",
                "Nothing was stopped: the connection guard only reports for this workload. If the workload needs this, allow it in the policy before you block.",
            )
        };
        out.push(mk_finding(
            "runtime",
            finding_id(rows[0]),
            severity,
            (!container.is_empty()).then(|| container.to_string()),
            format!("{who} {title} {named}"),
            format!("First seen {first}. {detail} This goes away 7 days after it was last tried."),
        ));
    }
    out
}

#[cfg(test)]
#[path = "connection_guard_tests.rs"]
pub(crate) mod tests;
