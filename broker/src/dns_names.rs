//! Names containers look up and the addresses they get
//! (`controller.dnsNames`), so that a connection out of the cluster can be
//! shown with its name.
//!
//! `POST /runtime/dns` (ingest scope) takes them, and how each node watches its
//! workloads. The workload profile shows them as `dimensions.network.dnsNames`
//! and beside each peer that is nothing in the cluster.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::clamp;
use crate::watch_modes::{self, Modes, Watched};
use crate::workload_profile::{utc, Key};
use actix_web::{web, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use tracing::warn;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const BODY_LIMIT_BYTES: usize = 8 << 20;
const MAX_ENTRIES: usize = 1_000;
/// Of one name in a report, as the Controller sends them.
const MAX_ADDRESSES: usize = 64;
/// Names with an address, kept per workload: the latest.
const KEPT: i64 = 1_000;
/// Addresses kept per name: the latest. Some names lead to new ones all the
/// time, and would push out the others.
const KEPT_ADDRESSES: i64 = 50;
/// Names in a profile; `namesTotal` counts them all.
const LISTED: usize = 50;
const LISTED_ADDRESSES: usize = 8;
/// Names beside a peer; `namesTotal` counts them all.
const BESIDE_A_PEER: usize = 3;
/// Read-budget charge for one workload.
pub const READ_COST_BYTES: u64 = KEPT as u64 * 512;

const MODES_TABLE: &str = "dns_name_modes";
/// Weakest first.
const MODES: [&str; 2] = ["unavailable", "on"];

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Event {
    pub pod_namespace: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node: String,
    pub watched: Vec<Watched>,
    pub events: Vec<Event>,
}

/// A name a host can have, in lower case. Whoever runs a DNS server chooses
/// what is in its answers, and names end up in policies.
fn valid_name(name: &str) -> bool {
    let label = |l: &str| {
        let fine = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b);
        (1..=63).contains(&l.len()) && l.bytes().all(fine)
    };
    name.len() <= 253 && name.split('.').all(label)
}

fn address(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

type RowKey = (String, String, String, String, IpAddr);
type Times = (NaiveDateTime, NaiveDateTime);

struct Batch {
    node: String,
    watched: Vec<Watched>,
    /// One per name and address: a statement may not touch a row twice.
    rows: BTreeMap<RowKey, Times>,
    accepted: usize,
    dropped: usize,
}

fn prepare(i: Ingest) -> Batch {
    let total = i.watched.len() + i.events.len();
    let watched: Vec<Watched> = i
        .watched
        .into_iter()
        .filter_map(|w| w.valid(&MODES))
        .collect();
    let mut rows: BTreeMap<RowKey, Times> = BTreeMap::new();
    let mut accepted = watched.len();
    for e in i.events {
        let named = [&e.pod_namespace, &e.workload_kind, &e.workload_name];
        let addresses: Vec<IpAddr> = e.addresses.iter().filter_map(|a| address(a)).collect();
        if named.iter().any(|s| s.trim().is_empty())
            || !valid_name(&e.name)
            || addresses.is_empty()
            || addresses.len() != e.addresses.len()
            || addresses.len() > MAX_ADDRESSES
        {
            continue;
        }
        accepted += 1;
        for a in addresses {
            let key = (
                clamp(&e.pod_namespace),
                clamp(&e.workload_kind),
                clamp(&e.workload_name),
                e.name.clone(),
                a,
            );
            let first = e.first_seen.min(e.last_seen);
            let t = rows.entry(key).or_insert((first, e.last_seen));
            *t = (t.0.min(first), t.1.max(e.last_seen));
        }
    }
    Batch {
        node: clamp(&i.node),
        watched,
        rows,
        accepted,
        dropped: total - accepted,
    }
}

const NAMES_SQL: &str = "\
INSERT INTO dns_names AS r (cluster_id, pod_namespace, workload_kind, workload_name, name, address, \
    first_seen, last_seen) \
SELECT $1, t.ns, t.wk, t.wn, t.name, t.address, \
    LEAST(t.fs, t.ls, timezone('UTC', NOW())), LEAST(t.ls, timezone('UTC', NOW())) \
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::timestamp[], \
    $8::timestamp[]) AS t(ns, wk, wn, name, address, fs, ls) \
ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, name, address) \
DO UPDATE SET \
    first_seen = LEAST(r.first_seen, EXCLUDED.first_seen), \
    last_seen = GREATEST(r.last_seen, EXCLUDED.last_seen)";

const TRIM_SQL: &str = "\
DELETE FROM dns_names r USING ( \
    SELECT n.row, n.of_name, row_number() OVER ( \
        PARTITION BY n.pod_namespace, n.workload_kind, n.workload_name \
        ORDER BY n.of_name > $6, n.last_seen DESC, n.name, n.address) AS latest \
    FROM (SELECT e.*, e.ctid AS row, row_number() OVER ( \
            PARTITION BY e.pod_namespace, e.workload_kind, e.workload_name, e.name \
            ORDER BY e.last_seen DESC, e.address) AS of_name \
        FROM dns_names e \
        JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::text[], $4::text[]) AS k(ns, wk, wn)) k \
          ON e.pod_namespace = k.ns AND e.workload_kind = k.wk AND e.workload_name = k.wn \
        WHERE e.cluster_id = $1) n) old \
WHERE r.ctid = old.row AND (old.latest > $5 OR old.of_name > $6)";

/// Two nodes can report the same workload at once, and each would wait for rows
/// the other is about to delete.
const LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('kguardian.dns_names/' || k, 0)) \
     FROM unnest($1::text[]) AS k";

fn store(conn: &mut PgConnection, b: &Batch) -> Result<(), DbError> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        if !b.rows.is_empty() {
            let col = |f: fn(&RowKey) -> &str| -> Vec<&str> { b.rows.keys().map(f).collect() };
            let (ns, kind, name) = (col(|k| &k.0), col(|k| &k.1), col(|k| &k.2));
            // In the same order everywhere, as the rows are.
            let mut workloads: Vec<String> = b
                .rows
                .keys()
                .map(|k| format!("{}/{}/{}", k.0, k.1, k.2))
                .collect();
            workloads.sort_unstable();
            workloads.dedup();
            sql_query(LOCK_SQL)
                .bind::<Array<Text>, _>(&workloads)
                .execute(conn)?;
            let addresses: Vec<String> = b.rows.keys().map(|k| k.4.to_string()).collect();
            sql_query(NAMES_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Array<Text>, _>(&ns)
                .bind::<Array<Text>, _>(&kind)
                .bind::<Array<Text>, _>(&name)
                .bind::<Array<Text>, _>(col(|k| &k.3))
                .bind::<Array<Text>, _>(&addresses)
                .bind::<Array<Timestamp>, _>(b.rows.values().map(|t| t.0).collect::<Vec<_>>())
                .bind::<Array<Timestamp>, _>(b.rows.values().map(|t| t.1).collect::<Vec<_>>())
                .execute(conn)?;
            sql_query(TRIM_SQL)
                .bind::<Text, _>(DEFAULT_CLUSTER_ID)
                .bind::<Array<Text>, _>(&ns)
                .bind::<Array<Text>, _>(&kind)
                .bind::<Array<Text>, _>(&name)
                .bind::<BigInt, _>(KEPT)
                .bind::<BigInt, _>(KEPT_ADDRESSES)
                .execute(conn)?;
        }
        watch_modes::store(conn, MODES_TABLE, &b.node, &b.watched)
    })?;
    Ok(())
}

async fn post_dns(
    pool: web::Data<DbPool>,
    body: web::Json<Ingest>,
) -> actix_web::Result<HttpResponse> {
    if body.watched.len() > MAX_ENTRIES || body.events.len() > MAX_ENTRIES {
        return Ok(
            HttpResponse::PayloadTooLarge().body(format!("at most {MAX_ENTRIES} entries per list"))
        );
    }
    let batch = prepare(body.into_inner());
    let (accepted, dropped) = (batch.accepted, batch.dropped);
    if dropped > 0 {
        warn!(dropped, "/runtime/dns entries malformed; dropped");
    }
    web::block(move || store(&mut *pool.get()?, &batch))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "accepted": accepted, "dropped": dropped })))
}

pub fn runtime_dns_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/runtime/dns")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT_BYTES))
        .route(web::post().to(post_dns))
}

#[derive(Debug, Clone, QueryableByName)]
pub struct Row {
    #[diesel(sql_type = Text)]
    pub name: String,
    #[diesel(sql_type = Text)]
    pub address: String,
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
    pub names: Vec<Row>,
}

pub fn read(conn: &mut PgConnection, key: &Key) -> Result<Read, DbError> {
    let modes = watch_modes::read(conn, MODES_TABLE, key)?;
    let names = sql_query(
        "SELECT name, address, first_seen, last_seen FROM dns_names \
         WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
         ORDER BY last_seen DESC, name, address LIMIT $5",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<BigInt, _>(KEPT)
    .load(conn)?;
    Ok(Read { modes, names })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NameView {
    pub name: String,
    /// What it led to, the latest first.
    pub addresses: Vec<String>,
    pub addresses_total: usize,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// `dnsNames` in the network dimension.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `on` or `unavailable`: the weaker of what its nodes reported in the last
    /// 15 minutes. Null when none did, so then an empty `names` says nothing.
    pub mode: Option<&'static str>,
    /// The last looked up first.
    pub names: Vec<NameView>,
    pub names_total: usize,
    /// False when there were more than kguardian keeps, or some were lost.
    pub names_complete: bool,
}

/// Null when the workload was never watched.
pub fn view(r: &Read) -> Option<View> {
    if !r.modes.ever && r.names.is_empty() {
        return None;
    }
    let mut names: Vec<NameView> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for row in &r.names {
        let i = *at.entry(&row.name).or_insert_with(|| {
            names.push(NameView {
                name: row.name.clone(),
                addresses: Vec::new(),
                addresses_total: 0,
                first_seen: utc(row.first_seen),
                last_seen: utc(row.last_seen),
            });
            names.len() - 1
        });
        let n = &mut names[i];
        n.addresses_total += 1;
        n.first_seen = n.first_seen.min(utc(row.first_seen));
        if n.addresses.len() < LISTED_ADDRESSES {
            n.addresses.push(row.address.clone());
        }
    }
    let full = names
        .iter()
        .any(|n| n.addresses_total as i64 >= KEPT_ADDRESSES);
    let names_total = names.len();
    names.truncate(LISTED);
    Some(View {
        mode: watch_modes::weakest(&MODES, &r.modes),
        names,
        names_total,
        names_complete: !r.modes.more && !full && (r.names.len() as i64) < KEPT,
    })
}

/// Which names led to an address, the last looked up first.
pub struct ByAddress<'a>(HashMap<IpAddr, Vec<&'a str>>);

impl<'a> ByAddress<'a> {
    pub fn of(r: &'a Read) -> Self {
        let mut by: HashMap<IpAddr, Vec<&str>> = HashMap::new();
        for row in &r.names {
            if let Some(a) = address(&row.address) {
                by.entry(a).or_default().push(&row.name);
            }
        }
        ByAddress(by)
    }

    /// Those to show, and how many there are.
    pub fn names(&self, ip: Option<&str>) -> (Vec<String>, usize) {
        let all = ip.and_then(address).and_then(|a| self.0.get(&a));
        let shown = all.into_iter().flatten().take(BESIDE_A_PEER);
        (
            shown.map(|n| n.to_string()).collect(),
            all.map_or(0, Vec::len),
        )
    }
}

#[cfg(test)]
#[path = "dns_names_tests.rs"]
mod tests;
