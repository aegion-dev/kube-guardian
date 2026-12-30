//! Compliance report over time.
//!
//! The leader counts the report ([`crate::compliance`]) every hour and writes
//! one row per UTC day for the cluster and for each namespace; a later pass
//! replaces the same day's row. A day without a pass has no row and is never
//! filled in. Only counts per control are kept, not the workloads.
//!
//! - `COMPLIANCE_HISTORY_DAYS` (default 400; 0 turns history off)
//! - `COMPLIANCE_HISTORY_INTERVAL_SECS` (default 3600, floor 60)

use std::collections::BTreeMap;
use std::time::Duration;

use actix_web::{get, http::StatusCode, web, HttpResponse, Responder};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Bool, Date, Integer, Jsonb, Text, Timestamp};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tracing::{debug, info, warn};

use crate::compliance::{count_all, find_framework, Counts, Tally};
use crate::compliance_exceptions::Exceptions;
use crate::compliance_frameworks::{Framework, FRAMEWORKS};
use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::read_budget::{cost_kib, ReadBudget};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const DEFAULT_KEEP_DAYS: i64 = 400;
const MAX_KEEP_DAYS: i64 = 3660;
const DEFAULT_READ_DAYS: i64 = 90;
/// Namespaces recorded per day, in name order; the cluster always is.
const MAX_NAMESPACES: usize = 500;
/// One day of one framework.
const ROW_COST_BYTES: u64 = 4 * 1024;

fn env_num(key: &str) -> Option<i64> {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
}

fn keep_days() -> i64 {
    env_num("COMPLIANCE_HISTORY_DAYS")
        .unwrap_or(DEFAULT_KEEP_DAYS)
        .clamp(0, MAX_KEEP_DAYS)
}

fn interval() -> Duration {
    Duration::from_secs(
        env_num("COMPLIANCE_HISTORY_INTERVAL_SECS")
            .unwrap_or(3600)
            .max(60) as u64,
    )
}

fn stored(c: &Counts) -> Value {
    FRAMEWORKS
        .iter()
        .zip(&c.controls)
        .map(|(f, tallies)| {
            let m: Map<String, Value> = f
                .controls
                .iter()
                .zip(tallies)
                // Not a namespace's, or no node was checked.
                .filter(|(c, t)| !(c.nodes() && t.is_empty()))
                .map(|(c, t)| {
                    (
                        c.id.to_string(),
                        json!([t.pass, t.fail, t.accepted, t.unknown]),
                    )
                })
                .collect();
            (f.id.to_string(), Value::Object(m))
        })
        .collect::<Map<String, Value>>()
        .into()
}

/// Write today's rows and drop those past `keep` days. Returns the rows
/// written.
pub(crate) fn record(
    conn: &mut PgConnection,
    ex: &Exceptions,
    now: DateTime<Utc>,
    keep: i64,
) -> Result<usize, DbError> {
    let (cluster, by_ns) = count_all(conn, ex, now)?;
    if by_ns.len() > MAX_NAMESPACES {
        warn!(
            namespaces = by_ns.len(),
            kept = MAX_NAMESPACES,
            "too many namespaces for compliance history"
        );
    }
    let rows: Vec<(&str, &Counts)> = std::iter::once(("", &cluster))
        .chain(
            by_ns
                .iter()
                .map(|(n, c)| (n.as_str(), c))
                .take(MAX_NAMESPACES),
        )
        .collect();
    let day = now.date_naive();
    conn.transaction::<_, DbError, _>(|conn| {
        for (ns, c) in &rows {
            sql_query(
                "INSERT INTO compliance_history (cluster_id, day, namespace, taken_at, \
                     broker_version, total, evaluated, truncated, controls) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (cluster_id, namespace, day) DO UPDATE SET \
                     taken_at = EXCLUDED.taken_at, broker_version = EXCLUDED.broker_version, \
                     total = EXCLUDED.total, evaluated = EXCLUDED.evaluated, \
                     truncated = EXCLUDED.truncated, controls = EXCLUDED.controls",
            )
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Date, _>(day)
            .bind::<Text, _>(*ns)
            .bind::<Timestamp, _>(now.naive_utc())
            .bind::<Text, _>(env!("CARGO_PKG_VERSION"))
            .bind::<Integer, _>(c.total as i32)
            .bind::<Integer, _>(c.evaluated as i32)
            .bind::<Bool, _>(c.truncated)
            .bind::<Jsonb, _>(stored(c))
            .execute(conn)?;
        }
        sql_query("DELETE FROM compliance_history WHERE day <= $1")
            .bind::<Date, _>(day - chrono::Duration::days(keep))
            .execute(conn)?;
        Ok(())
    })?;
    Ok(rows.len())
}

/// Spawn the hourly pass (leader only).
pub fn spawn(pool: DbPool) {
    let (keep, every) = (keep_days(), interval());
    info!(
        days = keep,
        interval_secs = every.as_secs(),
        "compliance history scheduled (days=0 means off)"
    );
    if keep == 0 {
        return;
    }
    actix_web::rt::spawn(async move {
        // After an upgrade the profiles need a few minutes to be computed.
        tokio::time::sleep(every.min(Duration::from_secs(600))).await;
        let mut cadence = crate::leader::Cadence::new("compliance history", every);
        loop {
            let p = pool.clone();
            cadence
                .pass(&pool, async move {
                    let r = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
                        let mut conn = p.get()?;
                        {
                            let ex = Exceptions::all(&mut conn, Utc::now())?;
                            record(&mut conn, &ex, Utc::now(), keep)
                        }
                    })
                    .await;
                    match r {
                        Ok(Ok(rows)) => debug!(rows, "compliance history recorded"),
                        Ok(Err(e)) => warn!(error = %e, "compliance history pass failed"),
                        Err(e) => warn!(error = %e, "compliance history task panicked"),
                    }
                })
                .await;
            cadence.wait(&pool).await;
        }
    });
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Date)]
    day: NaiveDate,
    #[diesel(sql_type = Timestamp)]
    taken_at: NaiveDateTime,
    #[diesel(sql_type = Text)]
    broker_version: String,
    #[diesel(sql_type = Integer)]
    total: i32,
    #[diesel(sql_type = Integer)]
    evaluated: i32,
    #[diesel(sql_type = Bool)]
    truncated: bool,
    #[diesel(sql_type = Jsonb)]
    controls: Value,
}

fn tally(v: &Value) -> Tally {
    let n = |i: usize| v[i].as_u64().unwrap_or_default() as usize;
    Tally {
        pass: n(0),
        fail: n(1),
        accepted: n(2),
        unknown: n(3),
    }
}

fn shown(t: &Tally, truncated: bool) -> Value {
    json!({
        "status": t.status(truncated), "pass": t.pass, "fail": t.fail,
        "accepted": t.accepted, "unknown": t.unknown,
    })
}

/// The recorded days of one framework, oldest first (none from before it was
/// added: no counts would read as no failures), and the controls that
/// differ between the first and the last.
pub(crate) fn history(
    conn: &mut PgConnection,
    ns: Option<&str>,
    f: &'static Framework,
    days: i64,
    today: NaiveDate,
) -> Result<Value, DbError> {
    let rows: Vec<Row> = sql_query(
        "SELECT day, taken_at, broker_version, total, evaluated, truncated, \
                COALESCE(controls -> $3, '{}'::jsonb) AS controls \
         FROM compliance_history \
         WHERE cluster_id = $1 AND namespace = $2 AND day > $4 \
           AND controls -> $3 IS NOT NULL ORDER BY day",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns.unwrap_or(""))
    .bind::<Text, _>(f.id)
    .bind::<Date, _>(today - chrono::Duration::days(days))
    .load(conn)?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut summary = BTreeMap::from([
                ("passing", 0),
                ("failing", 0),
                ("accepted", 0),
                ("unknown", 0),
            ]);
            let controls: Map<String, Value> = f
                .controls
                .iter()
                .filter_map(|c| {
                    let t = tally(r.controls.get(c.id)?);
                    let cut = r.truncated && !c.nodes();
                    *summary.entry(t.status(cut)).or_insert(0) += 1;
                    Some((c.id.to_string(), shown(&t, cut)))
                })
                .collect();
            json!({
                "day": r.day, "takenAt": r.taken_at.and_utc(), "brokerVersion": r.broker_version,
                "workloads": {
                    "total": r.total, "evaluated": r.evaluated, "truncated": r.truncated,
                },
                "summary": summary, "controls": controls,
            })
        })
        .collect();
    let changes: Vec<Value> = match (rows.first(), rows.last()) {
        (Some(a), Some(b)) if a.day != b.day => f
            .controls
            .iter()
            .filter_map(|c| {
                let of = |r: &Row| {
                    let cut = r.truncated && !c.nodes();
                    Some(shown(&tally(r.controls.get(c.id)?), cut))
                };
                let (from, to) = (of(a), of(b));
                let moved = match (&from, &to) {
                    (Some(x), Some(y)) => x["status"] != y["status"] || x["fail"] != y["fail"],
                    (x, y) => x.is_some() != y.is_some(),
                };
                moved.then(|| json!({ "id": c.id, "title": c.title, "from": from, "to": to }))
            })
            .collect(),
        _ => vec![],
    };
    Ok(json!({
        "framework": f.id, "name": f.name, "namespace": ns,
        "keptDays": keep_days(), "requestedDays": days, "today": today,
        "days": list, "changes": changes,
    }))
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    framework: Option<String>,
    namespace: Option<String>,
    days: Option<i64>,
}

#[get(
    "/compliance/history",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_compliance_history(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    query: web::Query<HistoryQuery>,
) -> actix_web::Result<impl Responder> {
    let q = query.into_inner();
    let bad = |m: &str| crate::workload_profile::error(StatusCode::BAD_REQUEST, "bad_request", m);
    let f = match find_framework(q.framework) {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(bad("framework is required")),
        Err(m) => return Ok(bad(m)),
    };
    let days = q.days.unwrap_or(DEFAULT_READ_DAYS);
    if !(1..=MAX_KEEP_DAYS).contains(&days) {
        return Ok(bad("days must be between 1 and 3660"));
    }
    let ns = q
        .namespace
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let _permit = match budget.acquire(cost_kib(days, ROW_COST_BYTES)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let v = web::block(move || {
        let mut conn = pool.get()?;
        history(&mut conn, ns.as_deref(), f, days, Utc::now().date_naive())
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::connection::SimpleConnection;
    use diesel_migrations::MigrationHarness;

    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");

    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_database_compliance_history_keeps_one_row_a_day_and_shows_what_changed() {
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut c = PgConnection::establish(&url).expect("connect");
        c.run_pending_migrations(MIGRATIONS).expect("migrations");
        // Rolled back: the rows are cluster-wide and other tests share the database.
        c.begin_test_transaction().unwrap();
        c.batch_execute(
            "DELETE FROM compliance_history; \
             INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
               VALUES ('hist-1', '10.99.0.1', 'kg-hist', timezone('UTC', NOW()), 'n1', false, 'Deployment', 'hist'); \
             INSERT INTO workload_profile_latest (cluster_id, pod_namespace, workload_kind, workload_name, revision, content_hash, posture_status, summary, compliance) \
               VALUES ('primary', 'kg-hist', 'Deployment', 'hist', 1, 'h', 'warn', '{}', '{\"fail\": {\"hostPID\": \"x\"}}');",
        )
        .unwrap();
        let now = Utc::now();
        let ago = |d: i64| now - chrono::Duration::days(d);
        let none = Exceptions::default();
        let cis = crate::compliance_frameworks::framework("cis").unwrap();
        record(&mut c, &none, ago(5), 400).unwrap();
        c.batch_execute(
            "UPDATE workload_profile_latest SET compliance = '{\"pass\": [\"hostPID\"]}' WHERE pod_namespace = 'kg-hist'",
        )
        .unwrap();
        // Twice in a day is one row.
        record(&mut c, &none, now, 400).unwrap();
        record(&mut c, &none, now, 400).unwrap();
        let today = now.date_naive();
        let h = history(&mut c, Some("kg-hist"), cis, 90, today).unwrap();
        let days = h["days"].as_array().unwrap();
        // The days between have no row and are not made up.
        assert_eq!(days.len(), 2);
        assert_eq!(days[0]["controls"]["5.2.3"]["status"], "failing");
        assert_eq!(days[1]["controls"]["5.2.3"]["status"], "passing");
        assert_eq!(days[1]["workloads"]["total"], 1);
        assert_eq!(
            h["changes"].as_array().unwrap().len(),
            1,
            "{}",
            h["changes"]
        );
        assert_eq!(h["changes"][0]["from"]["fail"], 1);
        assert_eq!(h["changes"][0]["to"]["fail"], 0);
        // A day from before the framework was added is left out, not all zero.
        c.batch_execute(&format!(
            "UPDATE compliance_history SET controls = controls - 'cis' WHERE day < '{today}'"
        ))
        .unwrap();
        let days = |c: &mut PgConnection, f: &str| {
            let f = crate::compliance_frameworks::framework(f).unwrap();
            let h = history(c, Some("kg-hist"), f, 90, today).unwrap();
            h["days"].as_array().unwrap().len()
        };
        assert_eq!((days(&mut c, "cis"), days(&mut c, "iso-27001")), (1, 2));
        // One day has nothing to compare with.
        let h = history(&mut c, Some("kg-hist"), cis, 1, today).unwrap();
        assert_eq!(
            (h["days"].as_array().unwrap().len(), &h["changes"]),
            (1, &json!([]))
        );
        // The cluster row counts at least this workload.
        let h = history(&mut c, None, cis, 1, today).unwrap();
        assert!(h["days"][0]["workloads"]["total"].as_i64().unwrap() >= 1);
        assert!(
            history(&mut c, Some("nope"), cis, 90, today).unwrap()["days"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        // Past the window, rows go.
        record(&mut c, &none, now, 5).unwrap();
        assert_eq!(
            history(&mut c, Some("kg-hist"), cis, 90, today).unwrap()["days"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
