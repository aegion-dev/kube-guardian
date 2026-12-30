//! What each running workload's containers should request, from what they used
//! over the stored compute history (7 days by default).
//!
//! Reading that history for a whole cluster takes seconds, so one replica does
//! it every hour ([`spawn`]) and keeps the result in `resource_usage`.
//! `GET /resources/recommendations` reads that. The advice is worked out as it
//! is read ([`advise`]): it is a rule over a few numbers, and those are shown
//! next to it.
//!
//! kguardian changes nothing itself.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::read_budget::{cost_kib, ReadBudget};
use crate::retention::compute_history_retention_days;
use crate::workload_profile::utc;
use actix_web::{get, web, HttpResponse};
use chrono::{DateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Bool, Double, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::{info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const EVERY: Duration = Duration::from_secs(3600);
/// Two passes missed: what is read is then old, and says so.
const STALE_AFTER_HOURS: i64 = 3;
/// Less history says nothing about a day's peak.
const MIN_HOURS: f64 = 24.0;
/// On top of what was used.
const HEADROOM: f64 = 1.15;
/// On top of the limit a container was killed at, whatever the limit is now: it
/// wanted more than that, and nobody saw how much.
const AFTER_OOM: f64 = 1.25;
const MIN_CPU_MILLIS: i64 = 10;
const MIN_MEM: i64 = 32 << 20;
/// A request this much over the advice is too high, if it is also by an amount
/// worth the change.
const TOO_HIGH: f64 = 1.5;
const WORTH_CPU_MILLIS: i64 = 50;
const WORTH_MEM: i64 = 64 << 20;
/// Buckets of five minutes: a pod that ran for less was mostly starting, and
/// says little about CPU where others ran for longer.
const SETTLED: i64 = 6 * 12;
/// This close to its limit it can be killed any time.
const AT_LIMIT: f64 = 0.95;
/// Of its CPU periods; as for the findings (`throttledRatioMax`).
const THROTTLED: f64 = 0.10;
const ROW_CAP: i64 = 10_000;
const ROW_COST_BYTES: u64 = 1024;

/// $1 cluster, $2 days, $3 seconds a container of the inventory counts as
/// running. Rows of five minutes are taken as they are and minute rows are
/// brought to that length, or the recent ones would count five times. What the
/// inventory knows to run and has no samples that can be tied to it is kept as
/// not measured. A pod with the name of one in another namespace cannot be tied
/// to its workload (`pod_details` holds one of each name), so a workload that it
/// can belong to counts as not measured either.
fn usage_sql() -> String {
    format!(
        "\
WITH stray AS ( \
    SELECT l.namespace AS ns, l.container AS cn FROM pod_compute_latest l \
    WHERE l.updated_at > timezone('UTC', NOW()) - INTERVAL '10 minutes' AND NOT EXISTS \
        (SELECT 1 FROM pod_details d WHERE d.pod_name = l.pod_name AND d.pod_namespace = l.namespace) \
), silent AS ( \
    SELECT d.pod_namespace AS ns, COALESCE(d.workload_kind, 'Pod') AS wk, \
        COALESCE(d.workload_name, d.pod_name) AS wn, COUNT(*)::int AS silent_pods \
    FROM pod_details d WHERE NOT d.is_dead AND NOT EXISTS (SELECT 1 FROM node_compute_latest n \
        WHERE n.node = d.node_name AND n.compute_enabled AND n.compute_supported AND n.updated_at > timezone('UTC', NOW()) - INTERVAL '10 minutes') \
    GROUP BY 1, 2, 3 \
), live AS ( \
    SELECT l.namespace AS ns, COALESCE(d.workload_kind, 'Pod') AS wk, \
        COALESCE(d.workload_name, l.pod_name) AS wn, l.container AS cn, COUNT(*)::int AS pods, \
        MAX(l.cpu_request_millis) AS cpu_request, MAX(l.cpu_limit_millis) AS cpu_limit, \
        MAX(l.mem_request) AS mem_request, MAX(l.mem_limit) AS mem_limit, \
        BOOL_AND((l.namespace, l.container) NOT IN (SELECT ns, cn FROM stray)) AS measured \
    FROM pod_compute_latest l \
    JOIN pod_details d ON d.pod_name = l.pod_name AND d.pod_namespace = l.namespace \
    WHERE l.updated_at > timezone('UTC', NOW()) - INTERVAL '10 minutes' \
    GROUP BY 1, 2, 3, 4 \
), listed AS ( \
    SELECT * FROM live UNION ALL \
    SELECT DISTINCT wc.pod_namespace, wc.workload_kind, wc.workload_name, wc.container_name, 0, \
        NULL::bigint, NULL::bigint, NULL::bigint, NULL::bigint, FALSE \
    FROM workload_containers wc \
    WHERE wc.cluster_id = $1 AND wc.container_kind = 'regular' AND {running} \
        AND NOT EXISTS (SELECT 1 FROM live WHERE ns = wc.pod_namespace AND wk = wc.workload_kind \
            AND wn = wc.workload_name AND cn = wc.container_name) \
), rows AS ( \
    SELECT container_uid, namespace, pod_name, container, \
        floor(extract(epoch FROM ts) / 300) AS bucket, cpu_usage_millis_avg AS cpu, \
        mem_working_set_max AS mem, mem_oom_kill AS oom, \
        CASE WHEN mem_oom_kill > 0 THEN mem_limit END AS oom_limit, \
        cpu_nr_periods AS periods, cpu_nr_throttled AS throttled, cpu_limit_millis AS cpu_limit \
    FROM pod_compute_history \
    WHERE resolution_secs <> 60 AND ts > timezone('UTC', NOW()) - make_interval(days => $2) \
    UNION ALL \
    SELECT container_uid, MIN(namespace), MIN(pod_name), MIN(container), \
        floor(extract(epoch FROM ts) / 300), AVG(cpu_usage_millis_avg), MAX(mem_working_set_max), \
        SUM(mem_oom_kill)::bigint, MAX(mem_limit) FILTER (WHERE mem_oom_kill > 0), \
        SUM(cpu_nr_periods)::bigint, SUM(cpu_nr_throttled)::bigint, MAX(cpu_limit_millis) \
    FROM pod_compute_history \
    WHERE resolution_secs = 60 AND ts > timezone('UTC', NOW()) - make_interval(days => $2) \
    GROUP BY 1, 5 \
), pods AS ( \
    SELECT namespace, pod_name, container, COUNT(*) >= {settled} AS settled, \
        percentile_cont(0.95) WITHIN GROUP (ORDER BY cpu) AS cpu_p95, MAX(cpu) AS cpu_peak, \
        MAX(mem) AS mem_peak, SUM(oom) AS oom, MAX(oom_limit) AS oom_limit \
    FROM rows GROUP BY 1, 2, 3 \
), under AS ( \
    SELECT namespace, pod_name, container, cpu_limit, COUNT(*) >= {settled} AS settled, \
        COALESCE(SUM(throttled)::float8 / NULLIF(SUM(periods), 0), 0) AS throttled \
    FROM rows WHERE cpu_limit IS NOT NULL GROUP BY 1, 2, 3, 4 \
), named AS ( \
    SELECT d.pod_namespace AS ns, d.pod_name, COALESCE(d.workload_kind, 'Pod') AS wk, \
        COALESCE(d.workload_name, d.pod_name) AS wn FROM pod_details d \
), used AS ( \
    SELECT ns, wk, wn, p.container AS cn, \
        COALESCE(MAX(p.cpu_p95) FILTER (WHERE settled), MAX(p.cpu_p95)) AS cpu_p95, \
        MAX(p.cpu_peak) AS cpu_peak, MAX(p.mem_peak) AS mem_peak, SUM(p.oom)::bigint AS oom, \
        MAX(p.oom_limit) AS oom_limit \
    FROM pods p JOIN named n ON n.pod_name = p.pod_name AND n.ns = p.namespace \
    GROUP BY 1, 2, 3, 4 \
), held AS ( \
    SELECT ns, wk, wn, l.cn, \
        COALESCE(MAX(p.throttled) FILTER (WHERE settled), MAX(p.throttled)) AS throttled \
    FROM under p JOIN named n ON n.pod_name = p.pod_name AND n.ns = p.namespace \
    JOIN live l USING (ns, wk, wn) WHERE l.cn = p.container AND l.cpu_limit = p.cpu_limit \
    GROUP BY 1, 2, 3, 4 \
), time AS ( \
    SELECT ns, wk, wn, r.container AS cn, COUNT(DISTINCT r.bucket) / 12.0 AS hours \
    FROM rows r JOIN named n ON n.pod_name = r.pod_name AND n.ns = r.namespace \
    GROUP BY 1, 2, 3, 4 \
) \
INSERT INTO resource_usage (cluster_id, pod_namespace, workload_kind, workload_name, \
    container_name, measured, pods, silent_pods, cpu_request_millis, cpu_limit_millis, mem_request, mem_limit, \
    hours, cpu_p95_millis, cpu_peak_millis, mem_peak, oom_kills, oom_limit, throttled_ratio) \
SELECT $1, ns, wk, wn, cn, l.measured, l.pods, COALESCE(s.silent_pods, 0), l.cpu_request, l.cpu_limit, l.mem_request, \
    l.mem_limit, COALESCE(t.hours, 0), COALESCE(u.cpu_p95, 0), COALESCE(u.cpu_peak, 0), \
    COALESCE(u.mem_peak, 0), COALESCE(u.oom, 0), u.oom_limit, COALESCE(h.throttled, 0) \
FROM listed l LEFT JOIN used u USING (ns, wk, wn, cn) LEFT JOIN time t USING (ns, wk, wn, cn) \
    LEFT JOIN held h USING (ns, wk, wn, cn) LEFT JOIN silent s USING (ns, wk, wn)",
        running = crate::image_inventory::running_sql!("$3"),
        settled = SETTLED,
    )
}

/// All of it anew, in one transaction: a reader sees one pass or the other.
pub(crate) fn refresh(conn: &mut PgConnection, days: u32) -> Result<usize, DbError> {
    let n = conn.transaction(|conn| {
        // The session's limit is meant for reads that someone waits for. The
        // plan is one of many rows with cheap expressions, so no JIT.
        sql_query("SET LOCAL statement_timeout = '600s'").execute(conn)?;
        sql_query("SET LOCAL jit = off").execute(conn)?;
        sql_query("SET LOCAL work_mem = '64MB'").execute(conn)?;
        sql_query("DELETE FROM resource_usage WHERE cluster_id = $1")
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .execute(conn)?;
        let n = sql_query(usage_sql())
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Integer, _>(days as i32)
            .bind::<Double, _>(crate::image_inventory::running_window_secs() as f64)
            .execute(conn)?;
        passed(conn, true)?;
        Ok::<_, diesel::result::Error>(n)
    });
    if n.is_err() {
        // Those who read the old numbers, or none, are told.
        passed(conn, false)?;
    }
    Ok(n?)
}

fn passed(conn: &mut PgConnection, ok: bool) -> QueryResult<usize> {
    let what = if ok { "computed_at" } else { "failed_at" };
    sql_query(format!(
        "INSERT INTO resource_usage_pass (cluster_id, {what}) VALUES ($1, timezone('UTC', clock_timestamp())) \
         ON CONFLICT (cluster_id) DO UPDATE SET {what} = EXCLUDED.{what}"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .execute(conn)
}

pub fn spawn(pool: DbPool) {
    let days = compute_history_retention_days();
    if days == 0 {
        info!("resource recommendations off: no compute history is kept");
        return;
    }
    actix_web::rt::spawn(async move {
        // After an upgrade the Controllers need a moment to report.
        tokio::time::sleep(Duration::from_secs(300)).await;
        let mut cadence = crate::leader::Cadence::new("resource usage", EVERY);
        loop {
            let p = pool.clone();
            cadence
                .pass(&pool, async move {
                    let r = tokio::task::spawn_blocking(move || refresh(&mut *p.get()?, days));
                    match r.await {
                        Ok(Ok(rows)) => info!(rows, "resource usage worked out"),
                        Ok(Err(e)) => warn!(error = %e, "resource usage pass failed"),
                        Err(e) => warn!(error = %e, "resource usage task panicked"),
                    }
                })
                .await;
            cadence.wait(&pool).await;
        }
    });
}

#[derive(Debug, Clone, QueryableByName)]
pub struct Row {
    #[diesel(sql_type = Text)]
    pub pod_namespace: String,
    #[diesel(sql_type = Text)]
    pub workload_kind: String,
    #[diesel(sql_type = Text)]
    pub workload_name: String,
    #[diesel(sql_type = Text)]
    pub container_name: String,
    #[diesel(sql_type = Bool)]
    pub measured: bool,
    #[diesel(sql_type = Integer)]
    pub pods: i32,
    #[diesel(sql_type = Integer)]
    pub silent_pods: i32,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub cpu_request_millis: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub cpu_limit_millis: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub mem_request: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub mem_limit: Option<i64>,
    #[diesel(sql_type = Double)]
    pub hours: f64,
    #[diesel(sql_type = Double)]
    pub cpu_p95_millis: f64,
    #[diesel(sql_type = Double)]
    pub cpu_peak_millis: f64,
    #[diesel(sql_type = BigInt)]
    pub mem_peak: i64,
    #[diesel(sql_type = BigInt)]
    pub oom_kills: i64,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub oom_limit: Option<i64>,
    #[diesel(sql_type = Double)]
    pub throttled_ratio: f64,
}

/// `unknown` (too little history, or not measured) | `unset` | `low` (less than
/// it used, or it can be killed at its limit) | `throttled` (its limit holds it
/// back, so what it used is not what it wants) | `high` | `ok`.
pub type State = &'static str;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Advice {
    pub state: State,
    /// Null with too little history.
    pub suggested_request: Option<i64>,
}

fn state(request: Option<i64>, used: f64, suggested: i64, worth: i64) -> State {
    match request {
        None => "unset",
        Some(r) if (r as f64) < used => "low",
        Some(r) if r as f64 > suggested as f64 * TOO_HIGH && r - suggested >= worth => "high",
        Some(_) => "ok",
    }
}

fn up_to(n: f64, step: i64) -> i64 {
    (n / step as f64).ceil() as i64 * step
}

/// CPU: what 95 % of the time was enough for the busiest pod, plus some room. Memory cannot be
/// taken back, so there it is the most that was ever used.
fn advise(r: &Row) -> (Advice, Advice, Option<i64>) {
    if !r.measured || r.hours < MIN_HOURS {
        let none = Advice {
            state: "unknown",
            suggested_request: None,
        };
        return (none.clone(), none, None);
    }
    let cpu = r.cpu_p95_millis * HEADROOM;
    let step = match cpu {
        c if c < 100.0 => 5,
        c if c < 1000.0 => 10,
        _ => 50,
    };
    let mut cpu = up_to(cpu, step).max(MIN_CPU_MILLIS);
    let mut cpu_state = state(
        r.cpu_request_millis,
        r.cpu_p95_millis,
        cpu,
        WORTH_CPU_MILLIS,
    );
    if r.throttled_ratio >= THROTTLED && matches!(cpu_state, "ok" | "high") {
        cpu_state = "throttled";
        cpu = cpu.max(r.cpu_request_millis.unwrap_or_default());
    }
    let peak = r.mem_peak as f64;
    let mut mem = peak * HEADROOM;
    if r.oom_kills > 0 {
        mem = mem.max(r.oom_limit.map_or(peak, |l| l as f64) * AFTER_OOM);
    }
    let step = if mem < f64::from(1 << 30) { 8 } else { 64 } << 20;
    let mem = up_to(mem, step).max(MIN_MEM);
    let mut mem_state = state(r.mem_request, peak, mem, WORTH_MEM);
    // Whatever it requests. Not every kill is seen, so a limit it reaches counts
    // as much as one it was killed at.
    let short = |l: i64| {
        let l = l as f64;
        peak >= l * AT_LIMIT || r.oom_limit.is_some_and(|o| l < o as f64 * AFTER_OOM)
    };
    if r.mem_limit.is_some_and(short) {
        mem_state = "low";
    }
    // None where there is none: a week is no reason to start killing it.
    let limit = r.mem_limit.map(|l| l.max(mem));
    (
        Advice {
            state: cpu_state,
            suggested_request: Some(cpu),
        },
        Advice {
            state: mem_state,
            suggested_request: Some(mem),
        },
        limit,
    )
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    pub request: Option<i64>,
    pub limit: Option<i64>,
    #[serde(flatten)]
    pub advice: Advice,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub namespace: String,
    pub kind: String,
    pub name: String,
    pub container: String,
    /// False: it runs, and there are no samples of it now.
    pub measured: bool,
    /// Measured when it was worked out.
    pub pods: i32,
    /// More of its pods, on nodes that measure nothing now.
    pub silent_pods: i32,
    /// Of history there is, at most the days that are kept.
    pub hours: f64,
    /// Millicores.
    pub cpu: Resource,
    pub cpu_p95: f64,
    pub cpu_peak: f64,
    /// The share of its CPU periods in which its limit stopped it, under the
    /// limit it has now.
    pub throttled_ratio: f64,
    /// That is often enough to be felt.
    pub throttled: bool,
    /// Bytes.
    pub memory: Resource,
    pub memory_peak: i64,
    /// Null where it has no limit. Otherwise at least the suggested request.
    pub suggested_memory_limit: Option<i64>,
    /// One can count twice; whether there was any is what matters.
    pub oom_kills: i64,
}

fn item(r: Row) -> Item {
    let (cpu, memory, limit) = advise(&r);
    Item {
        namespace: r.pod_namespace,
        kind: r.workload_kind,
        name: r.workload_name,
        container: r.container_name,
        measured: r.measured,
        pods: r.pods,
        silent_pods: r.silent_pods,
        hours: r.hours,
        cpu: Resource {
            request: r.cpu_request_millis,
            limit: r.cpu_limit_millis,
            advice: cpu,
        },
        cpu_p95: r.cpu_p95_millis,
        cpu_peak: r.cpu_peak_millis,
        throttled_ratio: r.throttled_ratio,
        throttled: r.throttled_ratio >= THROTTLED,
        memory: Resource {
            request: r.mem_request,
            limit: r.mem_limit,
            advice: memory,
        },
        memory_peak: r.mem_peak,
        suggested_memory_limit: limit,
        oom_kills: r.oom_kills,
    }
}

/// Over all pods, of containers with enough history.
#[derive(Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub containers: usize,
    /// Left out below.
    pub unknown: usize,
    /// Requested over the advice, where the request is `high`.
    pub cpu_over_millis: i64,
    pub memory_over_bytes: i64,
    /// Missing up to the advice, where the request is `low` or `unset`.
    pub cpu_under_millis: i64,
    pub memory_under_bytes: i64,
}

fn totals(items: &[Item]) -> Totals {
    let mut t = Totals {
        containers: items.len(),
        ..Default::default()
    };
    for i in items {
        if i.cpu.advice.state == "unknown" {
            t.unknown += 1;
            continue;
        }
        let pods = i64::from(i.pods);
        for (r, over, under) in [
            (&i.cpu, &mut t.cpu_over_millis, &mut t.cpu_under_millis),
            (
                &i.memory,
                &mut t.memory_over_bytes,
                &mut t.memory_under_bytes,
            ),
        ] {
            let by = r.request.unwrap_or_default() - r.advice.suggested_request.unwrap_or_default();
            match r.advice.state {
                "high" => *over += by * pods,
                "low" | "unset" => *under += (-by).max(0) * pods,
                _ => {}
            }
        }
    }
    t
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recommendations {
    /// False: no compute history is kept, so there is nothing to go by.
    pub enabled: bool,
    pub days: u32,
    /// Null until the first pass, minutes after the Broker starts.
    pub computed_at: Option<DateTime<Utc>>,
    /// No pass for hours: the numbers are old.
    pub stale: bool,
    /// The last pass failed; the log says why.
    pub failed: bool,
    pub totals: Totals,
    pub items: Vec<Item>,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
pub struct Params {
    namespace: Option<String>,
}

pub(crate) fn load(
    conn: &mut PgConnection,
    namespace: Option<&str>,
    days: u32,
    now: DateTime<Utc>,
) -> Result<Recommendations, DbError> {
    #[derive(QueryableByName)]
    struct At {
        #[diesel(sql_type = Nullable<Timestamp>)]
        computed_at: Option<chrono::NaiveDateTime>,
        #[diesel(sql_type = Bool)]
        failed: bool,
    }
    let pass: Option<At> = sql_query(
        "SELECT computed_at, COALESCE(failed_at > COALESCE(computed_at, '-infinity'), FALSE) AS failed \
         FROM resource_usage_pass WHERE cluster_id = $1",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .get_result(conn)
    .optional()?;
    let mut rows: Vec<Row> = sql_query(
        "SELECT * FROM resource_usage WHERE cluster_id = $1 AND ($2 IS NULL OR pod_namespace = $2) \
         ORDER BY pod_namespace, workload_kind, workload_name, container_name LIMIT $3",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Text>, _>(namespace)
    .bind::<BigInt, _>(ROW_CAP + 1)
    .load(conn)?;
    let truncated = rows.len() as i64 > ROW_CAP;
    rows.truncate(ROW_CAP as usize);
    let items: Vec<Item> = rows.into_iter().map(item).collect();
    let computed_at = pass.as_ref().and_then(|p| p.computed_at).map(utc);
    Ok(Recommendations {
        enabled: days > 0,
        days,
        computed_at,
        stale: computed_at.is_some_and(|at| (now - at).num_hours() >= STALE_AFTER_HOURS),
        failed: pass.is_some_and(|p| p.failed),
        totals: totals(&items),
        items,
        truncated,
    })
}

#[get(
    "/resources/recommendations",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_recommendations(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    params: web::Query<Params>,
) -> actix_web::Result<HttpResponse> {
    let ns = params.into_inner().namespace.filter(|n| !n.is_empty());
    let _permit = match budget.acquire(cost_kib(ROW_CAP, ROW_COST_BYTES)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let days = compute_history_retention_days();
    let got = web::block(move || load(&mut *pool.get()?, ns.as_deref(), days, Utc::now()))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(got))
}

#[cfg(test)]
#[path = "right_sizing_tests.rs"]
mod tests;
