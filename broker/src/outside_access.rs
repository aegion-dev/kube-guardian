//! How a workload can be reached from outside the cluster: ingest, storage and
//! read.
//!
//! The evaluator reads Services, Ingresses, Gateway API routes and host ports,
//! works out for every running pod what opens it, and POSTs that per namespace
//! to `/network/outside-access`. The workload profile shows it as
//! `dimensions.network.outsideAccess`.
//!
//! `none` means that no way in was found, never that there is none: a tunnel is
//! not visible in the configuration that is read. What was not reported, or not
//! recently, is `unknown`.

use actix_web::{post, web, Error, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, Double, Jsonb, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::{clamp, ingest_allowed, not_configured, REFRESH_SECS};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Older reports are not trusted. The evaluator posts at least every 15 min.
pub const STALE_SECS: i64 = 3600;
const MAX_GROUPS: usize = 2_000;
const MAX_PODS: usize = 20_000;
const MAX_WAYS: usize = 50;
const MAX_LIST: usize = 10;
/// Read-budget charge for one workload's groups.
pub const READ_COST_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Something opens it to addresses outside the cluster.
    Open,
    /// No way in was found.
    None,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// An internet address.
    Public,
    /// A name, or no address.
    Unknown,
    /// Private addresses only.
    Private,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Way {
    /// `LoadBalancer`, `NodePort`, `ExternalIP`, `HostPort`, `HostNetwork`,
    /// `Ingress` or `Gateway`.
    pub kind: String,
    /// The object that opens it, as `Kind/name`.
    pub name: String,
    /// The Gateway, as `namespace/name`.
    #[serde(default)]
    pub through: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub scope: Scope,
    /// The load balancer lets in listed address ranges only.
    #[serde(default)]
    pub limited: bool,
    /// How many ports, addresses and hosts are not listed.
    #[serde(default)]
    pub more: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub pods: Vec<String>,
    pub state: State,
    #[serde(default)]
    pub ways: Vec<Way>,
    /// Why it is unknown, or why there may be more ways in.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub namespace: String,
    pub groups: Vec<Group>,
}

fn tidy(w: Way) -> Way {
    let list = |l: Vec<String>| l.iter().take(MAX_LIST).map(|x| clamp(x)).collect();
    Way {
        kind: clamp(&w.kind),
        name: clamp(&w.name),
        through: clamp(&w.through),
        ports: list(w.ports),
        addresses: list(w.addresses),
        hosts: list(w.hosts),
        ..w
    }
}

/// The namespace and what is stored for it. Pods over the bounds are left out,
/// so they read as not reported.
fn sanitise(i: Ingest) -> Option<(String, Vec<Group>)> {
    let ns = clamp(i.namespace.trim());
    if ns.is_empty() {
        return None;
    }
    let mut left = MAX_PODS;
    let groups = i
        .groups
        .into_iter()
        .take(MAX_GROUPS)
        .map(|g| {
            let pods: Vec<String> = g.pods.iter().take(left).map(|p| clamp(p)).collect();
            left -= pods.len();
            Group {
                pods,
                state: g.state,
                ways: g.ways.into_iter().take(MAX_WAYS).map(tidy).collect(),
                reason: clamp(&g.reason),
            }
        })
        .filter(|g| !g.pods.is_empty())
        .collect();
    Some((ns, groups))
}

fn upsert(conn: &mut PgConnection, ns: &str, groups: &[Group]) -> Result<usize, DbError> {
    Ok(sql_query(
        "INSERT INTO outside_access (cluster_id, namespace, groups, updated_at) \
         VALUES ($1, $2, $3, timezone('UTC', NOW())) \
         ON CONFLICT (cluster_id, namespace) DO UPDATE SET \
             groups = EXCLUDED.groups, updated_at = EXCLUDED.updated_at \
         WHERE outside_access.groups IS DISTINCT FROM EXCLUDED.groups \
            OR outside_access.updated_at < EXCLUDED.updated_at - make_interval(secs => $4)",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Jsonb, _>(json!(groups))
    .bind::<Double, _>(REFRESH_SECS as f64)
    .execute(conn)?)
}

/// Takes the `rbac` token, the evaluator's own, and is refused without scoped
/// auth: on an open broker any pod could report itself out of reach.
#[post(
    "/network/outside-access",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_outside_access(
    req: HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<Ingest>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    if !ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let Some((ns, groups)) = sanitise(body?.into_inner()) else {
        return Ok(HttpResponse::Ok().json(json!({ "upserted": 0 })));
    };
    let written = web::block(move || {
        let mut conn = pool.get()?;
        upsert(&mut conn, &ns, &groups)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "upserted": written })))
}

/// What was read for one workload.
#[derive(Debug, Clone)]
pub struct Read {
    /// Groups that hold at least one of its live pods.
    pub groups: Vec<Group>,
    /// Whether every live pod was reported on.
    pub complete: bool,
    pub updated_at: NaiveDateTime,
}

pub fn read(
    conn: &mut PgConnection,
    ns: &str,
    live_pods: &[String],
) -> Result<Option<Read>, DbError> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Jsonb)]
        groups: Value,
        #[diesel(sql_type = Timestamp)]
        updated_at: NaiveDateTime,
    }
    // Only the workload's own pods leave the database.
    let row: Option<R> = sql_query(
        "SELECT c.updated_at, COALESCE(( \
             SELECT jsonb_agg(jsonb_set(g, '{pods}', m.pods)) \
             FROM jsonb_array_elements(c.groups) g, \
                  LATERAL (SELECT jsonb_agg(p) AS pods \
                           FROM jsonb_array_elements_text(g -> 'pods') p WHERE p = ANY($3)) m \
             WHERE m.pods IS NOT NULL), '[]'::jsonb) AS groups \
         FROM outside_access c WHERE c.cluster_id = $1 AND c.namespace = $2",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Array<Text>, _>(live_pods)
    .get_result(conn)
    .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let groups: Vec<Group> = serde_json::from_value(row.groups)?;
    let reported: usize = groups.iter().map(|g| g.pods.len()).sum();
    Ok(Some(Read {
        groups,
        // The caller reads at most PODS_MAX pods: at the limit there may be more.
        complete: reported == live_pods.len()
            && (live_pods.len() as i64) < crate::workload_profile::PODS_MAX,
        updated_at: row.updated_at,
    }))
}

/// `dimensions.network.outsideAccess`.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub state: State,
    /// The widest first.
    pub ways: Vec<Way>,
    /// Why it is unknown, or why there may be more ways in.
    pub reason: String,
    /// Live pods the answer is about.
    pub pods: usize,
    pub reported_at: DateTime<Utc>,
}

/// Over the workload's pods, one way in is enough for `open`, and `none` takes
/// an answer for every pod.
pub fn view(r: &Read, now: DateTime<Utc>) -> View {
    let at = r.updated_at.and_utc();
    let mut v = View {
        state: State::Unknown,
        ways: vec![],
        reason: String::new(),
        pods: r.groups.iter().map(|g| g.pods.len()).sum(),
        reported_at: at,
    };
    if (now - at).num_seconds() > STALE_SECS {
        v.reason = "not reported in the last hour".into();
        return v;
    }
    for w in r.groups.iter().flat_map(|g| &g.ways) {
        // The same way on another node only adds that node's address.
        let same = v.ways.iter_mut().find(|o| {
            (&o.kind, &o.name, &o.through, &o.ports, &o.hosts)
                == (&w.kind, &w.name, &w.through, &w.ports, &w.hosts)
                && (o.scope, o.limited) == (w.scope, w.limited)
        });
        let Some(o) = same else {
            v.ways.push(w.clone());
            continue;
        };
        o.more = o.more.max(w.more);
        for a in &w.addresses {
            if !o.addresses.contains(a) {
                o.addresses.push(a.clone());
            }
        }
    }
    for w in &mut v.ways {
        w.more = w
            .more
            .saturating_add(w.addresses.len().saturating_sub(MAX_LIST) as u32);
        w.addresses.truncate(MAX_LIST);
    }
    v.ways.sort_by_key(|w| w.scope);
    if v.ways.len() > MAX_WAYS {
        v.reason = format!("only {MAX_WAYS} of {} ways in are listed", v.ways.len());
        v.ways.truncate(MAX_WAYS);
    }
    let any = |s: State| r.groups.iter().any(|g| g.state == s);
    let complete = r.complete && !r.groups.is_empty();
    v.state = if any(State::Open) {
        State::Open
    } else if any(State::Unknown) || !complete {
        State::Unknown
    } else {
        State::None
    };
    // Kept beside `open` too: a wider way in may be the one that is not known.
    if !v.reason.is_empty() {
        // Says already that there are more.
    } else if let Some(g) = r.groups.iter().find(|g| !g.reason.is_empty()) {
        v.reason.clone_from(&g.reason);
    } else if !complete {
        v.reason = "not all of its running pods have been reported on yet".into();
    }
    v
}

pub(crate) const PRUNE_SQL: &str = "WITH expired AS (\
         SELECT cluster_id, namespace FROM outside_access \
         WHERE updated_at < timezone('UTC', NOW()) - $1::interval \
         ORDER BY updated_at LIMIT $2 \
     ) \
     DELETE FROM outside_access c USING expired e \
     WHERE c.cluster_id = e.cluster_id AND c.namespace = e.namespace";

#[cfg(test)]
#[path = "outside_access_tests.rs"]
mod tests;
