//! Checks of the nodes' kubelets and of the control plane: ingest, storage and
//! read. The controller judges the settings on the node and sends one result
//! per check (`controller/src/node_checks.rs`).
//!
//! A check passes only when every node it applies to reported a pass within
//! two hours. A component nobody reported, such as a managed control plane, is
//! listed as not seen and never passes.
//!
//! Of a managed control plane the cloud provider can say some of this. The
//! evaluator asks it (`evaluator/pkg/managedcluster`) and reports the cluster
//! here like one more node.

use actix_web::{get, post, web, Error, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Double, Jsonb, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::{clamp, ingest_allowed, not_configured};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Controllers report every 30 min.
const STALE_SECS: i64 = 7200;
/// A node that has not reported for a day is taken to be gone.
const GONE_SECS: f64 = 86_400.0;
/// More nodes than Kubernetes supports in one cluster.
const MAX_NODES: i64 = 10_000;
/// Nodes named per check.
const MAX_NAMED: usize = 50;

pub struct Check {
    pub id: &'static str,
    pub component: &'static str,
    pub title: &'static str,
}

const fn c(component: &'static str, id: &'static str, title: &'static str) -> Check {
    Check {
        id,
        component,
        title,
    }
}

pub const KUBELET: &str = "kubelet";
const API: &str = "kube-apiserver";
const MANAGER: &str = "kube-controller-manager";
const SCHEDULER: &str = "kube-scheduler";
const ETCD: &str = "etcd";
/// What only the provider of a managed cluster can say. A report that has it as
/// a component is from there.
pub const PROVIDER: &str = "cloud provider";

/// Checks of a control plane on nodes that a provider can answer too.
const ANSWERED: [&str; 3] = [
    "apiServerAuditLog",
    "apiServerEncryption",
    "apiServerAuthorization",
];

pub static CHECKS: [Check; 21] = [
    c(
        KUBELET,
        "kubeletAnonymousAuth",
        "The kubelet refuses anonymous requests",
    ),
    c(
        KUBELET,
        "kubeletAuthorization",
        "The kubelet checks what a caller may do",
    ),
    c(
        KUBELET,
        "kubeletReadOnlyPort",
        "The kubelet's unauthenticated port is off",
    ),
    c(
        KUBELET,
        "kubeletClientCA",
        "The kubelet checks client certificates",
    ),
    c(
        KUBELET,
        "kubeletFiles",
        "Only root can change the kubelet's files",
    ),
    c(
        API,
        "apiServerAnonymousAuth",
        "The API server refuses anonymous requests",
    ),
    c(
        API,
        "apiServerAuthorization",
        "The API server uses RBAC and Node authorization",
    ),
    c(API, "apiServerAuditLog", "The API server records requests"),
    c(
        API,
        "apiServerEncryption",
        "Secrets are encrypted before they are stored",
    ),
    c(
        API,
        "apiServerNodeRestriction",
        "A kubelet can change only its own node and pods",
    ),
    c(
        API,
        "apiServerKubeletCA",
        "The API server checks kubelet certificates",
    ),
    c(
        MANAGER,
        "controllerManagerServiceAccounts",
        "Each controller has its own identity",
    ),
    c(
        MANAGER,
        "controllerManagerBindAddress",
        "The controller manager listens locally only",
    ),
    c(
        SCHEDULER,
        "schedulerBindAddress",
        "The scheduler listens locally only",
    ),
    c(
        ETCD,
        "etcdClientAuth",
        "etcd requires a certificate from clients",
    ),
    c(
        ETCD,
        "etcdPeerAuth",
        "etcd requires a certificate from other members",
    ),
    c(
        PROVIDER,
        "cloudApiEndpoint",
        "The API server does not answer the whole internet",
    ),
    c(
        PROVIDER,
        "cloudSharedCredentials",
        "No shared password or certificate opens the API",
    ),
    c(
        PROVIDER,
        "cloudNetworkPolicies",
        "The provider enforces network policies",
    ),
    c(
        PROVIDER,
        "cloudNodeIdentity",
        "Pods off the node's network cannot use its cloud identity",
    ),
    c(
        PROVIDER,
        "cloudPrivateNodes",
        "The nodes have no public address",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    #[serde(other)]
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub status: Status,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub node_name: String,
    #[serde(default)]
    pub components: Vec<String>,
    pub checks: BTreeMap<String, Outcome>,
}

/// Keeps what is known here. A newer controller may send more.
fn sanitise(i: Ingest) -> Option<(String, Vec<&'static str>, BTreeMap<&'static str, Outcome>)> {
    let node = i.node_name.trim();
    // A managed cluster's row has a space in its name, which no node has.
    if node.is_empty() || node.len() > 253 || node.contains(' ') {
        return None;
    }
    let mut components: Vec<&'static str> = [KUBELET, API, MANAGER, SCHEDULER, ETCD]
        .into_iter()
        .filter(|k| i.components.iter().any(|c| c == k))
        .collect();
    components.dedup();
    let checks = known(&i.checks, |c| c.component != PROVIDER);
    Some((node.to_string(), components, checks))
}

fn known(
    sent: &BTreeMap<String, Outcome>,
    take: impl Fn(&Check) -> bool,
) -> BTreeMap<&'static str, Outcome> {
    CHECKS
        .iter()
        .filter(|c| take(c))
        .filter_map(|c| {
            let o = sent.get(c.id)?;
            let detail = clamp(&o.detail);
            Some((
                c.id,
                Outcome {
                    status: o.status,
                    detail,
                },
            ))
        })
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct ManagedIngest {
    pub provider: String,
    pub name: String,
    pub checks: BTreeMap<String, Outcome>,
}

/// The row of a managed cluster: what it is called, and its results.
fn sanitise_managed(i: ManagedIngest) -> Option<(String, BTreeMap<&'static str, Outcome>)> {
    let name = i.name.trim();
    let said = !name.is_empty() && name.len() <= 200 && !name.chars().any(char::is_control);
    if !said || !["EKS", "GKE", "AKS"].contains(&i.provider.as_str()) {
        return None;
    }
    let checks = known(&i.checks, |c| {
        c.component == PROVIDER || ANSWERED.contains(&c.id)
    });
    Some((format!("{} cluster {name}", i.provider), checks))
}

fn upsert(
    conn: &mut PgConnection,
    node: &str,
    components: &[&str],
    checks: &BTreeMap<&'static str, Outcome>,
) -> Result<(), DbError> {
    sql_query(
        "INSERT INTO node_checks (cluster_id, node_name, components, results, updated_at) \
         VALUES ($1, $2, $3, $4, timezone('UTC', NOW())) \
         ON CONFLICT (cluster_id, node_name) DO UPDATE SET \
             components = EXCLUDED.components, results = EXCLUDED.results, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(node)
    .bind::<Jsonb, _>(json!(components))
    .bind::<Jsonb, _>(json!(checks))
    .execute(conn)?;
    sql_query(
        "DELETE FROM node_checks \
         WHERE updated_at < timezone('UTC', NOW()) - make_interval(secs => $1)",
    )
    .bind::<Double, _>(GONE_SECS)
    .execute(conn)?;
    Ok(())
}

#[post(
    "/node/checks",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_node_checks(
    pool: web::Data<DbPool>,
    agent: crate::node_identity::Agent,
    body: web::Json<Ingest>,
) -> Result<HttpResponse, Error> {
    let Some((node, components, checks)) = sanitise(body.into_inner()) else {
        return Ok(HttpResponse::BadRequest().body("node_name must be 1 to 253 characters"));
    };
    agent
        .admit(&pool, || crate::node_identity::About::node(&node))
        .await?;
    web::block(move || {
        let mut conn = pool.get()?;
        upsert(&mut conn, &node, &components, &checks)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(()))
}

#[post(
    "/cloud/cluster",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_managed_cluster(
    req: HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<ManagedIngest>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    // On an open broker any pod could report the cluster as safe.
    if !ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let Some((row, checks)) = sanitise_managed(body?.into_inner()) else {
        return Ok(HttpResponse::BadRequest()
            .body("provider must be EKS, GKE or AKS, and name 1 to 200 characters"));
    };
    web::block(move || {
        let mut conn = pool.get()?;
        conn.transaction(|conn| {
            // One cluster has one control plane: another name is a new setting.
            sql_query(
                "DELETE FROM node_checks \
                 WHERE cluster_id = $1 AND components ? $2 AND node_name <> $3",
            )
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(PROVIDER)
            .bind::<Text, _>(&row)
            .execute(conn)?;
            upsert(conn, &row, &[PROVIDER], &checks)
        })
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(()))
}

/// One node's last report, or that of a managed cluster.
#[derive(Debug, Clone)]
pub struct NodeReport {
    pub node: String,
    pub components: Vec<String>,
    pub results: BTreeMap<String, Outcome>,
    pub updated_at: NaiveDateTime,
}

impl NodeReport {
    /// From the cloud provider, not from a node.
    pub fn managed(&self) -> bool {
        self.components.iter().any(|c| c == PROVIDER)
    }
}

pub fn read(conn: &mut PgConnection) -> Result<Vec<NodeReport>, DbError> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Text)]
        node_name: String,
        #[diesel(sql_type = Jsonb)]
        components: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        results: serde_json::Value,
        #[diesel(sql_type = Timestamp)]
        updated_at: NaiveDateTime,
    }
    let rows: Vec<R> = sql_query(format!(
        "SELECT node_name, components, results, updated_at FROM node_checks \
         WHERE cluster_id = $1 \
           AND updated_at >= timezone('UTC', NOW()) - make_interval(secs => $2) \
         ORDER BY node_name LIMIT {MAX_NODES}"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Double, _>(GONE_SECS)
    .load(conn)?;
    rows.into_iter()
        .map(|r| {
            Ok(NodeReport {
                node: r.node_name,
                components: serde_json::from_value(r.components)?,
                results: serde_json::from_value(r.results)?,
                updated_at: r.updated_at,
            })
        })
        .collect()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeResult {
    pub node: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckView {
    pub id: &'static str,
    pub component: &'static str,
    pub title: &'static str,
    /// `passing`, `failing`, `unknown` or `notSeen`.
    pub status: &'static str,
    pub pass: usize,
    pub fail: usize,
    pub unknown: usize,
    /// Failing nodes first, then unknown and passing ones, up to a limit.
    pub nodes: Vec<NodeResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeView {
    pub name: String,
    pub components: Vec<String>,
    pub updated_at: DateTime<Utc>,
    pub stale: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub nodes: Vec<NodeView>,
    /// What the cloud provider was asked about, if it was.
    pub managed_cluster: Option<NodeView>,
    pub checks: Vec<CheckView>,
}

pub fn find(id: &str) -> Option<&'static Check> {
    CHECKS.iter().find(|c| c.id == id)
}

fn stale(r: &NodeReport, now: DateTime<Utc>) -> bool {
    (now.naive_utc() - r.updated_at).num_seconds() > STALE_SECS
}

/// One check on every node it applies to. A report says something about a
/// check if it has a result for it, or runs its component without one, as from
/// an older controller. A provider says what it can. Empty when no node runs the
/// component.
/// Once a node has it, the nodes in `seen` that were not checked are unknown.
pub fn per_node(
    c: &Check,
    reports: &[NodeReport],
    seen: &[String],
    now: DateTime<Utc>,
) -> Vec<NodeResult> {
    let mut out: Vec<NodeResult> = reports
        .iter()
        .filter_map(|r| {
            let found = r.results.get(c.id);
            if found.is_none()
                && (r.managed()
                    || c.component != KUBELET && !r.components.iter().any(|x| x == c.component))
            {
                return None;
            }
            let (status, detail) = match found {
                _ if stale(r, now) => (
                    Status::Unknown,
                    match r.managed() {
                        true => "the provider has not been read for over two hours".to_string(),
                        false => "this node has not reported for over two hours".to_string(),
                    },
                ),
                Some(o) => (o.status, o.detail.clone()),
                None => (
                    Status::Unknown,
                    "this node's controller does not have this check".to_string(),
                ),
            };
            Some(NodeResult {
                node: r.node.clone(),
                status,
                detail,
            })
        })
        .collect();
    let checked = |n: &String| reports.iter().any(|r| r.node == *n);
    if c.component != PROVIDER && !out.is_empty() {
        out.extend(seen.iter().filter(|n| !checked(n)).map(|n| NodeResult {
            node: n.clone(),
            status: Status::Unknown,
            detail: "this node was not checked".into(),
        }));
    }
    out
}

pub fn view(reports: &[NodeReport], seen: &[String], now: DateTime<Utc>) -> View {
    let checks = CHECKS
        .iter()
        .map(|c| {
            let mut nodes = per_node(c, reports, seen, now);
            let count = |s: Status| nodes.iter().filter(|n| n.status == s).count();
            let (pass, fail, unknown) = (
                count(Status::Pass),
                count(Status::Fail),
                count(Status::Unknown),
            );
            nodes.sort_by_key(|n| match n.status {
                Status::Fail => 0,
                Status::Unknown => 1,
                Status::Pass => 2,
            });
            nodes.truncate(MAX_NAMED);
            CheckView {
                id: c.id,
                component: c.component,
                title: c.title,
                status: match (pass, fail, unknown) {
                    (_, 1.., _) => "failing",
                    (_, _, 1..) => "unknown",
                    (1.., _, _) => "passing",
                    _ => "notSeen",
                },
                pass,
                fail,
                unknown,
                nodes,
            }
        })
        .collect();
    let node = |r: &NodeReport| NodeView {
        name: r.node.clone(),
        components: r.components.clone(),
        updated_at: r.updated_at.and_utc(),
        stale: stale(r, now),
    };
    View {
        nodes: reports.iter().filter(|r| !r.managed()).map(node).collect(),
        managed_cluster: reports.iter().find(|r| r.managed()).map(node),
        checks,
    }
}

#[get(
    "/node/checks",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_node_checks(pool: web::Data<DbPool>) -> Result<HttpResponse, Error> {
    let out = web::block(move || {
        let mut conn = pool.get()?;
        let now = Utc::now();
        let seen = crate::node_status::recent(&mut conn, now.naive_utc())?;
        Ok::<_, DbError>(view(&read(&mut conn)?, &seen, now))
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(out))
}

#[cfg(test)]
#[path = "node_checks_tests.rs"]
mod tests;
