//! Which node an agent's write comes from.
//!
//! Every agent holds the same `ingest` token, so that token alone lets one
//! node write about pods on any other. With `broker.auth.nodeIdentity.enabled`
//! an agent also sends a ServiceAccount token made for the Broker only.
//! Kubernetes says which node it was issued for (TokenReview), and the
//! evaluator says where pods run (`POST /pod/locations`): the agents' own word
//! for that is what is being checked.
//!
//! Nothing is refused. Each write is judged after it was stored and counted in
//! `kguardian_agent_writes_total{result}`; one about another node is logged.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::{ready, Ready};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use actix_web::{dev::Payload, post, web, Error, FromRequest, HttpRequest, HttpResponse};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Double, Text};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use crate::rbac_inventory::{ingest_allowed, not_configured};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const TOKEN_HEADER: &str = "X-Kguardian-Node-Token";
/// Who the token is for. One made for the API server is not accepted.
pub const AUDIENCE: &str = "kguardian-broker";
const NODE_NAME: &str = "authentication.kubernetes.io/node-name";

/// A TokenReview answer is used again for this long.
const REVIEW_TTL: Duration = Duration::from_secs(300);
/// So is a failure to get one, so that an API server in trouble is left alone.
const RETRY: Duration = Duration::from_secs(15);
const MAX_REVIEWS: usize = 10_000;
/// A ServiceAccount token is about 1 KiB.
const MAX_TOKEN: usize = 8 * 1024;
/// A pod that moved is on its new node before the evaluator has said so.
const SECOND_LOOK: Duration = Duration::from_secs(90);
/// Writes being judged at once. The rest are counted as `skipped`.
const MAX_WAITING: usize = 256;
const MAX_LOCATIONS: usize = 50_000;

/// A location is written again when it is this old, and used for an hour.
const REFRESH_SECS: f64 = 600.0;
const USED_SECS: f64 = 3600.0;
/// With nothing newer than this the evaluator is not reporting.
const REPORTING_SECS: f64 = 1200.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// About the agent's own node.
    Own,
    /// About a pod or node elsewhere.
    Other,
    /// The evaluator has not said where the pod runs.
    Unlocated,
    /// No node token came with it.
    NoToken,
    /// Kubernetes does not accept the token, or it is not the agent's.
    BadToken,
    /// The token names no node: Kubernetes before 1.30.
    NoNode,
    /// Kubernetes or the database could not be asked.
    Unavailable,
    /// Too many were waiting.
    Skipped,
}

impl Verdict {
    const ALL: [(Verdict, &'static str); 8] = [
        (Verdict::Own, "own_node"),
        (Verdict::Other, "other_node"),
        (Verdict::Unlocated, "unlocated"),
        (Verdict::NoToken, "no_token"),
        (Verdict::BadToken, "bad_token"),
        (Verdict::NoNode, "no_node"),
        (Verdict::Unavailable, "unavailable"),
        (Verdict::Skipped, "skipped"),
    ];
}

static COUNTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn count(v: Verdict) {
    COUNTS[v as usize].fetch_add(1, Ordering::Relaxed);
}

/// Empty when it is off: a row of zeros would read as nothing wrong.
pub fn render_metrics() -> String {
    if REVIEWER.get().is_none() {
        return String::new();
    }
    let mut out = String::from(
        "# HELP kguardian_agent_writes_total Agent writes by whether they are about the agent's own node\n\
         # TYPE kguardian_agent_writes_total counter\n",
    );
    for (v, name) in Verdict::ALL {
        let n = COUNTS[v as usize].load(Ordering::Relaxed);
        out.push_str(&format!(
            "kguardian_agent_writes_total{{result=\"{name}\"}} {n}\n"
        ));
    }
    out
}

/// What Kubernetes says about a token.
#[derive(Debug, Clone, PartialEq)]
enum Identity {
    Node(String),
    Not(Verdict),
}

/// Reads a TokenReview answer. `account` is the agents' ServiceAccount.
fn identity(review: &Value, account: &str) -> Identity {
    let s = &review["status"];
    let ours = s["authenticated"] == true
        && s["audiences"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == AUDIENCE))
        && s["user"]["username"] == account;
    if !ours {
        return Identity::Not(Verdict::BadToken);
    }
    match s["user"]["extra"][NODE_NAME][0].as_str() {
        Some(n) if !n.is_empty() => Identity::Node(n.to_string()),
        _ => Identity::Not(Verdict::NoNode),
    }
}

struct Reviewer {
    client: reqwest::Client,
    url: String,
    token: PathBuf,
    account: String,
    /// By a keyed hash of the token, which is not kept.
    known: Mutex<HashMap<u64, (Instant, Identity)>>,
    hasher: std::collections::hash_map::RandomState,
}

impl Reviewer {
    async fn identify(&self, token: &str) -> Identity {
        if token.len() > MAX_TOKEN {
            return Identity::Not(Verdict::BadToken);
        }
        let mut h = std::hash::BuildHasher::build_hasher(&self.hasher);
        token.hash(&mut h);
        let key = h.finish();
        let now = Instant::now();
        if let Some((until, who)) = self.known.lock().unwrap().get(&key) {
            if *until > now {
                return who.clone();
            }
        }
        let (who, ttl) = match self.review(token).await {
            Ok(v) => (identity(&v, &self.account), REVIEW_TTL),
            Err(e) => {
                warn!(error = %e, "could not ask Kubernetes about an agent's token");
                (Identity::Not(Verdict::Unavailable), RETRY)
            }
        };
        let mut known = self.known.lock().unwrap();
        if known.len() >= MAX_REVIEWS {
            known.retain(|_, (until, _)| *until > now);
            if known.len() >= MAX_REVIEWS {
                known.clear();
            }
        }
        known.insert(key, (now + ttl, who.clone()));
        who
    }

    async fn review(&self, token: &str) -> Result<Value, String> {
        let mine = std::fs::read_to_string(&self.token).map_err(|e| format!("own token: {e}"))?;
        let resp = self
            .client
            .post(&self.url)
            .bearer_auth(mine.trim())
            .json(&json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": {"token": token, "audiences": [AUDIENCE]},
            }))
            .send()
            .await
            // Without the URL and never with the body: that holds the token.
            .map_err(|e| e.without_url().to_string())?;
        if !resp.status().is_success() {
            return Err(format!("TokenReview answered {}", resp.status()));
        }
        resp.json().await.map_err(|e| e.without_url().to_string())
    }
}

static REVIEWER: OnceLock<Reviewer> = OnceLock::new();
static WAITING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_WAITING)));

/// Turns the check on when `NODE_IDENTITY_ACCOUNT` names the agents'
/// ServiceAccount (`system:serviceaccount:<namespace>:<name>`).
pub fn init() -> Result<(), String> {
    let env = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let Some(account) = env("NODE_IDENTITY_ACCOUNT") else {
        return Ok(());
    };
    let dir = env("NODE_IDENTITY_API_DIR").ok_or("NODE_IDENTITY_API_DIR is not set")?;
    let dir = Path::new(&dir);
    let host = env("KUBERNETES_SERVICE_HOST").ok_or("KUBERNETES_SERVICE_HOST is not set")?;
    let api = crate::leader::api_server_url(&host, env("KUBERNETES_SERVICE_PORT").as_deref());
    let ca = std::fs::read(dir.join("ca.crt")).map_err(|e| format!("read ca.crt: {e}"))?;
    let ca = reqwest::Certificate::from_pem(&ca).map_err(|e| format!("parse ca.crt: {e}"))?;
    let client = reqwest::Client::builder()
        .tls_certs_only([ca])
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("build HTTP client: {e}"))?;
    info!(%account, "agent writes are checked against the node they come from");
    let _ = REVIEWER.set(Reviewer {
        client,
        url: format!("{api}/apis/authentication.k8s.io/v1/tokenreviews"),
        token: dir.join("token"),
        account,
        known: Mutex::default(),
        hasher: Default::default(),
    });
    Ok(())
}

/// What a write is about.
#[derive(Debug, Clone, Default)]
pub struct About {
    node: Option<String>,
    /// Namespace and name.
    pods: BTreeSet<(String, String)>,
    /// A pod came without its namespace.
    unnamed: bool,
}

impl About {
    pub fn node(name: &str) -> Self {
        About {
            node: Some(name.to_string()),
            ..Default::default()
        }
    }
    pub fn pods<'a>(pods: impl Iterator<Item = (Option<&'a str>, Option<&'a str>)>) -> Self {
        let mut a = About::default();
        for (ns, name) in pods {
            match (ns, name) {
                (Some(ns), Some(name)) if !ns.is_empty() && !name.is_empty() => {
                    a.pods.insert((ns.to_string(), name.to_string()));
                }
                _ => a.unnamed = true,
            }
        }
        a
    }
    pub fn and_node(mut self, name: &str) -> Self {
        self.node = Some(name.to_string());
        self
    }
}

/// The node token of a request. Taking one never fails.
pub struct Agent(Option<String>);

impl FromRequest for Agent {
    type Error = std::convert::Infallible;
    type Future = Ready<Result<Self, Self::Error>>;
    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let token = req
            .headers()
            .get(TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        ready(Ok(Agent(token)))
    }
}

impl Agent {
    /// Judges the write without holding it up. `about` runs only when the
    /// check is on.
    pub fn check(self, pool: &web::Data<DbPool>, about: impl FnOnce() -> About) {
        let Some(reviewer) = REVIEWER.get() else {
            return;
        };
        let Some(token) = self.0 else {
            return count(Verdict::NoToken);
        };
        let Ok(permit) = WAITING.clone().try_acquire_owned() else {
            return count(Verdict::Skipped);
        };
        let (pool, about) = (pool.clone(), about());
        actix_web::rt::spawn(async move {
            let _permit = permit;
            let node = match reviewer.identify(&token).await {
                Identity::Node(n) => n,
                Identity::Not(v) => return count(v),
            };
            let (mut verdict, mut others) = judge(&pool, &node, &about).await;
            if verdict == Verdict::Other && about.node.as_deref().is_none_or(|n| n == node) {
                tokio::time::sleep(SECOND_LOOK).await;
                (verdict, others) = judge(&pool, &node, &about).await;
            }
            count(verdict);
            if verdict == Verdict::Other && worth_logging(&node) {
                warn!(from = %node, about = %others, "an agent wrote about another node");
            }
        });
    }
}

/// One line per node every ten minutes: whoever sends these picks how many.
fn worth_logging(node: &str) -> bool {
    static LAST: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());
    let (mut last, now) = (LAST.lock().unwrap(), Instant::now());
    last.retain(|_, t| now.duration_since(*t) < Duration::from_secs(600));
    if last.contains_key(node) {
        return false;
    }
    last.insert(node.to_string(), now);
    true
}

async fn judge(pool: &web::Data<DbPool>, node: &str, about: &About) -> (Verdict, String) {
    if let Some(n) = about.node.as_deref().filter(|n| *n != node) {
        return (Verdict::Other, format!("node {n}"));
    }
    if about.pods.is_empty() {
        let v = if about.unnamed {
            Verdict::Unlocated
        } else {
            Verdict::Own
        };
        return (v, String::new());
    }
    let (pool, node, a) = (pool.clone(), node.to_string(), about.clone());
    let found = web::block(move || locate(&mut *pool.get()?, &node, &a.pods)).await;
    let Ok(Ok(found)) = found else {
        return (Verdict::Unavailable, String::new());
    };
    let others: Vec<String> = found
        .iter()
        .filter(|f| f.known && !f.here)
        .map(|f| format!("pod {}/{}", f.namespace, f.name))
        .collect();
    let verdict = if !others.is_empty() {
        Verdict::Other
    } else if about.unnamed || found.iter().any(|f| !f.known) {
        Verdict::Unlocated
    } else {
        Verdict::Own
    };
    let mut names = others[..others.len().min(3)].join(", ");
    if others.len() > 3 {
        names.push_str(&format!(" and {} more", others.len() - 3));
    }
    (verdict, names)
}

#[derive(Debug, QueryableByName)]
struct Located {
    #[diesel(sql_type = Text)]
    namespace: String,
    #[diesel(sql_type = Text)]
    name: String,
    /// Seen on some node in the last hour.
    #[diesel(sql_type = Bool)]
    known: bool,
    #[diesel(sql_type = Bool)]
    here: bool,
}

fn locate(
    conn: &mut PgConnection,
    node: &str,
    pods: &BTreeSet<(String, String)>,
) -> Result<Vec<Located>, DbError> {
    let (ns, names): (Vec<&str>, Vec<&str>) =
        pods.iter().map(|(a, b)| (a.as_str(), b.as_str())).unzip();
    Ok(sql_query(
        "SELECT q.namespace, q.name, \
                COALESCE(bool_or(l.node = $3), false) AS here, \
                count(l.node) > 0 AND EXISTS (SELECT 1 FROM pod_locations \
                    WHERE seen_at > timezone('UTC', NOW()) - make_interval(secs => $5)) AS known \
         FROM unnest($1, $2) AS q(namespace, name) \
         LEFT JOIN pod_locations l ON l.namespace = q.namespace AND l.name = q.name \
              AND l.seen_at > timezone('UTC', NOW()) - make_interval(secs => $4) \
         GROUP BY 1, 2",
    )
    .bind::<Array<Text>, _>(ns)
    .bind::<Array<Text>, _>(names)
    .bind::<Text, _>(node)
    .bind::<Double, _>(USED_SECS)
    .bind::<Double, _>(REPORTING_SECS)
    .load(conn)?)
}

/// Body of `POST /pod/locations`: pods by node, each as `namespace/name`.
#[derive(Debug, Deserialize)]
pub struct Locations {
    pub nodes: BTreeMap<String, Vec<String>>,
}

fn store(conn: &mut PgConnection, l: &Locations) -> Result<usize, DbError> {
    let mut rows: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for (node, pods) in &l.nodes {
        for p in pods {
            if let Some((ns, name)) = p.split_once('/') {
                let ok = |s: &str| !s.is_empty() && s.len() <= 253;
                if ok(ns) && ok(name) && ok(node) {
                    rows.insert((ns, name, node));
                }
            }
        }
    }
    let rows: Vec<_> = rows.into_iter().take(MAX_LOCATIONS).collect();
    let written = sql_query(
        "INSERT INTO pod_locations (namespace, name, node) \
         SELECT * FROM unnest($1, $2, $3) \
         ON CONFLICT (namespace, name, node) DO UPDATE SET seen_at = EXCLUDED.seen_at \
         WHERE pod_locations.seen_at < EXCLUDED.seen_at - make_interval(secs => $4)",
    )
    .bind::<Array<Text>, _>(rows.iter().map(|r| r.0).collect::<Vec<_>>())
    .bind::<Array<Text>, _>(rows.iter().map(|r| r.1).collect::<Vec<_>>())
    .bind::<Array<Text>, _>(rows.iter().map(|r| r.2).collect::<Vec<_>>())
    .bind::<Double, _>(REFRESH_SECS)
    .execute(conn)?;
    sql_query(
        "DELETE FROM pod_locations WHERE ctid IN (SELECT ctid FROM pod_locations \
         WHERE seen_at < timezone('UTC', NOW()) - make_interval(secs => $1) LIMIT $2)",
    )
    .bind::<Double, _>(USED_SECS + REFRESH_SECS)
    .bind::<BigInt, _>(MAX_LOCATIONS as i64)
    .execute(conn)?;
    Ok(written)
}

/// Takes the evaluator's own token, which no agent holds.
#[post(
    "/pod/locations",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_pod_locations(
    req: HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<Locations>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    if !ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let l = body?.into_inner();
    let written = web::block(move || store(&mut *pool.get()?, &l))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "written": written })))
}

#[cfg(test)]
#[path = "node_identity_tests.rs"]
mod tests;
