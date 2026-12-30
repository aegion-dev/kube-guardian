//! Which node an agent's write comes from.
//!
//! Every agent holds the same `ingest` token, so that token alone lets one
//! node write about pods on any other. With `broker.auth.nodeIdentity.enabled`
//! an agent also sends a ServiceAccount token made for the Broker only.
//! Kubernetes says which node it was issued for (TokenReview), and the
//! evaluator says where pods run (`POST /pod/locations`): the agents' own word
//! for that is what is being checked.
//!
//! Each write is judged on the side and counted in
//! `kguardian_agent_writes_total{result}`; one about another node is logged.
//! Nothing is refused, unless `broker.auth.nodeIdentity.refuse` says so
//! ([`Agent::admit`]).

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
/// While Kubernetes gives no answer, what it said of a token before counts for
/// this long.
const PROVEN: Duration = Duration::from_secs(3600);
/// So is a failure to get one, so that an API server in trouble is left alone.
const RETRY: Duration = Duration::from_secs(15);
const MAX_REVIEWS: usize = 10_000;
/// A ServiceAccount token is about 1 KiB.
const MAX_TOKEN: usize = 8 * 1024;
/// A pod that moved is on its new node before the evaluator has said so.
const SECOND_LOOK: Duration = Duration::from_secs(90);
/// Writes being judged at once. The rest are counted as `skipped`.
const MAX_WAITING: usize = 256;
/// Database lookups at once. They share the pool the writes use.
const MAX_LOOKUPS: usize = 2;
/// Second looks waiting, for one node and in all. Past that the first look
/// counts, so that no node can use up what the others need.
const MAX_LATER: usize = 64;
const MAX_LATER_ALL: usize = 4096;
/// Rows of one write that wait for it when writes are refused. A node has far
/// fewer for a pod that just moved to it.
const MAX_HELD: usize = 1000;
/// More pods in one write than any node runs. Such a write is not looked up:
/// it counts as about another node, so that padding hides nothing.
const MAX_PODS: usize = 1000;
/// The longest name Kubernetes allows.
const MAX_NAME: usize = 253;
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
    /// About a pod by its name alone, which an own pod and one elsewhere have.
    /// Only a Controller before 1.18.0 leaves the namespace out.
    Shared,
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
    const ALL: [(Verdict, &'static str); 9] = [
        (Verdict::Own, "own_node"),
        (Verdict::Other, "other_node"),
        (Verdict::Shared, "shared_name"),
        (Verdict::Unlocated, "unlocated"),
        (Verdict::NoToken, "no_token"),
        (Verdict::BadToken, "bad_token"),
        (Verdict::NoNode, "no_node"),
        (Verdict::Unavailable, "unavailable"),
        (Verdict::Skipped, "skipped"),
    ];
}

static COUNTS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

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
    /// Until when it counts, and when Kubernetes said so.
    known: Mutex<HashMap<u64, (Instant, Instant, Identity)>>,
    refuse: bool,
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
        let before = self.known.lock().unwrap().get(&key).cloned();
        if let Some((until, _, who)) = &before {
            if *until > now {
                return who.clone();
            }
        }
        let (who, asked, ttl) = match self.review(token).await {
            Ok(v) => (identity(&v, &self.account), now, REVIEW_TTL),
            Err(e) => {
                warn!(error = %e, "could not ask Kubernetes about an agent's token");
                match before {
                    Some((_, asked, who @ Identity::Node(_)))
                        if now.duration_since(asked) < PROVEN =>
                    {
                        (who, asked, RETRY)
                    }
                    _ => (Identity::Not(Verdict::Unavailable), now, RETRY),
                }
            }
        };
        let mut known = self.known.lock().unwrap();
        if known.len() >= MAX_REVIEWS {
            known.retain(|_, (until, ..)| *until > now);
            if known.len() >= MAX_REVIEWS {
                known.clear();
            }
        }
        known.insert(key, (now + ttl, asked, who.clone()));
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
static LOOKUPS: Semaphore = Semaphore::const_new(MAX_LOOKUPS);
static LATER: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// A place among the second looks.
struct Later(String);

impl Later {
    fn take(node: &str) -> Option<Self> {
        let mut later = LATER.lock().unwrap();
        let mine = later.get(node).copied().unwrap_or(0);
        if mine >= MAX_LATER || later.values().sum::<usize>() >= MAX_LATER_ALL {
            return None;
        }
        later.insert(node.to_string(), mine + 1);
        Some(Later(node.to_string()))
    }
}

impl Drop for Later {
    fn drop(&mut self) {
        let mut later = LATER.lock().unwrap();
        match later.get_mut(&self.0) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                later.remove(&self.0);
            }
        }
    }
}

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
    let refuse = env("NODE_IDENTITY_REFUSE").is_some_and(|v| v == "true");
    info!(%account, refuse, "agent writes are checked against the node they come from");
    let _ = REVIEWER.set(Reviewer {
        client,
        url: format!("{api}/apis/authentication.k8s.io/v1/tokenreviews"),
        token: dir.join("token"),
        account,
        known: Mutex::default(),
        refuse,
        hasher: Default::default(),
    });
    Ok(())
}

/// How a pod is looked up. `None` when it has no name Kubernetes would allow:
/// that must not fail the lookup of the rest, and Postgres refuses a NUL.
fn named(ns: Option<&str>, name: Option<&str>) -> Option<(String, String)> {
    let (ns, name) = (ns.unwrap_or("").trim(), name.unwrap_or("").trim());
    let valid = |s: &str| {
        s.len() <= MAX_NAME
            && s.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    };
    if name.is_empty() || !valid(name) {
        return None;
    }
    // The write still reaches the data of whoever has the name.
    let ns = if valid(ns) { ns } else { "?" };
    Some((ns.to_string(), name.to_string()))
}

/// What a write is about.
#[derive(Debug, Clone, Default)]
pub struct About {
    node: Option<String>,
    /// Namespace and name. The namespace is empty when the write has none.
    pods: BTreeSet<(String, String)>,
    /// It is also about pods that cannot be looked up.
    unnamed: bool,
    /// It is about more than [`MAX_PODS`] pods, which are not kept.
    crowded: bool,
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
            let Some(pod) = named(ns, name) else {
                a.unnamed = true;
                continue;
            };
            a.pods.insert(pod);
            if a.pods.len() > MAX_PODS {
                a.pods.clear();
                a.crowded = true;
                break;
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
            if worth_logging("") {
                warn!("too many agent writes to check at once; some are not checked");
            }
            return count(Verdict::Skipped);
        };
        let (pool, about) = (pool.clone(), about());
        actix_web::rt::spawn(async move {
            let node = match reviewer.identify(&token).await {
                Identity::Node(n) => n,
                Identity::Not(v) => return count(v),
            };
            let (mut verdict, mut others) = judge(&pool, &node, &about).await;
            drop(permit);
            // The evaluator may not have reported a new pod yet. Another
            // node's name stays wrong.
            let may_change = matches!(verdict, Verdict::Other | Verdict::Unlocated)
                && !about.crowded
                && about.node.as_deref().is_none_or(|n| n == node);
            if let Some(_place) = may_change.then(|| Later::take(&node)).flatten() {
                tokio::time::sleep(SECOND_LOOK).await;
                (verdict, others) = judge(&pool, &node, &about).await;
            }
            conclude(&node, verdict, &others);
        });
    }
}

fn refused(why: &str) -> Error {
    let why = format!("{why} (broker.auth.nodeIdentity.refuse)");
    let r = HttpResponse::Forbidden().body(why.clone());
    actix_web::error::InternalError::from_response(why, r).into()
}

fn try_again() -> Error {
    let why = "could not check which node this comes from";
    let r = HttpResponse::ServiceUnavailable().body(why);
    actix_web::error::InternalError::from_response(why, r).into()
}

impl Agent {
    /// Like [`Agent::check`], and with `broker.auth.nodeIdentity.refuse` it
    /// refuses a write without a node token and one about another node. Rows
    /// about pods of another node are the caller's to keep out: they come back
    /// as [`Held`], for [`Held::retry`]. A pod that the evaluator has not seen
    /// yet is let through, as nothing says that it is another node's.
    pub async fn admit(
        self,
        pool: &web::Data<DbPool>,
        about: impl FnOnce() -> About,
    ) -> Result<Option<Held>, Error> {
        let Some(reviewer) = REVIEWER.get().filter(|r| r.refuse) else {
            self.check(pool, about);
            return Ok(None);
        };
        self.admitted_by(reviewer, pool, about()).await
    }

    async fn admitted_by(
        self,
        reviewer: &Reviewer,
        pool: &web::Data<DbPool>,
        about: About,
    ) -> Result<Option<Held>, Error> {
        let Some(token) = self.0 else {
            count(Verdict::NoToken);
            return Err(refused("this needs a node token"));
        };
        let Ok(_permit) = WAITING.try_acquire() else {
            count(Verdict::Skipped);
            return Err(try_again());
        };
        let node = match reviewer.identify(&token).await {
            Identity::Node(n) => n,
            Identity::Not(v) => {
                count(v);
                return Err(match v {
                    Verdict::Unavailable => try_again(),
                    _ => refused("the node token is not valid, or names no node"),
                });
            }
        };
        let (verdict, foreign) = judge(pool, &node, &about).await;
        match verdict {
            Verdict::Unavailable => {
                count(verdict);
                Err(try_again())
            }
            Verdict::Other if foreign.all.is_some() => {
                conclude(&node, verdict, &foreign);
                Err(refused("this is about another node"))
            }
            _ if foreign.shared => {
                count(Verdict::Shared);
                Err(refused(
                    "several nodes have a pod of this name: say its namespace",
                ))
            }
            Verdict::Other => Ok(Some(Held {
                place: Later::take(&node),
                node,
                pods: foreign.pods,
            })),
            _ => {
                count(verdict);
                Ok(None)
            }
        }
    }
}

/// What a write says that is not the agent's to say.
#[derive(Debug, Default, PartialEq)]
struct Foreign {
    /// Another node, or too many pods: then no part of the write is any good.
    all: Option<String>,
    pods: BTreeSet<(String, String)>,
    /// The others among them, seen on the agent's own node.
    own: BTreeSet<(String, String)>,
    /// A pod is named without its namespace, and another node has one of that
    /// name too. Which of them it is about cannot be told.
    shared: bool,
}

impl std::fmt::Display for Foreign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(all) = &self.all {
            return f.write_str(all);
        }
        let names: Vec<String> = self
            .pods
            .iter()
            .take(3)
            .map(|(ns, name)| format!("pod {ns}/{name}"))
            .collect();
        f.write_str(&names.join(", "))?;
        match self.pods.len().saturating_sub(3) {
            0 => Ok(()),
            n => write!(f, " and {n} more"),
        }
    }
}

fn conclude(node: &str, verdict: Verdict, foreign: &Foreign) {
    count(verdict);
    if verdict == Verdict::Other && worth_logging(node) {
        warn!(from = %node, about = %foreign, "an agent wrote about another node");
    }
}

/// The rows of a write that are about pods of another node, going by what the
/// evaluator has said so far. A pod that just moved is among them.
pub struct Held {
    node: String,
    pods: BTreeSet<(String, String)>,
    /// `None` when too much is waiting already: they are refused at once.
    place: Option<Later>,
}

impl Held {
    pub fn has(&self, ns: Option<&str>, name: Option<&str>) -> bool {
        named(ns, name).is_some_and(|p| self.pods.contains(&p))
    }

    /// Looks again later, and stores those that turn out to be the agent's own.
    /// `store` gets `rows` without the others.
    pub fn retry<T: Send + 'static>(
        mut self,
        pool: web::Data<DbPool>,
        rows: Vec<T>,
        of: impl Fn(&T) -> (Option<&str>, Option<&str>) + Send + 'static,
        store: impl FnOnce(&mut PgConnection, Vec<T>) -> Result<(), DbError> + Send + 'static,
    ) {
        let foreign = |pods| Foreign {
            pods,
            ..Default::default()
        };
        if self.place.is_none() || rows.len() > MAX_HELD {
            return conclude(&self.node, Verdict::Other, &foreign(self.pods));
        }
        actix_web::rt::spawn(async move {
            tokio::time::sleep(SECOND_LOOK).await;
            self.settle(pool, rows, of, store).await;
        });
    }

    async fn settle<T: Send + 'static>(
        &mut self,
        pool: web::Data<DbPool>,
        mut rows: Vec<T>,
        of: impl Fn(&T) -> (Option<&str>, Option<&str>),
        store: impl FnOnce(&mut PgConnection, Vec<T>) -> Result<(), DbError> + Send + 'static,
    ) {
        let about = About {
            pods: std::mem::take(&mut self.pods),
            ..Default::default()
        };
        let (verdict, found) = judge(&pool, &self.node, &about).await;
        conclude(&self.node, verdict, &found);
        if verdict == Verdict::Unavailable {
            return;
        }
        // "Nobody has seen it" was enough the first time. It is not for a pod
        // that was on another node.
        rows.retain(|r| named(of(r).0, of(r).1).is_some_and(|p| found.own.contains(&p)));
        if rows.is_empty() {
            return;
        }
        let stored = web::block(move || store(&mut *pool.get()?, rows)).await;
        if let Err(e) = stored.map_err(DbError::from).and_then(|r| r) {
            warn!(error = %e, from = %self.node, "could not store what an agent wrote about a pod new to its node");
        }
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

async fn judge(pool: &web::Data<DbPool>, node: &str, about: &About) -> (Verdict, Foreign) {
    let whole = |why| Foreign {
        all: Some(why),
        ..Default::default()
    };
    if let Some(n) = about.node.as_deref().filter(|n| *n != node) {
        let n: String = n.chars().take(MAX_NAME).collect();
        return (Verdict::Other, whole(format!("node {n}")));
    }
    if about.crowded {
        return (Verdict::Other, whole(format!("more than {MAX_PODS} pods")));
    }
    if about.pods.is_empty() {
        let v = if about.unnamed {
            Verdict::Unlocated
        } else {
            Verdict::Own
        };
        return (v, Foreign::default());
    }
    let (pool, node, a) = (pool.clone(), node.to_string(), about.clone());
    let Ok(_lookup) = LOOKUPS.acquire().await else {
        return (Verdict::Unavailable, Foreign::default());
    };
    let found = web::block(move || locate(&mut *pool.get()?, &node, &a.pods)).await;
    let Ok(Ok(found)) = found else {
        return (Verdict::Unavailable, Foreign::default());
    };
    let mut verdict = if about.unnamed {
        Verdict::Unlocated
    } else {
        Verdict::Own
    };
    let mut others = Foreign::default();
    for f in &found {
        let v = match f {
            f if !f.reporting => Verdict::Unlocated,
            f if f.here && f.elsewhere && f.namespace.is_empty() => Verdict::Shared,
            f if f.here => Verdict::Own,
            // Also when only a pod in another namespace has the name: that is
            // the one whose data a made-up namespace would reach.
            f if f.known || f.elsewhere => Verdict::Other,
            _ => Verdict::Unlocated,
        };
        let pod = || (f.namespace.clone(), f.name.clone());
        match v {
            Verdict::Other => drop(others.pods.insert(pod())),
            Verdict::Own => drop(others.own.insert(pod())),
            Verdict::Shared => others.shared = true,
            _ => {}
        }
        let rank = |v| match v {
            Verdict::Other => 3,
            Verdict::Shared => 2,
            Verdict::Unlocated => 1,
            _ => 0,
        };
        if rank(v) > rank(verdict) {
            verdict = v;
        }
    }
    (verdict, others)
}

/// Where the pods of a name are, going by the last hour.
#[derive(Debug, QueryableByName)]
struct Located {
    #[diesel(sql_type = Text)]
    namespace: String,
    #[diesel(sql_type = Text)]
    name: String,
    /// The evaluator is reporting at all.
    #[diesel(sql_type = Bool)]
    reporting: bool,
    /// This pod, or without a namespace any of the name, was on some node.
    #[diesel(sql_type = Bool)]
    known: bool,
    /// It was on the agent's node.
    #[diesel(sql_type = Bool)]
    here: bool,
    /// One of the name in another namespace was not on the agent's node.
    #[diesel(sql_type = Bool)]
    elsewhere: bool,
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
                EXISTS (SELECT 1 FROM pod_locations \
                    WHERE seen_at > timezone('UTC', NOW()) - make_interval(secs => $5)) AS reporting, \
                COALESCE(bool_or(l.name IS NOT NULL AND q.namespace IN ('', l.namespace)), false) AS known, \
                COALESCE(bool_or(l.here AND q.namespace IN ('', l.namespace)), false) AS here, \
                COALESCE(bool_or(NOT l.here AND q.namespace <> l.namespace), false) AS elsewhere \
         FROM unnest($1, $2) AS q(namespace, name) \
         LEFT JOIN (SELECT namespace, name, bool_or(node = $3) AS here FROM pod_locations \
              WHERE name = ANY($2) AND seen_at > timezone('UTC', NOW()) - make_interval(secs => $4) \
              GROUP BY 1, 2) l ON l.name = q.name \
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
