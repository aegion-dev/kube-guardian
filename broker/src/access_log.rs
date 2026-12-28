//! Who read a report, exported something, changed something, or was refused.
//!
//! [`crate::auth`] knows which token a request carried and how it ended, so it
//! notes the request here; a task writes the notes to the database every few
//! seconds. Off unless `ACCESS_LOG_DAYS` (how long entries are kept) is above
//! 0, and it needs tokens: without them there is nobody to tell apart.
//!
//! What an entry proves is the token. Everyone in the UI shares the frontend's
//! read token, so the user is what the frontend says ([`USER_HEADER`]): any
//! holder of a token can send that header. It is stored and shown as reported.
//!
//! The same request repeated within [`BUCKET_SECS`] is one entry with a count:
//! the UI refreshes its pages. At most [`MAX_ENTRIES`] different ones are kept
//! per bucket and broker, of which refusals can take [`MAX_REFUSED`], so a
//! flood cannot fill the disk or crowd out the rest. What does not fit is
//! counted in an entry of its own ([`LOST`]): the log never looks complete
//! when it is not. Entries not yet written are lost if the broker is killed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::http::{Method, StatusCode};
use actix_web::{get, web, HttpResponse, Responder};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use crate::read_budget::{cost_kib, ReadBudget};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// The signed-in user, set by the frontend when SSO is on.
pub const USER_HEADER: &str = "x-kguardian-user";

const BUCKET_SECS: i64 = 300;
const FLUSH_SECS: u64 = 5;
const MAX_ENTRIES: usize = 2000;
const MAX_REFUSED: usize = 500;
const MAX_KEEP_DAYS: i64 = 3660;
/// Bytes; they are part of a unique index, whose rows must stay under 2700.
const MAX_TARGET: usize = 512;
const MAX_USER: usize = 256;

pub const VIEW: &str = "view";
pub const EXPORT: &str = "export";
pub const CHANGE: &str = "change";
pub const REFUSED: &str = "refused";
/// Requests that did not fit and are not listed.
pub const LOST: &str = "lost";
const ACTIONS: [&str; 5] = [VIEW, EXPORT, CHANGE, REFUSED, LOST];

/// The routes that are logged for every token. A route that takes the read
/// token is here or in [`NOT_LOGGED`]; a test fails for one in neither.
const LOGGED: &[(&str, &str, &str)] = &[
    ("GET", "/compliance", VIEW),
    ("GET", "/compliance/results", VIEW),
    ("GET", "/compliance/history", VIEW),
    ("GET", "/vulnerabilities", VIEW),
    ("GET", "/vulnerabilities/{id}/exposure", VIEW),
    ("GET", "/images/{digest}/vulnerabilities", VIEW),
    ("GET", "/images/{digest}/sbom", VIEW),
    ("GET", "/images/{digest}/sbom/cyclonedx", EXPORT),
    ("GET", "/ci/scans", VIEW),
    ("GET", "/ci/scans/{id}", VIEW),
    ("POST", "/ci/scans", CHANGE),
    ("GET", "/workloads/{namespace}/{kind}/{name}/profile", VIEW),
    (
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/versions",
        VIEW,
    ),
    (
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/diff",
        VIEW,
    ),
    ("GET", "/workloads/{namespace}/{kind}/{name}/export", EXPORT),
    (
        "GET",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        EXPORT,
    ),
    (
        "POST",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        EXPORT,
    ),
];

/// Read routes that are not logged unless refused or read with the admin
/// token: what every page and kguardian's own components fetch on a timer.
#[cfg(test)]
const NOT_LOGGED: &[&str] = &[
    "/pod/traffic",
    "/pod/traffic/{name}",
    "/pod/info",
    "/pod/namespaces",
    "/pod/list/{node}",
    "/pod/name/{name}",
    "/pod/ip/{ip}",
    "/pod/syscalls/{name}",
    "/svc/info",
    "/svc/ip/{ip}",
    "/audit/verdicts",
    "/compute/latest",
    "/compute/history/{pod_uid}",
    "/compute/contention",
    "/compute/findings",
    "/compute/nodes",
    "/node/status",
    "/version",
    "/cluster/environment",
    "/seccomp/profiles",
    "/seccomp/profiles/{namespace}/{kind}/{name}",
    "/seccomp/profile-file/{namespace}/{kind}/{name}/{hash}",
    "/seccomp/denials",
    "/images",
    "/images/{digest}",
    "/workloads/{namespace}/{kind}/{name}/containers",
    "/workloads/{namespace}/{kind}/{name}/runtime",
    "/workloads/{namespace}/{kind}/{name}/capabilities",
    "/images/{digest}/runtime",
    "/workloads",
    // The evaluator reads this one on a timer.
    "/workloads/{namespace}/{kind}/{name}/profile/versions/{revision}",
    "/images/{digest}/attestation",
    "/attestations",
    "/attestations/running",
    "/attestations/policy",
    "/image-trust",
    "/catalog/coverage",
    "/catalog/status",
];

/// What to log a finished request as, if at all.
fn action(method: &Method, route: &str, status: StatusCode, admin: bool) -> Option<&'static str> {
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Some(REFUSED);
    }
    LOGGED
        .iter()
        .find(|(m, r, _)| *m == method.as_str() && *r == route)
        .map(|(_, _, a)| *a)
        // A person holds the admin token, so all it does is logged.
        .or_else(|| admin.then_some(if method == Method::GET { VIEW } else { CHANGE }))
}

/// At most `max` bytes, without control or invisible formatting characters.
fn tidy(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.trim().chars() {
        let hidden = c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
        let c = if hidden { '?' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// One request, as [`crate::auth`] saw it.
pub struct Seen<'a> {
    pub method: &'a Method,
    /// The route's pattern.
    pub route: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub status: StatusCode,
    /// Which token, `None` for no valid one.
    pub credential: Option<&'static str>,
    pub admin: bool,
    pub user: Option<&'a [u8]>,
    pub client: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    bucket: i64,
    action: &'static str,
    method: String,
    route: String,
    target: String,
    status: i32,
    credential: &'static str,
    user: String,
    client: String,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    /// Not in the database yet.
    pending: i64,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    /// Different entries per bucket, and how many of them are refusals. Not
    /// the [`LOST`] one.
    sizes: HashMap<i64, (usize, usize)>,
    /// The bucket of the [`LOST`] entry while there is no room at all.
    overflow: Option<i64>,
}

/// Cloned into each worker; the entries are shared.
#[derive(Clone, Default)]
pub struct AccessLog {
    keep_days: i64,
    state: Arc<Mutex<State>>,
}

impl AccessLog {
    /// `auth` is whether tokens are configured.
    pub fn from_env(auth: bool) -> Self {
        let days = std::env::var("ACCESS_LOG_DAYS").ok();
        Self::new(days.as_deref(), auth)
    }

    pub(crate) fn new(days: Option<&str>, auth: bool) -> Self {
        let keep_days = match days.map(str::trim).filter(|d| !d.is_empty()) {
            None => 0,
            Some(d) => d.parse::<i64>().unwrap_or_else(|_| {
                warn!(
                    value = d,
                    "ACCESS_LOG_DAYS is not a number; the access log is off"
                );
                0
            }),
        }
        .clamp(0, MAX_KEEP_DAYS);
        if keep_days > 0 && !auth {
            warn!("the access log is off: it needs broker tokens, and none is configured");
        }
        Self {
            keep_days: if auth { keep_days } else { 0 },
            state: Arc::default(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.keep_days > 0
    }

    pub fn note(&self, s: Seen<'_>) {
        self.note_at(s, Utc::now());
    }

    fn note_at(&self, s: Seen<'_>, now: DateTime<Utc>) {
        if !self.enabled() {
            return;
        }
        let Some(action) = action(s.method, s.route, s.status, s.admin) else {
            return;
        };
        // Without a valid token the caller chose every word: keep the route.
        let (target, user) = match s.credential {
            None => (String::new(), String::new()),
            Some(_) => {
                let ns = web::Query::<HashMap<String, String>>::from_query(s.query)
                    .ok()
                    .and_then(|q| q.get("namespace").cloned())
                    .filter(|n| !n.trim().is_empty());
                let target = match ns {
                    Some(n) => format!("{}?namespace={n}", s.path),
                    None => s.path.to_string(),
                };
                let user = String::from_utf8_lossy(s.user.unwrap_or_default());
                (tidy(&target, MAX_TARGET), tidy(&user, MAX_USER))
            }
        };
        let bucket = now.timestamp().div_euclid(BUCKET_SECS);
        self.add(
            Key {
                bucket,
                action,
                method: tidy(s.method.as_str(), 16),
                route: s.route.to_string(),
                target,
                status: s.status.as_u16().into(),
                credential: s.credential.unwrap_or("none"),
                user,
                client: tidy(&s.client, 64),
            },
            now,
        );
    }

    fn add(&self, key: Key, now: DateTime<Utc>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        let known = st.entries.contains_key(&key);
        let refused = key.action == REFUSED;
        let (all, refusals) = st.sizes.get(&key.bucket).copied().unwrap_or_default();
        // With the database away nothing leaves, so the whole is bounded too.
        let no_room = st.entries.len() >= 4 * MAX_ENTRIES;
        let key = if known {
            key
        } else if no_room || all >= MAX_ENTRIES || (refused && refusals >= MAX_REFUSED) {
            // One entry for all of an outage, so these cannot add up.
            let bucket = if no_room {
                *st.overflow.get_or_insert(key.bucket)
            } else {
                key.bucket
            };
            Key {
                bucket,
                action: LOST,
                method: String::new(),
                route: String::new(),
                target: String::new(),
                status: 0,
                credential: "none",
                user: String::new(),
                client: String::new(),
            }
        } else {
            let n = st.sizes.entry(key.bucket).or_default();
            n.0 += 1;
            n.1 += usize::from(refused);
            key
        };
        let e = st.entries.entry(key).or_insert(Entry {
            first: now,
            last: now,
            pending: 0,
        });
        e.last = e.last.max(now);
        e.pending += 1;
    }

    /// Write what is pending. On an error it stays pending.
    fn flush(&self, conn: &mut PgConnection, now: DateTime<Utc>) -> Result<usize, DbError> {
        let mut rows: Vec<(Key, Entry)> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.entries
                .iter()
                .filter(|(_, e)| e.pending > 0)
                .map(|(k, e)| (k.clone(), *e))
                .collect()
        };
        // The same order in every broker, so two cannot deadlock.
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        conn.transaction::<_, DbError, _>(|conn| {
            for (k, e) in &rows {
                sql_query(
                    "INSERT INTO access_log (bucket, first_at, last_at, count, action, method, \
                         route, target, status, credential, reported_user, client) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                     ON CONFLICT (bucket, action, method, route, target, status, credential, \
                         reported_user, client) DO UPDATE SET \
                         count = access_log.count + EXCLUDED.count, \
                         first_at = LEAST(access_log.first_at, EXCLUDED.first_at), \
                         last_at = GREATEST(access_log.last_at, EXCLUDED.last_at)",
                )
                .bind::<BigInt, _>(k.bucket)
                .bind::<Timestamp, _>(e.first.naive_utc())
                .bind::<Timestamp, _>(e.last.naive_utc())
                .bind::<BigInt, _>(e.pending)
                .bind::<Text, _>(k.action)
                .bind::<Text, _>(&k.method)
                .bind::<Text, _>(&k.route)
                .bind::<Text, _>(&k.target)
                .bind::<Integer, _>(k.status)
                .bind::<Text, _>(k.credential)
                .bind::<Text, _>(&k.user)
                .bind::<Text, _>(&k.client)
                .execute(conn)?;
            }
            Ok(())
        })?;
        let current = now.timestamp().div_euclid(BUCKET_SECS);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (k, e) in &rows {
            if let Some(m) = st.entries.get_mut(k) {
                m.pending -= e.pending;
            }
        }
        // This bucket's stay, so its limits count what is already written.
        st.entries
            .retain(|k, e| e.pending > 0 || k.bucket >= current);
        st.sizes.retain(|b, _| *b >= current);
        if st.entries.len() < 4 * MAX_ENTRIES {
            st.overflow = None;
        }
        Ok(rows.len())
    }

    /// Write what is pending now, for a shutdown.
    pub async fn flush_now(&self, pool: &DbPool) {
        if !self.enabled() {
            return;
        }
        let (log, pool) = (self.clone(), pool.clone());
        let r = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
            log.flush(&mut *pool.get()?, Utc::now())
        })
        .await;
        match r {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => warn!(error = %e, "could not write the access log; will retry"),
            Err(e) => warn!(error = %e, "access log task panicked"),
        }
    }
}

fn prune(conn: &mut PgConnection, days: i64) -> QueryResult<usize> {
    sql_query(
        "DELETE FROM access_log WHERE last_at < timezone('UTC', NOW()) - make_interval(days => $1)",
    )
    .bind::<Integer, _>(days as i32)
    .execute(conn)
}

/// Spawn the writer (every broker) and the hourly prune (leader only).
pub fn spawn(pool: DbPool, log: AccessLog) {
    info!(days = log.keep_days, "access log (days=0 means off)");
    if !log.enabled() {
        return;
    }
    let days = log.keep_days;
    let p = pool.clone();
    actix_web::rt::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(FLUSH_SECS)).await;
            log.flush_now(&p).await;
        }
    });
    actix_web::rt::spawn(async move {
        let mut cadence = crate::leader::Cadence::new("access log", Duration::from_secs(3600));
        loop {
            let p = pool.clone();
            cadence
                .pass(&pool, async move {
                    let r = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
                        Ok(prune(&mut *p.get()?, days)?)
                    })
                    .await;
                    if !matches!(r, Ok(Ok(_))) {
                        warn!(result = ?r, "access log prune failed");
                    }
                })
                .await;
            cadence.wait(&pool).await;
        }
    });
}

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    first_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    last_at: NaiveDateTime,
    #[diesel(sql_type = BigInt)]
    count: i64,
    #[diesel(sql_type = Text)]
    action: String,
    #[diesel(sql_type = Text)]
    method: String,
    #[diesel(sql_type = Text)]
    route: String,
    #[diesel(sql_type = Text)]
    target: String,
    #[diesel(sql_type = Integer)]
    status: i32,
    #[diesel(sql_type = Text)]
    credential: String,
    #[diesel(sql_type = Text)]
    reported_user: String,
    #[diesel(sql_type = Text)]
    client: String,
}

fn utc<S: serde::Serializer>(t: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    t.and_utc().serialize(s)
}

#[derive(Debug, Default, Deserialize)]
pub struct LogQuery {
    /// Entries last seen at or after this time, and before `until`.
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    action: Option<String>,
    user: Option<String>,
    limit: Option<i64>,
    /// `nextBefore` of the page before.
    before: Option<i64>,
}

const MAX_LIMIT: i64 = 1000;

/// Newest first.
fn list(conn: &mut PgConnection, q: &LogQuery, limit: i64) -> QueryResult<Vec<Row>> {
    sql_query(
        "SELECT id, first_at, last_at, count, action, method, route, target, status, credential, \
                reported_user, client \
         FROM access_log \
         WHERE ($1 IS NULL OR last_at >= $1) AND ($2 IS NULL OR last_at < $2) \
           AND ($3 IS NULL OR action = $3) AND ($4 IS NULL OR reported_user = $4) \
           AND ($5 IS NULL OR id < $5) \
         ORDER BY id DESC LIMIT $6",
    )
    .bind::<Nullable<Timestamp>, _>(q.since.map(|t| t.naive_utc()))
    .bind::<Nullable<Timestamp>, _>(q.until.map(|t| t.naive_utc()))
    .bind::<Nullable<Text>, _>(&q.action)
    .bind::<Nullable<Text>, _>(&q.user)
    .bind::<Nullable<BigInt>, _>(q.before)
    .bind::<BigInt, _>(limit)
    .load(conn)
}

/// The log, for the admin token only: it says what other people looked at.
#[get(
    "/access-log",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_access_log(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    log: Option<web::Data<AccessLog>>,
    query: web::Query<LogQuery>,
) -> actix_web::Result<impl Responder> {
    let q = query.into_inner();
    let bad = |m: &str| crate::workload_profile::error(StatusCode::BAD_REQUEST, "bad_request", m);
    if q.action.as_deref().is_some_and(|a| !ACTIONS.contains(&a)) {
        return Ok(bad("action is view, export, change, refused or lost"));
    }
    let limit = q.limit.unwrap_or(100);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Ok(bad("limit must be between 1 and 1000"));
    }
    let _permit = match budget.acquire(cost_kib(limit, 2048)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let items =
        web::block(move || -> Result<_, DbError> { Ok(list(&mut *pool.get()?, &q, limit)?) })
            .await?
            .map_err(crate::db_error_response)?;
    let next = (items.len() as i64 == limit).then(|| items.last().map(|r| r.id));
    let days = log.map_or(0, |l| l.keep_days);
    Ok(HttpResponse::Ok().json(json!({
        "enabled": days > 0, "keptDays": days, "items": items, "nextBefore": next.flatten(),
    })))
}

#[cfg(test)]
#[path = "access_log_tests.rs"]
mod tests;
