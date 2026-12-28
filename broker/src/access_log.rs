//! Who read a report, exported something, changed something, or was refused.
//!
//! [`crate::auth`] knows which token a request carried and how it ended, so it
//! notes the request here; a task writes the notes to the database every few
//! seconds. Off unless `ACCESS_LOG_ENABLED` is true, and it needs tokens:
//! without them there is nobody to tell apart. Entries go after
//! `ACCESS_LOG_DAYS` (default 365), also once the log is turned off.
//!
//! What an entry proves is the token. Everyone in the UI shares the frontend's
//! read token, so the user is what the frontend says ([`USER_HEADER`]): any
//! holder of a token can send that header. It is stored and shown as reported.
//!
//! The same request repeated within [`BUCKET_SECS`] is one entry with a count:
//! the UI refreshes its pages. kguardian's own components read on a timer, so
//! their views are one entry per route, without which workload.
//!
//! Different entries are limited per bucket and broker, and in all
//! ([`MAX_ROWS`]), so a flood cannot fill the disk. The limits are in steps
//! ([`Sizes`]): one caller cannot use up the others' room, and views cannot
//! use up that of exports and changes. What does not fit is counted in a
//! [`LOST`] entry that names the caller where it can: the log never looks
//! complete when it is not. Entries not yet written are lost if the broker is
//! killed.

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

use crate::auth::AuthConfig;
use crate::read_budget::{cost_kib, ReadBudget};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// The signed-in user, set by the frontend when SSO is on.
pub const USER_HEADER: &str = "x-kguardian-user";

/// The kguardian component asking, set by it. Not from the UI.
pub const COMPONENT_HEADER: &str = "x-kguardian-component";

const BUCKET_SECS: i64 = 300;
const FLUSH_SECS: u64 = 5;
const DEFAULT_KEEP_DAYS: i64 = 365;
/// Different entries per bucket: views and refusals stop at the first,
/// exports at the second, and changes and the admin token have the rest.
const MAX_VIEWS: usize = 1400;
const MAX_EXPORTS: usize = 1700;
const MAX_ENTRIES: usize = 2000;
/// Of those, one caller's, the admin token aside. Views get less, so nobody
/// can hide an export or a refusal behind their own views.
const MAX_CALLER: usize = 500;
const MAX_CALLER_VIEWS: usize = 400;
/// Refusals without a valid token, in all and from one address.
const MAX_STRANGERS: usize = 250;
const MAX_STRANGER: usize = 50;
/// Callers with a [`LOST`] entry of their own; the rest share one.
const MAX_NAMED_LOST: usize = 100;
/// In memory, for when the database is away.
const MAX_WAITING: usize = 4 * MAX_ENTRIES;
/// In the database. Beyond it only changes are listed: older entries are not
/// dropped for new ones, or a flood could erase what came before it.
const MAX_ROWS: i64 = 1_000_000;
/// The status of a request whose caller hung up before the answer.
pub const ABANDONED: u16 = 499;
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
/// [`crate::auth`]'s name for the admin token, and the one for no valid token.
const ADMIN: &str = "admin";
const NOBODY: &str = "none";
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
        "/workloads/{namespace}/{kind}/{name}/profile/versions/{revision}",
        VIEW,
    ),
    (
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/diff",
        VIEW,
    ),
    ("GET", "/seccomp/profiles/{namespace}/{kind}/{name}", VIEW),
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
    "/seccomp/profile-file/{namespace}/{kind}/{name}/{hash}",
    "/seccomp/denials",
    "/images",
    "/images/{digest}",
    "/workloads/{namespace}/{kind}/{name}/containers",
    "/workloads/{namespace}/{kind}/{name}/runtime",
    "/workloads/{namespace}/{kind}/{name}/capabilities",
    "/images/{digest}/runtime",
    "/workloads",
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

/// The method, or `OTHER`: callers can make them up.
fn known_method(m: &Method) -> &'static str {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .find(|k| *k == m.as_str())
        .unwrap_or("OTHER")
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
    pub component: Option<&'a [u8]>,
    pub client: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    bucket: i64,
    action: &'static str,
    method: &'static str,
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

impl Key {
    /// The entry that counts what is not listed. `target` says as what it
    /// would have been.
    fn lost(bucket: i64) -> Self {
        Key {
            bucket,
            action: LOST,
            method: "",
            route: String::new(),
            target: String::new(),
            status: 0,
            credential: "none",
            user: String::new(),
            client: String::new(),
        }
    }
}

/// How many different entries a bucket has. A [`LOST`] one is not counted in
/// `all`.
#[derive(Default)]
struct Sizes {
    all: usize,
    strangers: usize,
    /// By token, reported user and address.
    callers: HashMap<(&'static str, String, String), usize>,
    named_lost: usize,
}

impl Sizes {
    fn fits(&self, k: &Key) -> bool {
        let admin = k.credential == ADMIN;
        let most = match k.action {
            CHANGE => MAX_ENTRIES,
            _ if admin => MAX_ENTRIES,
            EXPORT => MAX_EXPORTS,
            _ => MAX_VIEWS,
        };
        let caller = (k.credential, k.user.clone(), k.client.clone());
        let used = self.callers.get(&caller).copied().unwrap_or_default();
        let stranger = k.credential == NOBODY;
        let own = match k.action {
            _ if stranger => MAX_STRANGER,
            VIEW => MAX_CALLER_VIEWS,
            _ => MAX_CALLER,
        };
        self.all < most && (admin || used < own) && (!stranger || self.strangers < MAX_STRANGERS)
    }

    fn count(&mut self, k: &Key) {
        self.all += 1;
        self.strangers += usize::from(k.credential == NOBODY);
        *self
            .callers
            .entry((k.credential, k.user.clone(), k.client.clone()))
            .or_default() += 1;
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    sizes: HashMap<i64, Sizes>,
    /// The bucket of the [`LOST`] entry while memory is full.
    overflow: Option<i64>,
    /// The table holds [`MAX_ROWS`].
    table_full: bool,
}

/// Cloned into each worker; the entries are shared.
#[derive(Clone, Default)]
pub struct AccessLog {
    on: bool,
    keep_days: i64,
    state: Arc<Mutex<State>>,
    /// Held while writing: two at once would write the same entries twice.
    writing: Arc<Mutex<()>>,
}

impl AccessLog {
    /// `auth` is whether tokens are configured.
    pub fn from_env(auth: bool) -> Self {
        let var = |k: &str| std::env::var(k).ok();
        Self::new(
            var("ACCESS_LOG_ENABLED").is_some_and(|v| v.trim().eq_ignore_ascii_case("true")),
            var("ACCESS_LOG_DAYS").as_deref(),
            auth,
        )
    }

    pub(crate) fn new(on: bool, days: Option<&str>, auth: bool) -> Self {
        if on && !auth {
            warn!("the access log is off: it needs broker tokens, and none is configured");
        }
        let keep_days = match days.map(str::trim).filter(|d| !d.is_empty()) {
            None => DEFAULT_KEEP_DAYS,
            Some(d) => match d.parse::<i64>() {
                Ok(n) if n >= 1 => n.min(MAX_KEEP_DAYS),
                _ => {
                    warn!(
                        value = d,
                        default = DEFAULT_KEEP_DAYS,
                        "ACCESS_LOG_DAYS is not a number of days; using the default"
                    );
                    DEFAULT_KEEP_DAYS
                }
            },
        };
        Self {
            on: on && auth,
            keep_days,
            ..Self::default()
        }
    }

    pub fn enabled(&self) -> bool {
        self.on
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
        let part_of_us = s
            .component
            .map(|c| format!("component:{}", String::from_utf8_lossy(c)));
        let (target, user) = match s.credential {
            None => (String::new(), String::new()),
            // They read everything, on a timer. These tokens are not for people.
            Some(c)
                if action == VIEW
                    && (part_of_us.is_some()
                        || matches!(c, "ingest" | "supplychain" | "catalog" | "rbac")) =>
            {
                let user = part_of_us.unwrap_or_default();
                (String::new(), tidy(&user, MAX_USER))
            }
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
                method: known_method(s.method),
                route: s.route.to_string(),
                target,
                status: s.status.as_u16().into(),
                credential: s.credential.unwrap_or(NOBODY),
                user,
                client: tidy(&s.client, 64),
            },
            now,
        );
    }

    fn add(&self, key: Key, now: DateTime<Utc>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        let sizes = st.sizes.entry(key.bucket).or_default();
        let key = if st.entries.contains_key(&key) {
            key
        } else if st.entries.len() >= MAX_WAITING {
            // One for all of an outage, so these cannot add up.
            Key::lost(*st.overflow.get_or_insert(key.bucket))
        } else if st.table_full && key.action != CHANGE {
            Key::lost(key.bucket)
        } else if sizes.fits(&key) {
            sizes.count(&key);
            key
        } else {
            let named = Key {
                target: key.action.to_string(),
                credential: key.credential,
                user: key.user,
                client: key.client,
                ..Key::lost(key.bucket)
            };
            if st.entries.contains_key(&named) {
                named
            } else if sizes.named_lost < MAX_NAMED_LOST {
                sizes.named_lost += 1;
                named
            } else {
                Key::lost(key.bucket)
            }
        };
        let e = st.entries.entry(key).or_insert(Entry {
            first: now,
            last: now,
            pending: 0,
        });
        e.last = e.last.max(now);
        e.pending += 1;
    }

    /// Write what is pending. On an error it stays pending. (If a commit
    /// succeeds but its answer is lost, those entries are counted twice.)
    fn flush(&self, conn: &mut PgConnection, now: DateTime<Utc>) -> Result<usize, DbError> {
        let _one = self.writing.lock().unwrap_or_else(|e| e.into_inner());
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
        let mut bad = Vec::new();
        if let Err(e) = conn.transaction(|c| rows.iter().try_for_each(|(k, e)| write(c, k, e))) {
            // One entry the database cannot hold must not stop the others.
            // When none can be written it is the database.
            let (ok, failed): (Vec<_>, Vec<_>) = rows
                .into_iter()
                .partition(|(k, e)| conn.transaction(|c| write(c, k, e)).is_ok());
            if ok.is_empty() {
                return Err(e.into());
            }
            warn!(error = %e, entries = failed.len(), "access log entries the database refused; counted as lost");
            (rows, bad) = (ok, failed);
        }
        let current = now.timestamp().div_euclid(BUCKET_SECS);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        for (k, e) in rows.iter().chain(&bad) {
            if let Some(m) = st.entries.get_mut(k) {
                m.pending -= e.pending;
            }
        }
        for (k, e) in &bad {
            let l = st
                .entries
                .entry(Key::lost(k.bucket))
                .or_insert(Entry { pending: 0, ..*e });
            l.pending += e.pending;
        }
        // This bucket's stay, so its limits count what is already written.
        st.entries
            .retain(|k, e| e.pending > 0 || k.bucket >= current);
        st.sizes.retain(|b, _| *b >= current);
        if st.entries.len() < MAX_WAITING {
            st.overflow = None;
        }
        Ok(rows.len())
    }

    /// See whether the table has room.
    fn measure(&self, conn: &mut PgConnection, max: i64) -> Result<(), DbError> {
        #[derive(QueryableByName)]
        struct N {
            #[diesel(sql_type = BigInt)]
            n: i64,
        }
        let n: N = sql_query("SELECT COUNT(*) AS n FROM (SELECT 1 FROM access_log LIMIT $1) t")
            .bind::<BigInt, _>(max)
            .get_result(conn)?;
        let full = n.n >= max;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if full && !st.table_full {
            warn!(
                rows = max,
                "the access log is full: only changes are listed until old entries expire; lower ACCESS_LOG_DAYS to make room"
            );
        }
        st.table_full = full;
        Ok(())
    }

    /// Write what is pending now, for a shutdown.
    pub async fn flush_now(&self, pool: &DbPool) {
        self.pass(pool, false).await;
    }

    async fn pass(&self, pool: &DbPool, measure: bool) {
        if !self.enabled() {
            return;
        }
        let (log, pool) = (self.clone(), pool.clone());
        let r = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
            let mut conn = pool.get()?;
            if measure {
                log.measure(&mut conn, MAX_ROWS)?;
            }
            log.flush(&mut conn, Utc::now())
        })
        .await;
        match r {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => warn!(error = %e, "could not write the access log; will retry"),
            Err(e) => warn!(error = %e, "access log task panicked"),
        }
    }
}

fn write(conn: &mut PgConnection, k: &Key, e: &Entry) -> QueryResult<()> {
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
    .bind::<Text, _>(k.method)
    .bind::<Text, _>(&k.route)
    .bind::<Text, _>(&k.target)
    .bind::<Integer, _>(k.status)
    .bind::<Text, _>(k.credential)
    .bind::<Text, _>(&k.user)
    .bind::<Text, _>(&k.client)
    .execute(conn)
    .map(drop)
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
    info!(enabled = log.enabled(), days = log.keep_days, "access log");
    let days = log.keep_days;
    if log.enabled() {
        let p = pool.clone();
        actix_web::rt::spawn(async move {
            for n in 0u64.. {
                log.pass(&p, n % 60 == 0).await;
                tokio::time::sleep(Duration::from_secs(FLUSH_SECS)).await;
            }
        });
    }
    // Also when off: what it holds is personal data.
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

/// Requests in that time that are not listed, whatever else is asked for: a
/// filtered list must not look complete either.
fn lost(conn: &mut PgConnection, q: &LogQuery) -> QueryResult<i64> {
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    sql_query(
        "SELECT COALESCE(SUM(count), 0)::bigint AS n FROM access_log WHERE action = 'lost' \
           AND ($1 IS NULL OR last_at >= $1) AND ($2 IS NULL OR last_at < $2)",
    )
    .bind::<Nullable<Timestamp>, _>(q.since.map(|t| t.naive_utc()))
    .bind::<Nullable<Timestamp>, _>(q.until.map(|t| t.naive_utc()))
    .get_result::<N>(conn)
    .map(|r| r.n)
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
    auth: Option<web::Data<AuthConfig>>,
    query: web::Query<LogQuery>,
) -> actix_web::Result<impl Responder> {
    // With auth off the middleware lets everyone through, and the table can
    // still hold what was logged before.
    if !auth.is_some_and(|a| a.enabled()) {
        return Ok(crate::workload_profile::error(
            StatusCode::FORBIDDEN,
            "auth_disabled",
            "the access log is only readable with the admin token, and broker auth is off",
        ));
    }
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
    let (items, lost) = web::block(move || -> Result<_, DbError> {
        let mut conn = pool.get()?;
        Ok((list(&mut conn, &q, limit)?, lost(&mut conn, &q)?))
    })
    .await?
    .map_err(crate::db_error_response)?;
    let next = (items.len() as i64 == limit).then(|| items.last().map(|r| r.id));
    let (on, days) = log.map_or((false, 0), |l| (l.enabled(), l.keep_days));
    Ok(HttpResponse::Ok().json(json!({
        "enabled": on, "keptDays": days, "lost": lost, "items": items, "nextBefore": next.flatten(),
    })))
}

#[cfg(test)]
#[path = "access_log_tests.rs"]
mod tests;
