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
//! their views are one entry a day.
//!
//! Different entries are limited per bucket and broker, and in all
//! ([`MAX_ROWS`]), so a flood cannot fill the disk. The limits are in steps
//! ([`Sizes`]): one caller cannot use up the others' room, and views cannot
//! use up that of exports and changes. What does not fit is counted in a
//! [`LOST`] entry that names the caller where it can: the log never looks
//! complete when it is not. Entries not yet written are lost if the broker is
//! killed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::http::{header, Method, StatusCode};
use actix_web::{get, web, HttpResponse, Responder};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Bool, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use crate::api_keys::is_cluster;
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
/// Different entries per bucket: views and refusals without a token stop at
/// the first, exports and other refusals at the second, and changes at the
/// third. The admin token has the rest.
const MAX_VIEWS: usize = 1400;
const MAX_EXPORTS: usize = 1700;
const MAX_CHANGES: usize = 1850;
const MAX_ENTRIES: usize = 2000;
/// Of those, one caller's, the admin token aside. Views get least and refusals
/// less, so nobody can hide an export behind those.
const MAX_CALLER: usize = 500;
const MAX_CALLER_REFUSED: usize = 450;
const MAX_CALLER_VIEWS: usize = 400;
/// Refusals without a valid token, in all and from one address.
const MAX_STRANGERS: usize = 100;
const MAX_STRANGER: usize = 20;
/// One token's from one address, whatever users it names; exports and changes
/// get some on top, for the same reason.
const MAX_ADDRESS: usize = 1000;
const MAX_ADDRESS_MORE: usize = 200;
/// Callers with a [`LOST`] entry of their own. As many again get one without
/// the user, and the rest share one.
const MAX_NAMED_LOST: usize = 100;
/// Buckets from here on are days since 1970, not five minutes.
const DAILY: i64 = 1 << 40;
/// And from here on, hours: those of API keys. A program asks again and again,
/// and this way its entries take no room from anyone else's.
const HOURLY: i64 = 1 << 39;
/// Rows of API keys. From here on what they do is only counted, by key, and
/// from the second on not even that.
const KEY_ROWS: i64 = 300_000;
const KEY_MAX_ROWS: i64 = 350_000;
/// In memory, for when the database is away.
const MAX_WAITING: usize = 4 * MAX_ENTRIES;
/// In the database. From each of these on, less is listed: no refusals without
/// a valid token, no views, only changes, and only what the admin token does.
/// Older entries are not dropped for new ones, or a flood could erase what
/// came before it.
const STRANGER_ROWS: i64 = 300_000;
const VIEW_ROWS: i64 = 800_000;
const MAX_ROWS: i64 = 1_000_000;
const HARD_MAX_ROWS: i64 = 1_200_000;
/// The status of a request whose caller hung up before the answer.
pub const ABANDONED: u16 = 499;
static ON: AtomicBool = AtomicBool::new(false);
static ROWS: AtomicI64 = AtomicI64::new(0);
static LOST_TOTAL: AtomicU64 = AtomicU64::new(0);

const MAX_KEEP_DAYS: i64 = 3660;
/// Bytes; they are part of a unique index, whose rows must stay under 2700.
const MAX_TARGET: usize = 512;
pub(crate) const MAX_USER: usize = 256;

pub const VIEW: &str = "view";
pub const EXPORT: &str = "export";
pub const CHANGE: &str = "change";
pub const REFUSED: &str = "refused";
/// Requests that did not fit and are not listed.
pub const LOST: &str = "lost";
/// The credential of every API key; the user is the key's name (api_keys.rs).
pub const API_KEY: &str = "api-key";
/// [`crate::auth`]'s name for the admin token, and the one for no valid token.
const ADMIN: &str = "admin";
const NOBODY: &str = "none";
const ACTIONS: [&str; 5] = [VIEW, EXPORT, CHANGE, REFUSED, LOST];

/// The routes that are logged for every token. A route that takes the read
/// token is here or in [`NOT_LOGGED`]; a test fails for one in neither.
const LOGGED: &[(&str, &str, &str)] = &[
    // Who looked at the log is part of it.
    ("GET", "/access-log", VIEW),
    ("GET", "/api-keys", VIEW),
    ("POST", "/api-keys", CHANGE),
    ("DELETE", "/api-keys/{id}", CHANGE),
    ("PUT", "/ui-roles/{name}", CHANGE),
    ("DELETE", "/ui-roles/{name}", CHANGE),
    ("POST", "/scim/v2/Users", CHANGE),
    ("PUT", "/scim/v2/Users/{id}", CHANGE),
    ("PATCH", "/scim/v2/Users/{id}", CHANGE),
    ("DELETE", "/scim/v2/Users/{id}", CHANGE),
    ("POST", "/scim/v2/Groups", CHANGE),
    ("PUT", "/scim/v2/Groups/{id}", CHANGE),
    ("PATCH", "/scim/v2/Groups/{id}", CHANGE),
    ("DELETE", "/scim/v2/Groups/{id}", CHANGE),
    (
        "PUT",
        "/workloads/{namespace}/{kind}/{name}/follow-ups",
        CHANGE,
    ),
    (
        "POST",
        "/workloads/{namespace}/{kind}/{name}/follow-ups/comments",
        CHANGE,
    ),
    (
        "POST",
        "/workloads/{namespace}/{kind}/{name}/follow-ups/ticket",
        CHANGE,
    ),
    ("GET", "/attack-paths", VIEW),
    ("GET", "/compliance", VIEW),
    ("GET", "/compliance/exceptions", VIEW),
    ("GET", "/compliance/exceptions/{id}", VIEW),
    ("POST", "/compliance/exceptions", CHANGE),
    ("POST", "/compliance/exceptions/{id}/comments", CHANGE),
    ("POST", "/compliance/exceptions/{id}/withdraw", CHANGE),
    ("POST", "/compliance/exceptions/{id}/decision", CHANGE),
    ("GET", "/node/checks", VIEW),
    ("GET", "/node/packages", VIEW),
    ("GET", "/node/packages/{node}", VIEW),
    ("GET", "/compliance/results", VIEW),
    ("GET", "/compliance/history", VIEW),
    ("GET", "/vulnerabilities", VIEW),
    ("GET", "/audit/policies", EXPORT),
    ("GET", "/admission/images", VIEW),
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
    // For an API key everything is.
    "/api-key",
    // The UI's server reads it every 15 seconds.
    "/ui-roles",
    "/pod/traffic",
    "/pod/traffic/{name}",
    "/pod/policy/{name}",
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
    "/resources/recommendations",
    "/compute/nodes",
    "/node/status",
    "/setup",
    "/node/package-lists",
    "/node/package-lists/{id}",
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
    "/runtime/connection-rules",
    "/catalog/coverage",
    "/catalog/status",
    "/follow-ups",
    "/workloads/{namespace}/{kind}/{name}/follow-ups",
    "/workloads/{namespace}/{kind}/{name}/follow-ups/comments",
];

/// What to log a finished request as, if at all.
fn action(method: &Method, route: &str, status: StatusCode, all: bool) -> Option<&'static str> {
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Some(REFUSED);
    }
    LOGGED
        .iter()
        .find(|(m, r, _)| *m == method.as_str() && *r == route)
        .map(|(_, _, a)| *a)
        // A person holds the admin token, and somebody outside an API key, so
        // all they do is logged.
        .or_else(|| all.then_some(if method == Method::GET { VIEW } else { CHANGE }))
}

/// Whether `n` can be a namespace. Anything else is not worth storing.
fn is_namespace(n: &str) -> bool {
    n.len() <= 63
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// When the bucket of a row is over, in seconds since 1970, and a minute more
/// for a Broker that writes late. As [`over`], for the database.
pub(crate) const BUCKET_END_SQL: &str = "(CASE \
     WHEN bucket >= 1099511627776 THEN (bucket - 1099511627776 + 1) * 86400 \
     WHEN bucket >= 549755813888 THEN (bucket - 549755813888 + 1) * 3600 \
     ELSE (bucket + 1) * 300 END + 60)";

/// Whether a bucket is over.
pub(crate) fn over(bucket: i64, now: DateTime<Utc>) -> bool {
    match bucket.checked_sub(DAILY) {
        Some(day) if day >= 0 => day < now.timestamp().div_euclid(86_400),
        _ if bucket >= HOURLY => bucket - HOURLY < now.timestamp().div_euclid(3600),
        _ => bucket < now.timestamp().div_euclid(BUCKET_SECS),
    }
}

/// The method, or `OTHER`: callers can make them up.
fn known_method(m: &Method) -> &'static str {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .find(|k| *k == m.as_str())
        .unwrap_or("OTHER")
}

/// Who asks, as the UI's server reports it.
pub(crate) fn reported_user(req: &actix_web::HttpRequest) -> String {
    let user = req
        .headers()
        .get(USER_HEADER)
        .map_or(&b""[..], |v| v.as_bytes());
    tidy(&String::from_utf8_lossy(user), MAX_USER)
}

/// At most `max` bytes, without control or invisible formatting characters.
pub(crate) fn tidy(s: &str, max: usize) -> String {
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
    /// How full the table may be for this to be listed.
    fn most_rows(&self) -> i64 {
        match (self.credential, self.action) {
            (ADMIN, _) => i64::MAX,
            (NOBODY, _) => STRANGER_ROWS,
            (_, VIEW) => VIEW_ROWS,
            (_, CHANGE) => HARD_MAX_ROWS,
            _ => MAX_ROWS,
        }
    }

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
    /// By token and address: what the broker knows itself.
    addresses: HashMap<(&'static str, String), usize>,
    named_lost: usize,
}

impl Sizes {
    fn fits(&self, k: &Key) -> bool {
        if k.credential == ADMIN {
            return self.all < MAX_ENTRIES;
        }
        let address = (k.credential, k.client.clone());
        let from_there = self.addresses.get(&address).copied().unwrap_or_default();
        if k.credential == NOBODY {
            return self.all < MAX_VIEWS
                && self.strangers < MAX_STRANGERS
                && from_there < MAX_STRANGER;
        }
        // A component's day.
        if k.bucket >= DAILY {
            return self.all < MAX_VIEWS && from_there < MAX_ADDRESS;
        }
        let (all, own) = match k.action {
            VIEW => (MAX_VIEWS, MAX_CALLER_VIEWS),
            REFUSED => (MAX_EXPORTS, MAX_CALLER_REFUSED),
            EXPORT => (MAX_EXPORTS, MAX_CALLER),
            _ => (MAX_CHANGES, MAX_CALLER),
        };
        let address_most = match k.action {
            // They all come from the frontend. Which key it was is certain.
            _ if k.credential == API_KEY => usize::MAX,
            EXPORT | CHANGE => MAX_ADDRESS + MAX_ADDRESS_MORE,
            _ => MAX_ADDRESS,
        };
        let caller = (k.credential, k.user.clone(), k.client.clone());
        self.all < all
            && from_there < address_most
            && self.callers.get(&caller).copied().unwrap_or_default() < own
    }

    fn count(&mut self, k: &Key) {
        self.all += 1;
        self.strangers += usize::from(k.credential == NOBODY);
        let address = (k.credential, k.client.clone());
        *self.addresses.entry(address).or_default() += 1;
        let caller = (k.credential, k.user.clone(), k.client.clone());
        *self.callers.entry(caller).or_default() += 1;
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    sizes: HashMap<i64, Sizes>,
    /// The bucket of the [`LOST`] entry while memory is full.
    overflow: Option<i64>,
    /// Rows in the table when last counted, up to [`MAX_ROWS`].
    rows: i64,
    /// Those of API keys, up to [`KEY_MAX_ROWS`].
    key_rows: i64,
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

    pub fn keep_days(&self) -> i64 {
        self.keep_days
    }

    pub fn note(&self, s: Seen<'_>) {
        self.note_at(s, Utc::now());
    }

    fn note_at(&self, s: Seen<'_>, now: DateTime<Utc>) {
        if !self.enabled() {
            return;
        }
        let Some(action) = action(
            s.method,
            s.route,
            s.status,
            s.admin || s.credential == Some(API_KEY),
        ) else {
            return;
        };
        // Without a valid token the caller chose every word: keep the route.
        let (target, user) = match s.credential {
            None => (String::new(), String::new()),
            Some(_) => {
                let query = web::Query::<HashMap<String, String>>::from_query(s.query)
                    .map(web::Query::into_inner)
                    .unwrap_or_default();
                // A key on its way to another cluster: what it asks for there.
                let there = query
                    .get("cluster")
                    .filter(|_| s.route == "/api-key" && s.credential == Some(API_KEY))
                    .map(|c| {
                        let c = if is_cluster(c) { c } else { "(invalid)" };
                        let path = query.get("path").map_or("", String::as_str);
                        format!("/clusters/{c}{path}")
                    });
                let path = there.as_deref().unwrap_or(s.path);
                // Only a read uses it; elsewhere it could be anything.
                let ns = query
                    .get("namespace")
                    .map(|n| n.trim().to_string()) // as the handlers do
                    .filter(|n| s.method == Method::GET && !n.is_empty());
                let target = match ns {
                    Some(n) if is_namespace(&n) => format!("{path}?namespace={n}"),
                    Some(_) => format!("{path}?namespace=(invalid)"),
                    None => path.to_string(),
                };
                let user = String::from_utf8_lossy(s.user.unwrap_or_default());
                (tidy(&target, MAX_TARGET), tidy(&user, MAX_USER))
            }
        };
        // kguardian's components read the same things on a timer: their views
        // are one entry a day. Anyone with a token can pose as one, and gets
        // no more out of it than that.
        // No component has these tokens, so nobody hides behind one with them.
        let personal = matches!(
            s.credential,
            Some("audit" | "apikeys" | "exceptions" | "followups" | "roles" | "scim")
        );
        let evaluator = s.component == Some(b"evaluator") && !s.admin && !personal;
        let component = evaluator
            || matches!(
                s.credential,
                Some("ingest" | "supplychain" | "catalog" | "rbac")
            );
        let user = if evaluator && s.credential.is_some() {
            "component:evaluator".to_string()
        } else {
            user
        };
        let bucket = if s.credential == Some(API_KEY) {
            HOURLY + now.timestamp().div_euclid(3600)
        } else if component && action == VIEW {
            DAILY + now.timestamp().div_euclid(86_400)
        } else {
            now.timestamp().div_euclid(BUCKET_SECS)
        };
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

    fn add(&self, mut key: Key, now: DateTime<Utc>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        // No room left in the day: list it like anyone's.
        if key.bucket >= DAILY
            && !st.entries.contains_key(&key)
            && !st.sizes.entry(key.bucket).or_default().fits(&key)
        {
            key.bucket = now.timestamp().div_euclid(BUCKET_SECS);
        }
        let sizes = st.sizes.entry(key.bucket).or_default();
        let key = if st.entries.contains_key(&key) {
            key
        } else if st.entries.len() >= MAX_WAITING {
            // One for all of an outage, so these cannot add up.
            Key::lost(*st.overflow.get_or_insert(key.bucket))
        } else if st.rows < key.most_rows()
            && (key.credential != API_KEY || st.key_rows < KEY_ROWS)
            && sizes.fits(&key)
        {
            sizes.count(&key);
            key
        } else if key.credential == NOBODY
            || st.rows >= VIEW_ROWS
            || (key.credential == API_KEY && st.key_rows >= KEY_MAX_ROWS)
        {
            // Strangers must not use up the named ones, nor any the disk.
            Key::lost(key.bucket)
        } else {
            let named = Key {
                target: key.action.to_string(),
                credential: key.credential,
                user: key.user,
                client: key.client,
                ..Key::lost(key.bucket)
            };
            let address = Key {
                user: String::new(),
                ..named.clone()
            };
            if st.entries.contains_key(&named) {
                named
            } else if sizes.named_lost < MAX_NAMED_LOST {
                sizes.named_lost += 1;
                named
            } else if st.entries.contains_key(&address) {
                address
            } else if sizes.named_lost < 2 * MAX_NAMED_LOST {
                sizes.named_lost += 1;
                address
            } else {
                Key::lost(key.bucket)
            }
        };
        if key.action == LOST {
            LOST_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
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
        let mut trouble = None;
        if let Err(e) = conn.transaction(|c| rows.iter().try_for_each(|(k, e)| write(c, k, e))) {
            // One entry the database cannot hold must not stop the others.
            // Any other trouble does: it can pass, so the rest stay pending.
            let mut ok = Vec::new();
            for (k, e) in rows {
                match conn.transaction(|c| write(c, &k, &e)) {
                    Ok(()) => ok.push((k, e)),
                    Err(err) if refused(&err) => bad.push((k, e)),
                    Err(err) => {
                        trouble = Some(err);
                        break;
                    }
                }
            }
            warn!(error = %e, refused = bad.len(), "could not write the access log in one go; entries the database refused are counted as lost");
            rows = ok;
        }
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
            LOST_TOTAL.fetch_add(e.pending as u64, Ordering::Relaxed);
        }
        // This bucket's stay, so its limits count what is already written.
        st.entries
            .retain(|k, e| e.pending > 0 || !over(k.bucket, now));
        st.sizes.retain(|b, _| !over(*b, now));
        if st.entries.len() < MAX_WAITING {
            st.overflow = None;
        }
        trouble.map_or(Ok(rows.len()), |e| Err(e.into()))
    }

    /// See whether the table has room.
    fn measure(&self, conn: &mut PgConnection) -> Result<(), DbError> {
        #[derive(QueryableByName)]
        struct N {
            #[diesel(sql_type = BigInt)]
            n: i64,
        }
        let n: N = sql_query("SELECT COUNT(*) AS n FROM (SELECT 1 FROM access_log LIMIT $1) t")
            .bind::<BigInt, _>(HARD_MAX_ROWS)
            .get_result(conn)?;
        let of_keys: N = sql_query(
            "SELECT COUNT(*) AS n FROM (SELECT 1 FROM access_log WHERE credential = $1 LIMIT $2) t",
        )
        .bind::<Text, _>(API_KEY)
        .bind::<BigInt, _>(KEY_MAX_ROWS)
        .get_result(conn)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if of_keys.n >= KEY_ROWS && st.key_rows < KEY_ROWS {
            warn!(
                rows = of_keys.n,
                "the access log has as many entries of API keys as it takes: what they do is only counted until old entries expire"
            );
        }
        st.key_rows = of_keys.n;
        for (limit, what) in [
            (STRANGER_ROWS, "refusals without a valid token are"),
            (VIEW_ROWS, "views are too"),
            (MAX_ROWS, "everything but changes is"),
            (HARD_MAX_ROWS, "everything not done with the admin token is"),
        ] {
            if n.n >= limit && st.rows < limit {
                warn!(
                    rows = n.n,
                    "the access log is filling up: {what} only counted until old entries expire; lower ACCESS_LOG_DAYS to make room"
                );
            }
        }
        st.rows = n.n;
        ROWS.store(n.n, Ordering::Relaxed);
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
                log.measure(&mut conn)?;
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

/// Whether the database will never take this entry: a constraint, or a
/// character its encoding does not have.
fn refused(e: &diesel::result::Error) -> bool {
    use diesel::result::{DatabaseErrorKind as K, Error::DatabaseError};
    match e {
        DatabaseError(K::CheckViolation | K::NotNullViolation, _) => true,
        DatabaseError(K::Unknown, i) => i.message().contains("encoding"),
        _ => false,
    }
}

/// For `/metrics`: a log that fills up or leaves things out should be seen.
pub fn render_metrics() -> String {
    if !ON.load(Ordering::Relaxed) {
        return String::new();
    }
    format!(
        "# HELP kguardian_access_log_rows Entries in the access log, counted up to {HARD_MAX_ROWS}\n\
         # TYPE kguardian_access_log_rows gauge\n\
         kguardian_access_log_rows {}\n\
         # HELP kguardian_access_log_lost_total Requests counted but not listed in the access log\n\
         # TYPE kguardian_access_log_lost_total counter\n\
         kguardian_access_log_lost_total {}\n",
        ROWS.load(Ordering::Relaxed),
        LOST_TOTAL.load(Ordering::Relaxed)
    )
}

fn write(conn: &mut PgConnection, k: &Key, e: &Entry) -> QueryResult<()> {
    sql_query(
        "INSERT INTO access_log (bucket, first_at, last_at, count, action, method, \
             route, target, status, credential, reported_user, client) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (bucket, action, method, route, target, status, credential, \
             reported_user, client) DO UPDATE SET \
             count = access_log.count + EXCLUDED.count, \
             first_at = CASE WHEN access_log.sending > 0 THEN access_log.first_at \
                 ELSE LEAST(access_log.first_at, EXCLUDED.first_at) END, \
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

/// `forwarding`: what was not sent on yet (access_log_forward.rs) stays for a
/// day more. How many were deleted, and how many of them unsent.
fn prune(conn: &mut PgConnection, days: i64, forwarding: bool) -> QueryResult<(i64, i64)> {
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
        #[diesel(sql_type = BigInt)]
        unsent: i64,
    }
    let r = sql_query(
        "WITH d AS (DELETE FROM access_log \
             WHERE last_at < timezone('UTC', NOW()) - make_interval(days => $1) \
               AND (NOT $2 OR count <= forwarded \
                    OR last_at < timezone('UTC', NOW()) - make_interval(days => $1 + 1)) \
             RETURNING count > forwarded AS unsent) \
         SELECT COUNT(*) AS n, COUNT(*) FILTER (WHERE unsent) AS unsent FROM d",
    )
    .bind::<Integer, _>(days as i32)
    .bind::<Bool, _>(forwarding)
    .get_result::<N>(conn)?;
    Ok((r.n, r.unsent))
}

/// Spawn the writer (every broker) and the hourly prune (leader only).
pub fn spawn(pool: DbPool, log: AccessLog) {
    info!(enabled = log.enabled(), days = log.keep_days, "access log");
    let days = log.keep_days;
    ON.store(log.enabled(), Ordering::Relaxed);
    if log.enabled() {
        let p = pool.clone();
        actix_web::rt::spawn(async move {
            loop {
                // The table is counted once per sixty writes.
                for n in 0..60 {
                    log.pass(&p, n == 0).await;
                    tokio::time::sleep(Duration::from_secs(FLUSH_SECS)).await;
                }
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
                    let on = crate::access_log_forward::is_on();
                    let r = tokio::task::spawn_blocking(move || -> Result<_, DbError> {
                        Ok(prune(&mut *p.get()?, days, on)?)
                    })
                    .await;
                    match r {
                        Ok(Ok((_, unsent))) if on && unsent > 0 => {
                            crate::access_log_forward::expired(unsent as u64);
                            warn!(
                                entries = unsent,
                                "access log entries were deleted before they could be sent on"
                            );
                        }
                        Ok(Ok(_)) => {}
                        r => warn!(result = ?r, "access log prune failed"),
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

/// The log, for the audit and the admin token: it says what other people
/// looked at.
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
            "the access log is only readable with the audit or admin token, and broker auth is off",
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
    // Not for the disk of a browser.
    let mut ok = HttpResponse::Ok();
    ok.insert_header((header::CACHE_CONTROL, "no-store"));
    Ok(ok.json(json!({
        "enabled": on, "keptDays": days, "lost": lost, "items": items, "nextBefore": next.flatten(),
    })))
}

#[cfg(test)]
#[path = "access_log_tests.rs"]
mod tests;
