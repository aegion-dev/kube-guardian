//! Sends the access log on to a SIEM over HTTP.
//!
//! An entry is sent when it is new, and once more with the repeats when its
//! time is over ([`crate::access_log`] counts repeats for five minutes, an
//! hour or a day). `count` is what was not sent before, so adding them up is
//! right. How much of it is on its way is stored first (`sending`), and that it
//! arrived afterwards (`forwarded`). Whatever goes wrong in between, a second
//! Broker sending too included, repeats the same numbers under the same `id`.
//!
//! Rows are only ever locked with SKIP LOCKED: the log writes them in another
//! order, and waiting for each other would be a deadlock.
//!
//! What the receiver does not take waits until the log forgets it, a day after
//! `ACCESS_LOG_DAYS`, and `/metrics` says how much waits. The leader sends,
//! and the first time everything the log still has.
//!
//! - `ACCESS_LOG_FORWARD_ENABLED`: `true` when it is meant to be on. A mistake
//!   in the rest then shows on `/metrics` too.
//! - `ACCESS_LOG_FORWARD_URL`: where to POST. Never logged, since some
//!   receivers have their key in it.
//! - `ACCESS_LOG_FORWARD_FORMAT`: `json` (an array, the default), `ndjson` (one
//!   object a line) or `splunk` (HTTP Event Collector).
//! - `ACCESS_LOG_FORWARD_TOKEN`: optional, sent as `Authorization: Bearer`, or
//!   `Splunk` for that format.
//! - `ACCESS_LOG_FORWARD_HEADER`: the header for the token, which is then all
//!   that is in it. For `DD-API-KEY`, or `Authorization` with a word before it
//!   that is neither of those.
//! - `ACCESS_LOG_FORWARD_CLUSTER`: a name for this cluster in every entry.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Integer, Text, Timestamp};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};
use tracing::{error, info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const PASS_INTERVAL: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Entries in one message, and messages in one pass.
const BATCH: usize = 500;
const MESSAGES: usize = 40;
/// Counted at most, so that a long outage does not make every pass slow.
const MAX_WAITING: i64 = 100_000;
/// Entries the receiver refuses even alone are left out for a while, so that
/// they do not hold up the rest.
const MAX_REFUSED: usize = 100;
const TRY_REFUSED_AGAIN: Duration = Duration::from_secs(3600);

static ON: AtomicBool = AtomicBool::new(false);
/// Set up right, and the last message was taken.
static WORKS: AtomicBool = AtomicBool::new(false);
static EXPIRED: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static WAITING: AtomicI64 = AtomicI64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Ndjson,
    Splunk,
}

#[derive(Clone)]
struct Config {
    url: reqwest::Url,
    format: Format,
    auth: Option<(HeaderName, HeaderValue)>,
    cluster: Option<String>,
}

impl Config {
    /// `Ok(None)` when it is off. The error has neither the URL nor the token.
    fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, &'static str> {
        let get = |k: &str| {
            get(&format!("ACCESS_LOG_FORWARD_{k}"))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        match get("ENABLED").as_deref() {
            Some("true") => {}
            None | Some("false") => return Ok(None),
            Some(_) => return Err("ACCESS_LOG_FORWARD_ENABLED must be true or false"),
        }
        let url = get("URL").ok_or("ACCESS_LOG_FORWARD_URL is empty")?;
        let url = reqwest::Url::parse(&url)
            .ok()
            .filter(|u| matches!(u.scheme(), "https" | "http") && u.has_host())
            .ok_or("ACCESS_LOG_FORWARD_URL is not an http(s) URL")?;
        let format = match get("FORMAT").as_deref() {
            None | Some("json") => Format::Json,
            Some("ndjson") => Format::Ndjson,
            Some("splunk") => Format::Splunk,
            Some(_) => return Err("ACCESS_LOG_FORWARD_FORMAT must be json, ndjson or splunk"),
        };
        let (name, word) = match (get("HEADER"), format) {
            (None, Format::Splunk) => (AUTHORIZATION, "Splunk "),
            (None, _) => (AUTHORIZATION, "Bearer "),
            (Some(h), _) => (
                HeaderName::from_bytes(h.as_bytes())
                    .map_err(|_| "ACCESS_LOG_FORWARD_HEADER is not the name of a header")?,
                "",
            ),
        };
        let auth = match get("TOKEN") {
            None => None,
            Some(t) => {
                let mut v = HeaderValue::from_str(&format!("{word}{t}"))
                    .map_err(|_| "ACCESS_LOG_FORWARD_TOKEN has a character no header can have")?;
                v.set_sensitive(true);
                Some((name, v))
            }
        };
        Ok(Some(Config {
            url,
            format,
            auth,
            cluster: get("CLUSTER"),
        }))
    }
}

#[derive(Debug, Clone, QueryableByName)]
struct Row {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Timestamp)]
    first_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    last_at: NaiveDateTime,
    /// How much of its count is told with this message.
    #[diesel(sql_type = BigInt)]
    sending: i64,
    #[diesel(sql_type = BigInt)]
    forwarded: i64,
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

/// New entries, repeats whose time is over ($1), and what may not have arrived.
fn due() -> String {
    format!(
        "count > forwarded AND (forwarded = 0 OR sending > forwarded OR {} < $1)",
        crate::access_log::BUCKET_END_SQL
    )
}

/// What is to be sent now, and note how much of it. What was on its way before
/// is sent as it was then.
fn take(
    conn: &mut PgConnection,
    limit: usize,
    not: &[i64],
    now: DateTime<Utc>,
) -> QueryResult<Vec<Row>> {
    let mut rows: Vec<Row> = sql_query(format!(
        "WITH d AS (SELECT id FROM access_log WHERE {} AND NOT (id = ANY($3)) \
                    ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED) \
         UPDATE access_log a \
         SET sending = CASE WHEN a.sending > a.forwarded THEN a.sending ELSE a.count END \
         FROM d WHERE a.id = d.id \
         RETURNING a.id, first_at, last_at, sending, forwarded, action, method, route, target, \
                   status, credential, reported_user, client",
        due()
    ))
    .bind::<BigInt, _>(now.timestamp())
    .bind::<BigInt, _>(limit as i64)
    .bind::<Array<BigInt>, _>(not)
    .load(conn)?;
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// Note that `rows` arrived. Those the log is writing right now are left: how
/// many that were.
fn mark(conn: &mut PgConnection, rows: &[Row]) -> QueryResult<usize> {
    let (ids, counts): (Vec<i64>, Vec<i64>) = rows.iter().map(|r| (r.id, r.sending)).unzip();
    let marked = sql_query(
        "WITH s AS (SELECT * FROM unnest($1, $2) AS s(id, n)), \
              l AS (SELECT a.id FROM access_log a JOIN s USING (id) \
                    FOR UPDATE OF a SKIP LOCKED) \
         UPDATE access_log a SET forwarded = GREATEST(a.forwarded, s.n) \
         FROM s JOIN l USING (id) WHERE a.id = s.id",
    )
    .bind::<Array<BigInt>, _>(ids)
    .bind::<Array<BigInt>, _>(counts)
    .execute(conn)?;
    Ok(rows.len() - marked)
}

fn waiting(conn: &mut PgConnection, now: DateTime<Utc>) -> QueryResult<i64> {
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let n = sql_query(format!(
        "SELECT COUNT(*) AS n FROM (SELECT 1 FROM access_log WHERE {} LIMIT $2) t",
        due()
    ))
    .bind::<BigInt, _>(now.timestamp())
    .bind::<BigInt, _>(MAX_WAITING)
    .get_result::<N>(conn)?;
    Ok(n.n)
}

/// Whether something has been waiting to be sent for more than an hour. Asks
/// the database, so any replica can tell.
pub(crate) fn is_late(conn: &mut PgConnection) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct B {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        late: bool,
    }
    if !is_on() {
        return Ok(false);
    }
    Ok(sql_query(
        "SELECT EXISTS (SELECT 1 FROM access_log WHERE count > forwarded AND forwarded = 0 \
             AND first_at < timezone('UTC', NOW()) - INTERVAL '1 hour') AS late",
    )
    .get_result::<B>(conn)?
    .late)
}

/// Whether the log should keep what was not sent for a day longer.
pub(crate) fn is_on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Entries the log forgot before they were sent.
pub(crate) fn expired(n: u64) {
    EXPIRED.fetch_add(n, Ordering::Relaxed);
}

/// One entry. A field is never removed or given another meaning without a new
/// `schemaVersion`.
fn event(r: &Row, cluster: Option<&str>) -> Value {
    let mut v = json!({
        "schemaVersion": 1,
        "source": "kguardian",
        "type": "access",
        "id": r.id,
        "firstAt": r.first_at.and_utc(),
        "lastAt": r.last_at.and_utc(),
        "count": r.sending - r.forwarded,
        "total": r.sending,
        "action": r.action,
        "method": r.method,
        "route": r.route,
        "target": r.target,
        "status": r.status,
        "credential": r.credential,
        "reportedUser": r.reported_user,
        "client": r.client,
    });
    if let Some(c) = cluster {
        v["cluster"] = c.into();
    }
    v
}

fn body(cfg: &Config, rows: &[Row]) -> (&'static str, String) {
    let all = rows.iter().map(|r| (r, event(r, cfg.cluster.as_deref())));
    let lines = |v: Vec<Value>| v.iter().map(|e| format!("{e}\n")).collect::<String>();
    match cfg.format {
        Format::Json => (
            "application/json",
            Value::Array(all.map(|(_, e)| e).collect()).to_string(),
        ),
        Format::Ndjson => ("application/x-ndjson", lines(all.map(|(_, e)| e).collect())),
        Format::Splunk => (
            "application/json",
            lines(
                all.map(|(r, e)| {
                    json!({
                        "time": r.last_at.and_utc().timestamp_millis() as f64 / 1000.0,
                        "source": "kguardian",
                        "sourcetype": "kguardian:access",
                        "event": e,
                    })
                })
                .collect(),
            ),
        ),
    }
}

/// Why a message was not taken.
enum Failed {
    /// Maybe fewer at a time work: it is too much, or one of them is bad.
    Refused(String),
    /// As well, but it says nothing against any of them.
    Slow(String),
    Other(String),
}

/// What went wrong, without the address: an error of the connection can have
/// the host in it.
fn why(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        return "no answer in time";
    }
    let mut text = String::new();
    let mut next = std::error::Error::source(e);
    while let Some(e) = next {
        text.push_str(&e.to_string().to_lowercase());
        next = e.source();
    }
    if text.contains("certificate") {
        "its certificate is not trusted"
    } else if text.contains("dns") || text.contains("lookup") {
        "its name was not found"
    } else if text.contains("refused") {
        "the connection was refused"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "the connection broke off"
    }
}

/// POST one message. What goes wrong is said without the URL.
async fn send(http: &reqwest::Client, cfg: &Config, rows: &[Row]) -> Result<(), Failed> {
    let (kind, body) = body(cfg, rows);
    let mut req = http
        .post(cfg.url.clone())
        .header(CONTENT_TYPE, kind)
        .body(body);
    if let Some((name, value)) = &cfg.auth {
        req = req.header(name, value);
    }
    let r = req.send().await.map_err(|e| {
        let text = why(&e).to_string();
        if e.is_timeout() {
            Failed::Slow(text)
        } else {
            Failed::Other(text)
        }
    })?;
    let status = r.status().as_u16();
    let text = format!("the receiver answered {status}");
    match status {
        200..=299 => Ok(()),
        400 | 413 | 422 => Err(Failed::Refused(text)),
        _ => Err(Failed::Other(text)),
    }
}

async fn db<T: Send + 'static>(
    pool: &DbPool,
    f: impl FnOnce(&mut PgConnection) -> QueryResult<T> + Send + 'static,
) -> Result<T, DbError> {
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || -> Result<T, DbError> { Ok(f(&mut *pool.get()?)?) }).await?
}

/// What one pass leaves for the next.
struct Pace {
    /// Entries in a message: halved when one is not taken, doubled when it is.
    batch: usize,
    /// Refused even alone, and when to try again.
    refused: HashMap<i64, Instant>,
}

impl Pace {
    fn new() -> Self {
        Pace {
            batch: BATCH,
            refused: HashMap::new(),
        }
    }
}

async fn deliver(
    pool: &DbPool,
    http: &reqwest::Client,
    cfg: &Config,
    pace: &mut Pace,
    leads: impl Fn() -> bool,
) -> Result<usize, DbError> {
    pace.refused.retain(|_, again| *again > Instant::now());
    let measure = || async {
        let n = db(pool, |c| waiting(c, Utc::now())).await?;
        WAITING.store(n, Ordering::Relaxed);
        Ok::<(), DbError>(())
    };
    measure().await?;
    let mut n = 0;
    // Refused alone in this pass. That is their fault only if others are taken.
    let mut suspects: Vec<i64> = Vec::new();
    let mut last = String::new();
    for _ in 0..MESSAGES {
        // A pass can outlast the lease.
        if !leads() {
            return Ok(n);
        }
        let limit = pace.batch;
        let not: Vec<i64> = pace.refused.keys().chain(&suspects).copied().collect();
        let rows = db(pool, move |c| take(c, limit, &not, Utc::now())).await?;
        if rows.is_empty() {
            break;
        }
        match send(http, cfg, &rows).await {
            Ok(()) => pace.batch = (limit * 2).min(BATCH),
            Err(e) => {
                FAILED.fetch_add(1, Ordering::Relaxed);
                let (text, refused) = match e {
                    Failed::Other(text) => (text, false),
                    Failed::Slow(text) | Failed::Refused(text) if rows.len() > 1 => {
                        pace.batch = rows.len() / 2;
                        info!(reason = %text, entries = pace.batch, "sending fewer access log entries at a time");
                        last = text;
                        continue;
                    }
                    Failed::Slow(text) => (text, false),
                    Failed::Refused(text) => (text, true),
                };
                if !refused || pace.refused.len() + suspects.len() >= MAX_REFUSED {
                    WORKS.store(false, Ordering::Relaxed);
                    return Err(text.into());
                }
                suspects.push(rows[0].id);
                last = text;
                continue;
            }
        }
        WORKS.store(true, Ordering::Relaxed);
        n += rows.len();
        SENT.fetch_add(rows.len() as u64, Ordering::Relaxed);
        let full = rows.len() == limit;
        // The log is done with a row in no time. If not, it is sent again as
        // it was.
        let mut rows = Some(rows);
        for _ in 0..5 {
            let r = rows.take().unwrap_or_default();
            let (left, r) = db(pool, move |c| Ok((mark(c, &r)?, r))).await?;
            if left == 0 {
                break;
            }
            rows = Some(r);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if !full {
            break;
        }
    }
    measure().await?;
    if n == 0 && !last.is_empty() {
        // It takes nothing at all: that is not for any one entry.
        WORKS.store(false, Ordering::Relaxed);
        return Err(last.into());
    }
    if !suspects.is_empty() {
        warn!(ids = ?suspects, reason = %last, "access log entries were refused even alone; they are tried again in an hour");
        let again = Instant::now() + TRY_REFUSED_AGAIN;
        pace.refused
            .extend(suspects.into_iter().map(|id| (id, again)));
    }
    // Nothing to send is no trouble either.
    WORKS.store(true, Ordering::Relaxed);
    Ok(n)
}

pub fn spawn(pool: DbPool, log_on: bool) {
    let cfg = Config::parse(|k| std::env::var(k).ok());
    // Also with a mistake in it, so that `/metrics` says it does not work.
    ON.store(!matches!(cfg, Ok(None)), Ordering::Relaxed);
    let cfg = match cfg {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            error!(error = %e, "the access log is not sent on: bad configuration");
            return;
        }
    };
    if !log_on {
        warn!("the access log is not sent on: it is off");
        return;
    }
    let http = match crate::alerts::client() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "the access log is not sent on: HTTP client build failed");
            return;
        }
    };
    if cfg.url.scheme() == "http" {
        warn!(
            "the access log is sent on over plain http: names and tokens are readable on the way"
        );
    }
    info!(format = ?cfg.format, "the access log is sent on");
    actix_web::rt::spawn(async move {
        let mut cadence = crate::leader::Cadence::new("access log forwarding", PASS_INTERVAL);
        let mut backoff = PASS_INTERVAL;
        let mut pace = Pace::new();
        loop {
            let sent = deliver(&pool, &http, &cfg, &mut pace, || {
                crate::leader::still_leader("access log forwarding")
            });
            match cadence.pass(&pool, sent).await {
                Some(Err(e)) => {
                    warn!(error = %e, retry_in_secs = backoff.as_secs(), "could not send the access log on; nothing is lost while it is kept");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                Some(Ok(_)) => backoff = PASS_INTERVAL,
                // The leader knows; what this one knew is out of date.
                None => {
                    WAITING.store(0, Ordering::Relaxed);
                    WORKS.store(true, Ordering::Relaxed);
                }
            }
            cadence.wait(&pool).await;
        }
    });
}

/// For `/metrics`; empty while it is off.
pub fn render_metrics() -> String {
    if !ON.load(Ordering::Relaxed) {
        return String::new();
    }
    format!(
        "# HELP kguardian_access_log_forwarded_total Access log entries the receiver took\n\
         # TYPE kguardian_access_log_forwarded_total counter\n\
         kguardian_access_log_forwarded_total {}\n\
         # HELP kguardian_access_log_forward_failures_total Messages the receiver did not take\n\
         # TYPE kguardian_access_log_forward_failures_total counter\n\
         kguardian_access_log_forward_failures_total {}\n\
         # HELP kguardian_access_log_forward_expired_total Entries that were too old to keep before they were sent\n\
         # TYPE kguardian_access_log_forward_expired_total counter\n\
         kguardian_access_log_forward_expired_total {}\n\
         # HELP kguardian_access_log_forward_works 0 while the settings are wrong or the receiver does not take what is sent\n\
         # TYPE kguardian_access_log_forward_works gauge\n\
         kguardian_access_log_forward_works {}\n\
         # HELP kguardian_access_log_forward_waiting Access log entries to be sent now, up to {MAX_WAITING}; 0 on a Broker that is not the leader\n\
         # TYPE kguardian_access_log_forward_waiting gauge\n\
         kguardian_access_log_forward_waiting {}\n",
        SENT.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed),
        EXPIRED.load(Ordering::Relaxed),
        i32::from(WORKS.load(Ordering::Relaxed)),
        WAITING.load(Ordering::Relaxed)
    )
}

#[cfg(test)]
#[path = "access_log_forward_tests.rs"]
mod tests;
