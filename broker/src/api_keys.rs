//! Keys that let something outside the cluster read the API.
//!
//! Whoever may manage them makes one in the UI or the CLI. It reads, and
//! nothing else ([`crate::auth`] gives it the `read` scope), until it expires or
//! is revoked, and can be limited to some namespaces. Everything done with it is
//! in the access log under its name, so keys are only taken while that is on.
//!
//! Every Broker keeps the usable ones in memory and reads them again every
//! [`REFRESH_SECS`], so a request costs no query and a key revoked at another
//! Broker stops working within seconds. When they could not be read for
//! [`STALE_SECS`] none is accepted: one of them may have been revoked.
//!
//! A key is 256 random bits, so its SHA-256 is enough to store: there is
//! nothing to guess, and what is in the database or a backup of it opens
//! nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Integer, Nullable, Text, Timestamp};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use crate::access_log::{reported_user, AccessLog};
use crate::namespace_limit::is_name;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// How every key begins, so that one in the wrong place is recognised. The UI's
/// server lets nothing else through from outside (frontend/apiKeys.ts).
pub const PREFIX: &str = "kgk_";
/// The prefix and eight characters.
const HINT: usize = 12;
const REFRESH_SECS: u64 = 5;
const STALE_SECS: u64 = 60;
/// When a key was last used is written this often.
const USED_EVERY: u32 = 12;
/// The other clusters whoever asks may make a key for, set by the UI's server
/// from their roles (frontend/roles.ts). Without it, the token decides.
pub const CLUSTERS_HEADER: &str = "x-kguardian-key-clusters";
/// Usable at the same time.
const MAX_KEYS: i64 = 100;
const MAX_NAME: usize = 60;
const MAX_DAYS: i32 = 366;
const MAX_NAMESPACES: usize = 200;
const MAX_CLUSTERS: usize = 100;
/// One key's requests per minute and Broker.
const PER_MINUTE: u32 = 600;
const BODY_LIMIT: usize = 64 * 1024;

/// A key that may be used.
#[derive(Debug, PartialEq, Eq)]
pub struct Key {
    pub id: i64,
    pub name: String,
    /// `None` for all.
    pub namespaces: Option<Vec<String>>,
    /// Other clusters it is also for.
    clusters: Vec<String>,
    expires: NaiveDateTime,
}

/// What a presented key is.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    Key(Arc<Key>),
    /// Used too often; again in so many seconds.
    TooMany(Arc<Key>, u64),
    /// Unknown, expired or revoked.
    Nothing,
    /// The list is too old to go by.
    CannotTell,
}

#[derive(Default)]
struct State {
    keys: HashMap<String, Arc<Key>>,
    read_at: Option<Instant>,
    /// Requests in the minute that began then, by key.
    minutes: HashMap<i64, (Instant, u32)>,
    /// Not written yet.
    used: HashMap<i64, NaiveDateTime>,
}

/// Cloned into each worker; the list is shared.
#[derive(Clone, Default)]
pub struct ApiKeys {
    on: bool,
    keep_days: i64,
    state: Arc<Mutex<State>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(key: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, key).as_ref())
}

fn new_key() -> Result<String, DbError> {
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no random numbers")?;
    Ok(format!("{PREFIX}{}", hex(&b)))
}

impl ApiKeys {
    pub fn from_env(log: &AccessLog) -> Self {
        let on =
            std::env::var("API_KEYS_ENABLED").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
        Self::new(on, log)
    }

    pub(crate) fn new(on: bool, log: &AccessLog) -> Self {
        if on && !log.enabled() {
            warn!(
                "API keys are off: they need the access log (ACCESS_LOG_ENABLED) and broker tokens"
            );
        }
        Self {
            on: on && log.enabled(),
            keep_days: log.keep_days(),
            ..Self::default()
        }
    }

    pub fn enabled(&self) -> bool {
        self.on
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `None` when it is not one of these keys at all.
    pub fn find(&self, presented: &[u8]) -> Option<Found> {
        if !self.on || !presented.starts_with(PREFIX.as_bytes()) {
            return None;
        }
        Some(self.find_at(presented, Instant::now(), Utc::now()))
    }

    fn find_at(&self, presented: &[u8], at: Instant, now: DateTime<Utc>) -> Found {
        let h = hash(presented);
        let mut guard = self.lock();
        let st = &mut *guard;
        let fresh = st
            .read_at
            .is_some_and(|r| at.saturating_duration_since(r).as_secs() < STALE_SECS);
        if !fresh {
            return Found::CannotTell;
        }
        let Some(key) = st.keys.get(&h).filter(|k| k.expires > now.naive_utc()) else {
            return Found::Nothing;
        };
        let key = key.clone();
        st.used.insert(key.id, now.naive_utc());
        let m = st.minutes.entry(key.id).or_insert((at, 0));
        let into = at.saturating_duration_since(m.0).as_secs();
        if into >= 60 {
            *m = (at, 0);
        }
        if m.1 >= PER_MINUTE {
            return Found::TooMany(key, 60 - into.min(59));
        }
        m.1 += 1;
        Found::Key(key)
    }

    /// Read the usable keys.
    fn read(&self, conn: &mut PgConnection) -> QueryResult<()> {
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = BigInt)]
            id: i64,
            #[diesel(sql_type = Text)]
            name: String,
            #[diesel(sql_type = Text)]
            hash: String,
            #[diesel(sql_type = Nullable<Array<Text>>)]
            namespaces: Option<Vec<String>>,
            #[diesel(sql_type = Nullable<Array<Text>>)]
            clusters: Option<Vec<String>>,
            #[diesel(sql_type = Timestamp)]
            expires_at: NaiveDateTime,
        }
        // From before the query: what is revoked during it may be missed.
        let at = Instant::now();
        let rows: Vec<Row> = sql_query(
            "SELECT id, name, hash, namespaces, clusters, expires_at FROM api_keys \
             WHERE revoked_at IS NULL AND expires_at > timezone('UTC', NOW())",
        )
        .load(conn)?;
        let keys: HashMap<_, _> = rows
            .into_iter()
            .map(|r| {
                let key = Key {
                    id: r.id,
                    name: r.name,
                    namespaces: r.namespaces,
                    clusters: r.clusters.unwrap_or_default(),
                    expires: r.expires_at,
                };
                (r.hash, Arc::new(key))
            })
            .collect();
        let mut st = self.lock();
        // One that began earlier and took longer knows less.
        if st.read_at.is_some_and(|r| r > at) {
            return Ok(());
        }
        let ids: std::collections::HashSet<i64> = keys.values().map(|k| k.id).collect();
        st.minutes.retain(|id, _| ids.contains(id));
        st.keys = keys;
        st.read_at = Some(at);
        Ok(())
    }

    fn write_used(&self, conn: &mut PgConnection) -> QueryResult<()> {
        let used = std::mem::take(&mut self.lock().used);
        let mut ids: Vec<i64> = used.keys().copied().collect();
        // The same order in every Broker, so two cannot deadlock.
        ids.sort_unstable();
        let written = conn.transaction(|c| {
            ids.iter().try_for_each(|id| {
                sql_query(
                    "UPDATE api_keys SET last_used_at = GREATEST(last_used_at, $2) WHERE id = $1",
                )
                .bind::<BigInt, _>(id)
                .bind::<Timestamp, _>(used[id])
                .execute(c)
                .map(drop)
            })
        });
        if written.is_err() {
            // For the next time, unless it was used again since.
            let mut st = self.lock();
            for (id, t) in used {
                st.used.entry(id).or_insert(t);
            }
        }
        written
    }
}

/// Read the keys again and again (every Broker), and forget old ones (leader).
pub fn spawn(pool: DbPool, keys: ApiKeys) {
    info!(enabled = keys.enabled(), "API keys");
    let days = keys.keep_days;
    if keys.enabled() {
        let p = pool.clone();
        actix_web::rt::spawn(async move {
            let mut n = 0u32;
            loop {
                let (k, p) = (keys.clone(), p.clone());
                n = n.wrapping_add(1);
                let r = tokio::task::spawn_blocking(move || -> Result<(), DbError> {
                    let mut conn = p.get()?;
                    k.read(&mut conn)?;
                    if n.is_multiple_of(USED_EVERY) {
                        k.write_used(&mut conn)?;
                    }
                    Ok(())
                })
                .await;
                if !matches!(r, Ok(Ok(()))) && n % USED_EVERY == 1 {
                    warn!(result = ?r, "could not read the API keys; none is accepted after a minute of this");
                }
                tokio::time::sleep(Duration::from_secs(REFRESH_SECS)).await;
            }
        });
    }
    // Also when off, like the log that names them.
    actix_web::rt::spawn(async move {
        let mut cadence = crate::leader::Cadence::new("API keys", Duration::from_secs(3600));
        loop {
            let p = pool.clone();
            cadence
                .pass(&pool, async move {
                    let r = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
                        Ok(prune(&mut *p.get()?, days)?)
                    })
                    .await;
                    if !matches!(r, Ok(Ok(_))) {
                        warn!(result = ?r, "forgetting old API keys failed");
                    }
                })
                .await;
            cadence.wait(&pool).await;
        }
    });
}

/// A key stays listed for as long as the access log can name it.
fn prune(conn: &mut PgConnection, days: i64) -> QueryResult<usize> {
    sql_query(
        "DELETE FROM api_keys WHERE LEAST(revoked_at, expires_at) \
             < timezone('UTC', NOW()) - make_interval(days => $1)",
    )
    .bind::<Integer, _>(days as i32)
    .execute(conn)
}

const COLUMNS: &str = "id, name, hint, namespaces, clusters, created_by, created_at, expires_at, \
    last_used_at, revoked_at, revoked_by";

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    hint: String,
    /// null: all of them.
    #[diesel(sql_type = Nullable<Array<Text>>)]
    namespaces: Option<Vec<String>>,
    /// null: only this one.
    #[diesel(sql_type = Nullable<Array<Text>>)]
    clusters: Option<Vec<String>>,
    /// As the caller reported them, like the users in the access log.
    #[diesel(sql_type = Text)]
    created_by: String,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    created_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    expires_at: NaiveDateTime,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    last_used_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    revoked_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Text>)]
    revoked_by: Option<String>,
}

fn utc<S: serde::Serializer>(t: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    t.and_utc().serialize(s)
}

fn maybe_utc<S: serde::Serializer>(t: &Option<NaiveDateTime>, s: S) -> Result<S::Ok, S::Error> {
    t.map(|t| t.and_utc()).serialize(s)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Wanted {
    name: String,
    expires_in_days: i32,
    /// Left out: all of them.
    namespaces: Option<Vec<String>>,
    /// Other clusters it is also for. Left out: none.
    clusters: Option<Vec<String>>,
}

/// The id of another cluster, as the UI's settings take it (clusters.ts).
pub(crate) fn is_cluster(s: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=63).contains(&s.len()) && s != "primary" && s.bytes().all(plain)
}

impl Wanted {
    fn check(mut self) -> Result<Self, &'static str> {
        self.name = self.name.trim().to_string();
        // It is in the access log and in logs of others: nothing that can look
        // like something else.
        let plain = |c: char| c.is_ascii_alphanumeric() || " ._-".contains(c);
        if self.name.is_empty() || self.name.len() > MAX_NAME || !self.name.chars().all(plain) {
            return Err("name is 1 to 60 letters, digits, spaces, dots, dashes or underscores");
        }
        if !(1..=MAX_DAYS).contains(&self.expires_in_days) {
            return Err("expiresInDays is 1 to 366");
        }
        if let Some(ns) = &mut self.namespaces {
            ns.sort();
            ns.dedup();
            if ns.is_empty() {
                return Err("namespaces is empty: leave it out for all of them");
            }
            if ns.len() > MAX_NAMESPACES || !ns.iter().all(|n| is_name(n)) {
                return Err("namespaces has an entry that cannot be one, or more than 200");
            }
        }
        if let Some(c) = &mut self.clusters {
            c.sort();
            c.dedup();
            if c.is_empty() || c.len() > MAX_CLUSTERS || !c.iter().all(|c| is_cluster(c)) {
                return Err(
                    "clusters lists the ids of other clusters, at most 100: leave it out for none",
                );
            }
        }
        Ok(self)
    }
}

enum Made {
    Key(Box<Row>, String),
    NameTaken,
    TooMany,
}

fn make(conn: &mut PgConnection, w: &Wanted, by: &str) -> Result<Made, DbError> {
    let key = new_key()?;
    let row = sql_query(format!(
        "INSERT INTO api_keys (name, hash, hint, namespaces, created_by, expires_at, clusters) \
         SELECT $1, $2, $3, $4, $5, timezone('UTC', NOW()) + make_interval(days => $6), $8 \
         WHERE (SELECT COUNT(*) FROM api_keys \
                WHERE revoked_at IS NULL AND expires_at > timezone('UTC', NOW())) < $7 \
         RETURNING {COLUMNS}"
    ))
    .bind::<Text, _>(&w.name)
    .bind::<Text, _>(hash(key.as_bytes()))
    .bind::<Text, _>(&key[..HINT])
    .bind::<Nullable<Array<Text>>, _>(&w.namespaces)
    .bind::<Text, _>(by)
    .bind::<Integer, _>(w.expires_in_days)
    .bind::<BigInt, _>(MAX_KEYS)
    .bind::<Nullable<Array<Text>>, _>(&w.clusters)
    .get_result::<Row>(conn)
    .optional();
    use diesel::result::{DatabaseErrorKind::UniqueViolation, Error::DatabaseError};
    match row {
        Ok(Some(r)) => Ok(Made::Key(Box::new(r), key)),
        Ok(None) => Ok(Made::TooMany),
        Err(DatabaseError(UniqueViolation, _)) => Ok(Made::NameTaken),
        Err(e) => Err(e.into()),
    }
}

/// `None` when there is no such key. Doing it again changes nothing.
fn revoke(conn: &mut PgConnection, id: i64, by: &str) -> QueryResult<Option<Row>> {
    sql_query(format!(
        "UPDATE api_keys SET revoked_by = CASE WHEN revoked_at IS NULL THEN $2 ELSE revoked_by END, \
             revoked_at = COALESCE(revoked_at, timezone('UTC', NOW())) \
         WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind::<BigInt, _>(id)
    .bind::<Text, _>(by)
    .get_result(conn)
    .optional()
}

fn no_store(mut r: HttpResponse) -> HttpResponse {
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}

fn problem(status: StatusCode, code: &str, message: &str) -> HttpResponse {
    crate::workload_profile::error(status, code, message)
}

fn is_off(keys: &Option<web::Data<ApiKeys>>) -> Option<HttpResponse> {
    (!keys.as_ref().is_some_and(|k| k.enabled())).then(|| {
        problem(
            StatusCode::CONFLICT,
            "api_keys_off",
            "API keys are off (broker.apiKeys.enabled)",
        )
    })
}

/// The newest first. Also when keys are off: what there was is still of interest.
async fn list_keys(
    pool: web::Data<DbPool>,
    keys: Option<web::Data<ApiKeys>>,
) -> actix_web::Result<HttpResponse> {
    let items = web::block(move || -> Result<Vec<Row>, DbError> {
        Ok(sql_query(format!(
            "SELECT {COLUMNS} FROM api_keys ORDER BY id DESC LIMIT 1000"
        ))
        .load(&mut *pool.get()?)?)
    })
    .await?
    .map_err(crate::db_error_response)?;
    let on = keys.is_some_and(|k| k.enabled());
    Ok(no_store(HttpResponse::Ok().json(json!({
        "enabled": on, "maxDays": MAX_DAYS, "requestsPerMinute": PER_MINUTE, "items": items,
    }))))
}

/// The only answer that has the key itself.
async fn make_key(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    keys: Option<web::Data<ApiKeys>>,
    body: web::Json<Wanted>,
) -> actix_web::Result<HttpResponse> {
    if let Some(r) = is_off(&keys) {
        return Ok(r);
    }
    let wanted = match body.into_inner().check() {
        Ok(w) => w,
        Err(e) => return Ok(problem(StatusCode::BAD_REQUEST, "bad_request", e)),
    };
    if let Some(may) = req.headers().get(CLUSTERS_HEADER) {
        let may: Vec<&str> = may.to_str().unwrap_or("").split(',').collect();
        let asked = wanted.clusters.iter().flatten();
        if let Some(c) = asked.into_iter().find(|c| !may.contains(&c.as_str())) {
            return Ok(problem(
                StatusCode::FORBIDDEN,
                "forbidden",
                &format!("your role does not include all of the cluster {c}"),
            ));
        }
    }
    let by = reported_user(&req);
    let made = web::block(move || -> Result<Made, DbError> {
        let mut conn = pool.get()?;
        let made = make(&mut conn, &wanted, &by)?;
        // So that it works here at once. The answer has the only copy of the
        // key, so this must not lose it: the next read is seconds away.
        if let (Some(k), Made::Key(..)) = (keys, &made) {
            if let Err(e) = k.read(&mut conn) {
                warn!(error = %e, "could not read the API keys after making one");
            }
        }
        Ok(made)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(match made {
        Made::Key(item, key) => {
            info!(id = item.id, name = %item.name, by = %item.created_by, "API key made");
            no_store(HttpResponse::Created().json(json!({ "item": item, "key": key })))
        }
        Made::NameTaken => problem(
            StatusCode::CONFLICT,
            "name_taken",
            "there is, or was, a key with this name: the access log could not tell them apart",
        ),
        Made::TooMany => problem(
            StatusCode::CONFLICT,
            "too_many",
            "there are 100 usable keys already: revoke one first",
        ),
    })
}

async fn revoke_key(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    keys: Option<web::Data<ApiKeys>>,
    id: web::Path<i64>,
) -> actix_web::Result<HttpResponse> {
    let by = reported_user(&req);
    let row = web::block(move || -> Result<Option<Row>, DbError> {
        let mut conn = pool.get()?;
        let row = revoke(&mut conn, *id, &by)?;
        if let (Some(k), Some(r)) = (keys, &row) {
            // Here at once, even if the read fails.
            k.lock().keys.retain(|_, key| key.id != r.id);
            if let Err(e) = k.read(&mut conn) {
                warn!(error = %e, "could not read the API keys after revoking one");
            }
        }
        Ok(row)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(match row {
        Some(item) => {
            info!(id = item.id, name = %item.name, "API key revoked");
            no_store(HttpResponse::Ok().json(json!({ "item": item })))
        }
        None => problem(StatusCode::NOT_FOUND, "not_found", "there is no such key"),
    })
}

/// Only `cluster` is looked at here: the access log reads all three.
#[derive(Deserialize)]
#[allow(dead_code)]
struct There {
    cluster: Option<String>,
    path: Option<String>,
    namespace: Option<String>,
}

/// What the key that asks is and may read. The UI's server asks this before it
/// passes a request on to another cluster (frontend/apiKeys.ts), and says
/// which: `?cluster=&path=&namespace=`. The access log keeps those, also when
/// the key is not for that cluster.
async fn own_key(
    req: HttpRequest,
    query: web::Query<There>,
    only: crate::namespace_limit::Only,
) -> HttpResponse {
    let ext = req.extensions();
    let key = ext.get::<Arc<Key>>();
    if let Some(cluster) = &query.cluster {
        if !key.is_some_and(|k| k.clusters.contains(cluster)) {
            return problem(
                StatusCode::FORBIDDEN,
                "forbidden",
                "this key is not for that cluster",
            );
        }
    }
    no_store(HttpResponse::Ok().json(json!({
        // null: it is one of kguardian's own tokens.
        "name": key.map(|k| &k.name),
        "namespaces": only.list(),
        "clusters": key.map_or(&[][..], |k| &k.clusters),
        "expiresAt": key.map(|k| k.expires.and_utc()),
    })))
}

/// The request came with an API key, not with one of kguardian's own tokens.
pub fn by_key(req: &HttpRequest) -> bool {
    req.extensions().get::<Arc<Key>>().is_some()
}

pub fn own_key_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/api-key")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(own_key))
}

pub fn keys_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/api-keys")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT))
        .route(web::get().to(list_keys))
        .route(web::post().to(make_key))
}

pub fn key_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/api-keys/{id}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::delete().to(revoke_key))
}

#[cfg(test)]
#[path = "api_keys_tests.rs"]
mod tests;
