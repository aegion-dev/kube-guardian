//! Outbound alerts: a message to Slack or a webhook when a workload gets a
//! new P0/P1 finding or drifts from its baseline.
//!
//! The snapshotter calls [`record`] with each profile it stores. It compares
//! the findings with what `alert_findings` already holds and marks the new
//! ones `pending`; [`spawn`] sends everything pending as one message a
//! minute and clears the mark on a 2xx. Both run on the leader only.
//! Delivery is at least once: a crash between the send and the update
//! repeats one message.
//!
//! # When a finding alerts
//!
//! - it was not there on the previous visit, nor in the last
//!   [`RESOLVED_HOLD_HOURS`] (a finding that flaps is quiet), or
//! - it rose to P0, or stands for more P0 vulnerabilities than before.
//!
//! Never for a Job no CronJob owns or a bare pod: every run is a new
//! workload of its own, so each would repeat the last one's alerts.
//!
//! # Turning it on
//!
//! What a cluster already has is not news. For [`LEARNING_MINUTES`] after
//! alerts start (or restart after a day off) findings are recorded silently,
//! and so is the first visit of every workload that existed at that moment.
//!
//! # Configuration
//!
//! - `ALERT_WEBHOOK_URL`: where to POST. Unset or invalid: alerts are off.
//!   A Slack URL is a credential, so it is never logged.
//! - `ALERT_FORMAT`: `slack` (also what Mattermost and Rocket.Chat read) or
//!   `webhook` (JSON, [`webhook_body`]). Default `slack`.
//! - `ALERT_WEBHOOK_TOKEN`: optional, sent as `Authorization: Bearer`.
//! - `ALERT_MIN_TIER`: `P0` or `P1` (default).
//! - `ALERT_UI_URL`: optional base URL of the UI, for links.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::workload_profile::{Finding, Key, Profile};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Bool, Nullable, Text, Timestamp};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const LEARNING_MINUTES: i64 = 60;
/// Alerts off for longer than this start learning again.
const RELEARN_AFTER_HOURS: i64 = 24;
const RESOLVED_HOLD_HOURS: i64 = 24;
/// An alert nobody accepted for this long is dropped, with a log line.
const GIVE_UP_HOURS: i64 = 24;
const PASS_INTERVAL: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(900);
/// Findings written out in one Slack message; the rest are counted.
const SLACK_LINES: usize = 20;
/// Findings in one webhook message; the rest follow in further messages.
const WEBHOOK_ALERTS: usize = 100;
/// Webhook messages per pass.
const MAX_MESSAGES: usize = 10;
const MAX_TITLE: usize = 200;
const MAX_DETAIL: usize = 1000;

/// Drift types that mean something other than an ordinary rollout.
const DRIFT_ALERTS: [&str; 3] = [
    "drift.unshippedExecutable",
    "drift.tagMoved",
    "drift.securityContextRegression",
];

static SENT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Slack,
    Webhook,
}

#[derive(Clone)]
pub struct Config {
    url: reqwest::Url,
    format: Format,
    token: Option<String>,
    p0_only: bool,
    ui_url: Option<String>,
}

impl Config {
    /// `Ok(None)` when alerts are not configured. The error never contains
    /// the URL.
    fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(url) = get("ALERT_WEBHOOK_URL") else {
            return Ok(None);
        };
        let url = reqwest::Url::parse(&url)
            .ok()
            .filter(|u| matches!(u.scheme(), "https" | "http") && u.has_host())
            .ok_or("ALERT_WEBHOOK_URL is not an http(s) URL")?;
        let format = match get("ALERT_FORMAT").as_deref() {
            None | Some("slack") => Format::Slack,
            Some("webhook") => Format::Webhook,
            Some(_) => return Err("ALERT_FORMAT must be slack or webhook".into()),
        };
        let p0_only = match get("ALERT_MIN_TIER").as_deref() {
            None | Some("P1") => false,
            Some("P0") => true,
            Some(_) => return Err("ALERT_MIN_TIER must be P0 or P1".into()),
        };
        Ok(Some(Config {
            url,
            format,
            token: get("ALERT_WEBHOOK_TOKEN"),
            p0_only,
            ui_url: get("ALERT_UI_URL")
                .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                .map(|u| u.trim_end_matches('/').to_string()),
        }))
    }
}

/// The process's configuration, read once. A bad one turns alerts off and
/// says so once.
fn config() -> Option<&'static Config> {
    static C: OnceLock<Option<Config>> = OnceLock::new();
    C.get_or_init(|| {
        Config::parse(|k| std::env::var(k).ok()).unwrap_or_else(|e| {
            warn!(error = %e, "alerts are off: bad configuration");
            None
        })
    })
    .as_ref()
}

// ---------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------

/// Whether a finding is worth a message at all.
fn eligible(f: &Finding, p0_only: bool) -> bool {
    let kind = f.id.split('/').next().unwrap_or("");
    if f.id.starts_with("drift.") {
        return !p0_only && DRIFT_ALERTS.contains(&kind);
    }
    match f.tier {
        Some("P0") => true,
        Some("P1") => !p0_only,
        _ => false,
    }
}

/// How many problems a finding stands for: a container's P0
/// vulnerabilities, else 1. P1 vulnerabilities number in the hundreds and
/// grow with every database update, so their count does not alert.
fn weight(f: &Finding, p: &Profile) -> i64 {
    if !f.id.starts_with("images.vulnerabilitiesP0/") {
        return 1;
    }
    let Some(v) = &p.dimensions.images.vulnerabilities else {
        return 1;
    };
    v.images
        .iter()
        .filter(|i| Some(&i.container) == f.container.as_ref())
        .filter_map(|i| i.counts.as_ref().map(|c| c.p0))
        .sum::<i64>()
        .max(1)
}

/// Whether a finding present now is news, given what is stored of it.
fn is_news(prev: Option<&Known>, tier: Option<&str>, weight: i64, now: NaiveDateTime) -> bool {
    let Some(k) = prev else {
        return true;
    };
    k.resolved_at
        .is_some_and(|at| at < now - ChronoDuration::hours(RESOLVED_HOLD_HOURS))
        || weight > k.weight
        || (tier == Some("P0") && k.tier.as_deref() != Some("P0"))
}

#[derive(QueryableByName)]
struct Known {
    #[diesel(sql_type = Text)]
    finding_id: String,
    #[diesel(sql_type = BigInt)]
    weight: i64,
    #[diesel(sql_type = Nullable<Text>)]
    tier: Option<String>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    resolved_at: Option<NaiveDateTime>,
}

/// Start (or restart) learning when there is no state or alerts were off
/// for a day; returns when learning ends. `beat` marks a pass.
fn learning_until(
    conn: &mut PgConnection,
    now: NaiveDateTime,
    beat: bool,
) -> QueryResult<NaiveDateTime> {
    #[derive(QueryableByName)]
    struct S {
        #[diesel(sql_type = Timestamp)]
        learning_until: NaiveDateTime,
        #[diesel(sql_type = Timestamp)]
        last_pass: NaiveDateTime,
    }
    let state =
        sql_query("SELECT learning_until, last_pass FROM alert_state WHERE id = 1 FOR UPDATE")
            .get_result::<S>(conn)
            .optional()?;
    if let Some(s) = state {
        if s.last_pass >= now - ChronoDuration::hours(RELEARN_AFTER_HOURS) {
            if beat {
                sql_query("UPDATE alert_state SET last_pass = $1 WHERE id = 1")
                    .bind::<Timestamp, _>(now)
                    .execute(conn)?;
            }
            return Ok(s.learning_until);
        }
    }
    let until = now + ChronoDuration::minutes(LEARNING_MINUTES);
    sql_query("DELETE FROM alert_findings").execute(conn)?;
    sql_query("DELETE FROM alert_workloads").execute(conn)?;
    sql_query(
        "INSERT INTO alert_workloads (cluster_id, pod_namespace, workload_kind, workload_name, silent) \
         SELECT cluster_id, pod_namespace, workload_kind, workload_name, true \
         FROM workload_profile_latest",
    )
    .execute(conn)?;
    sql_query(
        "INSERT INTO alert_state (id, learning_until, last_pass) VALUES (1, $1, $2) \
         ON CONFLICT (id) DO UPDATE SET learning_until = EXCLUDED.learning_until, \
             last_pass = EXCLUDED.last_pass",
    )
    .bind::<Timestamp, _>(until)
    .bind::<Timestamp, _>(now)
    .execute(conn)?;
    info!(
        minutes = LEARNING_MINUTES,
        "alerts: learning what is already there; nothing is sent yet"
    );
    Ok(until)
}

/// Record a stored profile's findings and queue the new ones. A no-op while
/// alerts are off; a failure is logged and never fails the snapshot.
pub fn record(conn: &mut PgConnection, key: &Key, p: &Profile) {
    let Some(cfg) = config() else {
        return;
    };
    let found: Vec<(&Finding, i64)> = p.findings.iter().map(|f| (f, weight(f, p))).collect();
    if let Err(e) = record_with(conn, key, &found, cfg.p0_only, Utc::now()) {
        warn!(namespace = %key.namespace, kind = %key.kind, name = %key.name, error = %e,
            "could not record findings for alerts");
    }
}

fn record_with(
    conn: &mut PgConnection,
    key: &Key,
    found: &[(&Finding, i64)],
    p0_only: bool,
    now: DateTime<Utc>,
) -> QueryResult<()> {
    if matches!(key.kind.as_str(), "Job" | "Pod") {
        return Ok(());
    }
    let now = now.naive_utc();
    conn.transaction(|conn| {
        #[derive(QueryableByName)]
        struct W {
            #[diesel(sql_type = Bool)]
            silent: bool,
        }
        let learning = now < learning_until(conn, now, false)?;
        let silent = sql_query(
            "SELECT silent FROM alert_workloads WHERE cluster_id = $1 AND pod_namespace = $2 \
             AND workload_kind = $3 AND workload_name = $4",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .get_result::<W>(conn)
        .optional()?
        .is_some_and(|w| w.silent);
        let known: HashMap<String, Known> = sql_query(
            "SELECT finding_id, weight, tier, resolved_at FROM alert_findings WHERE cluster_id = $1 \
             AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .load::<Known>(conn)?
        .into_iter()
        .map(|k| (k.finding_id.clone(), k))
        .collect();
        let mut present = Vec::new();
        // Recorded whatever the minimum tier is, so lowering it later does not
        // announce everything that was already there.
        for (f, weight) in found.iter().filter(|(f, _)| eligible(f, false)) {
            present.push(f.id.clone());
            let news = !learning
                && !silent
                && eligible(f, p0_only)
                && is_news(known.get(&f.id), f.tier, *weight, now);
            sql_query(
                "INSERT INTO alert_findings (cluster_id, pod_namespace, workload_kind, \
                    workload_name, finding_id, dimension, severity, tier, title, detail, weight, \
                    pending, queued_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                 ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, finding_id) \
                 DO UPDATE SET severity = EXCLUDED.severity, tier = EXCLUDED.tier, \
                    title = EXCLUDED.title, detail = EXCLUDED.detail, weight = EXCLUDED.weight, \
                    pending = alert_findings.pending OR EXCLUDED.pending, \
                    queued_at = CASE WHEN EXCLUDED.pending AND NOT alert_findings.pending \
                        THEN EXCLUDED.queued_at ELSE alert_findings.queued_at END, \
                    resolved_at = NULL \
                 WHERE EXCLUDED.pending OR alert_findings.resolved_at IS NOT NULL \
                    OR (alert_findings.severity, alert_findings.tier, alert_findings.title, \
                        alert_findings.detail, alert_findings.weight) IS DISTINCT FROM \
                       (EXCLUDED.severity, EXCLUDED.tier, EXCLUDED.title, EXCLUDED.detail, \
                        EXCLUDED.weight)",
            )
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Text, _>(&f.id)
            .bind::<Text, _>(f.dimension)
            .bind::<Text, _>(f.severity)
            .bind::<Nullable<Text>, _>(f.tier)
            .bind::<Text, _>(cut(&f.title, MAX_TITLE))
            .bind::<Text, _>(cut(&f.detail, MAX_DETAIL))
            .bind::<BigInt, _>(*weight)
            .bind::<Bool, _>(news)
            .bind::<Timestamp, _>(now)
            .execute(conn)?;
        }
        // Gone again before it was sent: no longer true, so not sent. It
        // counts as new if it comes back.
        sql_query(
            "DELETE FROM alert_findings WHERE cluster_id = $1 AND pod_namespace = $2 \
             AND workload_kind = $3 AND workload_name = $4 AND NOT (finding_id = ANY($5)) \
             AND (pending OR resolved_at < $6)",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<diesel::sql_types::Array<Text>, _>(&present)
        .bind::<Timestamp, _>(now - ChronoDuration::hours(RESOLVED_HOLD_HOURS))
        .execute(conn)?;
        sql_query(
            "UPDATE alert_findings SET resolved_at = $6 WHERE cluster_id = $1 \
             AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
             AND NOT (finding_id = ANY($5)) AND resolved_at IS NULL",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<diesel::sql_types::Array<Text>, _>(&present)
        .bind::<Timestamp, _>(now)
        .execute(conn)?;
        sql_query(
            "INSERT INTO alert_workloads (cluster_id, pod_namespace, workload_kind, \
                workload_name, silent) VALUES ($1, $2, $3, $4, false) \
             ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name) \
             DO UPDATE SET silent = false WHERE alert_workloads.silent",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .execute(conn)?;
        Ok(())
    })
}

// ---------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------

#[derive(Debug, Clone, QueryableByName)]
struct Alert {
    #[diesel(sql_type = Text)]
    ns: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    finding_id: String,
    #[diesel(sql_type = Text)]
    dimension: String,
    #[diesel(sql_type = Text)]
    severity: String,
    #[diesel(sql_type = Nullable<Text>)]
    tier: Option<String>,
    #[diesel(sql_type = Text)]
    title: String,
    #[diesel(sql_type = Text)]
    detail: String,
    #[diesel(sql_type = Timestamp)]
    queued_at: NaiveDateTime,
}

/// The first `max` characters, never splitting one.
fn cut(s: &str, max: usize) -> &str {
    s.char_indices().nth(max).map_or(s, |(i, _)| &s[..i])
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn link(ui: &str, a: &Alert) -> String {
    format!(
        "{ui}/#/workload?ns={}&kind={}&name={}",
        encode(&a.ns),
        encode(&a.kind),
        encode(&a.name)
    )
}

/// Slack's escaping: with these three replaced no text can become a link, a
/// mention or `<!channel>`. Findings carry names taken from images and pods.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace(['\n', '\r'], " ")
}

fn slack_body(alerts: &[Alert], total: usize, ui: Option<&str>) -> Value {
    let mut text = format!(
        "*kguardian: {total} new security finding{}*",
        if total == 1 { "" } else { "s" }
    );
    for a in alerts {
        let who = slack_escape(&format!("{}/{}", a.ns, a.name));
        let who = match ui {
            Some(ui) => format!("<{}|{who}>", slack_escape(&link(ui, a))),
            None => who,
        };
        text.push_str(&format!(
            "\n• *{}* {who} ({}): {}",
            a.tier.as_deref().unwrap_or("Drift"),
            slack_escape(&a.kind),
            slack_escape(&a.title)
        ));
    }
    if total > alerts.len() {
        text.push_str(&format!("\n…and {} more", total - alerts.len()));
    }
    json!({ "text": text })
}

/// The `webhook` format. `schemaVersion` changes only when a field is
/// removed or changes meaning.
fn webhook_body(alerts: &[Alert], total: usize, ui: Option<&str>, now: DateTime<Utc>) -> Value {
    json!({
        "schemaVersion": 1,
        "source": "kguardian",
        "sentAt": now,
        "remaining": total - alerts.len(),
        "alerts": alerts.iter().map(|a| json!({
            "clusterId": DEFAULT_CLUSTER_ID,
            "namespace": a.ns, "kind": a.kind, "name": a.name,
            "id": a.finding_id, "dimension": a.dimension,
            "severity": a.severity, "tier": a.tier,
            "title": a.title, "detail": a.detail,
            "detectedAt": a.queued_at.and_utc(),
            "url": ui.map(|ui| link(ui, a)),
        })).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------

struct Batch {
    alerts: Vec<Alert>,
    /// Everything waiting, `alerts` included.
    total: usize,
    /// Newest `queued_at` waiting.
    upto: NaiveDateTime,
}

/// Housekeeping, then what is waiting, worst first.
fn take(conn: &mut PgConnection, limit: usize, now: DateTime<Utc>) -> QueryResult<Option<Batch>> {
    let now = now.naive_utc();
    conn.transaction(|conn| {
        learning_until(conn, now, true)?;
        for table in ["alert_findings", "alert_workloads"] {
            sql_query(format!(
                "DELETE FROM {table} a WHERE NOT EXISTS (SELECT 1 FROM workload_profile_latest l \
                 WHERE l.cluster_id = a.cluster_id AND l.pod_namespace = a.pod_namespace \
                   AND l.workload_kind = a.workload_kind AND l.workload_name = a.workload_name)"
            ))
            .execute(conn)?;
        }
        let dropped =
            sql_query("UPDATE alert_findings SET pending = false WHERE pending AND queued_at < $1")
                .bind::<Timestamp, _>(now - ChronoDuration::hours(GIVE_UP_HOURS))
                .execute(conn)?;
        if dropped > 0 {
            warn!(
                dropped,
                hours = GIVE_UP_HOURS,
                "alerts dropped: not delivered in time"
            );
        }
        #[derive(QueryableByName)]
        struct T {
            #[diesel(sql_type = BigInt)]
            n: i64,
            #[diesel(sql_type = Nullable<Timestamp>)]
            upto: Option<NaiveDateTime>,
        }
        let t = sql_query(
            "SELECT count(*) AS n, max(queued_at) AS upto FROM alert_findings WHERE pending",
        )
        .get_result::<T>(conn)?;
        let Some(upto) = t.upto else {
            return Ok(None);
        };
        let alerts = sql_query(
            "SELECT pod_namespace AS ns, workload_kind AS kind, workload_name AS name, finding_id, \
                dimension, severity, tier, title, detail, queued_at \
             FROM alert_findings WHERE pending \
             ORDER BY COALESCE(tier, 'P2'), queued_at, pod_namespace, workload_name, finding_id \
             LIMIT $1",
        )
        .bind::<BigInt, _>(limit as i64)
        .load::<Alert>(conn)?;
        Ok(Some(Batch {
            alerts,
            total: t.n as usize,
            upto,
        }))
    })
}

/// Clear what a message covered: everything waiting for Slack, which names
/// the first few and counts the rest; exactly what it listed for a webhook.
fn mark_sent(conn: &mut PgConnection, format: Format, b: &Batch) -> QueryResult<()> {
    if format == Format::Slack {
        sql_query("UPDATE alert_findings SET pending = false WHERE pending AND queued_at <= $1")
            .bind::<Timestamp, _>(b.upto)
            .execute(conn)?;
        return Ok(());
    }
    conn.transaction(|conn| {
        for a in &b.alerts {
            sql_query(
                "UPDATE alert_findings SET pending = false WHERE cluster_id = $1 \
                 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
                 AND finding_id = $5 AND queued_at = $6",
            )
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&a.ns)
            .bind::<Text, _>(&a.kind)
            .bind::<Text, _>(&a.name)
            .bind::<Text, _>(&a.finding_id)
            .bind::<Timestamp, _>(a.queued_at)
            .execute(conn)?;
        }
        Ok(())
    })
}

fn client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // The address is the operator's choice; a redirect would be the
        // receiver's, and could point the token at another host.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("kguardian-broker/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// POST one message. The error never contains the URL.
async fn send(http: &reqwest::Client, cfg: &Config, b: &Batch) -> Result<(), String> {
    let ui = cfg.ui_url.as_deref();
    let body = match cfg.format {
        Format::Slack => slack_body(&b.alerts, b.total, ui),
        Format::Webhook => webhook_body(&b.alerts, b.total, ui, Utc::now()),
    };
    let mut req = http.post(cfg.url.clone()).json(&body);
    if let Some(t) = &cfg.token {
        req = req.bearer_auth(t);
    }
    let status = req
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?
        .status();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("the receiver answered {}", status.as_u16()))
    }
}

async fn db<T: Send + 'static>(
    pool: &DbPool,
    f: impl FnOnce(&mut PgConnection) -> QueryResult<T> + Send + 'static,
) -> Result<T, DbError> {
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || -> Result<T, DbError> { Ok(f(&mut *pool.get()?)?) }).await?
}

/// Send what is waiting. `Ok(n)`: findings delivered.
async fn deliver(pool: &DbPool, http: &reqwest::Client, cfg: &Config) -> Result<usize, DbError> {
    let (format, limit, messages) = match cfg.format {
        Format::Slack => (Format::Slack, SLACK_LINES, 1),
        Format::Webhook => (Format::Webhook, WEBHOOK_ALERTS, MAX_MESSAGES),
    };
    let mut delivered = 0;
    for _ in 0..messages {
        let Some(batch) = db(pool, move |c| take(c, limit, Utc::now())).await? else {
            break;
        };
        if let Err(e) = send(http, cfg, &batch).await {
            FAILED.fetch_add(1, Ordering::Relaxed);
            return Err(e.into());
        }
        let n = match format {
            Format::Slack => batch.total,
            Format::Webhook => batch.alerts.len(),
        };
        db(pool, move |c| mark_sent(c, format, &batch)).await?;
        SENT.fetch_add(n as u64, Ordering::Relaxed);
        delivered += n;
    }
    Ok(delivered)
}

pub fn spawn(pool: DbPool) {
    let Some(cfg) = config() else {
        info!("alerts are off (no webhook configured)");
        return;
    };
    let http = match client() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "alerts are off: HTTP client build failed");
            return;
        }
    };
    if cfg.url.scheme() == "http" {
        warn!("the alert webhook is plain http: findings are sent unencrypted");
    }
    info!(format = ?cfg.format, p0_only = cfg.p0_only, "alerts are on");
    actix_web::rt::spawn(async move {
        let mut cadence = crate::leader::Cadence::new("alerts", PASS_INTERVAL);
        let mut backoff = PASS_INTERVAL;
        loop {
            match cadence.pass(&pool, deliver(&pool, &http, cfg)).await {
                Some(Err(e)) => {
                    warn!(error = %e, retry_in_secs = backoff.as_secs(), "alert delivery failed");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                Some(Ok(n)) => {
                    if n > 0 {
                        info!(findings = n, "alert sent");
                    }
                    backoff = PASS_INTERVAL;
                }
                None => {}
            }
            cadence.wait(&pool).await;
        }
    });
}

/// Counters for `/metrics`; empty while alerts are off.
pub fn render_metrics() -> String {
    if config().is_none() {
        return String::new();
    }
    format!(
        "# HELP kguardian_alert_findings_sent_total Findings delivered to the alert webhook\n\
         # TYPE kguardian_alert_findings_sent_total counter\n\
         kguardian_alert_findings_sent_total {}\n\
         # HELP kguardian_alert_delivery_failures_total Alert messages the webhook did not accept\n\
         # TYPE kguardian_alert_delivery_failures_total counter\n\
         kguardian_alert_delivery_failures_total {}\n",
        SENT.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed)
    )
}

#[cfg(test)]
#[path = "alerts_tests.rs"]
mod tests;
