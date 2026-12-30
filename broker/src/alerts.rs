//! Outbound alerts: a message to Slack, Teams, PagerDuty, a webhook or by mail when a
//! workload gets a new P0/P1 finding or drifts from its baseline.
//!
//! The snapshotter calls [`record`] with each profile it stores. It compares
//! the findings with what `alert_findings` already holds and marks the new
//! ones as waiting for each destination they are for; [`spawn`] sends each
//! destination what waits for it as one message a minute and clears the mark
//! on a 2xx. A destination that is down holds up no other. Both run on the
//! leader only.
//! Delivery is at least once: a crash between the send and the update
//! repeats one message.
//!
//! # When a finding alerts
//!
//! - it was not there on the previous visit, nor in the last
//!   [`RESOLVED_HOLD_HOURS`] (a finding that flaps is quiet), or
//! - its severity rose, or
//! - it covers something it did not before ([`covers`]): another file that
//!   was not in the image, another failing check, another P0 vulnerability.
//!   At most once an hour per finding, because some programs unpack randomly
//!   named files; what is held back goes out when the hour is over.
//!
//! Never for a Job no CronJob owns or a bare pod: every run is a new
//! workload of its own, so each would repeat the last one's alerts.
//!
//! # When it is gone
//!
//! A destination that wants to know (`sendResolved`, and PagerDuty unless told
//! otherwise) is told once the check behind the finding ran without finding
//! it, twice and an hour apart. Missing data is not that, and what happened at
//! some time (a program ran, an image tag moved) is never gone
//! ([`crate::follow_ups::checked`]). `alert_told` holds what each was told.
//! If it comes back after that, those destinations are told again; that a
//! message is on its way is stored before it is sent, so also when nobody knows
//! whether it arrived. The findings of a deleted workload are gone a week after
//! a node that still reports saw the last of its pods end.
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
//! - `ALERT_FORMAT`: `slack` (also what Mattermost and Rocket.Chat read),
//!   `teams`, `pagerduty` or `webhook` (JSON, [`webhook_body`]). Default
//!   `slack`.
//! - `ALERT_WEBHOOK_TOKEN`: optional, sent as `Authorization: Bearer`, except
//!   to Teams. For PagerDuty it is the integration key, and required.
//! - `ALERT_MIN_TIER`: `P0` or `P1` (default).
//! - `ALERT_SEND_RESOLVED`: `true` or `false`, whether to say what is gone.
//! - `ALERT_UI_URL`: optional base URL of the UI, for links.
//! - `ALERT_MAIN`: `true` when the destination above is meant to be there, so
//!   that a missing address is a mistake.
//! - `ALERT_ROUTES`: more destinations, a JSON list of [`Route`]. The address
//!   and the token of the first are in `ALERT_ROUTE_0_URL` and
//!   `ALERT_ROUTE_0_TOKEN`, and so on.
//!   One with `to` gets mail instead ([`crate::mail`]) and needs neither.
//! - `ALERT_UNROUTED_ONLY`: `true` sends the destination above only what no
//!   route takes.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::workload_profile::{Finding, Key, Profile};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Nullable, Text, Timestamp};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{error, info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const LEARNING_MINUTES: i64 = 60;
/// Alerts off for longer than this start learning again.
const RELEARN_AFTER_HOURS: i64 = 24;
const RESOLVED_HOLD_HOURS: i64 = 24;
/// How long a finding stays away before anyone is told that it is gone.
const GONE_AFTER_MINUTES: i64 = 60;
/// How long a workload has no pods before it counts as deleted: it may be
/// scaled down, or a CronJob between two runs.
const DELETED_AFTER_DAYS: i64 = 7;
/// What was said of a workload nobody has a profile of any more is kept this long.
const FORGET_AFTER_DAYS: i64 = 90;
/// Shortest time between two alerts for one finding growing.
const GROWTH_EVERY_MINUTES: i64 = 60;
/// Things remembered per finding, oldest forgotten first.
const MAX_FACTS: usize = 500;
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
/// PagerDuty takes one finding at a time. How many it takes in a minute it
/// says only by refusing more.
const MAX_EVENTS: usize = 60;
const PAGERDUTY_URL: &str = "https://events.pagerduty.com/v2/enqueue";
const MAX_TEAMS_BYTES: usize = 20_000;
/// The destination that is no route.
const DEFAULT: &str = "default";
const MAX_TITLE: usize = 200;
/// No finding's id.
const TEST_ID: &str = "test";
const MAX_DETAIL: usize = 1000;

/// What a finding that can alert is about.
const DIMENSIONS: [&str; 7] = [
    "images",
    "podSecurity",
    "rbac",
    "network",
    "syscalls",
    "runtime",
    "drift",
];

/// Drift types that mean something other than an ordinary rollout.
const DRIFT_ALERTS: [&str; 3] = [
    "drift.unshippedExecutable",
    "drift.tagMoved",
    "drift.securityContextRegression",
];

static SENT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
/// Destinations with a mistake in their settings.
static OFF: AtomicU64 = AtomicU64::new(0);
/// What was known to be gone before this is asked again: it may have come back
/// while no Broker looked.
static STARTED: OnceLock<NaiveDateTime> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Slack,
    Teams,
    PagerDuty,
    Webhook,
    Email,
}

impl Format {
    fn parse(s: Option<&str>) -> Option<Self> {
        match s {
            None | Some("slack") => Some(Format::Slack),
            Some("teams") => Some(Format::Teams),
            Some("pagerduty") => Some(Format::PagerDuty),
            Some("webhook") => Some(Format::Webhook),
            Some("email") => Some(Format::Email),
            Some(_) => None,
        }
    }

    /// One message names the first few and counts the rest.
    fn is_chat(self) -> bool {
        matches!(self, Format::Slack | Format::Teams | Format::Email)
    }
}

/// An entry of `ALERT_ROUTES`.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Route {
    name: String,
    /// All of them when it is left out.
    namespaces: Option<Vec<String>>,
    /// Of [`DIMENSIONS`]; all of them when it is left out.
    dimensions: Option<Vec<String>>,
    format: Option<String>,
    min_tier: Option<String>,
    send_resolved: Option<bool>,
    /// For `email`: who gets it.
    #[serde(default)]
    to: Vec<String>,
}

/// Somewhere to send alerts.
#[derive(Clone)]
struct Config {
    name: String,
    /// `None` when its settings have a mistake: what is for it waits, as for
    /// one that is down.
    url: Option<reqwest::Url>,
    /// For mail, which has no `url`.
    to: Vec<lettre::message::Mailbox>,
    format: Format,
    token: Option<String>,
    p0_only: bool,
    /// `None` for all.
    namespaces: Option<Vec<String>>,
    /// `None` for all.
    dimensions: Option<Vec<String>>,
    /// Only what nothing else takes.
    unrouted_only: bool,
    /// Also told what is gone.
    resolved: bool,
    ui_url: Option<String>,
}

impl Config {
    fn new(
        name: &str,
        url: Option<String>,
        token: Option<String>,
        format: Option<&str>,
        min_tier: Option<&str>,
    ) -> Result<Self, String> {
        let format = Format::parse(format).ok_or_else(|| {
            format!("{name}: the format must be slack, teams, pagerduty, webhook or email")
        })?;
        if format == Format::Email {
            return Err(format!(
                "{name}: email needs the list `to`, which only a route has"
            ));
        }
        let url = url
            .or_else(|| (format == Format::PagerDuty).then(|| PAGERDUTY_URL.to_string()))
            .and_then(|u| reqwest::Url::parse(&u).ok())
            .filter(|u| matches!(u.scheme(), "https" | "http") && u.has_host())
            .ok_or_else(|| format!("{name}: the address is not an http(s) URL"))?;
        if format == Format::PagerDuty {
            if token.is_none() {
                return Err(format!("{name}: PagerDuty needs an integration key"));
            }
            // The key is part of the message, so never to anyone else: the
            // address can come from a Secret that is shared with another.
            let theirs = |h: &str| h == "pagerduty.com" || h.ends_with(".pagerduty.com");
            if url.scheme() != "https" || !url.host_str().is_some_and(theirs) {
                return Err(format!("{name}: the address is not one of PagerDuty's"));
            }
        }
        let p0_only = match min_tier {
            None | Some("P1") => false,
            Some("P0") => true,
            Some(_) => return Err(format!("{name}: the lowest tier must be P0 or P1")),
        };
        Ok(Config {
            name: name.to_string(),
            url: Some(url),
            to: Vec::new(),
            format,
            token,
            p0_only,
            namespaces: None,
            dimensions: None,
            unrouted_only: false,
            resolved: false,
            ui_url: None,
        })
    }

    fn off(name: &str, min_tier: Option<&str>) -> Self {
        Config {
            name: name.to_string(),
            url: None,
            to: Vec::new(),
            format: Format::Webhook,
            token: None,
            p0_only: min_tier == Some("P0"),
            namespaces: None,
            dimensions: None,
            unrouted_only: false,
            resolved: false,
            ui_url: None,
        }
    }

    fn mail(
        name: &str,
        to: &[String],
        min_tier: Option<&str>,
        set_up: &Result<Option<crate::mail::Settings>, String>,
    ) -> Result<Self, String> {
        match set_up {
            Ok(Some(_)) => {}
            Ok(None) => return Err(format!("{name}: no mail server is set (broker.email)")),
            Err(e) => return Err(format!("{name}: {e}")),
        }
        let to: Vec<_> = to
            .iter()
            .map(|t| crate::mail::address(t))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{name}: {e}"))?;
        if to.is_empty() {
            return Err(format!("{name}: `to` names nobody"));
        }
        Ok(Config {
            to,
            format: Format::Email,
            ..Config::off(name, min_tier)
        })
    }

    /// Whether it can be sent to.
    fn on(&self) -> bool {
        self.url.is_some() || !self.to.is_empty()
    }

    /// Whether a finding in `ns` is for it, other destinations aside.
    fn wants(&self, ns: &str, dimension: &str, id: &str, tier: Option<&str>) -> bool {
        let only = |list: &Option<Vec<String>>, v: &str| {
            list.as_ref().is_none_or(|all| all.iter().any(|x| x == v))
        };
        eligible(id, tier, self.p0_only)
            && only(&self.namespaces, ns)
            && only(&self.dimensions, dimension)
    }
}

/// Every destination, and what is wrong with those that cannot be used;
/// neither when alerts are not configured. What is wrong with all of the
/// settings is an error. None of it contains an address.
fn parse(get: impl Fn(&str) -> Option<String>) -> Result<(Vec<Config>, Vec<String>), String> {
    let get = |k: &str| {
        get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let flag = |k: &str| match get(k).as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(format!("{k} must be true or false")),
    };
    let ui = get("ALERT_UI_URL")
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .map(|u| u.trim_end_matches('/').to_string());
    let (mut all, mut wrong) = (Vec::new(), Vec::new());
    // From the settings, not from what they made: one that is off for now keeps
    // what it was told.
    let tells =
        |set: Option<bool>, format: Option<&str>| set.unwrap_or(format == Some("pagerduty"));
    let mut add = |c: Result<Config, String>,
                   off: Config,
                   namespaces,
                   dimensions,
                   unrouted_only,
                   resolved| {
        let c = c.unwrap_or_else(|e| {
            wrong.push(e);
            off
        });
        all.push(Config {
            namespaces,
            dimensions,
            unrouted_only,
            resolved,
            ui_url: ui.clone(),
            ..c
        });
    };
    let unrouted_only = flag("ALERT_UNROUTED_ONLY")?;
    let url = get("ALERT_WEBHOOK_URL");
    if url.is_some() || flag("ALERT_MAIN")? {
        let tier = get("ALERT_MIN_TIER");
        let format = get("ALERT_FORMAT");
        let resolved = match get("ALERT_SEND_RESOLVED") {
            None => None,
            Some(_) => Some(flag("ALERT_SEND_RESOLVED")?),
        };
        let c = Config::new(
            DEFAULT,
            url,
            get("ALERT_WEBHOOK_TOKEN"),
            format.as_deref(),
            tier.as_deref(),
        );
        add(
            c,
            Config::off(DEFAULT, tier.as_deref()),
            None,
            None,
            unrouted_only,
            tells(resolved, format.as_deref()),
        );
    }
    let routes: Vec<Route> = match get("ALERT_ROUTES") {
        None => Vec::new(),
        Some(r) => serde_json::from_str(&r).map_err(|e| format!("ALERT_ROUTES: {e}"))?,
    };
    let mail = crate::mail::Settings::parse(get);
    let mut names = vec![DEFAULT.to_string()];
    for (i, r) in routes.into_iter().enumerate() {
        if r.name.is_empty() || names.contains(&r.name) {
            return Err(format!(
                "ALERT_ROUTES: {:?} is empty, used twice or the name of the main destination",
                r.name
            ));
        }
        names.push(r.name.clone());
        if let Some(ns) = &r.namespaces {
            if ns.is_empty() || !ns.iter().all(|n| crate::namespace_limit::is_name(n)) {
                return Err(format!(
                    "ALERT_ROUTES: {} has no namespaces, or one that cannot be one; leave the list out for all, and give full names",
                    r.name
                ));
            }
        }
        if let Some(d) = &r.dimensions {
            if d.is_empty() || !d.iter().all(|d| DIMENSIONS.contains(&d.as_str())) {
                return Err(format!(
                    "ALERT_ROUTES: the dimensions of {} must be some of {}; leave the list out for all",
                    r.name,
                    DIMENSIONS.join(", ")
                ));
            }
        }
        let c = if r.format.as_deref() == Some("email") {
            Config::mail(&r.name, &r.to, r.min_tier.as_deref(), &mail)
        } else {
            Config::new(
                &r.name,
                get(&format!("ALERT_ROUTE_{i}_URL")),
                get(&format!("ALERT_ROUTE_{i}_TOKEN")),
                r.format.as_deref(),
                r.min_tier.as_deref(),
            )
        };
        let off = Config::off(&r.name, r.min_tier.as_deref());
        let resolved = tells(r.send_resolved, r.format.as_deref());
        add(c, off, r.namespaces, r.dimensions, false, resolved);
    }
    Ok((all, wrong))
}

/// The process's destinations, read once. One with a mistake is not sent
/// to, and silences no other; `/metrics` counts them.
fn config() -> &'static [Config] {
    static C: OnceLock<Vec<Config>> = OnceLock::new();
    C.get_or_init(|| match parse(|k| std::env::var(k).ok()) {
        Ok((all, wrong)) => {
            for e in &wrong {
                error!(error = %e, "an alert destination is off: bad configuration");
            }
            OFF.store(wrong.len() as u64, Ordering::Relaxed);
            all
        }
        Err(e) => {
            error!(error = %e, "alerts are off: bad configuration");
            OFF.store(1, Ordering::Relaxed);
            Vec::new()
        }
    })
}

/// The names of those a finding in `ns` is for.
fn destinations(
    all: &[Config],
    ns: &str,
    dimension: &str,
    id: &str,
    tier: Option<&str>,
) -> Vec<String> {
    let routed = all
        .iter()
        .any(|c| c.name != DEFAULT && c.on() && c.wants(ns, dimension, id, tier));
    all.iter()
        .filter(|c| c.wants(ns, dimension, id, tier) && !(c.unrouted_only && routed))
        .map(|c| c.name.clone())
        .collect()
}

// ---------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------

/// Whether a finding is worth a message at all.
fn eligible(id: &str, tier: Option<&str>, p0_only: bool) -> bool {
    let kind = id.split('/').next().unwrap_or("");
    if id.starts_with("drift.") {
        return !p0_only && DRIFT_ALERTS.contains(&kind);
    }
    match tier {
        Some("P0") => true,
        Some("P1") => !p0_only,
        _ => false,
    }
}

/// A finding with what it covers: `facts` name the individual problems
/// where the profile lists them, `weight` counts them where it lists only
/// some.
struct Found<'a> {
    finding: &'a Finding,
    weight: i64,
    facts: Vec<String>,
}

/// P1 vulnerabilities have no facts: they number in the hundreds and grow
/// with every database update.
fn covers<'a>(f: &'a Finding, p: &Profile) -> Found<'a> {
    let mut found = Found {
        finding: f,
        weight: 1,
        facts: Vec::new(),
    };
    if let Some(i) = p.drift.items.iter().find(|i| i.finding_id == f.id) {
        let list = |k: &str| i.detail[k].as_array().cloned().unwrap_or_default();
        found.facts = match i.kind {
            // Not the digest: a rollout of the same files is not news.
            "unshippedExecutable" => list("files")
                .iter()
                .map(|v| json!([v["origin"], v["path"]]).to_string())
                .collect(),
            "tagMoved" => list("digests").iter().map(Value::to_string).collect(),
            _ => list("newlyFailing").iter().map(Value::to_string).collect(),
        };
        if i.detail["truncated"] == true {
            found.weight = i.detail["filesTotal"].as_i64().unwrap_or(1);
        }
    } else if f.id.starts_with("images.vulnerabilitiesP0/") {
        let images = p.dimensions.images.vulnerabilities.iter();
        for i in images
            .flat_map(|v| &v.images)
            .filter(|i| Some(&i.container) == f.container.as_ref())
        {
            found.facts.extend(
                i.top
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|v| v["tier"] == "P0")
                    .map(|v| v["id"].to_string()),
            );
            found.weight = found.weight.max(i.counts.as_ref().map_or(1, |c| c.p0));
        }
        found.facts.sort();
        found.facts.dedup();
        // Only the worst few are listed: which ones can change by itself.
        if (found.facts.len() as i64) < found.weight {
            found.facts.clear();
        }
    } else if let Some(d) = p.detections.items.iter().find(|d| d.finding_id == f.id) {
        found.facts = d.programs.iter().map(|p| p.name.clone()).collect();
        // The same program from another place is news too.
        found.weight = d.programs.iter().map(|p| p.paths).sum();
    } else if let Some(paths) = p.exec_guard.as_ref().and_then(|g| g.paths.get(&f.id)) {
        found.facts = paths.iter().cloned().collect();
        found.weight = paths.len() as i64;
    } else if let Some(news) = p.connection_guard.as_ref().and_then(|g| g.news.get(&f.id)) {
        found.facts = news.iter().cloned().collect();
    } else if let Some(paths) = p.file_changes.as_ref().and_then(|c| c.paths.get(&f.id)) {
        found.facts = paths.iter().cloned().collect();
    } else if f.id == crate::attack_path::FINDING_ID || f.id == crate::attack_path::THROUGH_ID {
        let gains = p.attack_path.iter().flat_map(|a| &a.gains);
        found.facts = gains.map(|g| g.finding_id.clone()).collect();
        if f.id == crate::attack_path::THROUGH_ID {
            // Every one, not the few that are listed: which those are changes
            // when another goes away.
            let by = p.attack_path.iter().flat_map(|a| &a.through_all);
            found
                .facts
                .extend(by.take(MAX_FACTS / 2).map(|w| format!("through {w}")));
        }
    } else if f.id == "syscalls.denials" {
        found.facts = p
            .dimensions
            .syscalls
            .denials
            .as_ref()
            .map(|d| d.syscalls.clone())
            .unwrap_or_default();
    } else if matches!(f.dimension, "podSecurity" | "rbac") {
        // Text derived from the spec alone: the capabilities, the verbs.
        found.facts = vec![format!("{} {}", f.title, f.detail)];
    }
    found
}

fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

#[derive(Debug, PartialEq)]
enum News {
    Yes,
    No,
    /// It grew within an hour of its last alert: ask again later, against
    /// what is stored now.
    Held,
}

/// Whether a finding present now is news, given what is stored of it.
/// `facts` are the hashed [`Found::facts`].
fn news(
    prev: Option<&Known>,
    severity: &str,
    weight: i64,
    facts: &[String],
    now: NaiveDateTime,
) -> News {
    let Some(k) = prev else {
        return News::Yes;
    };
    let hold = now - ChronoDuration::hours(RESOLVED_HOLD_HOURS);
    if k.resolved_at.is_some_and(|at| at < hold) || rank(severity) > rank(&k.severity) {
        return News::Yes;
    }
    // Nothing stored to compare with: the finding listed too many before.
    let grew =
        weight > k.weight || (!k.facts.is_empty() && facts.iter().any(|f| !k.facts.contains(f)));
    let quiet = now - ChronoDuration::minutes(GROWTH_EVERY_MINUTES);
    match (grew, k.alerted_at) {
        (false, _) => News::No,
        (true, Some(at)) if at > quiet => News::Held,
        (true, _) => News::Yes,
    }
}

/// SHA-256 of each fact: a path can be 4 KiB, and whoever chooses it must
/// not be able to make it match a known one.
fn hashed(conn: &mut PgConnection, facts: &[String]) -> QueryResult<Vec<String>> {
    if facts.is_empty() {
        return Ok(Vec::new());
    }
    #[derive(QueryableByName)]
    struct H {
        #[diesel(sql_type = Text)]
        h: String,
    }
    Ok(
        sql_query("SELECT encode(sha256(convert_to(f, 'UTF8')), 'hex') AS h FROM unnest($1) AS f")
            .bind::<Array<Text>, _>(facts)
            .load::<H>(conn)?
            .into_iter()
            .map(|r| r.h)
            .collect(),
    )
}

/// `known` plus what is new in `facts`, the last [`MAX_FACTS`].
fn remember(known: &[String], facts: Vec<String>) -> Vec<String> {
    let mut all = known.to_vec();
    for f in facts {
        if !all.contains(&f) {
            all.push(f);
        }
    }
    all.split_off(all.len().saturating_sub(MAX_FACTS))
}

#[derive(QueryableByName)]
struct Known {
    #[diesel(sql_type = Text)]
    finding_id: String,
    #[diesel(sql_type = BigInt)]
    weight: i64,
    #[diesel(sql_type = Text)]
    severity: String,
    #[diesel(sql_type = Array<Text>)]
    facts: Vec<String>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    alerted_at: Option<NaiveDateTime>,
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
        "UPDATE alert_told SET gone_since = NULL, gone_at = NULL WHERE gone_since IS NOT NULL",
    )
    .execute(conn)?;
    sql_query(
        "INSERT INTO alert_workloads (cluster_id, pod_namespace, workload_kind, workload_name, silent) \
         SELECT cluster_id, pod_namespace, workload_kind, workload_name, true \
         FROM workload_profile_latest ON CONFLICT DO NOTHING",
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
    let all = config();
    if all.is_empty() {
        return;
    }
    // Recorded whatever the minimum tier is, so lowering it later does not
    // announce everything that was already there.
    let found: Vec<Found> = p
        .findings
        .iter()
        .filter(|f| eligible(&f.id, f.tier, false))
        .map(|f| covers(f, p))
        .collect();
    let now = Utc::now();
    let look = |id: &str| {
        use crate::follow_ups::{bare, checked};
        // Two images of one container at once have an id each.
        if let Some(f) = p.findings.iter().find(|f| f.id == id) {
            Look::There(destinations(
                all,
                &key.namespace,
                f.dimension,
                &f.id,
                f.tier,
            ))
        } else if p.findings.iter().any(|f| bare(&f.id) == bare(id)) {
            // That one alerts by itself.
            Look::There(Vec::new())
        } else if checked(p, id) {
            Look::Gone
        } else {
            Look::Unknown
        }
    };
    let done = conn.transaction(|conn| {
        record_with(conn, key, &found, all, now)?;
        note_gone(conn, key, look, now.naive_utc())
    });
    if let Err(e) = done {
        warn!(namespace = %key.namespace, kind = %key.kind, name = %key.name, error = %e,
            "could not record findings for alerts");
    }
}

/// Of a row in `alert_findings`: gone, with a destination that never got it.
const BACK: &str =
    "(alert_findings.resolved_at IS NOT NULL AND cardinality(alert_findings.waiting) > 0)";

fn record_with(
    conn: &mut PgConnection,
    key: &Key,
    found: &[Found],
    all: &[Config],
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
            "SELECT finding_id, weight, severity, facts, alerted_at, resolved_at FROM alert_findings WHERE cluster_id = $1 \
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
        for found in found {
            let f = found.finding;
            present.push(f.id.clone());
            let prev = known.get(&f.id);
            let facts = hashed(conn, &found.facts)?;
            let to = destinations(all, &key.namespace, f.dimension, &f.id, f.tier);
            let verdict = if learning || silent || to.is_empty() {
                News::No
            } else {
                news(prev, f.severity, found.weight, &facts, now)
            };
            let (weight, facts) = match (&verdict, prev) {
                (News::Held, Some(k)) => (k.weight, k.facts.clone()),
                (_, Some(k)) => (found.weight, remember(&k.facts, facts)),
                (_, None) => (found.weight, remember(&[], facts)),
            };
            // BACK: it had gone, and someone was not told yet. They are now.
            // News moves queued_at even while an older alert waits, so a
            // message being sent right now does not clear it.
            sql_query(format!(
                "INSERT INTO alert_findings (cluster_id, pod_namespace, workload_kind, \
                    workload_name, finding_id, dimension, severity, tier, title, detail, weight, \
                    facts, pending, queued_at, alerted_at, waiting, routed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
                    CASE WHEN $13 THEN $14 END, CASE WHEN $13 THEN $15 ELSE '{{}}' END, $14) \
                 ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, finding_id) \
                 DO UPDATE SET severity = EXCLUDED.severity, tier = EXCLUDED.tier, \
                    title = EXCLUDED.title, detail = EXCLUDED.detail, weight = EXCLUDED.weight, \
                    facts = EXCLUDED.facts, \
                    pending = EXCLUDED.pending OR ((alert_findings.pending OR {BACK}) \
                        AND (alert_findings.waiting && $15 OR alert_findings.routed_at IS DISTINCT FROM alert_findings.queued_at)), \
                    delivered = alert_findings.delivered AND NOT EXCLUDED.pending, \
                    waiting = CASE WHEN alert_findings.pending OR {BACK} \
                        THEN ARRAY(SELECT w FROM unnest(alert_findings.waiting) w WHERE w = ANY($15) \
                            UNION SELECT unnest(EXCLUDED.waiting)) \
                        ELSE EXCLUDED.waiting END, \
                    routed_at = CASE WHEN EXCLUDED.pending OR {BACK} THEN EXCLUDED.queued_at \
                        ELSE alert_findings.routed_at END, \
                    queued_at = CASE WHEN EXCLUDED.pending OR {BACK} THEN EXCLUDED.queued_at \
                        ELSE alert_findings.queued_at END, \
                    alerted_at = COALESCE(EXCLUDED.alerted_at, alert_findings.alerted_at), \
                    resolved_at = NULL \
                 WHERE EXCLUDED.pending OR alert_findings.resolved_at IS NOT NULL \
                    OR (alert_findings.severity, alert_findings.tier, alert_findings.title, \
                        alert_findings.detail, alert_findings.weight, alert_findings.facts) \
                       IS DISTINCT FROM (EXCLUDED.severity, EXCLUDED.tier, EXCLUDED.title, \
                        EXCLUDED.detail, EXCLUDED.weight, EXCLUDED.facts)",
            ))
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
            .bind::<BigInt, _>(weight)
            .bind::<Array<Text>, _>(&facts)
            .bind::<Bool, _>(verdict == News::Yes)
            .bind::<Timestamp, _>(now)
            .bind::<Array<Text>, _>(&to)
            .execute(conn)?;
        }
        // Gone again before anyone got it: no longer true, so not sent. It
        // counts as new if it comes back.
        sql_query(
            "DELETE FROM alert_findings WHERE cluster_id = $1 AND pod_namespace = $2 \
             AND workload_kind = $3 AND workload_name = $4 AND NOT (finding_id = ANY($5)) \
             AND ((pending AND NOT delivered) OR resolved_at < $6)",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Array<Text>, _>(&present)
        .bind::<Timestamp, _>(now - ChronoDuration::hours(RESOLVED_HOLD_HOURS))
        .execute(conn)?;
        sql_query(
            "UPDATE alert_findings SET resolved_at = $6, pending = false, \
                 waiting = CASE WHEN pending THEN waiting ELSE '{}' END \
             WHERE cluster_id = $1 \
             AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
             AND NOT (finding_id = ANY($5)) AND resolved_at IS NULL",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Array<Text>, _>(&present)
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

/// What a visit says about a finding someone was told of.
#[derive(Debug, Clone, PartialEq)]
enum Look {
    /// And who wants it as it is now.
    There(Vec<String>),
    /// Its check ran, and the profile does not have it, whatever its severity.
    Gone,
    Unknown,
}

/// Which of the findings someone was told of are gone, and which are back.
fn note_gone(
    conn: &mut PgConnection,
    key: &Key,
    look: impl Fn(&str) -> Look,
    now: NaiveDateTime,
) -> QueryResult<()> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = Text)]
        finding_id: String,
    }
    const WHERE: &str = "cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 \
        AND workload_name = $4 AND finding_id = $5";
    let told: Vec<Id> = sql_query(
        "SELECT DISTINCT finding_id FROM alert_told WHERE cluster_id = $1 AND pod_namespace = $2 \
         AND workload_kind = $3 AND workload_name = $4",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .load(conn)?;
    for Id { finding_id } in told {
        let look = look(&finding_id);
        if let Look::There(to) = &look {
            // Whoever heard, or may have heard, that it is gone is told anew.
            // The row stays: if they did not hear, what they have is still open.
            sql_query(format!(
                "WITH back AS (UPDATE alert_told SET saying_at = NULL WHERE {WHERE} AND saying_at IS NOT NULL \
                     RETURNING destination) \
                 UPDATE alert_findings SET \
                     waiting = ARRAY(SELECT unnest(waiting) UNION SELECT destination FROM back \
                         WHERE resolved_at IS NOT NULL OR destination = ANY($7)), \
                     pending = pending OR resolved_at IS NULL, \
                     queued_at = CASE WHEN resolved_at IS NULL THEN $6 ELSE queued_at END, \
                     routed_at = CASE WHEN resolved_at IS NULL THEN $6 ELSE routed_at END \
                 WHERE {WHERE} AND EXISTS (SELECT 1 FROM back \
                     WHERE resolved_at IS NOT NULL OR destination = ANY($7))"
            ))
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Text, _>(&finding_id)
            .bind::<Timestamp, _>(now)
            .bind::<Array<Text>, _>(to)
            .execute(conn)?;
        }
        // There, or nobody knows: the hour starts over. gone_at moves with
        // every visit until it was said.
        sql_query(format!(
            "UPDATE alert_told SET gone_since = CASE WHEN $6 THEN COALESCE(gone_since, $7) END, \
                 gone_at = CASE WHEN $6 AND gone_since <= $8 THEN $7 END \
             WHERE {WHERE} AND ($6 OR gone_since IS NOT NULL)"
        ))
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Text, _>(&finding_id)
        .bind::<Bool, _>(look == Look::Gone)
        .bind::<Timestamp, _>(now)
        .bind::<Timestamp, _>(now - ChronoDuration::minutes(GONE_AFTER_MINUTES))
        .execute(conn)?;
    }
    Ok(())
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
    /// Set when this says that it is gone. One message is all of one kind.
    #[diesel(sql_type = Nullable<Timestamp>)]
    gone_at: Option<NaiveDateTime>,
}

impl Alert {
    /// What `/broker test-alert` sends.
    fn test(now: NaiveDateTime) -> Self {
        Alert {
            ns: "kguardian".into(),
            kind: "Test".into(),
            name: "test-alert".into(),
            finding_id: TEST_ID.into(),
            dimension: "test".into(),
            severity: "low".into(),
            tier: Some("Test".into()),
            title: "Somebody is checking that alerts arrive here. Nothing was found.".into(),
            detail: "Sent by hand with /broker test-alert.".into(),
            queued_at: now,
            gone_at: None,
        }
    }

    fn is_test(&self) -> bool {
        self.finding_id == TEST_ID
    }
}

/// What a message says before its list.
fn headline(alerts: &[Alert], total: usize) -> String {
    if alerts.iter().any(Alert::is_test) {
        return "test message".into();
    }
    match (alerts.iter().any(|a| a.gone_at.is_some()), total) {
        (false, 1) => "1 new security finding".into(),
        (false, n) => format!("{n} new security findings"),
        (true, 1) => "1 security finding is gone".into(),
        (true, n) => format!("{n} security findings are gone"),
    }
}

/// The first `max` characters, never splitting one.
fn cut(s: &str, max: usize) -> &str {
    s.char_indices().nth(max).map_or(s, |(i, _)| &s[..i])
}

pub(crate) fn encode(s: &str) -> String {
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

/// Make text inert for every receiver of the `slack` format. Findings carry
/// names taken from images and pods. Slack reads `<...>` as links and
/// mentions; Mattermost and Rocket.Chat read Markdown links and bare
/// `@channel`, which a zero-width space breaks up.
fn slack_escape(s: &str) -> String {
    escape_markup(s)
        .replace("](", "]\u{200b}(")
        .replace("][", "]\u{200b}[")
        .replace("]:", "]\u{200b}:")
        .replace("://", ":\u{200b}//")
        .replace('@', "@\u{200b}")
}

fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace(['\n', '\r'], " ")
}

fn slack_body(alerts: &[Alert], total: usize, ui: Option<&str>) -> Value {
    let mut text = format!("*kguardian: {}*", headline(alerts, total));
    for a in alerts {
        let who = slack_escape(&format!("{}/{}", a.ns, a.name));
        let who = match ui {
            Some(ui) => format!("<{}|{who}>", escape_markup(&link(ui, a))),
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
    json!({ "text": text, "unfurl_links": false, "unfurl_media": false })
}

/// [`teams_card`] with as many of the alerts as fit: Teams refuses a message
/// over about 28 KB, and names and titles can be long and of any script.
fn teams_body(alerts: &[Alert], total: usize, ui: Option<&str>) -> Value {
    let mut n = alerts.len();
    loop {
        let card = teams_card(&alerts[..n], total, ui);
        if n <= 1 || card.to_string().len() <= MAX_TEAMS_BYTES {
            return card;
        }
        n -= 1;
    }
}

/// An Adaptive Card, as a Teams workflow takes it. Its text runs are not
/// Markdown, so what is in them stays text.
fn teams_card(alerts: &[Alert], total: usize, ui: Option<&str>) -> Value {
    let line = |t: String| json!({ "type": "TextBlock", "text": t, "wrap": true });
    let mut body = vec![json!({
        "type": "TextBlock", "weight": "bolder", "size": "medium", "wrap": true,
        "text": format!("kguardian: {}", headline(alerts, total)),
    })];
    for a in alerts {
        let mut who = json!({ "type": "TextRun", "text": format!("{}/{}", a.ns, a.name) });
        if let Some(ui) = ui {
            who["selectAction"] = json!({ "type": "Action.OpenUrl", "url": link(ui, a) });
        }
        let run = |t: String| json!({ "type": "TextRun", "text": t });
        body.push(json!({ "type": "RichTextBlock", "inlines": [
            { "type": "TextRun", "weight": "bolder",
              "text": format!("{} ", a.tier.as_deref().unwrap_or("Drift")) },
            who,
            run(format!(" ({}): {}", a.kind, a.title)),
        ]}));
    }
    if total > alerts.len() {
        body.push(line(format!("…and {} more", total - alerts.len())));
    }
    json!({ "type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": null,
        "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard", "version": "1.4", "body": body,
        },
    }]})
}

fn email(alerts: &[Alert], total: usize, ui: Option<&str>) -> crate::mail::Mail {
    use crate::mail::{html_escape, page, tame};
    let head = headline(alerts, total);
    let (mut text, mut html) = (format!("{head}\n"), format!("<h3>{head}</h3><ul>"));
    for a in alerts {
        let tier = a.tier.as_deref().unwrap_or("Drift");
        let who = tame(&format!("{}/{}", a.ns, a.name));
        let what = tame(&a.title);
        text.push_str(&format!("\n{tier}  {who} ({}): {what}\n", a.kind));
        let mut name = html_escape(&who);
        if let Some(ui) = ui {
            let url = link(ui, a);
            text.push_str(&format!("    {url}\n"));
            name = format!("<a href=\"{}\">{name}</a>", html_escape(&url));
        }
        html.push_str(&format!(
            "<li><b>{tier}</b> {name} ({}): {}</li>",
            html_escape(&a.kind),
            html_escape(&what)
        ));
    }
    html.push_str("</ul>");
    if total > alerts.len() {
        let more = format!("And {} more.", total - alerts.len());
        text.push_str(&format!("\n{more}\n"));
        html.push_str(&format!("<p>{more}</p>"));
    }
    let id = alerts.iter().map(|a| {
        let who = [&a.ns, &a.kind, &a.name, &a.finding_id];
        format!("{who:?}{}{:?}", a.queued_at, a.gone_at)
    });
    crate::mail::Mail {
        id: format!("{total}{}", id.collect::<String>()),
        subject: format!("kguardian: {head}"),
        text,
        html: page(&html),
    }
}

/// PagerDuty's Events API v2. The same finding is the same incident as long
/// as that is open.
fn pagerduty_body(a: &Alert, key: &str, ui: Option<&str>) -> Value {
    let who = format!("{}/{}/{}", a.ns, a.kind, a.name);
    let severity = match a.severity.as_str() {
        "critical" => "critical",
        "high" => "error",
        "medium" => "warning",
        _ => "info",
    };
    // At most 255 characters, and names alone can be longer.
    // With the severity: a worse one should call someone again, which a
    // repeat of an acknowledged incident does not.
    let dedup_key = hash(&format!(
        "{DEFAULT_CLUSTER_ID}/{who}/{}/{}",
        a.finding_id, a.severity
    ));
    if a.gone_at.is_some() {
        return json!({ "routing_key": key, "event_action": "resolve", "dedup_key": dedup_key });
    }
    let links = ui.map(|ui| json!([{ "href": link(ui, a), "text": "Open in kguardian" }]));
    json!({
        "routing_key": key,
        "event_action": "trigger",
        "dedup_key": dedup_key,
        "client": "kguardian",
        "links": links.unwrap_or_else(|| json!([])),
        "payload": {
            "summary": format!("{who}: {}", a.title),
            "source": who,
            "severity": severity,
            "timestamp": a.queued_at.and_utc(),
            "component": a.name,
            "group": a.ns,
            "class": a.dimension,
            "custom_details": { "finding": a.finding_id, "tier": a.tier, "detail": a.detail },
        },
    })
}

fn hash(s: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("kguardian-{hex}")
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
            "severity": a.severity, "tier": a.tier.as_ref().filter(|_| !a.is_test()),
            "title": a.title, "detail": a.detail,
            "status": match a.gone_at {
                _ if a.is_test() => "test",
                Some(_) => "resolved",
                None => "new",
            },
            "detectedAt": a.queued_at.and_utc(),
            "resolvedAt": a.gone_at.map(|t| t.and_utc()),
            "url": ui.map(|ui| link(ui, a)),
        })).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------

struct Batch {
    /// When it was put together.
    at: NaiveDateTime,
    alerts: Vec<Alert>,
    /// Everything waiting, `alerts` included.
    total: usize,
    /// Newest `queued_at` waiting.
    upto: NaiveDateTime,
}

/// Of what `to` was told, the findings of deleted workloads are gone. A silent
/// node looks the same as one without pods, so somebody must have seen them end:
/// every dead pod is on a node that reported others for a while after it. (Those
/// of a silent node are taken for dead one by one, as far apart as the
/// controller reported them last: up to ten minutes.)
fn note_deleted(conn: &mut PgConnection, to: &str, now: DateTime<Utc>) -> QueryResult<()> {
    const PODS: &str = "SELECT 1 FROM pod_details d WHERE d.pod_namespace = f.pod_namespace \
        AND d.workload_kind = f.workload_kind AND d.workload_name = f.workload_name";
    const SEEN: &str = "EXISTS (SELECT 1 FROM up WHERE up.node_name = d.node_name \
        AND up.at >= d.time_stamp + interval '15 minutes')";
    let now = now.naive_utc();
    let week = now - ChronoDuration::days(DELETED_AFTER_DAYS);
    conn.transaction(|conn| {
        let learning = now < learning_until(conn, now, false)?;
        sql_query(format!(
            "UPDATE alert_told f SET dead_since = NULL WHERE destination = $1 \
             AND dead_since IS NOT NULL AND EXISTS ({PODS} AND NOT d.is_dead)"
        ))
        .bind::<Text, _>(to)
        .execute(conn)?;
        sql_query(format!(
            "WITH up AS MATERIALIZED (SELECT node_name, max(time_stamp) AS at FROM pod_details \
                 WHERE NOT is_dead GROUP BY 1) \
             UPDATE alert_told f SET dead_since = $2 WHERE destination = $1 AND dead_since IS NULL \
                 AND EXISTS ({PODS}) AND NOT EXISTS ({PODS} AND (NOT d.is_dead OR NOT {SEEN}))"
        ))
        .bind::<Text, _>(to)
        .bind::<Timestamp, _>(now)
        .execute(conn)?;
        // Nobody saw them end, and nobody will.
        sql_query(
            "DELETE FROM alert_told f WHERE destination = $1 AND queued_at < $2 \
             AND NOT EXISTS (SELECT 1 FROM workload_profile_latest l WHERE l.cluster_id = f.cluster_id \
                 AND l.pod_namespace = f.pod_namespace AND l.workload_kind = f.workload_kind \
                 AND l.workload_name = f.workload_name)",
        )
        .bind::<Text, _>(to)
        .bind::<Timestamp, _>(now - ChronoDuration::days(FORGET_AFTER_DAYS))
        .execute(conn)?;
        if learning {
            // Nobody knows yet what the profiles still have.
            return Ok(());
        }
        // What had happened there can no longer be looked at, and is not over.
        sql_query(
            "DELETE FROM alert_told WHERE destination = $1 AND dimension IN ('runtime', 'drift') \
             AND dead_since <= $2",
        )
        .bind::<Text, _>(to)
        .bind::<Timestamp, _>(week)
        .execute(conn)?;
        sql_query(format!(
            "UPDATE alert_told f SET gone_since = COALESCE(gone_since, $2), gone_at = $2 \
             WHERE destination = $1 AND dead_since <= $3 AND {} AND {NOT_THERE}",
            crate::follow_ups::workload_gone_sql!()
        ))
        .bind::<Text, _>(to)
        .bind::<Timestamp, _>(now)
        .bind::<Timestamp, _>(week)
        .execute(conn)?;
        Ok(())
    })
}

/// The last visit did not find what is in `f`, a row of `alert_told`.
const NOT_THERE: &str = "NOT EXISTS (SELECT 1 FROM alert_findings a WHERE a.cluster_id = f.cluster_id \
    AND a.pod_namespace = f.pod_namespace AND a.workload_kind = f.workload_kind \
    AND a.workload_name = f.workload_name AND a.finding_id = f.finding_id AND a.resolved_at IS NULL)";

/// Housekeeping, then what is waiting, worst first.
fn take(
    conn: &mut PgConnection,
    all: &[Config],
    to: &str,
    limit: usize,
    now: DateTime<Utc>,
) -> QueryResult<Option<Batch>> {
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
            sql_query("UPDATE alert_findings SET pending = false, waiting = '{}' WHERE pending AND queued_at < $1")
                .bind::<Timestamp, _>(now - ChronoDuration::hours(GIVE_UP_HOURS))
                .execute(conn)?;
        // Queued by a Broker that knows no destinations.
        #[derive(QueryableByName)]
        struct Unrouted {
            #[diesel(sql_type = Text)]
            place: String,
            #[diesel(sql_type = Text)]
            ns: String,
            #[diesel(sql_type = Text)]
            dimension: String,
            #[diesel(sql_type = Text)]
            finding_id: String,
            #[diesel(sql_type = Nullable<Text>)]
            tier: Option<String>,
        }
        let unrouted: Vec<Unrouted> = sql_query(
            "SELECT ctid::text AS place, pod_namespace AS ns, dimension, finding_id, tier FROM alert_findings \
             WHERE pending AND routed_at IS DISTINCT FROM queued_at",
        )
        .load(conn)?;
        for u in unrouted {
            // alert_state is locked, so the row is still where it was unless
            // an older Broker wrote it, which leaves it for next time.
            sql_query(
                "UPDATE alert_findings SET waiting = $2, routed_at = queued_at, \
                     pending = cardinality($2) > 0 \
                 WHERE pending AND ctid = $1::tid AND finding_id = $3 AND pod_namespace = $4",
            )
            .bind::<Text, _>(&u.place)
            .bind::<Array<Text>, _>(destinations(all, &u.ns, &u.dimension, &u.finding_id, u.tier.as_deref()))
            .bind::<Text, _>(&u.finding_id)
            .bind::<Text, _>(&u.ns)
            .execute(conn)?;
        }
        // For a destination that is no longer there.
        let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        let removed = sql_query(
            "UPDATE alert_findings SET \
                 waiting = ARRAY(SELECT w FROM unnest(waiting) w WHERE w = ANY($1)), \
                 pending = waiting && $1 \
             WHERE pending AND NOT waiting <@ $1",
        )
        .bind::<Array<Text>, _>(names)
        .execute(conn)?;
        if removed > 0 {
            warn!(findings = removed, "alerts were waiting for a destination that is no longer configured");
        }
        // Nobody to tell any more.
        sql_query("DELETE FROM alert_told WHERE NOT destination = ANY($1)")
            .bind::<Array<Text>, _>(
                all.iter().filter(|c| c.resolved).map(|c| c.name.as_str()).collect::<Vec<_>>(),
            )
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
            "SELECT count(*) AS n, max(queued_at) AS upto FROM alert_findings \
             WHERE pending AND $1 = ANY(waiting)",
        )
        .bind::<Text, _>(to)
        .get_result::<T>(conn)?;
        let Some(upto) = t.upto else {
            return Ok(None);
        };
        let alerts = sql_query(
            "SELECT pod_namespace AS ns, workload_kind AS kind, workload_name AS name, finding_id, \
                dimension, severity, tier, title, detail, queued_at, NULL::timestamp AS gone_at \
             FROM alert_findings WHERE pending AND $2 = ANY(waiting) \
             ORDER BY COALESCE(tier, 'P2'), queued_at, pod_namespace, workload_name, finding_id \
             LIMIT $1",
        )
        .bind::<BigInt, _>(limit as i64)
        .bind::<Text, _>(to)
        .load::<Alert>(conn)?;
        Ok(Some(Batch {
            at: now,
            alerts,
            total: t.n as usize,
            upto,
        }))
    })
}

/// What `to` was told and is gone, worst first, if it was so after `since`.
/// PagerDuty has an alert for every severity; for the others a finding is one,
/// at its worst.
fn take_gone(
    conn: &mut PgConnection,
    to: &str,
    format: Format,
    since: NaiveDateTime,
) -> QueryResult<Vec<Alert>> {
    let mut all: Vec<Alert> = sql_query(format!(
        "SELECT pod_namespace AS ns, workload_kind AS kind, workload_name AS name, finding_id, \
            dimension, severity, tier, title, detail, queued_at, gone_at \
         FROM alert_told f WHERE destination = $1 AND gone_at > $3 AND {NOT_THERE} \
         ORDER BY COALESCE(tier, 'P2'), gone_at, pod_namespace, workload_kind, workload_name, finding_id \
         LIMIT $2"
    ))
    .bind::<Text, _>(to)
    .bind::<BigInt, _>((WEBHOOK_ALERTS * MAX_MESSAGES) as i64)
    .bind::<Timestamp, _>(since)
    .load(conn)?;
    if format != Format::PagerDuty {
        let mut seen = std::collections::HashSet::new();
        all.retain(|a| {
            let who = [&a.ns, &a.kind, &a.name, &a.finding_id];
            seen.insert(who.map(String::clone))
        });
    }
    Ok(all)
}

macro_rules! of_told {
    ($sql:expr, $to:expr, $format:expr, $a:expr $(,)?) => {
        sql_query(concat!(
            $sql,
            " destination = $1 AND cluster_id = $2 AND pod_namespace = $3 AND workload_kind = $4 \
              AND workload_name = $5 AND finding_id = $6 AND ($7 IS NULL OR severity = $7)"
        ))
        .bind::<Text, _>($to)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&$a.ns)
        .bind::<Text, _>(&$a.kind)
        .bind::<Text, _>(&$a.name)
        .bind::<Text, _>(&$a.finding_id)
        .bind::<Nullable<Text>, _>(($format == Format::PagerDuty).then_some(&$a.severity))
    };
}

/// `to` is about to hear that `gone` are gone. False when one is not any more:
/// then not.
fn say_gone(
    conn: &mut PgConnection,
    to: &str,
    format: Format,
    gone: &[Alert],
    now: DateTime<Utc>,
) -> QueryResult<bool> {
    conn.transaction(|conn| {
        sql_query("SELECT 1 FROM alert_state WHERE id = 1 FOR UPDATE").execute(conn)?;
        for a in gone {
            let n = of_told!(
                "UPDATE alert_told SET saying_at = $8 WHERE gone_at IS NOT NULL AND",
                to,
                format,
                a,
            )
            .bind::<Timestamp, _>(now.naive_utc())
            .execute(conn)?;
            if n == 0 {
                return Err(diesel::result::Error::RollbackTransaction);
            }
        }
        Ok(true)
    })
    .or_else(|e| match e {
        diesel::result::Error::RollbackTransaction => Ok(false),
        e => Err(e),
    })
}

/// `to` knows that `gone` are gone. If one comes back, that is news to it.
fn mark_gone(conn: &mut PgConnection, to: &str, format: Format, gone: &[Alert]) -> QueryResult<()> {
    conn.transaction(|conn| {
        sql_query("SELECT 1 FROM alert_state WHERE id = 1 FOR UPDATE").execute(conn)?;
        for a in gone {
            let n = of_told!(
                "DELETE FROM alert_told WHERE saying_at IS NOT NULL AND",
                to,
                format,
                a,
            )
            .execute(conn)?;
            if n == 0 {
                // It came back meanwhile, and note_gone saw to it.
                continue;
            }
            sql_query(
                "UPDATE alert_findings SET waiting = array_append(array_remove(waiting, $1), $1) \
                 WHERE cluster_id = $2 AND pod_namespace = $3 AND workload_kind = $4 \
                 AND workload_name = $5 AND finding_id = $6 AND resolved_at IS NOT NULL",
            )
            .bind::<Text, _>(to)
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&a.ns)
            .bind::<Text, _>(&a.kind)
            .bind::<Text, _>(&a.name)
            .bind::<Text, _>(&a.finding_id)
            .execute(conn)?;
        }
        Ok(())
    })
}

/// Clear what a message covered: everything waiting for a chat, which names
/// the first few and counts the rest; exactly what it listed for the others.
/// `pending` goes with the last destination.
fn mark_sent(conn: &mut PgConnection, to: &str, format: Format, b: &Batch) -> QueryResult<()> {
    const CLEAR: &str =
        "UPDATE alert_findings SET waiting = array_remove(waiting, $1), delivered = true, \
         pending = pending AND cardinality(array_remove(waiting, $1)) > 0 WHERE $1 = ANY(waiting)";
    const TOLD: &str = "cluster_id, pod_namespace, workload_kind, workload_name, finding_id, \
        destination, severity, dimension, tier, title, detail, queued_at";
    const AGAIN: &str = "ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, \
            finding_id, destination, severity) \
        DO UPDATE SET tier = EXCLUDED.tier, title = EXCLUDED.title, detail = EXCLUDED.detail, \
            queued_at = EXCLUDED.queued_at, gone_since = NULL, gone_at = NULL";
    conn.transaction(|conn| {
        // As everything that writes these rows: two at once would each hold
        // some the other wants.
        sql_query("SELECT 1 FROM alert_state WHERE id = 1 FOR UPDATE").execute(conn)?;
        if format.is_chat() {
            // Not what had gone before the message was put together: that is
            // not in it, and still to be told if it comes back.
            sql_query(format!(
                "WITH sent AS ({CLEAR} AND queued_at <= $2 AND (pending OR resolved_at >= $3) RETURNING *) \
                 INSERT INTO alert_told ({TOLD}) SELECT cluster_id, pod_namespace, workload_kind, \
                     workload_name, finding_id, $1, severity, dimension, tier, title, detail, queued_at \
                 FROM sent {AGAIN}"
            ))
            .bind::<Text, _>(to)
            .bind::<Timestamp, _>(b.upto)
            .bind::<Timestamp, _>(b.at)
            .execute(conn)?;
            return Ok(());
        }
        for a in &b.alerts {
            sql_query(format!(
                "{CLEAR} AND cluster_id = $2 AND pod_namespace = $3 AND workload_kind = $4 \
                 AND workload_name = $5 AND finding_id = $6 AND queued_at = $7"
            ))
            .bind::<Text, _>(to)
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&a.ns)
            .bind::<Text, _>(&a.kind)
            .bind::<Text, _>(&a.name)
            .bind::<Text, _>(&a.finding_id)
            .bind::<Timestamp, _>(a.queued_at)
            .execute(conn)?;
            // As it was sent, whatever became of it meanwhile.
            sql_query(format!(
                "INSERT INTO alert_told ({TOLD}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) {AGAIN}"
            ))
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&a.ns)
            .bind::<Text, _>(&a.kind)
            .bind::<Text, _>(&a.name)
            .bind::<Text, _>(&a.finding_id)
            .bind::<Text, _>(to)
            .bind::<Text, _>(&a.severity)
            .bind::<Text, _>(&a.dimension)
            .bind::<Nullable<Text>, _>(&a.tier)
            .bind::<Text, _>(&a.title)
            .bind::<Text, _>(&a.detail)
            .bind::<Timestamp, _>(a.queued_at)
            .execute(conn)?;
        }
        Ok(())
    })
}

pub(crate) fn client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // Less, so that "never reached it" is told from "did not answer".
        .connect_timeout(Duration::from_secs(4))
        // The address is the operator's choice; a redirect would be the
        // receiver's, and could point the token at another host.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("kguardian-broker/", env!("CARGO_PKG_VERSION")))
        .build()
}

const ANSWERED: &str = "the receiver answered";

/// Down to the cause, such as a refused connection or a certificate. Never the
/// URL, which can be a credential.
fn why(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut out = e.to_string();
    let mut next = std::error::Error::source(&e);
    while let Some(s) = next {
        let s_text = s.to_string();
        if !out.contains(&s_text) {
            out.push_str(&format!(": {s_text}"));
        }
        next = s.source();
    }
    out
}

/// POST one message. `Ok`: who did not get a mail, and why. The error never
/// contains the URL.
async fn send(http: &reqwest::Client, cfg: &Config, b: &Batch) -> Result<Vec<String>, String> {
    let ui = cfg.ui_url.as_deref();
    let token = cfg.token.as_deref();
    let body = match (cfg.format, b.alerts.first()) {
        (Format::Email, _) => {
            return crate::mail::send(&cfg.to, email(&b.alerts, b.total, ui)).await;
        }
        (Format::Slack, _) => slack_body(&b.alerts, b.total, ui),
        (Format::Teams, _) => teams_body(&b.alerts, b.total, ui),
        (Format::PagerDuty, Some(a)) => pagerduty_body(a, token.unwrap_or(""), ui),
        _ => webhook_body(&b.alerts, b.total, ui, Utc::now()),
    };
    let Some(url) = cfg.url.clone() else {
        return Err("it is off".into());
    };
    let mut req = http.post(url).json(&body);
    if let Some(t) = token.filter(|_| !matches!(cfg.format, Format::PagerDuty | Format::Teams)) {
        req = req.bearer_auth(t);
    }
    let status = req.send().await.map_err(why)?.status();
    if status.is_success() {
        Ok(Vec::new())
    } else {
        Err(format!("{ANSWERED} {}", status.as_u16()))
    }
}

async fn db<T: Send + 'static>(
    pool: &DbPool,
    f: impl FnOnce(&mut PgConnection) -> QueryResult<T> + Send + 'static,
) -> Result<T, DbError> {
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || -> Result<T, DbError> { Ok(f(&mut *pool.get()?)?) }).await?
}

/// [`send`], counted and logged.
async fn post(http: &reqwest::Client, cfg: &Config, b: &Batch) -> Result<(), DbError> {
    let missed = send(http, cfg, b).await.inspect_err(|_| {
        FAILED.fetch_add(1, Ordering::Relaxed);
    })?;
    if !missed.is_empty() {
        warn!(to = %cfg.name, ?missed, "alerts were mailed, but not to everyone");
    }
    Ok(())
}

/// Send what is waiting. `Ok(n)`: findings delivered.
async fn deliver(
    pool: &DbPool,
    http: &reqwest::Client,
    all: &[Config],
    cfg: &Config,
) -> Result<usize, DbError> {
    let format = cfg.format;
    let (limit, messages) = match format {
        Format::Slack | Format::Teams | Format::Email => (SLACK_LINES, 1),
        Format::PagerDuty => (1, MAX_EVENTS),
        Format::Webhook => (WEBHOOK_ALERTS, MAX_MESSAGES),
    };
    let all = std::sync::Arc::new(all.to_vec());
    let mut delivered = 0;
    for _ in 0..messages {
        let (all, to) = (all.clone(), cfg.name.clone());
        let Some(batch) = db(pool, move |c| take(c, &all, &to, limit, Utc::now())).await? else {
            break;
        };
        post(http, cfg, &batch).await?;
        let n = if format.is_chat() {
            batch.total
        } else {
            batch.alerts.len()
        };
        let to = cfg.name.clone();
        db(pool, move |c| mark_sent(c, &to, format, &batch)).await?;
        SENT.fetch_add(n as u64, Ordering::Relaxed);
        delivered += n;
    }
    if !cfg.resolved {
        return Ok(delivered);
    }
    let to = cfg.name.clone();
    let recent = Utc::now().naive_utc() - ChronoDuration::minutes(GONE_AFTER_MINUTES);
    let since = STARTED.get().map_or(recent, |s| recent.max(*s));
    let gone = db(pool, move |c| {
        note_deleted(c, &to, Utc::now())?;
        take_gone(c, &to, format, since)
    })
    .await?;
    // A chat hears of all of them at once.
    let size = if format.is_chat() {
        gone.len().max(1)
    } else {
        limit
    };
    let left = gone.len();
    for (i, part) in gone.chunks(size).take(messages).enumerate() {
        let now = Utc::now();
        let batch = Batch {
            at: now.naive_utc(),
            alerts: part[..part.len().min(limit)].to_vec(),
            total: left - i * size,
            upto: now.naive_utc(),
        };
        let (to, these) = (cfg.name.clone(), part.to_vec());
        if !db(pool, move |c| say_gone(c, &to, format, &these, now)).await? {
            // One is back. The next pass has the others.
            break;
        }
        post(http, cfg, &batch).await?;
        let (to, these) = (cfg.name.clone(), part.to_vec());
        db(pool, move |c| mark_gone(c, &to, format, &these)).await?;
        delivered += batch.alerts.len();
    }
    Ok(delivered)
}

/// `/broker test-alert [name...]`: a message to every destination, or to those
/// named, with the settings the alerts are sent with. Says how each went; false
/// when one did not take it.
pub async fn test_alert(names: &[String]) -> bool {
    let sent = match (parse(|k| std::env::var(k).ok()), client()) {
        (Ok((all, wrong)), Ok(http)) => {
            send_tests(&http, &all, &wrong, names, |line| println!("{line}")).await
        }
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(format!("HTTP client build failed: {e}")),
    };
    sent.unwrap_or_else(|e| {
        println!("{e}");
        false
    })
}

/// `say` gets a line for each as soon as it is known: one that does not answer
/// takes a while.
async fn send_tests(
    http: &reqwest::Client,
    all: &[Config],
    wrong: &[String],
    names: &[String],
    mut say: impl FnMut(String),
) -> Result<bool, String> {
    if all.is_empty() {
        return Err("alerts are off: no destination is set up (broker.alerts)".into());
    }
    if let Some(n) = names.iter().find(|n| !all.iter().any(|c| c.name == **n)) {
        let known: Vec<_> = all.iter().map(|c| c.name.as_str()).collect();
        return Err(format!(
            "there is no destination {n:?}; there is: {}",
            known.join(", ")
        ));
    }
    let mut fine = true;
    for c in all {
        if !names.is_empty() && !names.contains(&c.name) {
            continue;
        }
        let how = if c.on() {
            test_one(http, c).await
        } else {
            // As the log has it, which starts with the name.
            let before = format!("{}: ", c.name);
            let why = wrong.iter().find_map(|w| w.strip_prefix(&before));
            Err(why.unwrap_or("it is off").to_string())
        };
        fine &= how.is_ok();
        say(format!("{}: {}", c.name, how.unwrap_or_else(|e| e)));
    }
    Ok(fine)
}

async fn test_one(http: &reqwest::Client, c: &Config) -> Result<String, String> {
    // No link: there is no such workload to open.
    let c = Config {
        ui_url: None,
        ..c.clone()
    };
    let now = Utc::now().naive_utc();
    let message = |gone_at| Batch {
        at: now,
        alerts: vec![Alert {
            gone_at,
            ..Alert::test(now)
        }],
        total: 1,
        upto: now,
    };
    let sent = send(http, &c, &message(None)).await;
    if c.format != Format::PagerDuty || sent.as_ref().is_err_and(|e| e.starts_with(ANSWERED)) {
        let missed = sent?;
        return if missed.is_empty() {
            Ok("accepted. Look whether it is there".into())
        } else {
            Err(format!(
                "accepted, but not for everyone: {}",
                missed.join("; ")
            ))
        };
    }
    // Also without an answer: it may have arrived all the same.
    let closed = send(http, &c, &message(Some(now))).await;
    match (sent, closed) {
        (Ok(_), Ok(_)) => Ok("accepted, and resolved again. Look whether it is there".into()),
        (Ok(_), Err(e)) => Err(format!(
            "the test alert was opened but not resolved, so close it by hand: {e}"
        )),
        (Err(e), Ok(_)) => Err(format!("{e}. If the test alert did arrive, it is resolved")),
        (Err(e), Err(_)) => Err(format!(
            "{e}. If the test alert did arrive, close it by hand"
        )),
    }
}

pub fn spawn(pool: DbPool) {
    let all = config();
    if all.is_empty() {
        info!("alerts are off (no destination configured)");
        return;
    }
    STARTED.get_or_init(|| Utc::now().naive_utc());
    let http = match client() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "alerts are off: HTTP client build failed");
            return;
        }
    };
    for cfg in all {
        if !cfg.on() {
            continue;
        }
        if cfg.url.as_ref().is_some_and(|u| u.scheme() == "http") {
            warn!(destination = %cfg.name, "this alert destination is plain http: findings are sent unencrypted");
        }
        info!(destination = %cfg.name, format = ?cfg.format, p0_only = cfg.p0_only, namespaces = ?cfg.namespaces, dimensions = ?cfg.dimensions, "alerts are on");
        actix_web::rt::spawn(run(pool.clone(), http.clone(), all, cfg));
    }
}

/// One destination, for ever. Each has its own pauses.
async fn run(pool: DbPool, http: reqwest::Client, all: &'static [Config], cfg: &'static Config) {
    let mut cadence = crate::leader::Cadence::new("alerts", PASS_INTERVAL);
    let mut backoff = PASS_INTERVAL;
    loop {
        match cadence.pass(&pool, deliver(&pool, &http, all, cfg)).await {
            Some(Err(e)) => {
                warn!(destination = %cfg.name, error = %e, retry_in_secs = backoff.as_secs(), "alert delivery failed");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            Some(Ok(n)) => {
                if n > 0 {
                    info!(destination = %cfg.name, findings = n, "alert sent");
                }
                backoff = PASS_INTERVAL;
            }
            None => {}
        }
        cadence.wait(&pool).await;
    }
}

/// How many destinations can be used and how many cannot.
pub(crate) fn destinations_on_and_off() -> (usize, usize) {
    let off = config().iter().filter(|c| !c.on()).count();
    // One without even a name in the settings is not in the list.
    let off = off.max(OFF.load(Ordering::Relaxed) as usize);
    let on = config().iter().filter(|c| c.on()).count();
    (on, off)
}

/// Counters for `/metrics`; empty while alerts are off.
pub fn render_metrics() -> String {
    if config().is_empty() && OFF.load(Ordering::Relaxed) == 0 {
        return String::new();
    }
    format!(
        "# HELP kguardian_alert_findings_sent_total Findings delivered to the alert webhook\n\
         # TYPE kguardian_alert_findings_sent_total counter\n\
         kguardian_alert_findings_sent_total {}\n\
         # HELP kguardian_alert_delivery_failures_total Alert messages the webhook did not accept\n\
         # TYPE kguardian_alert_delivery_failures_total counter\n\
         kguardian_alert_delivery_failures_total {}\n\
         # HELP kguardian_alert_destinations_off Alert destinations not used because of a mistake in their settings\n\
         # TYPE kguardian_alert_destinations_off gauge\n\
         kguardian_alert_destinations_off {}\n",
        SENT.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed),
        OFF.load(Ordering::Relaxed)
    )
}

#[cfg(test)]
#[path = "alerts_tests.rs"]
mod tests;
