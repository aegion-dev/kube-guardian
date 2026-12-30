//! Summaries by mail, once a day, week or month: urgent findings and which of
//! them are new, compliance, follow-ups that are late, and parts of kguardian
//! that need a look.
//!
//! `REPORTS` is a JSON list of [`Report`]; the mail server is set as for
//! [`crate::mail`]. "New" compares with what the previous mail was built
//! from, kept in `report_runs`. So the first one goes out at the first
//! scheduled time after a report is set up, not at once.
//!
//! Sent by the leader. A mail that cannot be sent is tried again every
//! [`EVERY`] until the next one is due; a crash right after sending repeats
//! it.

use crate::compliance_frameworks::FRAMEWORKS;
use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::mail::{html_escape, page, tame, Mail};
use chrono::{DateTime, Datelike, Duration as Days, NaiveDate, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Jsonb, Nullable, Text, Timestamp};
use lettre::message::Mailbox;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{error, info, warn};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const EVERY: Duration = Duration::from_secs(300);
/// Lines per list in a mail; the rest is counted.
const LINES: usize = 25;
/// Findings compared from one mail to the next.
const MAX_FINDINGS: i64 = 5000;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Every {
    Day,
    Week,
    Month,
}

/// An entry of `REPORTS`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Report {
    name: String,
    every: Every,
    /// For `week`: `monday` (default) to `sunday`.
    weekday: Option<String>,
    /// UTC.
    #[serde(default = "seven")]
    hour: u32,
    to: Vec<String>,
    /// All of them when it is left out.
    namespaces: Option<Vec<String>>,
}

fn seven() -> u32 {
    7
}

struct Ready {
    report: Report,
    day: chrono::Weekday,
    to: Vec<Mailbox>,
}

fn parse(s: Option<&str>) -> Result<Vec<Ready>, String> {
    let Some(s) = s.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let all: Vec<Report> = serde_json::from_str(s).map_err(|e| format!("REPORTS: {e}"))?;
    let mut names = BTreeSet::new();
    all.into_iter()
        .map(|r| {
            let n = r.name.clone();
            let bad = |e: &str| format!("REPORTS: {n:?}: {e}");
            if r.name.is_empty() || !names.insert(r.name.clone()) {
                return Err(bad("the name is empty or used twice"));
            }
            if r.hour > 23 {
                return Err(bad("hour is 0 to 23"));
            }
            let day = r.weekday.as_deref().unwrap_or("monday");
            let day = day.parse().map_err(|_| bad("weekday is not a day"))?;
            if let Some(ns) = &r.namespaces {
                if ns.is_empty() || !ns.iter().all(|n| crate::namespace_limit::is_name(n)) {
                    return Err(bad("namespaces is empty or has one that cannot be one"));
                }
            }
            let to: Vec<Mailbox> =
                r.to.iter()
                    .map(|t| crate::mail::address(t).map_err(|e| bad(&e)))
                    .collect::<Result<_, _>>()?;
            if to.is_empty() {
                return Err(bad("`to` names nobody"));
            }
            Ok(Ready { report: r, day, to })
        })
        .collect()
}

fn config() -> &'static Result<Vec<Ready>, String> {
    static C: OnceLock<Result<Vec<Ready>, String>> = OnceLock::new();
    C.get_or_init(|| {
        let r = parse(std::env::var("REPORTS").ok().as_deref());
        if let Err(e) = &r {
            error!(error = %e, "reports by mail are off: bad configuration");
        }
        r
    })
}

/// The last scheduled time that is not after `now`.
fn slot(r: &Ready, now: NaiveDateTime) -> NaiveDateTime {
    let at = |d: NaiveDate| d.and_hms_opt(r.report.hour, 0, 0).expect("a checked hour");
    let fits = |d: NaiveDate| match r.report.every {
        Every::Day => true,
        Every::Week => d.weekday() == r.day,
        Every::Month => d.day() == 1,
    };
    (0..=31)
        .map(|n| at(now.date() - Days::days(n)))
        .find(|t| *t <= now && fits(t.date()))
        .expect("every 32 days have one")
}

/// The first scheduled time after `t`, which is one itself.
fn next(r: &Ready, t: NaiveDateTime) -> NaiveDateTime {
    (1..=32)
        .map(|n| slot(r, t + Days::days(n)))
        .find(|s| *s > t)
        .expect("every 32 days have one")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, QueryableByName)]
struct Item {
    #[diesel(sql_type = Text)]
    ns: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    title: String,
}

impl Item {
    fn workload(&self) -> Workload {
        (self.ns.clone(), self.kind.clone(), self.name.clone())
    }
    fn key(&self) -> (&str, &str, &str, &str) {
        (&self.ns, &self.kind, &self.name, &self.id)
    }
}

/// Namespace, kind and name.
type Workload = (String, String, String);

/// What the next mail compares with.
#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    /// When it was taken.
    at: NaiveDateTime,
    /// What the report covered; sorted.
    namespaces: Option<Vec<String>>,
    urgent: Vec<Item>,
    /// There were more.
    cut: bool,
    /// Workloads whose findings were not known.
    unread: BTreeSet<Workload>,
    /// Failing controls by framework.
    failing: BTreeMap<String, usize>,
}

struct Framework {
    id: &'static str,
    name: &'static str,
    failing: usize,
    unknown: usize,
    total: usize,
}

pub(crate) struct Late {
    pub who: String,
    pub title: String,
    pub owner: String,
    pub due: NaiveDate,
}

/// Everything a mail says.
#[derive(Default)]
struct Facts {
    workloads: i64,
    /// P0, in workloads that run.
    urgent: Vec<Item>,
    more_urgent: bool,
    /// Running, and their findings are not known.
    unread: BTreeSet<Workload>,
    frameworks: Vec<Framework>,
    late: Vec<Late>,
    /// Due within a week.
    soon: usize,
    /// Exceptions that wait for a decision, and that end soon.
    exceptions: (usize, usize),
    /// Parts of kguardian with a problem.
    problems: Vec<(String, String)>,
}

fn facts(
    conn: &mut PgConnection,
    only: Option<&[String]>,
    now: DateTime<Utc>,
) -> Result<Facts, DbError> {
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    const ALIVE: &str = crate::workload_profile::alive_sql!(
        "l.pod_namespace",
        "l.workload_kind",
        "l.workload_name"
    );
    let of = format!(
        "FROM workload_profile_latest l WHERE l.cluster_id = $1 \
         AND ($2 IS NULL OR l.pod_namespace = ANY($2)) AND ({ALIVE})"
    );
    let workloads = sql_query(format!("SELECT COUNT(*) AS n {of}"))
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Nullable<Array<Text>>, _>(only)
        .get_result::<N>(conn)?
        .n;
    let mut urgent: Vec<Item> = sql_query(format!(
        "SELECT * FROM (SELECT l.pod_namespace AS ns, l.workload_kind AS kind, \
             l.workload_name AS name, f ->> 'id' AS id, f ->> 'title' AS title \
         {} ) x WHERE id IS NOT NULL AND title IS NOT NULL ORDER BY 1, 3, 2, 4 LIMIT $3",
        of.replace(
            " WHERE l.cluster_id",
            " CROSS JOIN LATERAL jsonb_array_elements(COALESCE(l.summary -> 'urgent', '[]')) f \
             WHERE l.cluster_id"
        )
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Array<Text>>, _>(only)
    .bind::<BigInt, _>(MAX_FINDINGS + 1)
    .load(conn)?;
    let cut = sql_query(format!(
        "SELECT COUNT(*) AS n {of} AND l.summary @> '{{\"urgentCut\": true}}'"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Array<Text>>, _>(only)
    .get_result::<N>(conn)?
    .n;
    let more_urgent = cut > 0 || urgent.len() as i64 > MAX_FINDINGS;
    urgent.truncate(MAX_FINDINGS as usize);

    #[derive(QueryableByName)]
    struct W {
        #[diesel(sql_type = Text)]
        ns: String,
        #[diesel(sql_type = Text)]
        kind: String,
        #[diesel(sql_type = Text)]
        name: String,
    }
    // Last computed by an older Broker, or never.
    let failed = of.replace("workload_profile_latest", "workload_profile_failures");
    let unread = sql_query(format!(
        "SELECT l.pod_namespace AS ns, l.workload_kind AS kind, l.workload_name AS name \
             {of} AND NOT jsonb_exists(l.summary, 'urgent') \
         UNION SELECT l.pod_namespace, l.workload_kind, l.workload_name {failed} \
             AND NOT EXISTS (SELECT 1 FROM workload_profile_latest p \
                 WHERE p.cluster_id = l.cluster_id AND p.pod_namespace = l.pod_namespace \
                 AND p.workload_kind = l.workload_kind AND p.workload_name = l.workload_name)"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Array<Text>>, _>(only)
    .load::<W>(conn)?
    .into_iter()
    .map(|w| (w.ns, w.kind, w.name))
    .collect();

    let ex = crate::compliance_exceptions::Exceptions::all(conn, now)?;
    let (cluster, by_ns) = crate::compliance::count_all(conn, &ex, now)?;
    let chosen: Vec<_> = match only {
        None => vec![&cluster],
        Some(ns) => ns.iter().filter_map(|n| by_ns.get(n)).collect(),
    };
    // Not every workload was read, so one that is not there may only be missing.
    let lost = cluster.truncated && only.is_some_and(|ns| chosen.len() < ns.len());
    let frameworks = FRAMEWORKS
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mut out = Framework {
                id: f.id,
                name: f.name,
                failing: 0,
                unknown: 0,
                total: 0,
            };
            for (j, c) in f.controls.iter().enumerate() {
                let mine = chosen.iter().map(|n| (n.controls[i][j], n.truncated));
                // A control about nodes is not a namespace's.
                let mine: Vec<_> = mine
                    .filter(|(t, _)| !(c.nodes() && t.is_empty()))
                    .map(|(t, cut)| t.status(cut && !c.nodes()))
                    .collect();
                let lost = lost && !c.nodes();
                if mine.is_empty() && !lost {
                    continue;
                }
                out.total += 1;
                if mine.contains(&"failing") {
                    out.failing += 1;
                } else if lost || mine.contains(&"unknown") {
                    out.unknown += 1;
                }
            }
            out
        })
        .filter(|f| f.total > 0)
        .collect();
    let (late, soon) = crate::follow_ups::due(conn, only, now.date_naive())?;
    let today = now.date_naive();
    let (waiting, ending) = crate::risk_acceptance::outstanding(conn, only, today)?;
    let until = today + chrono::Duration::days(crate::risk_acceptance::SOON_DAYS);
    let exceptions = (waiting, ending + ex.ending(only, today, until));
    Ok(Facts {
        workloads,
        urgent,
        more_urgent,
        unread,
        frameworks,
        late,
        soon,
        exceptions,
        problems: crate::setup::problems(conn, now.naive_utc()),
    })
}

fn n(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Collects the same lines as text and as HTML.
#[derive(Default)]
struct Page {
    text: String,
    html: String,
}

impl Page {
    fn head(&mut self, s: &str) {
        self.text.push_str(&format!("\n{s}\n"));
        self.html.push_str(&format!(
            "<h3 style=\"margin-bottom:4px\">{}</h3>",
            html_escape(s)
        ));
    }
    fn say(&mut self, s: &str) {
        self.text.push_str(&format!("{s}\n"));
        self.html
            .push_str(&format!("<p style=\"margin:4px 0\">{}</p>", html_escape(s)));
    }
    fn list(&mut self, lines: &[String], more: usize) {
        self.html.push_str("<ul style=\"margin:4px 0\">");
        for l in lines {
            self.text.push_str(&format!("- {l}\n"));
            self.html.push_str(&format!("<li>{}</li>", html_escape(l)));
        }
        self.html.push_str("</ul>");
        if more > 0 {
            self.say(&format!("And {more} more."));
        }
    }
    /// A link to a page of the UI, when its address is known.
    fn link(&mut self, ui: Option<&str>, to: &str, label: &str) {
        let Some(ui) = ui else { return };
        let url = format!("{ui}/#/{to}");
        self.text.push_str(&format!("{label}: {url}\n"));
        self.html.push_str(&format!(
            "<p style=\"margin:4px 0\"><a href=\"{}\">{}</a></p>",
            html_escape(&url),
            html_escape(label)
        ));
    }
}

fn line(i: &Item) -> String {
    tame(&format!("{}/{} ({}): {}", i.ns, i.name, i.kind, i.title))
}

/// `before` is `None` when there is nothing that could be compared with.
fn write(r: &Report, f: &Facts, before: Option<&Snapshot>, ui: Option<&str>) -> Mail {
    let since = before.map_or(String::new(), |b| b.at.format("%-d %B").to_string());
    // With a list that was cut, what is not in it may have been there.
    let known = before.is_some_and(|b| !b.cut);
    let had: BTreeSet<_> = before
        .iter()
        .flat_map(|b| &b.urgent)
        .map(Item::key)
        .collect();
    let has: BTreeSet<_> = f.urgent.iter().map(Item::key).collect();
    let new: Vec<&Item> = f
        .urgent
        .iter()
        .filter(|i| known && !had.contains(&i.key()))
        .filter(|i| before.is_some_and(|b| !b.unread.contains(&i.workload())))
        .collect();
    // Past the limit, what was cut off is not gone.
    let gone = if f.more_urgent {
        0
    } else {
        let gone = before.iter().flat_map(|b| &b.urgent);
        gone.filter(|i| !has.contains(&i.key()) && !f.unread.contains(&i.workload()))
            .count()
    };
    let mut p = Page::default();
    if let Some(ns) = &r.namespaces {
        p.say(&format!("For the namespaces {}.", ns.join(", ")));
    }
    p.head("Urgent findings");
    let total = f.urgent.len();
    if total == 0 {
        p.say(&format!(
            "None is known in {}.",
            n(
                f.workloads as usize,
                "running workload",
                "running workloads"
            )
        ));
    } else {
        p.say(&format!(
            "{}{} in {}.{}",
            if f.more_urgent { "More than " } else { "" },
            n(total, "P0 finding", "P0 findings"),
            n(
                f.workloads as usize,
                "running workload",
                "running workloads"
            ),
            match new.len() {
                _ if !known => " Which are new is not known: the report covered other \
                     namespaces the last time, or there were too many to compare."
                    .to_string(),
                0 => format!(" None is new since {since}."),
                1 => format!(" 1 is new since {since}."),
                x => format!(" {x} are new since {since}."),
            },
        ));
    }
    if !f.unread.is_empty() {
        p.say(&format!(
            "The findings of {} are not known yet.",
            n(f.unread.len(), "workload", "workloads")
        ));
    }
    if gone > 0 {
        p.say(&format!(
            "{} listed on {since} and {} no longer: fixed, or the workload or its data is gone.",
            n(gone, "finding was", "findings were"),
            if gone == 1 { "is" } else { "are" },
        ));
    }
    if !new.is_empty() {
        let lines: Vec<String> = new.iter().take(LINES).map(|i| line(i)).collect();
        p.list(&lines, new.len() - lines.len());
    }
    p.link(ui, "risks", "Open Risks");
    if !f.late.is_empty() || f.soon > 0 {
        p.head("Follow-ups");
        if !f.late.is_empty() {
            p.say(&format!(
                "{} overdue:",
                n(f.late.len(), "follow-up is", "follow-ups are")
            ));
            let lines: Vec<String> = f
                .late
                .iter()
                .take(LINES)
                .map(|l| {
                    let owner = if l.owner.is_empty() {
                        "nobody"
                    } else {
                        &l.owner
                    };
                    tame(&format!(
                        "{}: {} (due {}, {owner})",
                        l.who,
                        l.title,
                        l.due.format("%-d %B")
                    ))
                })
                .collect();
            p.list(&lines, f.late.len() - lines.len());
        }
        if f.soon > 0 {
            p.say(&format!(
                "{} due in the next 7 days.",
                n(f.soon, "is", "are")
            ));
        }
        p.link(ui, "follow-ups", "Open Follow-ups");
    }
    p.head("Compliance");
    let lines: Vec<String> = f
        .frameworks
        .iter()
        .map(|c| {
            let change = match before.and_then(|b| b.failing.get(c.id)) {
                Some(b) if *b != c.failing => format!(" (was {b})"),
                _ => String::new(),
            };
            format!(
                "{}: {} of {} controls failing{change}, {} not known",
                c.name, c.failing, c.total, c.unknown
            )
        })
        .collect();
    p.list(&lines, 0);
    let (waiting, ending) = f.exceptions;
    if waiting > 0 {
        p.say(&format!(
            "{} for a decision.",
            n(waiting, "exception waits", "exceptions wait")
        ));
    }
    if ending > 0 {
        p.say(&format!(
            "{} in the next {} days. What they accept then counts as failing again.",
            n(ending, "exception ends", "exceptions end"),
            crate::risk_acceptance::SOON_DAYS
        ));
    }
    p.link(ui, "compliance", "Open Compliance");
    if !f.problems.is_empty() {
        p.head("kguardian itself");
        p.say("These parts need a look, so this mail may be missing something:");
        let all: Vec<String> = f
            .problems
            .iter()
            .map(|(t, d)| {
                // Names of nodes are not for someone who sees some namespaces.
                if r.namespaces.is_some() || d.is_empty() {
                    t.clone()
                } else {
                    tame(&format!("{t}: {d}"))
                }
            })
            .collect();
        p.list(&all, 0);
    }
    let mut subject = format!(
        "kguardian {}: {}",
        r.name.replace(char::is_control, " "),
        match (total, new.len()) {
            (0, _) => "no P0 finding known".to_string(),
            (t, x) => {
                let more = if f.more_urgent { "more than " } else { "" };
                let new = match x {
                    _ if !known => String::new(),
                    0 => ", none new".to_string(),
                    x => format!(", {x} new"),
                };
                format!("{more}{}{new}", n(t, "P0 finding", "P0 findings"))
            }
        }
    );
    if !f.late.is_empty() {
        subject.push_str(&format!(", {} overdue", f.late.len()));
    }
    Mail {
        id: String::new(),
        subject,
        text: p.text.trim_start().to_string(),
        html: page(&p.html),
    }
}

fn scope(r: &Report) -> Option<Vec<String>> {
    let mut ns = r.namespaces.clone()?;
    ns.sort();
    ns.dedup();
    Some(ns)
}

fn snapshot(r: &Report, f: &Facts, at: NaiveDateTime) -> Value {
    serde_json::to_value(Snapshot {
        at,
        namespaces: scope(r),
        urgent: f.urgent.clone(),
        cut: f.more_urgent,
        unread: f.unread.clone(),
        failing: f
            .frameworks
            .iter()
            .map(|c| (c.id.to_string(), c.failing))
            .collect(),
    })
    .expect("plain data")
}

#[derive(QueryableByName)]
struct Run {
    #[diesel(sql_type = Timestamp)]
    slot: NaiveDateTime,
    #[diesel(sql_type = Jsonb)]
    snapshot: Value,
    #[diesel(sql_type = Nullable<Timestamp>)]
    sent_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Text)]
    error: String,
}

fn run(conn: &mut PgConnection, name: &str) -> QueryResult<Option<Run>> {
    sql_query("SELECT slot, snapshot, sent_at, error FROM report_runs WHERE name = $1")
        .bind::<Text, _>(name)
        .get_result(conn)
        .optional()
}

fn done(
    conn: &mut PgConnection,
    name: &str,
    slot: NaiveDateTime,
    snapshot: &Value,
    sent: Option<NaiveDateTime>,
) -> QueryResult<usize> {
    sql_query(
        "INSERT INTO report_runs (name, slot, snapshot, sent_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (name) DO UPDATE SET slot = EXCLUDED.slot, snapshot = EXCLUDED.snapshot, \
             sent_at = EXCLUDED.sent_at, error = ''",
    )
    .bind::<Text, _>(name)
    .bind::<Timestamp, _>(slot)
    .bind::<Jsonb, _>(snapshot)
    .bind::<Nullable<Timestamp>, _>(sent)
    .execute(conn)
}

/// The mail that is due, with what to remember once it is sent.
fn prepare(
    conn: &mut PgConnection,
    r: &Ready,
    ui: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<(Mail, Value)>, DbError> {
    let due = slot(r, now.naive_utc());
    let only = r.report.namespaces.as_deref();
    // A row without a snapshot only says why there is none.
    let last = run(conn, &r.report.name)?.filter(|l| !l.snapshot.is_null());
    let Some(last) = last else {
        let f = facts(conn, only, now)?;
        let seen = snapshot(&r.report, &f, now.naive_utc());
        done(conn, &r.report.name, due, &seen, None)?;
        return Ok(None);
    };
    if last.slot >= due {
        return Ok(None);
    }
    let f = facts(conn, only, now)?;
    // Of other namespaces: nothing to compare with, and not for these readers.
    let before = serde_json::from_value::<Snapshot>(last.snapshot)
        .ok()
        .filter(|b| b.namespaces == scope(&r.report));
    let mail = Mail {
        id: format!("report {:?} {due}", r.report.name),
        ..write(&r.report, &f, before.as_ref(), ui)
    };
    Ok(Some((mail, snapshot(&r.report, &f, now.naive_utc()))))
}

fn failed(
    conn: &mut PgConnection,
    r: &Ready,
    error: &str,
    now: NaiveDateTime,
) -> QueryResult<usize> {
    let error: String = error.chars().take(500).collect();
    sql_query(
        "INSERT INTO report_runs (name, slot, snapshot, error) VALUES ($1, $2, 'null', $3) \
         ON CONFLICT (name) DO UPDATE SET error = EXCLUDED.error",
    )
    .bind::<Text, _>(&r.report.name)
    .bind::<Timestamp, _>(slot(r, now))
    .bind::<Text, _>(error)
    .execute(conn)
}

async fn pass(pool: &DbPool, all: &'static [Ready]) {
    for r in all {
        if let Err(e) = one(pool, r).await {
            warn!(report = %r.report.name, error = %e, "report could not be sent; trying again");
            let (e, p) = (e.to_string(), pool.clone());
            let _ = tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
                Ok(failed(&mut *p.get()?, r, &e, Utc::now().naive_utc())?)
            })
            .await;
        }
    }
}

async fn one(pool: &DbPool, r: &'static Ready) -> Result<(), DbError> {
    let now = Utc::now();
    let p = pool.clone();
    let ready = tokio::task::spawn_blocking(move || -> Result<_, DbError> {
        let ui = std::env::var("ALERT_UI_URL").ok();
        let ui = ui
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/'))
            .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
        prepare(&mut *p.get()?, r, ui, now)
    })
    .await??;
    let Some((mail, snapshot)) = ready else {
        return Ok(());
    };
    let missed = crate::mail::send(&r.to, mail).await?;
    info!(report = %r.report.name, missed = missed.len(), "report sent");
    let p = pool.clone();
    tokio::task::spawn_blocking(move || -> Result<usize, DbError> {
        let now = now.naive_utc();
        let c = &mut *p.get()?;
        done(c, &r.report.name, slot(r, now), &snapshot, Some(now))?;
        if !missed.is_empty() {
            let e = format!("Not everyone got the last one. {}", missed.join("; "));
            warn!(report = %r.report.name, error = %e, "report");
            failed(c, r, &e, now)?;
        }
        Ok(0)
    })
    .await??;
    Ok(())
}

/// Spawn the pass (leader only).
pub fn spawn(pool: DbPool) {
    let Ok(all) = config() else { return };
    if all.is_empty() {
        return;
    }
    match crate::mail::mistake() {
        Some(e) => error!(error = %e, "reports by mail cannot be sent"),
        None => info!(reports = all.len(), "reports by mail are on"),
    }
    actix_web::rt::spawn(async move {
        // After an upgrade the profiles need a few minutes to be computed.
        tokio::time::sleep(EVERY * 2).await;
        let mut cadence = crate::leader::Cadence::new("reports", EVERY);
        loop {
            cadence.pass(&pool, pass(&pool, all)).await;
            cadence.wait(&pool).await;
        }
    });
}

/// For the Health page: whether it works, a sentence, and the last mail.
pub(crate) enum Health {
    Off,
    Ok(String, Option<NaiveDateTime>),
    Problem(String, Option<NaiveDateTime>),
}

pub(crate) fn health(conn: &mut PgConnection) -> QueryResult<Health> {
    let all = match config() {
        Err(_) => return Ok(Health::Problem(
            "There is a mistake in broker.reports, so none is sent. The Broker's log says what."
                .into(),
            None,
        )),
        Ok(all) if all.is_empty() => return Ok(Health::Off),
        Ok(all) => all,
    };
    if let Some(e) = crate::mail::mistake() {
        return Ok(Health::Problem(
            format!("None can be sent: {e}. See broker.email."),
            None,
        ));
    }
    let (mut last, mut wrong, mut first) = (None, None, None);
    for r in all {
        let Some(run) = run(conn, &r.report.name)? else {
            continue;
        };
        last = last.max(run.sent_at);
        if !run.error.is_empty() {
            wrong = wrong.or(Some(format!("{}: {}", r.report.name, run.error)));
        }
        let at = next(r, run.slot);
        first = Some(first.map_or(at, |f: NaiveDateTime| f.min(at)));
    }
    Ok(match (wrong, first) {
        (Some(w), _) => Health::Problem(w, last),
        (None, Some(at)) => Health::Ok(
            format!(
                "The next one is due on {} UTC.",
                at.format("%-d %B at %H:%M")
            ),
            last,
        ),
        (None, None) => Health::Ok(String::new(), last),
    })
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
