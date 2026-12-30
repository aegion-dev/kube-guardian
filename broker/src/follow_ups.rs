//! Who sees to a finding, until when, and what was said about it.
//!
//! It says nothing about the finding itself: an owner or a due date changes no
//! tier, no report and no alert. For a failure that is accepted there are the
//! exceptions of the compliance report (compliance_exceptions.rs).
//!
//! Reading takes the read token. Writing takes one of its own (`followups`),
//! which the UI's server uses for people whose role lets them, and only for
//! the namespaces that role has (namespace_limit.rs).
//!
//! The snapshotter notes when a finding is no longer in the profile, and
//! whether its check ran ([`checked`]). A finding that is only missing stays
//! open until the check runs again or a person marks it as done.

use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Date, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::namespace_limit::Only;
use crate::read_budget::{cost_kib, ReadBudget};
use crate::workload_profile::{bad_key, error, live_profile, Finding, Key, Profile};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

const MAX_OWNER: usize = 100;
const MAX_URL: usize = 1000;
const MAX_COMMENT: usize = 4000;
const MAX_FINDING_ID: usize = 1000;
/// Of one workload, and of one follow-up.
const MAX_PER_WORKLOAD: i64 = 500;
const MAX_ENTRIES: i64 = 200;
/// So that a full one can still be marked as done.
const DONE_ENTRIES: i64 = 20;
const MAX_LIST: i64 = 1000;
const BODY_LIMIT: usize = 64 * 1024;
/// After a workload is gone, and after the last change, its follow-ups stay
/// this long.
const KEEP_DAYS: i32 = 90;

/// None of the pods of the workload in `f` ran in the last week.
macro_rules! workload_gone_sql {
    () => {
        "NOT EXISTS (SELECT 1 FROM pod_details p WHERE NOT p.is_dead AND p.pod_namespace = f.pod_namespace \
        AND p.workload_kind = f.workload_kind AND p.workload_name = f.workload_name) \
    AND NOT EXISTS (SELECT 1 FROM workload_containers c WHERE c.pod_namespace = f.pod_namespace \
        AND c.workload_kind = f.workload_kind AND c.workload_name = f.workload_name \
        AND c.last_seen > timezone('UTC', NOW()) - INTERVAL '7 days')"
    };
}
pub(crate) use workload_gone_sql;

const COLUMNS: &str = concat!(
    "f.id, f.pod_namespace AS namespace, f.workload_kind AS kind, \
    f.workload_name AS name, f.finding_id, f.title, f.severity, f.tier, f.dimension, f.owner, \
    f.due, f.ticket_url, f.gone_since, f.gone_checked, f.done_at, f.created_at, f.updated_at, \
    (SELECT COUNT(*) FROM follow_up_entries e WHERE e.follow_up_id = f.id AND e.kind = 'comment') \
        AS comments, \
    ",
    workload_gone_sql!(),
    " AS workload_gone"
);

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct FollowUp {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Text)]
    namespace: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    finding_id: String,
    #[diesel(sql_type = Text)]
    title: String,
    #[diesel(sql_type = Text)]
    severity: String,
    #[diesel(sql_type = Nullable<Text>)]
    tier: Option<String>,
    #[diesel(sql_type = Text)]
    dimension: String,
    /// Empty: nobody.
    #[diesel(sql_type = Text)]
    owner: String,
    #[diesel(sql_type = Nullable<Date>)]
    due: Option<NaiveDate>,
    /// Empty: none.
    #[diesel(sql_type = Text)]
    ticket_url: String,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    gone_since: Option<NaiveDateTime>,
    /// Its check ran and did not find it. Otherwise it is only missing.
    #[diesel(sql_type = Bool)]
    gone_checked: bool,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    done_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    created_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    updated_at: NaiveDateTime,
    #[diesel(sql_type = BigInt)]
    comments: i64,
    /// None of its pods ran in the last week.
    #[diesel(sql_type = Bool)]
    workload_gone: bool,
}

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    at: NaiveDateTime,
    /// As the UI reported them; empty when it did not.
    #[diesel(sql_type = Text)]
    author: String,
    /// `comment`, or `change` for a line about the owner, date or ticket.
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    body: String,
}

pub(crate) fn utc<S: serde::Serializer>(t: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    t.and_utc().serialize(s)
}

pub(crate) fn maybe_utc<S: serde::Serializer>(
    t: &Option<NaiveDateTime>,
    s: S,
) -> Result<S::Ok, S::Error> {
    t.map(|t| t.and_utc()).serialize(s)
}

/// What is left out stays as it is, so that two people who change different
/// things keep each other's. Empty takes it away.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Wanted {
    finding_id: String,
    owner: Option<String>,
    due: Option<String>,
    ticket_url: Option<String>,
    done: Option<bool>,
    /// `due`, read by `check`.
    #[serde(skip)]
    day: Option<NaiveDate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Comment {
    finding_id: String,
    text: String,
}

/// Text with line breaks, and without what cannot be seen.
pub(crate) fn plain_text(s: &str) -> String {
    let mut s = s.replace("\r\n", "\n");
    s.retain(|c| !odd(c) || c == '\t');
    s.trim().to_string()
}

/// An address people can open, without a password in it.
pub(crate) fn usable_link(t: &str) -> bool {
    // The parser skips line breaks; a page would show them.
    t.len() <= MAX_URL
        && !t.chars().any(|c| odd(c) || c == '\n')
        && reqwest::Url::parse(t).is_ok_and(|u| {
            matches!(u.scheme(), "https" | "http")
                && u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
        })
}

pub(crate) fn too_long(s: &str, max: usize) -> bool {
    s.chars().count() > max
}

/// Characters that make text look like something it is not.
pub(crate) fn odd(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Two images of one container at once (a rollout) each have their own id for
/// a while; to people it is one finding.
pub(crate) fn bare(id: &str) -> &str {
    id.split("@sha256:").next().unwrap_or(id)
}

fn finding_id(id: &str) -> Result<String, &'static str> {
    if id.is_empty() || id.len() > MAX_FINDING_ID || id.chars().any(|c| odd(c) || c == '\n') {
        return Err("findingId is missing or not one of a finding");
    }
    Ok(bare(id).to_string())
}

impl Wanted {
    fn check(mut self) -> Result<Self, &'static str> {
        self.finding_id = finding_id(&self.finding_id)?;
        let trim = |s: Option<String>| s.map(|s| s.trim().to_string());
        let odd_line = |s: &str| s.chars().any(|c| odd(c) || c == '\n');
        self.owner = trim(self.owner);
        self.due = trim(self.due);
        self.ticket_url = trim(self.ticket_url);
        if self
            .owner
            .as_deref()
            .is_some_and(|o| too_long(o, MAX_OWNER) || odd_line(o))
        {
            return Err("owner is one line of at most 100 characters");
        }
        if let Some(d) = self.due.as_deref().filter(|d| !d.is_empty()) {
            self.day = NaiveDate::parse_from_str(d, "%Y-%m-%d")
                .ok()
                .filter(|d| (2020..=2100).contains(&d.year()));
            if self.day.is_none() {
                return Err("due is a date such as 2027-01-31, between 2020 and 2100");
            }
        }
        if let Some(t) = self.ticket_url.as_deref().filter(|t| !t.is_empty()) {
            if !usable_link(t) {
                return Err("ticketUrl is an http(s) address of at most 1000 characters, without a password in it");
            }
        }
        Ok(self)
    }
}

impl Comment {
    fn check(mut self) -> Result<Self, &'static str> {
        self.text = plain_text(&self.text);
        self.finding_id = finding_id(&self.finding_id)?;
        if self.text.is_empty() || too_long(&self.text, MAX_COMMENT) {
            return Err("text is 1 to 4000 characters");
        }
        Ok(self)
    }
}

/// What to do to a follow-up.
enum Act {
    Set(Wanted),
    Say(Comment),
}

impl Act {
    fn finding_id(&self) -> &str {
        match self {
            Act::Set(w) => &w.finding_id,
            Act::Say(c) => &c.finding_id,
        }
    }
}

enum Done {
    Item(Box<FollowUp>),
    /// Too many of the workload, or too many entries.
    Full,
    /// There is none yet, and `finding` was not given.
    Unknown,
}

fn one(conn: &mut PgConnection, key: &Key, finding: &str) -> QueryResult<Option<FollowUp>> {
    sql_query(format!(
        "SELECT {COLUMNS} FROM follow_ups f WHERE f.cluster_id = $1 AND f.pod_namespace = $2 \
         AND f.workload_kind = $3 AND f.workload_name = $4 AND f.finding_id = $5 FOR UPDATE OF f"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<Text, _>(finding)
    .get_result(conn)
    .optional()
}

/// A follow-up of `f`, unless there is one, or there are too many.
fn begin(conn: &mut PgConnection, key: &Key, f: &Finding) -> QueryResult<usize> {
    sql_query(
        "INSERT INTO follow_ups (cluster_id, pod_namespace, workload_kind, workload_name, \
                     finding_id, title, severity, tier, dimension) \
                 SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 \
                 WHERE (SELECT COUNT(*) FROM follow_ups WHERE cluster_id = $1 \
                     AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4) < $10 \
                 ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<Text, _>(bare(&f.id))
    .bind::<Text, _>(&f.title)
    .bind::<Text, _>(f.severity)
    .bind::<Nullable<Text>, _>(f.tier)
    .bind::<Text, _>(f.dimension)
    .bind::<BigInt, _>(MAX_PER_WORKLOAD)
    .execute(conn)
}

/// `finding`: as the profile has it now, to begin a follow-up with.
fn act(
    conn: &mut PgConnection,
    key: &Key,
    what: &Act,
    by: &str,
    finding: Option<&Finding>,
) -> QueryResult<Done> {
    conn.transaction(|conn| {
        if let Some(f) = finding {
            begin(conn, key, f)?;
        }
        let Some(old) = one(conn, key, what.finding_id())? else {
            return Ok(match finding {
                Some(_) => Done::Full,
                None => Done::Unknown,
            });
        };
        let (kind, body) = match what {
            Act::Say(c) => ("comment", c.text.clone()),
            Act::Set(w) => {
                let said = changes(&old, w);
                if said.is_empty() {
                    // Not one that nobody has anything to do with.
                    sql_query(
                        "DELETE FROM follow_ups WHERE id = $1 AND $2 AND NOT EXISTS \
                             (SELECT 1 FROM follow_up_entries WHERE follow_up_id = $1)",
                    )
                    .bind::<BigInt, _>(old.id)
                    .bind::<Bool, _>(finding.is_some())
                    .execute(conn)?;
                    return Ok(Done::Item(Box::new(old)));
                }
                sql_query(
                    "UPDATE follow_ups SET owner = COALESCE($2, owner), \
                         due = CASE WHEN $3 THEN $4 ELSE due END, \
                         ticket_url = COALESCE($5, ticket_url), \
                         done_at = CASE $6 WHEN true THEN COALESCE(done_at, timezone('UTC', NOW())) \
                             WHEN false THEN NULL ELSE done_at END WHERE id = $1",
                )
                .bind::<BigInt, _>(old.id)
                .bind::<Nullable<Text>, _>(w.owner.as_deref())
                .bind::<Bool, _>(w.due.is_some())
                .bind::<Nullable<Date>, _>(w.day)
                .bind::<Nullable<Text>, _>(w.ticket_url.as_deref())
                .bind::<Nullable<Bool>, _>(w.done)
                .execute(conn)?;
                ("change", said.join("\n"))
            }
        };
        let added = sql_query(
            "INSERT INTO follow_up_entries (follow_up_id, author, kind, body) SELECT $1, $2, $3, $4 \
             WHERE (SELECT COUNT(*) FROM follow_up_entries WHERE follow_up_id = $1) < $5",
        )
        .bind::<BigInt, _>(old.id)
        .bind::<Text, _>(by)
        .bind::<Text, _>(kind)
        .bind::<Text, _>(&body)
        .bind::<BigInt, _>(match what {
            Act::Set(w) if w.done.is_some() => MAX_ENTRIES + DONE_ENTRIES,
            _ => MAX_ENTRIES,
        })
        .execute(conn)?;
        if added == 0 {
            // Nothing is changed without a line that says so.
            return Err(diesel::result::Error::RollbackTransaction);
        }
        sql_query("UPDATE follow_ups SET updated_at = timezone('UTC', NOW()) WHERE id = $1")
            .bind::<BigInt, _>(old.id)
            .execute(conn)?;
        let new = one(conn, key, what.finding_id())?;
        Ok(new.map_or(Done::Unknown, |n| Done::Item(Box::new(n))))
    })
    .or_else(|e| match e {
        diesel::result::Error::RollbackTransaction => Ok(Done::Full),
        e => Err(e),
    })
}

/// A click on "create" holds the others off for this long: longer than Jira
/// is given to answer.
const CLAIM_SECONDS: i32 = 120;

enum Claim {
    Mine,
    /// It has a ticket.
    Has,
    /// Someone else is at it, or nobody knows how their attempt ended.
    Taken,
    Full,
}

/// In the history from the first moment, and taken out once it is known how it
/// ended. So it is there if that is never known, or if the Broker stops.
const BEGAN: &str = "Began to create a ticket. If none is linked, look for it there: it may exist";

/// Note that a ticket for `f` is being created.
fn claim(conn: &mut PgConnection, key: &Key, f: &Finding, by: &str) -> QueryResult<Claim> {
    conn.transaction(|conn| {
        begin(conn, key, f)?;
        let Some(old) = one(conn, key, bare(&f.id))? else {
            return Ok(Claim::Full);
        };
        if !old.ticket_url.is_empty() {
            return Ok(Claim::Has);
        }
        #[derive(QueryableByName)]
        struct N {
            #[diesel(sql_type = BigInt)]
            n: i64,
        }
        let entries =
            sql_query("SELECT COUNT(*) AS n FROM follow_up_entries WHERE follow_up_id = $1")
                .bind::<BigInt, _>(old.id)
                .get_result::<N>(conn)?;
        // This line and the one with the address.
        if entries.n + 2 > MAX_ENTRIES {
            return Ok(Claim::Full);
        }
        let mine = sql_query(
            "UPDATE follow_ups SET ticket_claimed_at = timezone('UTC', NOW()) WHERE id = $1 \
             AND (ticket_claimed_at IS NULL OR ticket_claimed_at \
                 < timezone('UTC', NOW()) - make_interval(secs => $2))",
        )
        .bind::<BigInt, _>(old.id)
        .bind::<diesel::sql_types::Double, _>(f64::from(CLAIM_SECONDS))
        .execute(conn)?;
        if mine == 0 {
            return Ok(Claim::Taken);
        }
        sql_query(
            "INSERT INTO follow_up_entries (follow_up_id, author, kind, body) \
             VALUES ($1, $2, 'change', $3)",
        )
        .bind::<BigInt, _>(old.id)
        .bind::<Text, _>(by)
        .bind::<Text, _>(BEGAN)
        .execute(conn)?;
        Ok(Claim::Mine)
    })
}

/// It is known how it ended. Without a ticket another try may begin, and a
/// follow-up that was only made for it goes.
fn unclaim(conn: &mut PgConnection, key: &Key, finding: &str) -> QueryResult<()> {
    conn.transaction(|conn| {
        let Some(f) = one(conn, key, finding)? else {
            return Ok(());
        };
        sql_query("UPDATE follow_ups SET ticket_claimed_at = NULL WHERE id = $1")
            .bind::<BigInt, _>(f.id)
            .execute(conn)?;
        // The last one: how an earlier try ended may still not be known.
        sql_query(
            "DELETE FROM follow_up_entries WHERE id = (SELECT MAX(id) FROM follow_up_entries \
                 WHERE follow_up_id = $1 AND kind = 'change' AND body = $2)",
        )
        .bind::<BigInt, _>(f.id)
        .bind::<Text, _>(BEGAN)
        .execute(conn)?;
        sql_query(
            "DELETE FROM follow_ups WHERE id = $1 AND NOT EXISTS \
                 (SELECT 1 FROM follow_up_entries WHERE follow_up_id = $1)",
        )
        .bind::<BigInt, _>(f.id)
        .execute(conn)?;
        Ok(())
    })
}

/// One line per change, for people to read.
fn changes(old: &FollowUp, new: &Wanted) -> Vec<String> {
    let mut out = Vec::new();
    let mut say = |what: &str, old: String, new: String| {
        if old == new {
            return;
        }
        out.push(match (old.is_empty(), new.is_empty()) {
            (true, _) => format!("{what} set to {new}"),
            (_, true) => format!("{what} removed (was {old})"),
            _ => format!("{what} changed from {old} to {new}"),
        });
    };
    if let Some(o) = &new.owner {
        say("Owner", old.owner.clone(), o.clone());
    }
    if new.due.is_some() {
        let day = |d: Option<NaiveDate>| d.map(|d| d.to_string()).unwrap_or_default();
        say("Due date", day(old.due), day(new.day));
    }
    if let Some(t) = &new.ticket_url {
        say("Ticket", old.ticket_url.clone(), t.clone());
    }
    match new.done {
        Some(true) if old.done_at.is_none() => out.push("Marked as done".into()),
        Some(false) if old.done_at.is_some() => out.push("Opened again".into()),
        _ => {}
    }
    out
}

/// Whether the check behind a finding that `p` does not have is known to have
/// run on what runs now. Anything it does not know is not.
pub(crate) fn checked(p: &Profile, id: &str) -> bool {
    if p.workload.pods.live == 0 {
        return false;
    }
    use crate::attack_path::State;
    let d = &p.dimensions;
    let known = |status: &str| status != "unknown";
    let kind = id.split('/').next().unwrap_or(id);
    match kind {
        "network.wouldDeny" => known(d.network.env.status),
        crate::attack_path::FINDING_ID => p.attack_path.as_ref().is_some_and(|a| match a.state {
            State::None => true,
            State::Exposed => a.not_judged.is_empty(),
            State::Through => a.no_way_in,
            _ => false,
        }),
        crate::attack_path::THROUGH_ID => p.attack_path.as_ref().is_some_and(|a| {
            a.through_gap.is_empty()
                && match a.state {
                    State::None => true,
                    State::Exposed => a.not_judged.is_empty(),
                    _ => false,
                }
        }),
        "podSecurity.configMapSecrets" => {
            p.config_secrets.as_ref().is_some_and(|v| v.gap.is_none())
        }
        "podSecurity.imageSecrets" => p.image_secrets.as_ref().is_some_and(|v| v.gap.is_none()),
        "podSecurity.malware" => p.malware.as_ref().is_some_and(|v| v.gap.is_none()),
        "images.vulnerabilitiesP0" | "images.vulnerabilitiesP1" => d
            .images
            .vulnerabilities
            .as_ref()
            .is_some_and(|v| v.status == "complete"),
        // Seen on the pods themselves.
        "images.mixedDigests" | "images.crashLoop" | "images.pullBackOff" => {
            !d.images.containers.is_empty()
        }
        k if k.starts_with("images.") => d.images.supply_chain.as_ref().is_some_and(|s| {
            s.status == "configured" && s.counts.unknown == 0 && s.counts.not_checked == 0
        }),
        "syscalls.denials" => known(d.syscalls.env.status) && d.syscalls.denials.is_some(),
        k if k.starts_with("syscalls.") => known(d.syscalls.env.status),
        k if k.starts_with("podSecurity.") => {
            known(d.pod_security.env.status)
                && d.pod_security.analysis.unreported_containers == Some(0)
                && d.pod_security.analysis.unevaluated_checks.is_empty()
        }
        k if k.starts_with("compute.") => known(d.compute.env.status) && !d.compute.truncated,
        k if k.starts_with("rbac.") => known(d.rbac.env.status) && !d.rbac.truncated,
        // What happened at some time (runtime, drift) is not looked for again.
        _ => false,
    }
}

/// What comes and goes by itself: it has to stay away for a day.
fn flaps(id: &str) -> bool {
    [
        "compute.oomKilled",
        "images.crashLoop",
        "images.pullBackOff",
    ]
    .iter()
    .any(|k| id.starts_with(k))
}

/// What the profile says about the findings someone sees to. `p` is a stored
/// one, with everything a finding comes from.
pub(crate) fn note(conn: &mut PgConnection, key: &Key, p: &Profile) -> QueryResult<()> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = Text)]
        finding_id: String,
    }
    // Nearly always none.
    let there: Vec<Id> = sql_query(
        "SELECT finding_id FROM follow_ups WHERE cluster_id = $1 AND pod_namespace = $2 \
         AND workload_kind = $3 AND workload_name = $4",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .load(conn)?;
    for Id { finding_id } in there {
        let now = p.findings.iter().find(|f| bare(&f.id) == finding_id);
        if now.is_some() {
            // What was done with is back: that is news, not the old one.
            sql_query(
                "WITH back AS (UPDATE follow_ups SET done_at = NULL WHERE cluster_id = $1 \
                     AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4 \
                     AND finding_id = $5 AND done_at IS NOT NULL AND gone_since IS NOT NULL \
                     RETURNING id) \
                 INSERT INTO follow_up_entries (follow_up_id, author, kind, body) \
                 SELECT id, 'kguardian', 'change', 'Found again, so it is open again' FROM back",
            )
            .bind::<Text, _>(DEFAULT_CLUSTER_ID)
            .bind::<Text, _>(&key.namespace)
            .bind::<Text, _>(&key.kind)
            .bind::<Text, _>(&key.name)
            .bind::<Text, _>(&finding_id)
            .execute(conn)?;
        }
        let q = sql_query(match now {
            Some(_) => {
                "UPDATE follow_ups SET gone_since = NULL, gone_checked = false, title = $6, severity = $7, tier = $8 \
                 WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 \
                 AND workload_name = $4 AND finding_id = $5 \
                 AND (gone_since, title, severity, tier) IS DISTINCT FROM (NULL, $6, $7, $8)"
            }
            None => {
                "UPDATE follow_ups SET gone_since = COALESCE(gone_since, timezone('UTC', NOW())), \
                     gone_checked = $6 \
                         AND (NOT $7 OR COALESCE(gone_since < timezone('UTC', NOW()) - INTERVAL '1 day', false)) \
                 WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 \
                 AND workload_name = $4 AND finding_id = $5 \
                 AND (gone_since IS NULL OR ($6 AND NOT gone_checked))"
            }
        })
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Text, _>(&finding_id);
        match now {
            Some(f) => q
                .bind::<Text, _>(&f.title)
                .bind::<Text, _>(f.severity)
                .bind::<Nullable<Text>, _>(f.tier)
                .execute(conn)?,
            // Once it was looked for and gone, it stays closed until it is back.
            None => q
                .bind::<Bool, _>(checked(p, &finding_id))
                .bind::<Bool, _>(flaps(&finding_id))
                .execute(conn)?,
        };
    }
    Ok(())
}

/// Forget those of workloads that are long gone.
pub(crate) fn prune(conn: &mut PgConnection) -> QueryResult<usize> {
    sql_query(
        "UPDATE follow_ups f SET seen_at = timezone('UTC', NOW()) \
         WHERE f.seen_at < timezone('UTC', NOW()) - INTERVAL '1 day' \
         AND EXISTS (SELECT 1 FROM workload_profile_latest l WHERE l.cluster_id = f.cluster_id \
             AND l.pod_namespace = f.pod_namespace AND l.workload_kind = f.workload_kind \
             AND l.workload_name = f.workload_name)",
    )
    .execute(conn)?;
    sql_query(
        "DELETE FROM follow_ups f WHERE GREATEST(f.updated_at, f.seen_at) \
             < timezone('UTC', NOW()) - make_interval(days => $1) \
         AND NOT EXISTS (SELECT 1 FROM workload_profile_latest l WHERE l.cluster_id = f.cluster_id \
             AND l.pod_namespace = f.pod_namespace AND l.workload_kind = f.workload_kind \
             AND l.workload_name = f.workload_name)",
    )
    .bind::<Integer, _>(KEEP_DAYS)
    .execute(conn)
}

/// Those that are late, and how many are due in the next week, as the UI
/// counts them (`isClosed` in utils/followUps.ts).
pub(crate) fn due(
    conn: &mut PgConnection,
    only: Option<&[String]>,
    today: NaiveDate,
) -> QueryResult<(Vec<crate::report::Late>, usize)> {
    let all: Vec<FollowUp> = sql_query(format!(
        "SELECT * FROM (SELECT {COLUMNS} FROM follow_ups f WHERE f.cluster_id = $1 \
             AND ($2 IS NULL OR f.pod_namespace = ANY($2)) AND f.due <= $3 \
             AND f.done_at IS NULL AND NOT (f.gone_since IS NOT NULL AND f.gone_checked)) x \
         WHERE NOT workload_gone ORDER BY due, id"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Array<Text>>, _>(only)
    .bind::<Date, _>(today + chrono::Duration::days(7))
    .load(conn)?;
    let (late, soon): (Vec<_>, Vec<_>) = all.into_iter().partition(|f| f.due < Some(today));
    let late = late
        .into_iter()
        .filter_map(|f| {
            Some(crate::report::Late {
                who: format!("{}/{}", f.namespace, f.name),
                title: f.title,
                owner: f.owner,
                due: f.due?,
            })
        })
        .collect();
    Ok((late, soon.len()))
}

/// First what is open, by due date; those without one last.
fn list(conn: &mut PgConnection, ns: Option<&str>, only: &Only) -> QueryResult<Vec<FollowUp>> {
    sql_query(format!(
        "SELECT * FROM (SELECT {COLUMNS} FROM follow_ups f WHERE f.cluster_id = $1 \
         AND ($2 IS NULL OR f.pod_namespace = $2) AND ($3 IS NULL OR f.pod_namespace = ANY($3))) f \
         ORDER BY workload_gone OR gone_since IS NOT NULL AND (gone_checked OR done_at IS NOT NULL), \
             due ASC NULLS LAST, updated_at DESC, id LIMIT $4"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Text>, _>(ns)
    .bind::<Nullable<Array<Text>>, _>(only.list())
    .bind::<BigInt, _>(MAX_LIST + 1)
    .load(conn)
}

fn of_workload(conn: &mut PgConnection, key: &Key) -> QueryResult<Vec<FollowUp>> {
    sql_query(format!(
        "SELECT {COLUMNS} FROM follow_ups f WHERE f.cluster_id = $1 AND f.pod_namespace = $2 \
         AND f.workload_kind = $3 AND f.workload_name = $4 ORDER BY f.id"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .load(conn)
}

/// The oldest first.
fn entries(conn: &mut PgConnection, key: &Key, finding: &str) -> QueryResult<Vec<Entry>> {
    sql_query(
        "SELECT e.id, e.at, e.author, e.kind, e.body FROM follow_up_entries e \
         JOIN follow_ups f ON f.id = e.follow_up_id WHERE f.cluster_id = $1 \
         AND f.pod_namespace = $2 AND f.workload_kind = $3 AND f.workload_name = $4 \
         AND f.finding_id = $5 ORDER BY e.id",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<Text, _>(finding)
    .load(conn)
}

// ---------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------

type Path = web::Path<(String, String, String)>;

fn key_of(path: Path) -> Option<Key> {
    let (ns, kind, name) = path.into_inner();
    Key::parse(ns, kind, name)
}

pub(crate) fn bad(why: &str) -> HttpResponse {
    error(StatusCode::BAD_REQUEST, "bad_request", why)
}

pub(crate) async fn run<T: Send + 'static>(
    pool: web::Data<DbPool>,
    f: impl FnOnce(&mut PgConnection) -> QueryResult<T> + Send + 'static,
) -> actix_web::Result<T> {
    web::block(move || -> Result<T, DbError> { Ok(f(&mut *pool.get()?)?) })
        .await?
        .map_err(crate::db_error_response)
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    namespace: Option<String>,
}

async fn get_all(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    only: Only,
    q: web::Query<ListQuery>,
) -> actix_web::Result<HttpResponse> {
    let _permit = match budget.acquire(cost_kib(MAX_LIST, 1024)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let mut items = run(pool, move |c| list(c, q.namespace.as_deref(), &only)).await?;
    let truncated = items.len() as i64 > MAX_LIST;
    items.truncate(MAX_LIST as usize);
    Ok(HttpResponse::Ok().json(
        json!({ "items": items, "truncated": truncated, "tickets": crate::jira::get().is_some() }),
    ))
}

async fn get_of_workload(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    path: Path,
) -> actix_web::Result<HttpResponse> {
    let Some(key) = key_of(path) else {
        return Ok(bad_key());
    };
    let _permit = match budget.acquire(cost_kib(MAX_PER_WORKLOAD, 1024)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let items = run(pool, move |c| of_workload(c, &key)).await?;
    let tickets = crate::jira::get().is_some();
    Ok(HttpResponse::Ok().json(json!({ "items": items, "tickets": tickets })))
}

#[derive(Debug, Deserialize)]
pub struct EntriesQuery {
    #[serde(rename = "findingId")]
    finding_id: String,
}

async fn get_entries(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    path: Path,
    q: web::Query<EntriesQuery>,
) -> actix_web::Result<HttpResponse> {
    let Some(key) = key_of(path) else {
        return Ok(bad_key());
    };
    let _permit = match budget
        .acquire(cost_kib(MAX_ENTRIES + DONE_ENTRIES, 4 * MAX_COMMENT as u64))
        .await
    {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let items = run(pool, move |c| entries(c, &key, &q.finding_id)).await?;
    Ok(HttpResponse::Ok().json(json!({ "items": items })))
}

/// With auth off anyone who reaches the Broker would get here, and what is
/// written cannot be taken back.
pub(crate) fn auth_off(req: &HttpRequest) -> Option<HttpResponse> {
    let on = req
        .app_data::<web::Data<crate::auth::AuthConfig>>()
        .is_some_and(|a| a.enabled());
    (!on).then(|| {
        error(
            StatusCode::FORBIDDEN,
            "auth_disabled",
            "writing needs a token that allows it, and broker auth is off",
        )
    })
}

async fn write(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    key: Key,
    what: Act,
) -> actix_web::Result<HttpResponse> {
    if let Some(r) = auth_off(&req) {
        return Ok(r);
    }
    let by = crate::access_log::reported_user(&req);
    let what = std::sync::Arc::new(what);
    let (k, w, b) = (key.clone(), what.clone(), by.clone());
    let mut done = run(pool.clone(), move |c| act(c, &k, &w, &b, None)).await?;
    if matches!(done, Done::Unknown) {
        // The first time: only for something the profile has.
        let profile = match live_profile(&pool, &budget, None, &key).await? {
            Ok(p) => p,
            Err(answer) => return Ok(answer),
        };
        let id = what.finding_id();
        let Some(finding) = profile.findings.into_iter().find(|f| bare(&f.id) == id) else {
            return Ok(error(
                StatusCode::NOT_FOUND,
                "finding_not_found",
                "this workload has no such finding now",
            ));
        };
        done = run(pool, move |c| act(c, &key, &what, &by, Some(&finding))).await?;
    }
    Ok(match done {
        Done::Item(item) => HttpResponse::Ok().json(json!({ "item": item })),
        _ => error(
            StatusCode::CONFLICT,
            "too_many",
            "there are too many follow-ups on this workload, or comments on this finding",
        ),
    })
}

async fn put_follow_up(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    path: Path,
    body: web::Json<Wanted>,
) -> actix_web::Result<HttpResponse> {
    let Some(key) = key_of(path) else {
        return Ok(bad_key());
    };
    match body.into_inner().check() {
        Ok(w) => write(req, pool, budget, key, Act::Set(w)).await,
        Err(e) => Ok(bad(e)),
    }
}

async fn post_comment(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    path: Path,
    body: web::Json<Comment>,
) -> actix_web::Result<HttpResponse> {
    let Some(key) = key_of(path) else {
        return Ok(bad_key());
    };
    match body.into_inner().check() {
        Ok(c) => write(req, pool, budget, key, Act::Say(c)).await,
        Err(e) => Ok(bad(e)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForTicket {
    finding_id: String,
}

fn issue(key: &Key, f: &Finding, by: &str) -> crate::jira::Issue {
    let urgent = f.tier.map(|t| format!(", {t}")).unwrap_or_default();
    let mut lines = vec![
        f.detail.clone(),
        format!(
            "{} {} in the namespace {}. Severity: {}{urgent}.",
            key.kind, key.name, key.namespace, f.severity
        ),
    ];
    if let Some(c) = &f.container {
        lines.push(format!("Container: {c}"));
    }
    if !by.is_empty() {
        lines.push(format!("Created from kguardian by {by}."));
    }
    let ui = std::env::var("ALERT_UI_URL").unwrap_or_default();
    let ui = ui.trim().trim_end_matches('/');
    let e = crate::alerts::encode;
    let link = (ui.starts_with("https://") || ui.starts_with("http://")).then(|| {
        format!(
            "{ui}/#/workload?ns={}&kind={}&name={}",
            e(&key.namespace),
            e(&key.kind),
            e(&key.name)
        )
    });
    crate::jira::Issue {
        summary: format!("{}/{}: {}", key.namespace, key.name, f.title),
        lines,
        link,
    }
}

async fn post_ticket(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    path: Path,
    body: web::Json<ForTicket>,
) -> actix_web::Result<HttpResponse> {
    if let Some(r) = auth_off(&req) {
        return Ok(r);
    }
    let Some(key) = key_of(path) else {
        return Ok(bad_key());
    };
    let id = match finding_id(&body.finding_id) {
        Ok(id) => id,
        Err(e) => return Ok(bad(e)),
    };
    let Some(jira) = crate::jira::get() else {
        return Ok(error(
            StatusCode::NOT_FOUND,
            "tickets_off",
            "no ticket system is set up",
        ));
    };
    let profile = match live_profile(&pool, &budget, None, &key).await? {
        Ok(p) => p,
        Err(answer) => return Ok(answer),
    };
    let Some(finding) = profile.findings.into_iter().find(|f| bare(&f.id) == id) else {
        return Ok(error(
            StatusCode::NOT_FOUND,
            "finding_not_found",
            "this workload has no such finding now",
        ));
    };
    let by = crate::access_log::reported_user(&req);
    // On its own: someone who closes the page does not leave an issue behind
    // that nobody knows of.
    let job = actix_web::rt::spawn(ticket(pool, jira, key, finding, by));
    job.await
        .map_err(actix_web::error::ErrorInternalServerError)?
}

async fn ticket(
    pool: web::Data<DbPool>,
    jira: &crate::jira::Jira,
    key: Key,
    finding: Finding,
    by: String,
) -> actix_web::Result<HttpResponse> {
    use crate::jira::Failed;
    let no = |why: &str| Ok(error(StatusCode::CONFLICT, "no_ticket", why));
    let (k, f, who) = (key.clone(), finding.clone(), by.clone());
    match run(pool.clone(), move |c| claim(c, &k, &f, &who)).await? {
        Claim::Mine => {}
        Claim::Has => return no("it has a ticket already: reload to see it"),
        Claim::Taken => {
            return no("a ticket for it was begun in the last two minutes: look there first")
        }
        Claim::Full => {
            return no(
                "there are too many follow-ups on this workload, or comments on this finding",
            )
        }
    }
    let id = bare(&finding.id).to_string();
    let url = match jira.create(&issue(&key, &finding, &by)).await {
        Ok(u) => u,
        Err(Failed::Refused(why)) => {
            if let Err(e) = run(pool, move |c| unclaim(c, &key, &id)).await {
                tracing::warn!(error = %e, "the note of a ticket that was refused could not be removed");
            }
            return Ok(error(StatusCode::BAD_GATEWAY, "ticket_refused", &why));
        }
        // The claim stays until it is over.
        Err(Failed::Unclear(why)) => {
            let why = format!("{why} The ticket may exist: look there before you try again.");
            return Ok(error(StatusCode::BAD_GATEWAY, "ticket_unclear", &why));
        }
    };
    let set = Act::Set(Wanted {
        finding_id: id.clone(),
        owner: None,
        due: None,
        ticket_url: Some(url.clone()),
        done: None,
        day: None,
    });
    let what = std::sync::Arc::new((key, set, by, id));
    for wait in [1, 2, 0] {
        let w = what.clone();
        let noted = run(pool.clone(), move |c| {
            let (key, set, by, id) = &*w;
            let r = act(c, key, set, by, None)?;
            if matches!(r, Done::Item(_)) {
                unclaim(c, key, id)?;
            }
            Ok(r)
        });
        match noted.await {
            Ok(Done::Item(item)) => return Ok(HttpResponse::Ok().json(json!({ "item": item }))),
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(error = %e, "a ticket could not be noted");
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            }
        }
    }
    // Nowhere else is it known, if the one who asked is gone.
    tracing::error!(%url, "a ticket was created, but could not be noted on its finding");
    Ok(answer_error(&url))
}

fn answer_error(url: &str) -> HttpResponse {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "ticket_not_noted",
        &format!(
            "The ticket {url} was created but could not be noted here. Put it in the link field."
        ),
    )
}

fn json() -> web::JsonConfig {
    web::JsonConfig::default().limit(BODY_LIMIT)
}

pub fn list_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/follow-ups")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(get_all))
}

pub fn workload_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/workloads/{namespace}/{kind}/{name}/follow-ups")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(json())
        .route(web::get().to(get_of_workload))
        .route(web::put().to(put_follow_up))
}

pub fn comments_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/workloads/{namespace}/{kind}/{name}/follow-ups/comments")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(json())
        .route(web::get().to(get_entries))
        .route(web::post().to(post_comment))
}

pub fn ticket_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/workloads/{namespace}/{kind}/{name}/follow-ups/ticket")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(json())
        .route(web::post().to(post_ticket))
}

#[cfg(test)]
#[path = "follow_ups_tests.rs"]
mod tests;
