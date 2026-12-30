//! `GET /setup`: which parts of kguardian are on, and whether each one still
//! delivers. For the UI's Health page, and for `curl`.
//!
//! The Broker sees two things: what the chart turned on (`SETUP_PARTS`), and
//! when each part last sent something. On and silent is a problem; off is only
//! said. Without `SETUP_PARTS` (another way to install) silence is `unknown`.

use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{Duration, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Nullable, Text, Timestamp};
use serde::Serialize;
use serde_json::json;

use crate::auth::AuthConfig;
use crate::read_budget::{cost_kib, ReadBudget};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Tables named in the answer, the largest first.
const TABLES: i64 = 8;
/// Nodes named in a sentence.
const NAMED: usize = 5;
/// Older than this, the vulnerability database misses what is new.
const OLD_DB_DAYS: i64 = 5;
/// Older than this, the signatures miss new malware.
const OLD_SIGNATURES_DAYS: i64 = 7;
/// A node silent for longer was removed, as far as anyone can tell.
const NODE_GONE_HOURS: i64 = 24;
/// The shortest silence of a node that counts, whatever the sweep is set to.
const NODE_SILENT_MINUTES: i64 = 10;
/// Nodes report their checks every half hour.
const CHECKS_OLD_HOURS: i64 = 2;
/// An alert waits a minute at most when its receiver works.
const ALERT_WAITS_MINUTES: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Ok,
    Problem,
    /// On, and nothing came yet.
    Waiting,
    Off,
    /// Nothing comes, and whether it should is not known.
    Unknown,
}

fn maybe_utc<S: serde::Serializer>(t: &Option<NaiveDateTime>, s: S) -> Result<S::Ok, S::Error> {
    t.map(|t| t.and_utc()).serialize(s)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Part {
    id: &'static str,
    title: &'static str,
    state: State,
    /// One or two sentences for people.
    detail: String,
    #[serde(serialize_with = "maybe_utc")]
    last_at: Option<NaiveDateTime>,
    /// What turns it on in the chart's values; empty when it cannot be off.
    setting: &'static str,
    /// Where to look when it is silent, as `kubectl logs` takes it.
    logs: &'static str,
}

/// A part that sends data in, and how its last sign of life is read.
struct Feed {
    id: &'static str,
    title: &'static str,
    /// Its name in `SETUP_PARTS`; empty for one that is always on.
    part: &'static str,
    setting: &'static str,
    logs: &'static str,
    /// One row with one timestamp, `at`.
    sql: &'static str,
    /// Longer without news is a problem. `None` when news is rare by nature.
    max: Option<Duration>,
    /// What is missing without it.
    gives: &'static str,
}

const FEEDS: &[Feed] = &[
    Feed {
        id: "traffic",
        title: "Network traffic",
        part: "",
        setting: "",
        logs: "controller",
        sql: "SELECT MAX(time_stamp) AS at FROM pod_traffic",
        // Each connection is recorded once, so a quiet cluster has nothing new.
        max: None,
        gives: "the network map and the generated policies",
    },
    Feed {
        id: "vulnerabilities",
        title: "Vulnerability scans",
        part: "vulnerabilities",
        setting: "supplychain.enabled",
        logs: "supplychain",
        sql: "SELECT MAX(received_at) AS at FROM vuln_sources WHERE kind = 'vulnerabilities'",
        max: Some(Duration::hours(48)),
        gives: "the vulnerabilities of images",
    },
    Feed {
        id: "signatures",
        title: "Image signatures",
        part: "signatures",
        setting: "supplychain.signatureDiscovery.enabled",
        logs: "supplychain",
        sql: "SELECT MAX(checked_at) AS at FROM image_attestations",
        max: Some(Duration::hours(48)),
        gives: "whether images are signed",
    },
    Feed {
        id: "nodeCatalog",
        title: "Package lists from the nodes",
        part: "nodeCatalog",
        setting: "nodeCatalog.enabled",
        logs: "controller",
        sql: "SELECT MAX(seen_at) AT TIME ZONE 'UTC' AS at FROM node_catalog_platforms",
        max: Some(Duration::hours(2)),
        gives: "the packages of images that no registry lets kguardian read",
    },
    Feed {
        id: "malware",
        title: "Malware search",
        part: "malware",
        setting: "nodeCatalog.malware.enabled",
        logs: "controller",
        sql: "SELECT MAX(checked_at) AS at FROM malware_scans",
        max: Some(Duration::hours(72)),
        gives: "known malware in containers",
    },
    Feed {
        id: "rbac",
        title: "Permissions of service accounts",
        part: "rbac",
        setting: "evaluator.rbacInventory.enabled",
        logs: "evaluator",
        sql: "SELECT MAX(updated_at) AS at FROM rbac_service_account_permissions",
        max: Some(Duration::hours(3)),
        gives: "the RBAC findings",
    },
    Feed {
        id: "networkPolicies",
        title: "Existing network policies",
        part: "networkPolicies",
        setting: "evaluator.networkPolicyInventory.enabled",
        logs: "evaluator",
        sql: "SELECT MAX(updated_at) AS at FROM network_policy_coverage",
        max: Some(Duration::hours(3)),
        gives: "which workloads a policy already covers",
    },
    Feed {
        id: "outsideAccess",
        title: "Ways in from outside",
        part: "outsideAccess",
        setting: "evaluator.outsideAccess.enabled",
        logs: "evaluator",
        sql: "SELECT MAX(updated_at) AS at FROM outside_access",
        max: Some(Duration::hours(3)),
        gives: "attack paths",
    },
    Feed {
        id: "configMapSecrets",
        title: "Secrets in ConfigMaps",
        part: "configMapSecrets",
        setting: "evaluator.configMapSecrets.enabled",
        logs: "evaluator",
        sql: "SELECT MAX(updated_at) AS at FROM config_secrets",
        max: Some(Duration::hours(3)),
        gives: "passwords and keys left in ConfigMaps",
    },
];

/// `SETUP_PARTS` of the chart. `None` when it is not set.
struct Parts(Option<Vec<String>>);

impl Parts {
    fn read(raw: Option<&str>) -> Self {
        Parts(raw.map(|r| {
            r.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        }))
    }

    /// `None` when it is not known.
    fn on(&self, part: &str) -> Option<bool> {
        if part.is_empty() {
            return Some(true);
        }
        self.0.as_ref().map(|l| l.iter().any(|p| p == part))
    }
}

fn hours(d: Duration) -> String {
    match d.num_hours() {
        1 => "hour".into(),
        h if h % 24 == 0 && h > 24 => format!("{} days", h / 24),
        h => format!("{h} hours"),
    }
}

/// `last` in the future (a clock that is wrong) counts as now.
fn of_feed(f: &Feed, on: Option<bool>, last: Option<NaiveDateTime>, now: NaiveDateTime) -> Part {
    let fresh = last.is_some_and(|t| f.max.is_none_or(|m| now - t <= m));
    let long = f.max.map_or("an hour".to_string(), hours);
    let (state, detail) = match (on, last, fresh) {
        (Some(false), None, _) => (State::Off, format!("Shows {}.", f.gives)),
        // Left over, or just turned off.
        (Some(false), Some(_), _) => (
            State::Off,
            format!("Shows {}. What is shown of it is from before.", f.gives),
        ),
        (_, Some(_), true) if f.max.is_none() => (
            State::Ok,
            "A connection is recorded once, when it is first seen, so a quiet cluster has \
             nothing new for a while."
                .to_string(),
        ),
        (_, Some(_), true) => (State::Ok, String::new()),
        (Some(true), None, _) => (
            State::Waiting,
            format!(
                "Nothing has arrived yet. If it was turned on more than {long} ago, look at its log."
            ),
        ),
        (Some(true), Some(_), false) => (
            State::Problem,
            format!(
                "Nothing new in the last {long}, so {} may be out of date. Look at its log.",
                f.gives
            ),
        ),
        (None, _, _) => (
            State::Unknown,
            format!("Nothing in the last {long}. The Broker was not told whether it is on."),
        ),
    };
    Part {
        id: f.id,
        title: f.title,
        state,
        detail,
        last_at: last,
        setting: f.setting,
        logs: f.logs,
    }
}

#[derive(QueryableByName)]
struct At {
    #[diesel(sql_type = Nullable<Timestamp>)]
    at: Option<NaiveDateTime>,
}

fn at(conn: &mut PgConnection, sql: &str) -> QueryResult<Option<NaiveDateTime>> {
    Ok(sql_query(sql).get_result::<At>(conn)?.at)
}

fn names(all: &[&str]) -> String {
    let more = all.len().saturating_sub(NAMED);
    let first = all[..all.len() - more].join(", ");
    if more == 0 {
        first
    } else {
        format!("{first} and {more} more")
    }
}

/// The agents, from what each node last sent.
fn of_nodes(all: &[crate::node_status::NodeStatus], now: NaiveDateTime) -> Part {
    let since = |n: &crate::node_status::NodeStatus| n.last_pod_post_at.max(n.last_heartbeat_at);
    let nodes: Vec<_> = all
        .iter()
        .filter(|n| since(n).is_some_and(|t| now - t < Duration::hours(NODE_GONE_HOURS)))
        .collect();
    let silent: Vec<&str> = nodes
        .iter()
        .filter(|n| {
            n.stale
                && n.last_pod_post_at
                    .is_none_or(|t| now - t > Duration::minutes(NODE_SILENT_MINUTES))
        })
        .map(|n| n.node.as_str())
        .collect();
    let (state, detail) = if nodes.is_empty() {
        (
            State::Waiting,
            "No node has reported. Look at the log of the controller.".to_string(),
        )
    } else if silent.is_empty() {
        let n = nodes.len();
        let s = if n == 1 {
            "node reports"
        } else {
            "nodes report"
        };
        (State::Ok, format!("{n} {s}."))
    } else {
        (
            State::Problem,
            format!(
                "{} of {} nodes went silent: {}. A node that was removed drops out after a day.",
                silent.len(),
                nodes.len(),
                names(&silent)
            ),
        )
    };
    Part {
        id: "nodes",
        title: "Agents on the nodes",
        state,
        detail,
        last_at: nodes.iter().filter_map(|n| n.last_pod_post_at).max(),
        setting: "",
        logs: "controller",
    }
}

/// The search is new, but is `what` it compares with?
fn check_age(p: &mut Part, made: Option<NaiveDateTime>, max: i64, what: &str, now: NaiveDateTime) {
    let Some(made) = made.filter(|_| p.state == State::Ok) else {
        return;
    };
    let days = (now - made).num_days();
    if days >= max {
        p.state = State::Problem;
        p.detail = format!(
            "The {what} it last compared with is from {days} days ago, so what is newer is missing. Look at its log for the download."
        );
    }
}

/// `live`: the nodes that report at all, with when each last sent its checks.
fn of_node_checks(on: Option<bool>, live: &[NodeChecks], now: NaiveDateTime) -> Part {
    let last = live.iter().filter_map(|n| n.at).max();
    let late: Vec<&str> = live
        .iter()
        .filter(|n| {
            n.at.or(n.first)
                .is_some_and(|t| now - t > Duration::hours(CHECKS_OLD_HOURS))
        })
        .map(|n| n.node.as_str())
        .collect();
    let gives = "the kubelet and control plane checks of the CIS report";
    let (state, detail) = match (on, last) {
        (Some(false), _) => (State::Off, format!("Shows {gives}.")),
        (_, None) if on.is_none() => (
            State::Unknown,
            "Nothing has arrived. The Broker was not told whether it is on.".to_string(),
        ),
        (_, None) => (
            State::Waiting,
            "Nothing has arrived yet. If it was turned on more than an hour ago, look at its log."
                .to_string(),
        ),
        _ if !late.is_empty() => (
            State::Problem,
            format!(
                "{} of {} nodes sent none in the last {CHECKS_OLD_HOURS} hours: {}. Look at the \
                 log of the controller there.",
                late.len(),
                live.len(),
                names(&late)
            ),
        ),
        _ => (State::Ok, String::new()),
    };
    Part {
        id: "nodeChecks",
        title: "Node checks",
        state,
        detail,
        last_at: last,
        setting: "controller.nodeChecks.enabled",
        logs: "controller",
    }
}

#[derive(QueryableByName)]
struct NodeChecks {
    #[diesel(sql_type = Text)]
    node: String,
    #[diesel(sql_type = Nullable<Timestamp>)]
    at: Option<NaiveDateTime>,
    /// Since when the node is known to be there.
    #[diesel(sql_type = Nullable<Timestamp>)]
    first: Option<NaiveDateTime>,
}

/// The part as it is, or as one that nobody could look at: one slow table
/// does not take the page away.
fn or_unknown(
    id: &'static str,
    title: &'static str,
    logs: &'static str,
    r: Result<Part, DbError>,
) -> Part {
    r.unwrap_or_else(|e| {
        tracing::warn!(part = id, error = %e, "could not read the state of a part");
        Part {
            logs,
            ..switch(
                id,
                title,
                State::Unknown,
                "Could not be read just now. The Broker's log says why.",
                "",
            )
        }
    })
}

/// `last`: when a profile was last worked out. A pass that fails does not count.
fn of_profiles(last: Option<NaiveDateTime>, failed: i64, now: NaiveDateTime) -> Part {
    let (state, detail) = match last {
        None => (State::Waiting, "None has been worked out yet.".to_string()),
        Some(t) if now - t > Duration::hours(1) => (
            State::Problem,
            "No profile was worked out in the last hour, so changes and alerts may be missing. \
             Look at the Broker's log."
                .to_string(),
        ),
        Some(_) if failed > 0 => (
            State::Problem,
            format!(
                "The profile of {failed} workload{} could not be worked out. The Broker's log \
                 names {}.",
                if failed == 1 { "" } else { "s" },
                if failed == 1 { "it" } else { "them" }
            ),
        ),
        Some(_) => (State::Ok, String::new()),
    };
    Part {
        id: "profiles",
        title: "Workload profiles",
        state,
        detail,
        last_at: last,
        setting: "",
        logs: "broker",
    }
}

fn switch(
    id: &'static str,
    title: &'static str,
    state: State,
    detail: impl Into<String>,
    setting: &'static str,
) -> Part {
    Part {
        id,
        title,
        state,
        detail: detail.into(),
        last_at: None,
        setting,
        logs: "broker",
    }
}

/// Title and detail of the parts that need a look, for the reports by mail.
pub(crate) fn problems(conn: &mut PgConnection, now: NaiveDateTime) -> Vec<(String, String)> {
    let parts = Parts::read(std::env::var("SETUP_PARTS").ok().as_deref());
    feeds(conn, &parts, now)
        .into_iter()
        .filter(|p| match p.state {
            State::Problem | State::Waiting => true,
            // Without these the findings are not worth much.
            State::Unknown => matches!(p.id, "nodes" | "profiles" | "vulnerabilities"),
            State::Ok | State::Off => false,
        })
        .map(|p| (p.title.to_string(), p.detail))
        .collect()
}

/// The identity provider only sends what changes, so a long silence is no fault.
fn of_people(on: Option<bool>, last: Option<NaiveDateTime>) -> Part {
    let (state, detail) = match (on, last) {
        (Some(true), Some(_)) => (State::Ok, ""),
        (Some(true), None) => (
            State::Waiting,
            "Your identity provider has not sent anyone yet. Until it does, groups come from the \
             sign-in.",
        ),
        (Some(false), _) => (
            State::Off,
            "Takes people and groups from your identity provider by SCIM, so that someone who \
             leaves loses access at once. For roles in the UI only.",
        ),
        (None, _) => (
            State::Unknown,
            "The Broker was not told whether SCIM is on.",
        ),
    };
    Part {
        last_at: last,
        ..switch(
            "people",
            "People from your identity provider",
            state,
            detail,
            "frontend.roles.scim.enabled",
        )
    }
}

/// The backup job of the chart writes when it last worked (db-backup.sh).
fn of_backup(
    on: Option<bool>,
    last: Option<NaiveDateTime>,
    max: Duration,
    now: NaiveDateTime,
) -> Part {
    let (state, detail) = match (on, last) {
        (Some(true), Some(t)) if now - t <= max => (State::Ok, String::new()),
        (Some(true), Some(_)) => (
            State::Problem,
            format!(
                "No backup in the last {}. Look at the log of its last job.",
                hours(max)
            ),
        ),
        (Some(true), None) => (
            State::Waiting,
            "There is no backup yet. The next is made at the time in database.backup.schedule."
                .into(),
        ),
        (Some(false), _) => (
            State::Off,
            "Copies the database to another volume every day. Leave it off if you back up the \
             database another way."
                .into(),
        ),
        (None, _) => (
            State::Unknown,
            "The Broker was not told whether kguardian backs up its database.".into(),
        ),
    };
    Part {
        id: "backup",
        title: "Backup of the database",
        state,
        detail,
        last_at: last,
        setting: "database.backup.enabled",
        logs: "db-backup",
    }
}

fn backup_max() -> Duration {
    let hours = std::env::var("DB_BACKUP_STALE_HOURS").ok();
    let hours = hours
        .and_then(|h| h.trim().parse().ok())
        .filter(|h| (1..=8760).contains(h));
    Duration::hours(hours.unwrap_or(48))
}

fn of_reports(h: crate::report::Health) -> Part {
    use crate::report::Health;
    let (state, detail, last) = match h {
        Health::Off => (
            State::Off,
            "Sends a summary by mail every day, week or month.".to_string(),
            None,
        ),
        Health::Ok(d, last) => (State::Ok, d, last),
        Health::Problem(d, last) => (State::Problem, d, last),
    };
    Part {
        last_at: last,
        ..switch(
            "reports",
            "Reports by mail",
            state,
            detail,
            "broker.reports",
        )
    }
}

/// What the Broker itself is set to do.
fn own(req: &HttpRequest, waits: &Waits) -> Vec<Part> {
    let mut out = Vec::new();
    let auth = req.app_data::<web::Data<AuthConfig>>();
    let (state, detail) = match auth {
        Some(a) if a.enabled() && !a.configured_by("BROKER_AUTH_TOKEN") => (State::Ok, ""),
        Some(a) if a.enabled() => (
            State::Problem,
            "One token does everything, so whoever has it can also write. Use one per purpose \
             (broker.auth.mode: scoped).",
        ),
        _ => (
            State::Problem,
            "Any pod that reaches the Broker can read all of this, and write to it.",
        ),
    };
    out.push(switch(
        "auth",
        "Tokens for the Broker",
        state,
        detail,
        "broker.auth.enabled",
    ));
    let (on, off) = crate::alerts::destinations_on_and_off();
    let (state, detail) = match (on, off) {
        (0, 0) => (
            State::Off,
            "Tells Slack, Teams, PagerDuty, a webhook or people by mail about new findings."
                .to_string(),
        ),
        (_, 0) if !waits.alerts.is_empty() => (
            State::Problem,
            format!(
                "Alerts have been waiting for more than an hour: {} did not take them. The \
                 Broker's log says why.",
                names(&waits.alerts.iter().map(String::as_str).collect::<Vec<_>>())
            ),
        ),
        (_, 0) => (
            State::Ok,
            format!("{on} destination{}.", if on == 1 { "" } else { "s" }),
        ),
        _ => (
            State::Problem,
            format!(
                "{off} of {} destinations cannot be used because of a mistake in the settings or \
                 a missing Secret. The Broker's log says which.",
                on + off
            ),
        ),
    };
    out.push(switch(
        "alerts",
        "Alerts",
        state,
        detail,
        "broker.alerts.enabled",
    ));
    let log = req
        .app_data::<web::Data<crate::access_log::AccessLog>>()
        .is_some_and(|l| l.enabled());
    out.push(if log && waits.access_log {
        switch(
            "accessLog",
            "Access log",
            State::Problem,
            "It is kept, but was not sent on for more than an hour. The Broker's log says why.",
            "broker.accessLog.enabled",
        )
    } else if log {
        switch(
            "accessLog",
            "Access log",
            State::Ok,
            "",
            "broker.accessLog.enabled",
        )
    } else {
        switch(
            "accessLog",
            "Access log",
            State::Off,
            "Keeps who read, exported or changed something.",
            "broker.accessLog.enabled",
        )
    });
    out
}

#[derive(QueryableByName, Serialize)]
struct Table {
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = BigInt)]
    bytes: i64,
}

#[derive(QueryableByName)]
struct N {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

fn feed(
    conn: &mut PgConnection,
    f: &Feed,
    on: Option<bool>,
    now: NaiveDateTime,
) -> Result<Part, DbError> {
    let mut p = of_feed(f, on, at(conn, f.sql)?, now);
    match f.id {
        "vulnerabilities" => {
            // Only of a scanner that still sends, and says which it used.
            let made = at(
                conn,
                "SELECT MAX(db_updated_at) AS at FROM vuln_sources \
                 WHERE kind = 'vulnerabilities' \
                   AND received_at > timezone('UTC', NOW()) - INTERVAL '48 hours'",
            )?;
            check_age(&mut p, made, OLD_DB_DAYS, "vulnerability database", now);
        }
        "malware" => {
            let made = at(conn, "SELECT MAX(made_at) AS at FROM malware_signatures")?;
            check_age(&mut p, made, OLD_SIGNATURES_DAYS, "list of signatures", now);
        }
        _ => {}
    }
    Ok(p)
}

/// What sends data in, and the profiles made of it.
fn feeds(conn: &mut PgConnection, parts: &Parts, now: NaiveDateTime) -> Vec<Part> {
    let nodes = crate::node_status::node_status(conn, now, crate::peer::stale_alive_window());
    let mut out = vec![or_unknown(
        "nodes",
        "Agents on the nodes",
        "controller",
        nodes.map(|n| of_nodes(&n, now)),
    )];
    for f in FEEDS {
        let part = feed(conn, f, parts.on(f.part), now);
        out.push(or_unknown(f.id, f.title, f.logs, part));
    }
    let checks = sql_query(
        "SELECT n.node, c.updated_at AS at, \
             (SELECT MIN(p.started_at) FROM pod_details p WHERE p.node_name = n.node AND NOT p.is_dead) AS first \
         FROM node_compute_latest n LEFT JOIN node_checks c ON c.node_name = n.node \
         WHERE n.updated_at > timezone('UTC', NOW()) - INTERVAL '15 minutes' ORDER BY 1",
    )
    .load::<NodeChecks>(conn);
    out.push(or_unknown(
        "nodeChecks",
        "Node checks",
        "controller",
        checks
            .map(|n| of_node_checks(parts.on("nodeChecks"), &n, now))
            .map_err(Into::into),
    ));
    let profiles = at(
        conn,
        "SELECT MAX(computed_at) AS at FROM workload_profile_latest",
    )
    .and_then(|last| {
        let failed = sql_query("SELECT COUNT(*) AS n FROM workload_profile_failures")
            .get_result::<N>(conn)?;
        Ok(of_profiles(last, failed.n, now))
    });
    out.push(or_unknown(
        "profiles",
        "Workload profiles",
        "broker",
        profiles.map_err(Into::into),
    ));
    let backup = at(conn, "SELECT MAX(made_at) AS at FROM db_backup");
    out.push(or_unknown(
        "backup",
        "Backup of the database",
        "db-backup",
        backup
            .map(|last| of_backup(parts.on("backup"), last, backup_max(), now))
            .map_err(Into::into),
    ));
    let people = at(conn, "SELECT changed_at AS at FROM scim_state");
    out.push(or_unknown(
        "people",
        "People from your identity provider",
        "broker",
        people
            .map(|last| of_people(parts.on("people"), last))
            .map_err(Into::into),
    ));
    out
}

fn read(conn: &mut PgConnection, parts: &Parts, now: NaiveDateTime) -> Result<Read, DbError> {
    let mut out = feeds(conn, parts, now);
    let reports = crate::report::health(conn).map(of_reports);
    out.push(or_unknown(
        "reports",
        "Reports by mail",
        "broker",
        reports.map_err(Into::into),
    ));
    let total =
        sql_query("SELECT pg_database_size(current_database()) AS n").get_result::<N>(conn)?;
    let tables = sql_query(
        "SELECT c.relname::text AS name, pg_total_relation_size(c.oid) AS bytes FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind = 'r' AND n.nspname = current_schema() \
         ORDER BY 2 DESC, 1 LIMIT $1",
    )
    .bind::<BigInt, _>(TABLES)
    .load(conn)?;
    Ok(Read {
        waits: waits(conn)?,
        parts: out,
        bytes: total.n,
        tables,
    })
}

/// What the Broker could not get rid of.
#[derive(Default)]
struct Waits {
    /// Destinations with an alert that is overdue.
    alerts: Vec<String>,
    /// The oldest entries for the SIEM are overdue.
    access_log: bool,
}

fn waits(conn: &mut PgConnection) -> QueryResult<Waits> {
    #[derive(QueryableByName)]
    struct Name {
        #[diesel(sql_type = Text)]
        name: String,
    }
    let alerts = sql_query(
        "SELECT DISTINCT w AS name FROM alert_findings, unnest(waiting) w WHERE pending \
         AND queued_at < timezone('UTC', NOW()) - make_interval(mins => $1) ORDER BY 1",
    )
    .bind::<diesel::sql_types::Integer, _>(ALERT_WAITS_MINUTES as i32)
    .load::<Name>(conn)?
    .into_iter()
    .map(|n| n.name)
    .collect();
    Ok(Waits {
        alerts,
        access_log: crate::access_log_forward::is_late(conn)?,
    })
}

struct Read {
    waits: Waits,
    parts: Vec<Part>,
    bytes: i64,
    tables: Vec<Table>,
}

async fn get_setup(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
) -> actix_web::Result<HttpResponse> {
    let _permit = match budget.acquire(cost_kib(1000, 256)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let now = Utc::now();
    let r = web::block(move || {
        let parts = Parts::read(std::env::var("SETUP_PARTS").ok().as_deref());
        read(&mut *pool.get()?, &parts, now.naive_utc())
    })
    .await?
    .map_err(crate::db_error_response)?;
    let mut parts = r.parts;
    parts.extend(own(&req, &r.waits));
    Ok(HttpResponse::Ok().json(json!({
        "asOf": now,
        "parts": parts,
        "database": { "bytes": r.bytes, "largestTables": r.tables },
    })))
}

pub fn resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/setup")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(get_setup))
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
