//! Runtime detections: programs a workload ran that point at an intrusion.
//!
//! Reads the runtime inventory (what each container executed, first and
//! last seen), so it needs `controller.runtimeInventory`. Three checks:
//!
//! - `malware`: a known miner or malware binary ran. Critical.
//! - `attackTool`: a scanner, brute-forcer, tunnel or container escape kit
//!   ran. High.
//! - `lateTool`: a tool both administrators and intruders use (`nc`,
//!   `kubectl`, a package manager) ran for the first time after the container's
//!   image had been running for [`SETTLED_HOURS`]. Medium. The delay is the
//!   signal: plenty of workloads run these from the start.
//!
//! Programs are matched by file name, so a renamed one is missed (if it was
//! not in the image, the `unshippedExecutable` drift check reports it), and
//! a busybox applet reads as `busybox`. Like drift, detections never set
//! the posture status, and a container whose capture has gaps is listed in
//! `notEvaluated`, never read as "nothing ran".

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::profile_drift::NotEvaluated;
use crate::workload_profile::{mk_finding, utc, Finding, Key};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Integer, Text, Timestamp};
use serde::Serialize;
use std::collections::BTreeMap;

/// How long an image runs before a tool seen for the first time is late.
pub const SETTLED_HOURS: i64 = 24;
/// A late tool is reported while it ran within this many days.
pub const LATE_DAYS: i64 = 7;
/// Programs listed per detection; `programsTotal` counts them all.
const PROGRAMS_LISTED: usize = 20;
/// Worst-case bytes of one row: a PATH_MAX path plus the rest.
const ROW_COST_BYTES: u64 = 4_608;

const MALWARE: &[&str] = &[
    "bfgminer",
    "ccminer",
    "cgminer",
    "cpuminer",
    "ethminer",
    "gminer",
    "kdevtmpfsi",
    "kinsing",
    "lolminer",
    "minerd",
    "nanominer",
    "nbminer",
    "phoenixminer",
    "srbminer-multi",
    "teamredminer",
    "xmr-stak",
    "xmrig",
];

const ATTACK_TOOLS: &[&str] = &[
    "chisel",
    "deepce.sh",
    "ettercap",
    "gs-netcat",
    "hashcat",
    "hydra",
    "john",
    "kube-hunter",
    "kubeletctl",
    "ligolo-agent",
    "linpeas",
    "masscan",
    "medusa",
    "msfconsole",
    "msfvenom",
    "nmap",
    "peirates",
    "proxychains4",
    "pspy",
    "pspy32",
    "pspy64",
    "rustscan",
    "sqlmap",
    "zmap",
];

/// Not `curl`, `wget`, `dpkg` or a compiler: ordinary applications run those
/// now and then (hooks, health checks, library lookups), often for the first
/// time weeks after they started.
const DUAL_USE: &[&str] = &[
    "apk",
    "apt",
    "apt-get",
    "crictl",
    "ctr",
    "dnf",
    "docker",
    "gdb",
    "kubectl",
    "microdnf",
    "nc",
    "nc.openbsd",
    "nc.traditional",
    "ncat",
    "netcat",
    "ngrok",
    "nsenter",
    "scp",
    "socat",
    "ssh",
    "strace",
    "tcpdump",
    "telnet",
    "useradd",
    "yum",
];

/// A watched program one container ran on a digest it runs now, over every
/// path it ran from.
#[derive(Debug, Clone, QueryableByName)]
pub struct Program {
    #[diesel(sql_type = Text)]
    pub container: String,
    /// The lowercase file name, without a memfd's `memfd:` prefix. Worked
    /// out in SQL only, so what is read and what is classified agree.
    #[diesel(sql_type = Text)]
    pub name: String,
    /// One of the paths.
    #[diesel(sql_type = Text)]
    pub path: String,
    #[diesel(sql_type = BigInt)]
    pub paths: i64,
    /// When anything was first seen running in that container and digest.
    #[diesel(sql_type = Timestamp)]
    pub since: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    pub first_seen: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    pub last_seen: NaiveDateTime,
}

/// Both reads are ranges of the runtime_executables primary key, like the
/// drift check's. One row per watched name, so nothing a container runs can
/// push another program out of the result. A dual-use tool's paths are
/// checked for lateness before they are grouped: a copy run late is not
/// excused by the one that has run since the start.
const PROGRAMS_SQL: &str = "\
SELECT p.container_name AS container, r.name, r.path, r.paths, b.since, r.first_seen, r.last_seen \
FROM unnest($5::text[], $6::text[]) AS p(container_name, image_digest) \
CROSS JOIN LATERAL ( \
    SELECT min(e.first_seen) AS since FROM runtime_executables e \
    WHERE e.cluster_id = $1 AND e.pod_namespace = $2 AND e.workload_kind = $3 \
      AND e.workload_name = $4 AND e.container_name = p.container_name \
      AND e.image_digest = p.image_digest AND e.kind = 'exec' \
) b \
CROSS JOIN LATERAL ( \
    SELECT n.name, min(e.path) AS path, count(*) AS paths, min(e.first_seen) AS first_seen, \
        max(e.last_seen) AS last_seen \
    FROM runtime_executables e \
    CROSS JOIN LATERAL ( \
        SELECT lower(regexp_replace(e.path, '^(.*/)?(memfd:)?', '')) AS name \
    ) n \
    WHERE e.cluster_id = $1 AND e.pod_namespace = $2 AND e.workload_kind = $3 \
      AND e.workload_name = $4 AND e.container_name = p.container_name \
      AND e.image_digest = p.image_digest AND e.kind = 'exec' AND n.name = ANY($7) \
      AND (n.name <> ALL($8) OR ( \
        e.first_seen >= b.since + make_interval(hours => $9) \
        AND e.last_seen >= timezone('UTC', now()) - make_interval(days => $10))) \
    GROUP BY n.name \
) r \
ORDER BY p.container_name, r.name";

/// The watched programs of the given current (container, digest) pairs.
pub fn load(
    conn: &mut PgConnection,
    key: &Key,
    current: &[(String, String)],
) -> QueryResult<Vec<Program>> {
    let mut pairs: Vec<&(String, String)> = current.iter().filter(|(_, d)| !d.is_empty()).collect();
    pairs.sort();
    pairs.dedup();
    pairs.truncate(crate::profile_drift::UNSHIPPED_PAIRS_MAX);
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    sql_query(PROGRAMS_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Text, _>(&key.namespace)
        .bind::<Text, _>(&key.kind)
        .bind::<Text, _>(&key.name)
        .bind::<Array<Text>, _>(pairs.iter().map(|p| p.0.as_str()).collect::<Vec<_>>())
        .bind::<Array<Text>, _>(pairs.iter().map(|p| p.1.as_str()).collect::<Vec<_>>())
        .bind::<Array<Text>, _>([MALWARE, ATTACK_TOOLS, DUAL_USE].concat())
        .bind::<Array<Text>, _>(DUAL_USE.to_vec())
        .bind::<Integer, _>(SETTLED_HOURS as i32)
        .bind::<Integer, _>(LATE_DAYS as i32)
        .load(conn)
}

/// Read-budget charge of [`load`].
pub fn charge_kib() -> u32 {
    crate::read_budget::cost_kib(
        ((MALWARE.len() + ATTACK_TOOLS.len() + DUAL_USE.len())
            * crate::profile_drift::UNSHIPPED_PAIRS_MAX) as i64,
        ROW_COST_BYTES,
    )
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProgramView {
    pub name: String,
    /// One of the `paths` places it ran from.
    pub path: String,
    pub paths: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Detection {
    /// `malware` | `attackTool` | `lateTool`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub finding_id: String,
    pub severity: &'static str,
    pub container: String,
    /// Newest first, at most [`PROGRAMS_LISTED`].
    pub programs: Vec<ProgramView>,
    pub programs_total: usize,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DetectionsView {
    /// Every running container's capture covered the window: only then does
    /// an empty `items` mean nothing was seen.
    pub evaluated: bool,
    pub not_evaluated: Vec<NotEvaluated>,
    pub items: Vec<Detection>,
}

fn classify(p: &Program, now: DateTime<Utc>) -> Option<(&'static str, &'static str)> {
    let is = |list: &[&str]| list.contains(&p.name.as_str());
    if is(MALWARE) {
        Some(("malware", "critical"))
    } else if is(ATTACK_TOOLS) {
        Some(("attackTool", "high"))
    } else if is(DUAL_USE)
        && p.first_seen - p.since >= Duration::hours(SETTLED_HOURS)
        && p.last_seen >= now.naive_utc() - Duration::days(LATE_DAYS)
    {
        Some(("lateTool", "medium"))
    } else {
        None
    }
}

/// `not_evaluated`: why the runtime capture cannot vouch for a container.
pub fn detect(
    programs: &[Program],
    not_evaluated: Vec<NotEvaluated>,
    now: DateTime<Utc>,
) -> (DetectionsView, Vec<Finding>) {
    // One program can run under two digests at once: list it once.
    type Group<'a> = BTreeMap<&'a str, Program>;
    let mut groups: BTreeMap<(&str, &str, &str), Group> = BTreeMap::new();
    for p in programs {
        if let Some((kind, severity)) = classify(p, now) {
            groups
                .entry((&p.container, kind, severity))
                .or_default()
                .entry(&p.name)
                .and_modify(|seen| {
                    seen.first_seen = seen.first_seen.min(p.first_seen);
                    seen.last_seen = seen.last_seen.max(p.last_seen);
                    seen.paths = seen.paths.max(p.paths);
                })
                .or_insert_with(|| p.clone());
        }
    }
    let mut items = Vec::new();
    let mut findings = Vec::new();
    for ((container, kind, severity), group) in groups {
        // Back to the static strings: the map borrowed them for its key.
        let (kind, severity, what, why) = match (kind, severity) {
            ("malware", _) => (
                "malware",
                "critical",
                "ran known malware or a cryptominer",
                "Treat the workload as compromised: isolate it and rotate the credentials it holds.",
            ),
            ("attackTool", _) => (
                "attackTool",
                "high",
                "ran an attack tool",
                "Unless someone is testing on purpose, treat the workload as compromised.",
            ),
            _ => (
                "lateTool",
                "medium",
                "ran a tool it had not used before",
                "It first ran at least a day after this image started, often from an interactive shell. Check who ran it.",
            ),
        };
        let mut list: Vec<ProgramView> = group
            .into_values()
            .map(|p| ProgramView {
                first_seen: utc(p.first_seen),
                last_seen: utc(p.last_seen),
                name: p.name,
                path: p.path,
                paths: p.paths,
            })
            .collect();
        list.sort_by(|a, b| b.first_seen.cmp(&a.first_seen).then(a.name.cmp(&b.name)));
        let total = list.len();
        list.truncate(PROGRAMS_LISTED);
        let named: Vec<&str> = list.iter().take(3).map(|p| p.path.as_str()).collect();
        let more = match total - named.len() {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let id = format!("runtime.{kind}/{container}");
        findings.push(mk_finding(
            "runtime",
            id.clone(),
            severity,
            Some(container.to_string()),
            format!("Container {container} {what}: {}{more}", named.join(", ")),
            format!(
                "First seen {}. {why}",
                list[0].first_seen.format("%Y-%m-%d %H:%M UTC")
            ),
        ));
        items.push(Detection {
            kind,
            finding_id: id,
            severity,
            container: container.to_string(),
            programs: list,
            programs_total: total,
        });
    }
    (
        DetectionsView {
            evaluated: not_evaluated.is_empty(),
            not_evaluated,
            items,
        },
        findings,
    )
}

#[cfg(test)]
#[path = "runtime_threats_tests.rs"]
mod tests;
