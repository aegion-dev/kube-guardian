//! Attack paths: whether what is known of a workload adds up to a way for an
//! attacker to get in and gain something.
//!
//! Three steps, each from a part of the profile that is read anyway:
//! 1. a way in from outside the cluster (outside_access.rs),
//! 2. a vulnerability known or likely to be exploited, in software not shown to
//!    be unused (profile_vulns.rs),
//! 3. something to gain beyond the workload itself: Kubernetes permissions, the
//!    node, or secrets (the findings of the RBAC and pod security dimensions).
//!
//! It says that the steps are there, not that the vulnerability can be reached
//! through the way in: that takes knowing which code answers. When one of the
//! first two steps could not be judged the answer is `unknown`, never `none`;
//! what was not looked for in the third is in `not_judged`.
//!
//! A workload without a way in of its own can still be reached through one that
//! has: `through` are the workloads seen connecting to it that can be got into
//! from outside. One workload in between is followed, not more.

use std::collections::{BTreeMap, BTreeSet};

use actix_web::{get, web, HttpResponse, Responder};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Jsonb, Nullable, Text, Timestamp};
use serde::Serialize;
use serde_json::{json, Value};

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::namespace_limit::Only;
use crate::outside_access::{Scope, State as Access, View as Outside};
use crate::pod_security::{Analysis, FailingCheck};
use crate::profile_vulns::VulnView;
use crate::read_budget::{cost_kib, ReadBudget};
use crate::workload_profile::{
    alive_sql, classify_unknown_ip, mk_finding, utc, Finding, Key, NetRuleRow,
};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const FINDING_ID: &str = "attackPath.open";
pub const THROUGH_ID: &str = "attackPath.through";
/// Listed in the finding's text.
const NAMED: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// All three steps.
    Path,
    /// No way in of its own is known, but one through a workload that connects
    /// to it, with the other two steps.
    Through,
    /// A way in and a vulnerability, and nothing found to gain beyond it:
    /// see `not_judged` before calling that good.
    Exposed,
    /// No way in, or no such vulnerability, was found.
    None,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GainKind {
    Permissions,
    Node,
    Secrets,
}

/// What is known of the vulnerabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scan {
    /// A current report on every running image says which are exploited.
    Complete,
    Partial,
    /// Scanned, but by nothing that says which are exploited.
    Unrated,
    Missing,
    /// The query ran out of time.
    Unread,
}

impl Scan {
    fn of(v: Option<&VulnView>, unread: bool) -> Self {
        let Some(v) = v.filter(|v| v.counts.is_some()) else {
            return if unread { Scan::Unread } else { Scan::Missing };
        };
        let rated = v.images.iter().filter(|i| i.rated).count();
        if rated == 0 {
            Scan::Unrated
        } else if v.status == "complete" && rated == v.images.len() {
            Scan::Complete
        } else {
            Scan::Partial
        }
    }

    fn why(self) -> &'static str {
        match self {
            Scan::Complete => "",
            Scan::Partial => "not every running image has a current Grype scan",
            Scan::Unrated => "only Grype says which vulnerabilities are exploited, and there is no current Grype report on its images",
            Scan::Missing => "its images were not scanned for vulnerabilities",
            Scan::Unread => "reading its vulnerabilities took too long",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gain {
    pub kind: GainKind,
    /// The finding it comes from.
    pub finding_id: String,
    pub title: String,
}

/// A workload that connects to this one, and that an attacker from outside
/// could get into.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Via {
    /// Null, like `kind` and `name`, for a reader who may not know which
    /// workload it is ([`View::keep_to`]).
    pub namespace: Option<String>,
    pub kind: Option<String>,
    pub name: Option<String>,
    /// How far its way in reaches.
    pub scope: Scope,
    /// Where it connects to, such as `TCP/5432`.
    pub ports: Vec<String>,
}

impl View {
    /// For a reader limited to some namespaces: that a workload elsewhere can be
    /// got into is not theirs to know of it. Its ports go too, because who
    /// connects to which port is shown among the peers.
    pub fn keep_to(&mut self, only: &Only) {
        for v in &mut self.through {
            if !only.allows(v.namespace.as_deref()) {
                (v.namespace, v.kind, v.name) = (None, None, None);
                v.ports.clear();
            }
        }
    }
}

/// [`View::keep_to`] for one that was stored.
pub fn keep_stored_to(path: &mut Value, only: &Only) {
    let through = path.get_mut("through").and_then(Value::as_array_mut);
    for v in through.into_iter().flatten() {
        if !only.allows(v["namespace"].as_str()) {
            *v = json!({ "namespace": null, "kind": null, "name": null,
                "scope": v["scope"], "ports": [] });
        }
    }
}

/// The workloads that connect to this one.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Neighbours {
    /// Widest way in first, at most [`VIA_MAX`].
    pub via: Vec<Via>,
    pub total: usize,
    /// All of them, for telling a new one from one that was there.
    pub all: Vec<String>,
    /// How many could not be judged.
    pub unknown: usize,
    /// Private addresses that nobody could tell the owner of. A pod that is
    /// gone, or the node: on some networks its health checks come from an
    /// address of the bridge. So it says little by itself.
    pub unnamed: usize,
    /// There are more connections than were read.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub state: State,
    /// Workloads that connect to it and can be got into from outside. The first
    /// few of `through_total`.
    pub through: Vec<Via>,
    pub through_total: usize,
    #[serde(skip)]
    pub through_all: Vec<String>,
    /// Why there may be more of them; empty when each one was judged.
    pub through_gap: String,
    /// It is known to have no way in of its own.
    pub no_way_in: bool,
    /// How far the way in reaches; null without one.
    pub scope: Option<Scope>,
    /// Vulnerabilities known or likely to be exploited; null when no running
    /// image was scanned.
    pub exploitable: Option<i64>,
    pub scan: Scan,
    pub gains: Vec<Gain>,
    /// Gains that nobody looked for, or not everywhere: their absence from
    /// `gains` says nothing.
    pub not_judged: Vec<GainKind>,
    /// Why it is unknown.
    pub reason: String,
    /// What could make a step that was found different from what it says.
    pub doubts: Vec<String>,
}

/// What the rest of the profile knows of the gains.
#[derive(Debug, Clone, Default)]
pub struct Known {
    pub vulnerabilities_unread: bool,
    pub permissions: bool,
    pub node: bool,
    pub secrets: bool,
    pub token: Token,
    /// Containers with a capability that leads to the node.
    pub node_capabilities: Vec<String>,
}

/// Added capabilities that give a container a hold on its node. Others are
/// outside the baseline set too, such as IPC_LOCK, but lead nowhere.
const TO_THE_NODE: [&str; 6] = [
    "ALL",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
    "BPF",
];

/// Whether whoever gets into a container finds a token to use the
/// ServiceAccount's permissions with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Token {
    /// There is one, or nobody said that there is none.
    #[default]
    Assumed,
    /// None where client libraries look, but a volume that could hold one.
    Elsewhere,
    Absent,
}

/// The checks that say how a container could get at its node.
const NODE_CHECKS: [&str; 5] = [
    "hostProcess",
    "hostNamespaces",
    "privileged",
    "capabilitiesBaseline",
    "hostPathVolumes",
];

impl Known {
    /// `permissions` and `secrets`: all of the other sources of them were read.
    pub fn of(a: &Analysis, permissions: bool, secrets: bool) -> Self {
        // These fail without a finding of their own: which directory of the
        // node is mounted, and whether it can be written to, is not reported.
        let unclear = |f: &FailingCheck| matches!(f.check, "hostPathVolumes" | "hostProcess");
        let failing = a
            .pod
            .failing
            .iter()
            .chain(a.containers.iter().flat_map(|c| &c.failing));
        Known {
            permissions,
            node: a.pod.known
                && a.unreported_containers == Some(0)
                // What listens on the node alone, and memory it shares.
                && a.pod.host_network != Some(true)
                && a.pod.host_ipc != Some(true)
                && !a.unevaluated_checks.iter().any(|c| NODE_CHECKS.contains(c))
                && !failing.into_iter().any(unclear),
            secrets: secrets
                && a.unreported_containers == Some(0)
                && a.containers
                    .iter()
                    .all(|c| c.security_context.plain_secrets.is_some()),
            vulnerabilities_unread: false,
            node_capabilities: a
                .containers
                .iter()
                .filter(|c| {
                    let add = c.security_context.capabilities_add.iter().flatten();
                    add.into_iter()
                        .any(|x| TO_THE_NODE.contains(&crate::pod_security::capability(x).as_str()))
                })
                .map(|c| c.name.clone())
                .collect(),
            token: match (a.pod.service_account_token_mounted, &a.pod.volume_types) {
                (Some(false), Some(types))
                    if !types.iter().any(|t| t == "projected" || t == "secret") =>
                {
                    Token::Absent
                }
                (Some(false), _) => Token::Elsewhere,
                _ => Token::Assumed,
            },
        }
    }
}

fn gain(f: &Finding, known: &Known) -> Option<GainKind> {
    let id = f.id.split('/').next().unwrap_or_default();
    let high = matches!(f.severity, "critical" | "high");
    Some(match id {
        // Medium on its own, but it is how to start a privileged pod.
        "rbac.workloadWrite" => GainKind::Permissions,
        _ if id.starts_with("rbac.") && high => GainKind::Permissions,
        "podSecurity.privileged" | "podSecurity.hostPID" => GainKind::Node,
        "podSecurity.capabilitiesAdded"
            if f.container
                .as_ref()
                .is_some_and(|c| known.node_capabilities.contains(c)) =>
        {
            GainKind::Node
        }
        "podSecurity.plainTextSecrets"
        | "podSecurity.configMapSecrets"
        | "podSecurity.imageSecrets" => GainKind::Secrets,
        _ => return None,
    })
}

/// The scope of the widest way in, or why there is none to speak of. A pod on
/// the node's network that names no port may not listen at all.
fn way_in(o: &Outside) -> Result<Option<Scope>, String> {
    let listens = |w: &&crate::outside_access::Way| w.kind != "HostNetwork" || !w.ports.is_empty();
    match o.state {
        Access::None => Ok(None),
        Access::Unknown => Err(o.reason.clone()),
        Access::Open => match o.ways.iter().filter(listens).map(|w| w.scope).min() {
            Some(s) => Ok(Some(s)),
            None if !o.reason.is_empty() => Err(o.reason.clone()),
            None => {
                Err("it is on the node's network and does not say which ports it listens on".into())
            }
        },
    }
}

/// `None` when nobody reported how the workload can be reached.
pub fn view(
    outside: Option<&Outside>,
    vulns: Option<&VulnView>,
    findings: &[Finding],
    known: Known,
    neighbours: Option<&Neighbours>,
) -> Option<View> {
    let outside = outside?;
    // Permissions worth having, without a token where one is looked for.
    let mut risky_account = false;
    let mut v = View {
        state: State::Unknown,
        through: neighbours.map(|n| n.via.clone()).unwrap_or_default(),
        through_total: neighbours.map_or(0, |n| n.total),
        through_all: neighbours.map(|n| n.all.clone()).unwrap_or_default(),
        through_gap: through_gap(neighbours),
        no_way_in: way_in(outside) == Ok(None),
        scope: None,
        exploitable: vulns
            .and_then(|v| v.counts.as_ref())
            .map(|c| c.likely_exploited),
        gains: findings
            .iter()
            .filter_map(|f| {
                Some(Gain {
                    kind: gain(f, &known)?,
                    finding_id: f.id.clone(),
                    title: f.title.clone(),
                })
            })
            .filter(|g| {
                g.kind != GainKind::Permissions || known.token == Token::Assumed || {
                    risky_account = true;
                    false
                }
            })
            .collect(),
        not_judged: [
            (
                match known.token {
                    Token::Assumed => known.permissions,
                    Token::Elsewhere => known.permissions && !risky_account,
                    Token::Absent => true,
                },
                GainKind::Permissions,
            ),
            (known.node, GainKind::Node),
            (known.secrets, GainKind::Secrets),
        ]
        .into_iter()
        .filter_map(|(ok, k)| (!ok).then_some(k))
        .collect(),
        scan: Scan::of(vulns, known.vulnerabilities_unread),
        reason: String::new(),
        doubts: Vec::new(),
    };
    if outside.state == Access::Open && !outside.reason.is_empty() {
        v.doubts
            .push(format!("there may be other ways in: {}", outside.reason));
    }
    let mut found = vulns
        .iter()
        .flat_map(|v| &v.images)
        .filter(|i| i.counts.as_ref().is_some_and(|c| c.likely_exploited > 0))
        .peekable();
    if found.peek().is_some() && found.all(|i| !i.rated) {
        v.doubts.push(
            "the scan that found the vulnerabilities may be out of date or about another build"
                .into(),
        );
    }
    if v.scan == Scan::Complete && v.exploitable == Some(0) {
        v.state = State::None;
        v.scope = way_in(outside).ok().flatten();
        return Some(v);
    }
    match way_in(outside) {
        Ok(None) => {
            let missing = missing_step(&v);
            v.state = match missing {
                Some(Some(why)) => {
                    v.reason = why;
                    State::Unknown
                }
                Some(None) => State::None,
                None => State::Through,
            };
        }
        Err(why) => v.reason = why,
        Ok(scope) => {
            v.scope = scope;
            v.state = match (v.exploitable.unwrap_or(0) > 0, v.gains.is_empty()) {
                (true, false) => State::Path,
                (true, true) => State::Exposed,
                (false, _) => {
                    v.reason = v.scan.why().into();
                    State::Unknown
                }
            };
        }
    }
    let next = v.exploitable.unwrap_or(0) > 0 && !v.gains.is_empty() && !v.through.is_empty();
    if next && v.state == State::Unknown {
        v.doubts.push(format!(
            "it may be reachable from outside directly too: {}",
            std::mem::take(&mut v.reason)
        ));
        v.state = State::Through;
    }
    let unnamed = neighbours.map_or(0, |n| n.unnamed);
    if unnamed > 0 && v.state == State::None && !v.gains.is_empty() {
        v.doubts.push(format!(
            "it was connected to from {} that kguardian could not put a name to",
            match unnamed {
                1 => "a private address".into(),
                n => format!("{n} private addresses"),
            }
        ));
    }
    Some(v)
}

/// What stands between a workload without a way in of its own and a path
/// through another one: nothing, a step that is known not to be there
/// (`Some(None)`), or why a step is not known.
fn missing_step(v: &View) -> Option<Option<String>> {
    if v.through.is_empty() && v.through_gap.is_empty()
        || v.gains.is_empty() && v.not_judged.is_empty()
    {
        return Some(None);
    }
    let mut why: Vec<String> = Vec::new();
    if v.through.is_empty() {
        why.push(format!(
            "an attacker could come through another workload, but {}",
            v.through_gap
        ));
    }
    if v.exploitable.unwrap_or(0) == 0 {
        why.push(v.scan.why().into());
    }
    if v.gains.is_empty() {
        why.push("not everything there could be to gain was looked at".into());
    }
    (!why.is_empty()).then(|| Some(why.join("; ")))
}

fn through_gap(n: Option<&Neighbours>) -> String {
    let Some(n) = n else {
        return "the connections to it could not be read".into();
    };
    let mut why: Vec<String> = Vec::new();
    if n.truncated {
        why.push("it has more connections than kguardian reads".into());
    }
    match n.unknown {
        0 => {}
        1 => why.push("for one of the workloads that connect to it kguardian cannot tell".into()),
        n => why.push(format!(
            "for {n} of the workloads that connect to it kguardian cannot tell"
        )),
    }
    why.join("; ")
}

/// Listed on a workload.
const VIA_MAX: usize = 10;
const VIA_PORTS_MAX: usize = 5;

/// What the last profiles say of the workloads in the ingress `rules`. The pod
/// at the other end of a connection is known by the workload it belonged to
/// then; one on the node's network is known as the node only, and not followed.
///
/// A path stays until it is known to be gone. Anything else from a profile that
/// is over a day old, or that failed since, is unknown. So is a workload whose
/// pods were last seen on a node that went silent within the last day: they are
/// taken for dead there, and may well run. A node that was removed looks the
/// same.
const NEIGHBOURS_SQL: &str = concat!(
    "WITH up AS MATERIALIZED (SELECT DISTINCT node_name FROM pod_details WHERE NOT is_dead) \
     SELECT k.ns, k.kind, k.name, \
        CASE WHEN l.summary->'attackPath'->>'state' = 'path' THEN 'in' \
             WHEN NOT k.alive OR l.summary->'attackPath'->>'state' IS NULL \
                  OR f.failed_at > l.computed_at \
                  OR l.computed_at < timezone('UTC', now()) - interval '1 day' THEN 'unknown' \
             WHEN l.summary->'attackPath'->>'state' = 'exposed' THEN 'in' \
             WHEN l.summary->'attackPath'->>'noWayIn' = 'true' \
                  OR l.summary->'attackPath'->>'state' = 'none' THEN 'none' \
             ELSE 'unknown' END AS state, \
        l.summary->'attackPath'->>'scope' AS scope \
     FROM (SELECT ns, kind, name, ",
    alive_sql!("u.ns", "u.kind", "u.name"),
    " AS alive FROM unnest($2::text[], $3::text[], $4::text[]) AS u(ns, kind, name)) k \
     LEFT JOIN workload_profile_latest l ON l.cluster_id = $1 AND l.pod_namespace = k.ns \
         AND l.workload_kind = k.kind AND l.workload_name = k.name \
     LEFT JOIN workload_profile_failures f ON f.cluster_id = $1 AND f.pod_namespace = k.ns \
         AND f.workload_kind = k.kind AND f.workload_name = k.name \
     WHERE k.alive OR EXISTS (SELECT 1 FROM pod_details d \
         WHERE d.is_dead AND d.pod_namespace = k.ns \
           AND ((d.workload_kind = k.kind AND d.workload_name = k.name) \
                OR (k.kind = 'Pod' AND d.pod_name = k.name AND d.workload_kind IS NULL)) \
           AND d.time_stamp > timezone('UTC', now()) - interval '1 day' \
           AND NOT EXISTS (SELECT 1 FROM up WHERE up.node_name = d.node_name))"
);

/// Loopback and link-local: never another workload.
fn of_the_node(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => v.is_loopback() || v.is_link_local(),
        Ok(std::net::IpAddr::V6(v)) => v.is_loopback() || (v.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => false,
    }
}

pub fn neighbours(
    conn: &mut PgConnection,
    me: &Key,
    rules: &[NetRuleRow],
    truncated: bool,
) -> Result<Neighbours, DbError> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Text)]
        ns: String,
        #[diesel(sql_type = Text)]
        kind: String,
        #[diesel(sql_type = Text)]
        name: String,
        #[diesel(sql_type = Text)]
        state: String,
        #[diesel(sql_type = Nullable<Text>)]
        scope: Option<String>,
    }
    let mut ports: BTreeMap<(&str, &str, &str), BTreeSet<String>> = BTreeMap::new();
    let mut unnamed: BTreeSet<&str> = BTreeSet::new();
    for r in rules.iter().filter(|r| r.dir == "INGRESS") {
        if r.peer_kind.is_none() && classify_unknown_ip(r.ip.as_deref()) == "unresolved" {
            unnamed.extend(r.ip.as_deref().filter(|ip| !of_the_node(ip)));
        }
        if r.peer_kind.as_deref() != Some("pod") {
            continue;
        }
        let Some(ns) = r.peer_namespace.as_deref() else {
            continue;
        };
        let (kind, name) = match (&r.peer_workload_kind, &r.peer_workload_name, &r.peer_name) {
            (Some(k), Some(n), _) => (k.as_str(), n.as_str()),
            (_, _, Some(pod)) => ("Pod", pod.as_str()),
            _ => continue,
        };
        if (ns, kind, name) == (&me.namespace, &me.kind, &me.name) {
            continue;
        }
        let port = r.port.as_deref().unwrap_or("?");
        ports
            .entry((ns, kind, name))
            .or_default()
            .insert(format!("{}/{port}", r.proto));
    }
    let mut out = Neighbours {
        truncated,
        unnamed: unnamed.len(),
        ..Default::default()
    };
    if ports.is_empty() {
        return Ok(out);
    }
    let column = |f: fn(&(&str, &str, &str)) -> String| ports.keys().map(f).collect::<Vec<_>>();
    let rows: Vec<R> = sql_query(NEIGHBOURS_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Array<Text>, _>(column(|k| k.0.into()))
        .bind::<Array<Text>, _>(column(|k| k.1.into()))
        .bind::<Array<Text>, _>(column(|k| k.2.into()))
        .load(conn)?;
    for r in rows {
        match r.state.as_str() {
            "in" => {}
            "unknown" => {
                out.unknown += 1;
                continue;
            }
            _ => continue,
        }
        let seen = ports.get(&(r.ns.as_str(), r.kind.as_str(), r.name.as_str()));
        out.via.push(Via {
            scope: match r.scope.as_deref() {
                Some("public") => Scope::Public,
                Some("private") => Scope::Private,
                _ => Scope::Unknown,
            },
            ports: seen
                .into_iter()
                .flatten()
                .take(VIA_PORTS_MAX)
                .cloned()
                .collect(),
            namespace: Some(r.ns),
            kind: Some(r.kind),
            name: Some(r.name),
        });
    }
    out.via.sort_by(|a, b| {
        (a.scope, &a.namespace, &a.kind, &a.name).cmp(&(b.scope, &b.namespace, &b.kind, &b.name))
    });
    out.total = out.via.len();
    out.all = out
        .via
        .iter()
        .map(|v| format!("{:?}", (&v.namespace, &v.kind, &v.name)))
        .collect();
    out.via.truncate(VIA_MAX);
    Ok(out)
}

/// `namespace` is the workload's own. Neighbours elsewhere are counted and not
/// named: a finding is read by people who may only know this namespace.
pub fn finding(v: &View, namespace: &str) -> Option<Finding> {
    let n = v.exploitable?;
    let through = v.state == State::Through;
    let scope = match v.state {
        State::Path => v.scope?,
        State::Through => v.through.first()?.scope,
        _ => return None,
    };
    let mut kinds: Vec<GainKind> = Vec::new();
    for g in &v.gains {
        if !kinds.contains(&g.kind) {
            kinds.push(g.kind);
        }
    }
    let mut gains: Vec<&str> = kinds
        .iter()
        .map(|k| match k {
            GainKind::Permissions => "Kubernetes permissions",
            GainKind::Node => "access to its node",
            GainKind::Secrets => "secrets",
        })
        .collect();
    let last = gains.pop()?;
    let gains = match gains.as_slice() {
        [] => last.to_string(),
        more => format!("{} and {last}", more.join(", ")),
    };
    let named: Vec<&str> = v
        .gains
        .iter()
        .take(NAMED)
        .map(|g| g.title.as_str())
        .collect();
    let rest = match v.gains.len().saturating_sub(NAMED) {
        0 => String::new(),
        n => format!("; and {n} more"),
    };
    let doubts: String = v.doubts.iter().map(|d| format!(" Note: {d}.")).collect();
    let from = match scope {
        Scope::Public => "an internet address",
        Scope::Private => "a private address outside the cluster",
        Scope::Unknown => "outside the cluster",
    };
    let known = format!(
        "{n} {} known or likely to be exploited, in software not shown to be unused",
        if n == 1 {
            "vulnerability"
        } else {
            "vulnerabilities"
        }
    );
    if through {
        let near: Vec<String> = v
            .through
            .iter()
            .filter(|w| w.namespace.as_deref() == Some(namespace))
            .take(NAMED)
            .filter_map(|w| Some(format!("{} ({})", w.name.as_ref()?, w.ports.join(", "))))
            .collect();
        let by = match (near.is_empty(), v.through_total.saturating_sub(near.len())) {
            (false, 0) => near.join(", "),
            (false, n) => format!("{} and {n} more", near.join(", ")),
            (true, 1) => "a workload in another namespace".into(),
            // Those that are not listed may be in this one.
            (true, n) if v.through.len() < n => format!("{n} other workloads"),
            (true, n) => format!("{n} workloads in other namespaces"),
        };
        let (are, fix) = if v.through_total == 1 {
            (
                format!("which can be reached from {from} and has a vulnerability"),
                if v.no_way_in {
                    "Fixing any step breaks the path, and so does a network policy that stops the connection."
                } else {
                    "Fixing this workload breaks the path."
                },
            )
        } else {
            let nearest = match scope {
                Scope::Unknown => String::new(),
                _ => format!(", at least one of them from {from}"),
            };
            (
                format!("which can be reached from outside the cluster{nearest}, and each have a vulnerability"),
                "Fixing this workload breaks the path. A fix in the others, or a network policy, has to cover each of them.",
            )
        };
        return Some(mk_finding(
            "network",
            THROUGH_ID.into(),
            if scope == Scope::Public {
                "high"
            } else {
                "medium"
            },
            None,
            format!("An attacker from outside could get here through another workload and gain {gains}"),
            format!(
                "Connections were seen from {by}, {are} \
                 that is likely to be exploited. This workload has {known}. \
                 Whoever gets in finds: {}{rest}. kguardian does not know whether the vulnerable code answers on those connections. \
                 {fix}{doubts}",
                named.join("; "),
            ),
        ));
    }
    Some(mk_finding(
        "network",
        FINDING_ID.into(),
        if scope == Scope::Public {
            "critical"
        } else {
            "high"
        },
        None,
        format!("An attacker from outside could get in and gain {gains}"),
        format!(
            "It can be reached from {from}, and has {known}. \
             Whoever gets in finds: {}{rest}. kguardian does not know whether the vulnerable code answers on that way in. \
             Fixing any of the three steps breaks the path.{doubts}",
            named.join("; "),
        ),
    ))
}

const LIST_MAX: i64 = 500;
const ROW_COST_BYTES: u64 = 6144;

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Text)]
    ns: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Jsonb)]
    path: Value,
    #[diesel(sql_type = Timestamp)]
    computed_at: chrono::NaiveDateTime,
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = Nullable<Text>)]
    state: Option<String>,
    #[diesel(sql_type = BigInt)]
    n: i64,
}

/// Worst first: a way in of its own, open to the internet, then by what is
/// exploitable.
const LIST_SQL: &str = concat!(
    "SELECT l.pod_namespace AS ns, l.workload_kind AS kind, l.workload_name AS name, \
        l.summary->'attackPath' AS path, l.computed_at \
     FROM workload_profile_latest l \
     WHERE l.cluster_id = $1 AND l.summary->'attackPath'->>'state' IN ('path', 'through') \
       AND ($3::text[] IS NULL OR l.pod_namespace = ANY($3)) AND ",
    alive_sql!("l.pod_namespace", "l.workload_kind", "l.workload_name"),
    " ORDER BY l.summary->'attackPath'->>'state' <> 'path', \
        COALESCE(CASE WHEN l.summary->'attackPath'->>'state' = 'path' \
            THEN l.summary->'attackPath'->>'scope' \
            ELSE l.summary->'attackPath'->'through'->0->>'scope' END, '') <> 'public', \
        (l.summary->'attackPath'->>'exploitable')::bigint DESC NULLS LAST, 1, 2, 3 \
     LIMIT $2"
);

/// Every workload with a live pod. `state` is null where nobody reported how it
/// can be reached, or its profile was not worked out yet. An answer that is
/// not renewed any more is unknown, except a path, its own or through another
/// workload: that stays until it is known to be gone.
const COUNT_SQL: &str = concat!(
    "SELECT CASE WHEN l.summary->'attackPath'->>'state' IN ('none', 'exposed') \
                AND (f.failed_at > l.computed_at \
                     OR l.computed_at < timezone('UTC', now()) - interval '1 day') THEN 'unknown' \
            WHEN l.summary->'attackPath'->>'state' = 'exposed' \
                AND l.summary->'attackPath'->'notJudged' <> '[]'::jsonb THEN 'exposedNotJudged' \
            ELSE l.summary->'attackPath'->>'state' END AS state, count(*) AS n \
     FROM (SELECT pod_namespace, workload_kind, workload_name FROM workload_profile_latest \
               WHERE cluster_id = $1 \
           UNION SELECT pod_namespace, workload_kind, workload_name \
               FROM workload_profile_failures WHERE cluster_id = $1 \
           UNION SELECT pod_namespace, workload_kind, workload_name FROM pod_details \
               WHERE NOT is_dead AND pod_namespace IS NOT NULL AND workload_kind IS NOT NULL \
                 AND workload_name IS NOT NULL) k \
     LEFT JOIN workload_profile_latest l ON l.cluster_id = $1 \
         AND l.pod_namespace = k.pod_namespace AND l.workload_kind = k.workload_kind \
         AND l.workload_name = k.workload_name \
     LEFT JOIN workload_profile_failures f ON f.cluster_id = $1 \
         AND f.pod_namespace = k.pod_namespace AND f.workload_kind = k.workload_kind \
         AND f.workload_name = k.workload_name \
     WHERE ($2::text[] IS NULL OR k.pod_namespace = ANY($2)) AND ",
    alive_sql!("k.pod_namespace", "k.workload_kind", "k.workload_name"),
    " GROUP BY 1"
);

pub fn list(conn: &mut PgConnection, only: &Only) -> QueryResult<Value> {
    let rows: Vec<Row> = sql_query(LIST_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<BigInt, _>(LIST_MAX)
        .bind::<Nullable<Array<Text>>, _>(only.list())
        .load(conn)?;
    let counts: Vec<Count> = sql_query(COUNT_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Nullable<Array<Text>>, _>(only.list())
        .load(conn)?;
    let of = |s: Option<&str>| {
        counts
            .iter()
            .filter(|c| c.state.as_deref() == s)
            .map(|c| c.n)
            .sum::<i64>()
    };
    let items: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            keep_stored_to(&mut r.path, only);
            json!({ "namespace": r.ns, "kind": r.kind, "name": r.name,
                "attackPath": r.path, "computedAt": utc(r.computed_at) })
        })
        .collect();
    Ok(json!({
        "items": items,
        "counts": { "path": of(Some("path")), "through": of(Some("through")),
            "exposed": of(Some("exposed")),
            "exposedNotJudged": of(Some("exposedNotJudged")),
            "none": of(Some("none")), "unknown": of(Some("unknown")), "notReported": of(None) },
    }))
}

#[get(
    "/attack-paths",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_attack_paths(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    only: Only,
) -> actix_web::Result<impl Responder> {
    let _permit = match budget.acquire(cost_kib(LIST_MAX, ROW_COST_BYTES)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let page = web::block(move || -> Result<Value, crate::in_use_store::DbError> {
        Ok(list(&mut *pool.get()?, &only)?)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(page))
}

#[cfg(test)]
#[path = "attack_path_tests.rs"]
mod tests;
