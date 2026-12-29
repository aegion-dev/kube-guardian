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
//! through the way in: that takes knowing which code answers. A step that could
//! not be judged makes the answer `unknown`, never `none`.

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
use crate::workload_profile::{alive_sql, mk_finding, utc, Finding};

type DbPool = Pool<ConnectionManager<PgConnection>>;

pub const FINDING_ID: &str = "attackPath.open";
/// Listed in the finding's text.
const NAMED: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// All three steps.
    Path,
    /// A way in and a vulnerability, and nothing found to gain beyond it.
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

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gain {
    pub kind: GainKind,
    /// The finding it comes from.
    pub finding_id: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub state: State,
    /// How far the way in reaches; null without one.
    pub scope: Option<Scope>,
    /// Vulnerabilities known or likely to be exploited; null when no running
    /// image was scanned.
    pub exploitable: Option<i64>,
    pub gains: Vec<Gain>,
    /// Gains that nobody looked for, or not everywhere: their absence from
    /// `gains` says nothing.
    pub not_judged: Vec<GainKind>,
    /// Why it is unknown.
    pub reason: String,
}

/// What the rest of the profile knows of the gains.
#[derive(Debug, Clone, Copy, Default)]
pub struct Known {
    pub permissions: bool,
    pub node: bool,
    pub secrets: bool,
    pub token: Token,
}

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
    /// `secrets` is not part of the pod security analysis.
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
                && !a.unevaluated_checks.iter().any(|c| NODE_CHECKS.contains(c))
                && !failing.into_iter().any(unclear),
            secrets,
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

fn gain(f: &Finding) -> Option<GainKind> {
    if !matches!(f.severity, "critical" | "high") {
        return None;
    }
    let id = f.id.split('/').next().unwrap_or_default();
    Some(match id {
        _ if id.starts_with("rbac.") => GainKind::Permissions,
        "podSecurity.privileged"
        | "podSecurity.hostPID"
        | "podSecurity.hostIPC"
        | "podSecurity.capabilitiesAdded" => GainKind::Node,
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
) -> Option<View> {
    let outside = outside?;
    // Permissions worth having, without a token where one is looked for.
    let mut risky_account = false;
    let mut v = View {
        state: State::Unknown,
        scope: None,
        exploitable: vulns
            .and_then(|v| v.counts.as_ref())
            .map(|c| c.likely_exploited),
        gains: findings
            .iter()
            .filter_map(|f| {
                Some(Gain {
                    kind: gain(f)?,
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
        reason: String::new(),
    };
    let scanned = vulns.is_some_and(|v| v.status == "complete");
    if scanned && v.exploitable == Some(0) {
        v.state = State::None;
        v.scope = way_in(outside).ok().flatten();
        return Some(v);
    }
    match way_in(outside) {
        Ok(None) => v.state = State::None,
        Err(why) => v.reason = why,
        Ok(scope) => {
            v.scope = scope;
            v.state = match (v.exploitable.unwrap_or(0) > 0, v.gains.is_empty()) {
                (true, false) => State::Path,
                (true, true) => State::Exposed,
                (false, _) => {
                    v.reason = "not every running image has a current vulnerability scan".into();
                    State::Unknown
                }
            };
        }
    }
    Some(v)
}

pub fn finding(v: &View) -> Option<Finding> {
    let (State::Path, Some(scope), Some(n)) = (v.state, v.scope, v.exploitable) else {
        return None;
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
            "It can be reached from {}, and has {n} {} known or likely to be exploited, in software not shown to be unused. \
             Whoever gets in finds: {}{rest}. kguardian does not know whether the vulnerable code answers on that way in. \
             Fixing any of the three steps breaks the path.",
            match scope {
                Scope::Public => "an internet address",
                Scope::Private => "a private address outside the cluster",
                Scope::Unknown => "outside the cluster",
            },
            if n == 1 { "vulnerability" } else { "vulnerabilities" },
            named.join("; "),
        ),
    ))
}

const LIST_MAX: i64 = 500;
const ROW_COST_BYTES: u64 = 4096;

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

/// Worst first: open to the internet, then by what is exploitable.
const LIST_SQL: &str = concat!(
    "SELECT l.pod_namespace AS ns, l.workload_kind AS kind, l.workload_name AS name, \
        l.summary->'attackPath' AS path, l.computed_at \
     FROM workload_profile_latest l \
     WHERE l.cluster_id = $1 AND l.summary->'attackPath'->>'state' = 'path' \
       AND ($3::text[] IS NULL OR l.pod_namespace = ANY($3)) AND ",
    alive_sql!("l.pod_namespace", "l.workload_kind", "l.workload_name"),
    " ORDER BY l.summary->'attackPath'->>'scope' IS DISTINCT FROM 'public', \
        (l.summary->'attackPath'->>'exploitable')::bigint DESC NULLS LAST, 1, 2, 3 \
     LIMIT $2"
);

/// `state` is null where nobody reported how the workload can be reached. One
/// without a profile yet is unknown.
const COUNT_SQL: &str = concat!(
    "SELECT CASE WHEN l.summary IS NULL THEN 'unknown' \
            ELSE l.summary->'attackPath'->>'state' END AS state, count(*) AS n \
     FROM (SELECT pod_namespace, workload_kind, workload_name FROM workload_profile_latest \
               WHERE cluster_id = $1 \
           UNION SELECT pod_namespace, workload_kind, workload_name \
               FROM workload_profile_failures WHERE cluster_id = $1) k \
     LEFT JOIN workload_profile_latest l ON l.cluster_id = $1 \
         AND l.pod_namespace = k.pod_namespace AND l.workload_kind = k.workload_kind \
         AND l.workload_name = k.workload_name \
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
        .map(|r| {
            json!({ "namespace": r.ns, "kind": r.kind, "name": r.name,
                "attackPath": r.path, "computedAt": utc(r.computed_at) })
        })
        .collect();
    Ok(json!({
        "items": items,
        "counts": { "path": of(Some("path")), "exposed": of(Some("exposed")),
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
