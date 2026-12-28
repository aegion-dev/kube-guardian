//! Applied network policies, as coverage per pod: ingest, storage and read.
//!
//! The evaluator reads the cluster's NetworkPolicies and Cilium policies,
//! works out for every running pod whether one restricts its ingress and its
//! egress, and POSTs that per namespace to `/network/policies`. The workload
//! profile shows it as `dimensions.network.policy.enforced` and the compliance
//! report reads it.
//!
//! What was not reported, or not recently, is `unknown`. Whether the CNI
//! enforces the policies is a separate answer (`node_facts`), kept beside it.

use actix_web::{post, web, Error, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, Double, Jsonb, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::{clamp, ingest_allowed, not_configured, REFRESH_SECS};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Older reports are not trusted. The evaluator posts at least every 15 min.
const STALE_SECS: i64 = 3600;
/// Controllers report their node's facts every 30 min.
const FACTS_STALE_SECS: f64 = 7200.0;
const MAX_GROUPS: usize = 2_000;
const MAX_PODS: usize = 20_000;
const MAX_POLICIES: usize = 10;
/// Read-budget charge for one workload's groups.
pub const READ_COST_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// A policy selects it, and none allows everything.
    Restricted,
    Open,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Side {
    pub state: State,
    #[serde(default)]
    pub policies: Vec<String>,
    /// Why it is open or unknown.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub pods: Vec<String>,
    pub ingress: Side,
    pub egress: Side,
    /// Cilium manages these pods. One that started before Cilium did is not
    /// under its policies until it restarts.
    #[serde(default)]
    pub cilium_endpoint: bool,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub namespace: String,
    pub groups: Vec<Group>,
}

fn tidy(mut s: Side) -> Side {
    s.policies.truncate(MAX_POLICIES);
    s.policies = s.policies.iter().map(|p| clamp(p)).collect();
    s.reason = clamp(&s.reason);
    s
}

/// The namespace and what is stored for it. Pods over the bounds are left
/// out, so they read as not reported.
fn sanitise(i: Ingest) -> Option<(String, Vec<Group>)> {
    let ns = clamp(i.namespace.trim());
    if ns.is_empty() {
        return None;
    }
    let mut left = MAX_PODS;
    let groups = i
        .groups
        .into_iter()
        .take(MAX_GROUPS)
        .map(|g| {
            let pods: Vec<String> = g.pods.iter().take(left).map(|p| clamp(p)).collect();
            left -= pods.len();
            Group {
                pods,
                ingress: tidy(g.ingress),
                egress: tidy(g.egress),
                cilium_endpoint: g.cilium_endpoint,
            }
        })
        .filter(|g| !g.pods.is_empty())
        .collect();
    Some((ns, groups))
}

fn upsert(conn: &mut PgConnection, ns: &str, groups: &[Group]) -> Result<usize, DbError> {
    Ok(sql_query(
        "INSERT INTO network_policy_coverage (cluster_id, namespace, groups, updated_at) \
         VALUES ($1, $2, $3, timezone('UTC', NOW())) \
         ON CONFLICT (cluster_id, namespace) DO UPDATE SET \
             groups = EXCLUDED.groups, updated_at = EXCLUDED.updated_at \
         WHERE network_policy_coverage.groups IS DISTINCT FROM EXCLUDED.groups \
            OR network_policy_coverage.updated_at \
                 < EXCLUDED.updated_at - make_interval(secs => $4)",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Jsonb, _>(json!(groups))
    .bind::<Double, _>(REFRESH_SECS as f64)
    .execute(conn)?)
}

/// Takes the `rbac` token, the evaluator's own, and is refused without scoped
/// auth: on an open broker any pod could report itself protected.
#[post(
    "/network/policies",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_network_policies(
    req: HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<Ingest>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    if !ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let Some((ns, groups)) = sanitise(body?.into_inner()) else {
        return Ok(HttpResponse::Ok().json(json!({ "upserted": 0 })));
    };
    let written = web::block(move || {
        let mut conn = pool.get()?;
        upsert(&mut conn, &ns, &groups)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "upserted": written })))
}

/// What was read for one workload.
#[derive(Debug, Clone)]
pub struct Read {
    /// Groups that hold at least one of its live pods.
    pub groups: Vec<Group>,
    /// Whether every live pod was reported on.
    pub complete: bool,
    pub updated_at: NaiveDateTime,
    /// Whether the CNI enforces policies on the nodes its pods run on: `enforced`, `unenforced`,
    /// `mixed` or `unknown`.
    pub enforcement: String,
    /// What enforces them on those nodes, `None` where that is not known.
    pub agents: Vec<Option<String>>,
}

pub fn read(
    conn: &mut PgConnection,
    ns: &str,
    live_pods: &[String],
) -> Result<Option<Read>, DbError> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Jsonb)]
        groups: Value,
        #[diesel(sql_type = Timestamp)]
        updated_at: NaiveDateTime,
    }
    // Only the workload's own pods leave the database.
    let row: Option<R> = sql_query(
        "SELECT c.updated_at, COALESCE(( \
             SELECT jsonb_agg(jsonb_set(g, '{pods}', m.pods)) \
             FROM jsonb_array_elements(c.groups) g, \
                  LATERAL (SELECT jsonb_agg(p) AS pods \
                           FROM jsonb_array_elements_text(g -> 'pods') p WHERE p = ANY($3)) m \
             WHERE m.pods IS NOT NULL), '[]'::jsonb) AS groups \
         FROM network_policy_coverage c WHERE c.cluster_id = $1 AND c.namespace = $2",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Array<Text>, _>(live_pods)
    .get_result(conn)
    .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    #[derive(QueryableByName)]
    struct E {
        #[diesel(sql_type = Nullable<Text>)]
        policy_enforcement: Option<String>,
        #[diesel(sql_type = Nullable<Text>)]
        policy_agent: Option<String>,
    }
    // A pod is protected by its own node, so only those count. A node nothing
    // recent is recorded about gives NULL, which is unknown.
    let nodes: Vec<E> = sql_query(
        "SELECT DISTINCT f.policy_enforcement, f.policy_agent FROM pod_details p \
         LEFT JOIN node_facts f ON f.node_name = p.node_name \
              AND f.time_stamp > timezone('UTC', NOW()) - make_interval(secs => $3) \
         WHERE p.pod_namespace = $1 AND p.pod_name = ANY($2) AND NOT p.is_dead",
    )
    .bind::<Text, _>(ns)
    .bind::<Array<Text>, _>(live_pods)
    .bind::<Double, _>(FACTS_STALE_SECS)
    .load(conn)?;
    // Only an enforcing node has something that enforces.
    let agents = nodes
        .iter()
        .map(|n| {
            n.policy_agent
                .clone()
                .filter(|_| n.policy_enforcement.as_deref() == Some("enforced"))
        })
        .collect();
    let nodes: Vec<Option<String>> = nodes.into_iter().map(|e| e.policy_enforcement).collect();
    let groups: Vec<Group> = serde_json::from_value(row.groups)?;
    let reported: usize = groups.iter().map(|g| g.pods.len()).sum();
    Ok(Some(Read {
        groups,
        // The caller reads at most PODS_MAX pods: at the limit there may be more.
        complete: reported == live_pods.len()
            && (live_pods.len() as i64) < crate::workload_profile::PODS_MAX,
        updated_at: row.updated_at,
        enforcement: crate::version_check::aggregate_policy_enforcement(&nodes),
        agents,
    }))
}

/// `dimensions.network.policy.enforced`.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub ingress: Side,
    pub egress: Side,
    pub cni_enforcement: String,
    /// Live pods the answer is about.
    pub pods: usize,
    pub reported_at: DateTime<Utc>,
}

/// One direction over the workload's pods: the weakest pod decides, and one
/// not reported on is unknown.
fn merge(sides: impl Iterator<Item = Side>, complete: bool) -> Side {
    let sides: Vec<Side> = sides.collect();
    let any = |s: State| sides.iter().any(|x| x.state == s);
    let unreported = !complete && !any(State::Open);
    let state = if any(State::Open) {
        State::Open
    } else if any(State::Unknown) || unreported || sides.is_empty() {
        State::Unknown
    } else {
        State::Restricted
    };
    let mut out = Side {
        state,
        policies: vec![],
        reason: if unreported {
            "not all of its running pods have been reported on yet".into()
        } else {
            String::new()
        },
    };
    for s in sides.iter().filter(|s| s.state == state) {
        out.policies.extend(s.policies.iter().cloned());
        if out.reason.is_empty() {
            out.reason.clone_from(&s.reason);
        }
    }
    out.policies.sort();
    out.policies.dedup();
    out.policies.truncate(MAX_POLICIES);
    out
}

pub fn view(r: &Read, now: DateTime<Utc>) -> View {
    let at = r.updated_at.and_utc();
    let pods: usize = r.groups.iter().map(|g| g.pods.len()).sum();
    let on_cilium = |a: &Option<String>| a.as_deref() == Some("cilium");
    let all_cilium = !r.agents.is_empty() && r.agents.iter().all(on_cilium);
    let settle = |s: &Side, g: &Group| {
        let why = if s.state != State::Unknown
            && !all_cilium
            && s.policies.iter().any(|p| p.starts_with("Cilium"))
        {
            // Under another CNI, policies Cilium left behind do nothing.
            "Cilium policies select it, but Cilium is not known to enforce them on its nodes"
        } else if s.state == State::Restricted
            && !g.cilium_endpoint
            && r.agents.iter().any(on_cilium)
        {
            "Cilium does not manage one of its pods: one that started before Cilium has to restart"
        } else {
            return s.clone();
        };
        Side {
            state: State::Unknown,
            policies: s.policies.clone(),
            reason: why.into(),
        }
    };
    let (ingress, egress) = if (now - at).num_seconds() > STALE_SECS {
        let s = Side {
            state: State::Unknown,
            policies: vec![],
            reason: "not reported in the last hour".into(),
        };
        (s.clone(), s)
    } else {
        (
            merge(r.groups.iter().map(|g| settle(&g.ingress, g)), r.complete),
            merge(r.groups.iter().map(|g| settle(&g.egress, g)), r.complete),
        )
    };
    View {
        ingress,
        egress,
        cni_enforcement: r.enforcement.clone(),
        pods,
        reported_at: at,
    }
}

pub(crate) const PRUNE_SQL: &str = "WITH expired AS (\
         SELECT cluster_id, namespace FROM network_policy_coverage \
         WHERE updated_at < timezone('UTC', NOW()) - $1::interval \
         ORDER BY updated_at LIMIT $2 \
     ) \
     DELETE FROM network_policy_coverage c USING expired e \
     WHERE c.cluster_id = e.cluster_id AND c.namespace = e.namespace";

#[cfg(test)]
mod tests {
    use super::*;

    fn side(state: State, policy: &str) -> Side {
        Side {
            state,
            policies: vec![policy.to_string()],
            reason: format!("{state:?}"),
        }
    }

    fn read_of(states: &[State], age: i64) -> Read {
        Read {
            groups: states
                .iter()
                .map(|s| Group {
                    pods: vec!["p".into()],
                    ingress: side(*s, "NetworkPolicy/a"),
                    egress: side(*s, "NetworkPolicy/a"),
                    cilium_endpoint: false,
                })
                .collect(),
            complete: !states.is_empty(),
            updated_at: (Utc::now() - chrono::Duration::seconds(age)).naive_utc(),
            enforcement: "enforced".into(),
            agents: vec![Some("aws-vpc-cni".into())],
        }
    }

    /// The evaluator's test posts this same file.
    #[test]
    fn the_evaluators_post_is_parsed_in_full() {
        let raw = include_str!("../../test/fixtures/contracts/network-policies-post.json");
        let (ns, groups) = sanitise(serde_json::from_str(raw).unwrap()).unwrap();
        assert_eq!((ns.as_str(), groups.len()), ("shop", 2));
        assert_eq!(groups[1].pods, ["web-1", "web-2"]);
        assert_eq!(groups[1].ingress.policies, ["NetworkPolicy/default-deny"]);
        assert_eq!(groups[1].egress.state, State::Open);
        assert_eq!(
            (groups[0].cilium_endpoint, groups[1].cilium_endpoint),
            (false, true)
        );
        assert_eq!(groups[1].egress.reason, "no policy selects it");
        assert!(serde_json::from_str::<Ingest>(&raw.replace("open", "fine")).is_err());
    }

    #[test]
    fn the_weakest_pod_decides_and_nothing_reported_is_unknown() {
        use State::*;
        let now = Utc::now();
        for (states, want) in [
            (vec![Restricted, Restricted], Restricted),
            (vec![Restricted, Unknown], Unknown),
            (vec![Restricted, Unknown, Open], Open),
            (vec![], Unknown),
        ] {
            assert_eq!(view(&read_of(&states, 0), now).ingress.state, want);
        }
        let v = view(&read_of(&[Restricted, Restricted], 0), now);
        assert_eq!(v.egress.policies, ["NetworkPolicy/a"]);
        assert_eq!(v.pods, 2);
        let mut r = read_of(&[Restricted], 0);
        assert_eq!(view(&r, now).ingress.state, Restricted);
        // A Cilium policy counts only where Cilium is what enforces, on every
        // node, and only for pods it manages. So does any policy there.
        let on = |a: &[Option<&str>]| a.iter().map(|x| x.map(String::from)).collect::<Vec<_>>();
        for (policy, agents, managed, want) in [
            (
                "CiliumNetworkPolicy/a",
                on(&[Some("aws-vpc-cni")]),
                true,
                Unknown,
            ),
            (
                "CiliumNetworkPolicy/a",
                on(&[Some("cilium")]),
                true,
                Restricted,
            ),
            (
                "CiliumNetworkPolicy/a",
                on(&[Some("cilium")]),
                false,
                Unknown,
            ),
            (
                "CiliumNetworkPolicy/a",
                on(&[Some("cilium"), Some("calico")]),
                true,
                Unknown,
            ),
            ("CiliumNetworkPolicy/a", on(&[None]), true, Unknown),
            ("CiliumNetworkPolicy/a", vec![], true, Unknown),
            ("NetworkPolicy/a", on(&[Some("cilium")]), true, Restricted),
            ("NetworkPolicy/a", on(&[Some("cilium")]), false, Unknown),
            ("NetworkPolicy/a", on(&[Some("calico")]), false, Restricted),
        ] {
            r.groups[0].ingress = side(Restricted, policy);
            r.groups[0].cilium_endpoint = managed;
            r.agents = agents.clone();
            assert_eq!(
                view(&r, now).ingress.state,
                want,
                "{policy} {agents:?} {managed}"
            );
        }
        let mut r = read_of(&[Restricted], 0);
        // A rollout: one live pod nobody reported on yet.
        r.complete = false;
        let v = view(&r, now).ingress;
        assert_eq!(
            (v.state, v.reason.as_str()),
            (
                Unknown,
                "not all of its running pods have been reported on yet"
            )
        );
        r.groups[0].ingress.state = Open;
        assert_eq!(view(&r, now).ingress.state, Open);
        assert_eq!(
            view(&read_of(&[Restricted], STALE_SECS + 5), now)
                .ingress
                .state,
            Unknown
        );
    }
}
