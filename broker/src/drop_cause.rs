//! Whether a network policy can be why a connection was not answered.
//!
//! Both ends count: the caller's egress and the other pod's ingress. The
//! evaluator reads Kubernetes NetworkPolicies as they are now
//! (`/policy-coverage`). What it reported about every kind of policy
//! (`netpolicy_inventory`) and what the node's CNI is come from the database.
//! What nobody has looked at is `unknown`.

use diesel::prelude::*;
use diesel::sql_types::{Double, Nullable, Text};

use crate::netpolicy_inventory::State;

type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const NO_POLICY: &str = "no-policy";
pub const GOVERNS: &str = "policy-governs";
pub const UNKNOWN: &str = "unknown";

const FACTS_STALE_SECS: f64 = 7200.0;

/// What is known about one end of a connection, beside the NetworkPolicies.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct End {
    /// Of all the kinds of policy that were read.
    pub reported: Option<State>,
    pub cni: Option<String>,
    pub enforcement: Option<String>,
}

pub fn end(conn: &mut PgConnection, ns: &str, pod: &str, egress: bool) -> Result<End, DbError> {
    let read = crate::netpolicy_inventory::read(conn, ns, &[pod.to_string()])?;
    let reported = read.map(|r| {
        let v = crate::netpolicy_inventory::view(&r, chrono::Utc::now());
        if egress {
            v.egress.state
        } else {
            v.ingress.state
        }
    });
    #[derive(QueryableByName)]
    struct Facts {
        #[diesel(sql_type = Nullable<Text>)]
        cni: Option<String>,
        #[diesel(sql_type = Nullable<Text>)]
        policy_enforcement: Option<String>,
    }
    let facts: Option<Facts> = diesel::sql_query(
        "SELECT f.cni, f.policy_enforcement FROM pod_details p \
         JOIN node_facts f ON f.node_name = p.node_name \
              AND f.time_stamp > timezone('UTC', NOW()) - make_interval(secs => $3) \
         WHERE p.pod_namespace = $1 AND p.pod_name = $2 AND NOT p.is_dead LIMIT 1",
    )
    .bind::<Text, _>(ns)
    .bind::<Text, _>(pod)
    .bind::<Double, _>(FACTS_STALE_SECS)
    .get_result(conn)
    .optional()?;
    Ok(End {
        reported,
        cni: facts.as_ref().and_then(|f| f.cni.clone()),
        enforcement: facts.and_then(|f| f.policy_enforcement),
    })
}

/// The answer for one end. `standard` is the evaluator's, about NetworkPolicies
/// alone, and `None` when it did not give one.
pub fn of_end(standard: Option<&str>, e: &End) -> &'static str {
    if e.enforcement.as_deref() == Some("unenforced") {
        // Whatever is written down, nothing acts on it.
        return NO_POLICY;
    }
    if standard == Some(GOVERNS) || e.reported == Some(State::Restricted) {
        return GOVERNS;
    }
    if e.reported == Some(State::Open) {
        return NO_POLICY;
    }
    // Only NetworkPolicies were read, and these have no other kind.
    let no_other_kind = matches!(e.cni.as_deref(), Some("flannel" | "weave"));
    if standard == Some(NO_POLICY) && no_other_kind {
        NO_POLICY
    } else {
        UNKNOWN
    }
}

/// Both ends together.
pub fn combine(ends: &[&'static str]) -> &'static str {
    [GOVERNS, UNKNOWN]
        .into_iter()
        .find(|c| ends.contains(c))
        .unwrap_or(NO_POLICY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(reported: Option<State>, cni: &str) -> End {
        End {
            reported,
            cni: Some(cni.into()),
            enforcement: Some("enforced".into()),
        }
    }

    #[test]
    fn no_policy_takes_having_looked_at_every_kind() {
        let no = Some(NO_POLICY);
        assert_eq!(of_end(no, &known(None, "cilium")), UNKNOWN);
        assert_eq!(of_end(no, &known(Some(State::Unknown), "cilium")), UNKNOWN);
        assert_eq!(of_end(no, &known(Some(State::Open), "cilium")), NO_POLICY);
        assert_eq!(
            of_end(no, &known(Some(State::Restricted), "cilium")),
            GOVERNS
        );
        assert_eq!(of_end(no, &known(None, "weave")), NO_POLICY);
        assert_eq!(of_end(no, &End::default()), UNKNOWN);
        assert_eq!(of_end(None, &known(None, "weave")), UNKNOWN);
        assert_eq!(
            of_end(Some(GOVERNS), &known(Some(State::Open), "cilium")),
            GOVERNS
        );
    }

    #[test]
    fn a_policy_nothing_enforces_is_not_the_cause() {
        let mut e = known(Some(State::Restricted), "flannel");
        e.enforcement = Some("unenforced".into());
        assert_eq!(of_end(Some(GOVERNS), &e), NO_POLICY);
    }

    #[test]
    fn either_end_can_be_the_cause() {
        assert_eq!(combine(&[NO_POLICY]), NO_POLICY);
        assert_eq!(combine(&[NO_POLICY, GOVERNS]), GOVERNS);
        assert_eq!(combine(&[UNKNOWN, GOVERNS]), GOVERNS);
        assert_eq!(combine(&[NO_POLICY, UNKNOWN]), UNKNOWN);
    }
}
