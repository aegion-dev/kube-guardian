use super::*;
use crate::outside_access::Way;
use crate::profile_vulns::TierCounts;
use chrono::Utc;

fn way(kind: &str, ports: &[&str], scope: Scope) -> Way {
    Way {
        kind: kind.into(),
        name: "Service/web".into(),
        through: String::new(),
        ports: ports.iter().map(|p| p.to_string()).collect(),
        addresses: vec![],
        hosts: vec![],
        scope,
        limited: false,
        more: 0,
    }
}

fn outside(state: Access, ways: Vec<Way>, reason: &str) -> Outside {
    Outside {
        state,
        ways,
        reason: reason.into(),
        pods: 1,
        reported_at: Utc::now(),
    }
}

fn open(scope: Scope) -> Outside {
    outside(
        Access::Open,
        vec![way("LoadBalancer", &["TCP/80"], scope)],
        "",
    )
}

fn vulns(status: &'static str, likely: Option<i64>) -> VulnView {
    VulnView {
        status,
        counts: likely.map(|n| TierCounts {
            p1: 40,
            likely_exploited: n,
            ..Default::default()
        }),
        images: vec![],
    }
}

fn f(id: &str, severity: &'static str) -> Finding {
    mk_finding(
        "rbac",
        id.into(),
        severity,
        None,
        format!("about {id}"),
        String::new(),
    )
}

const ALL: Known = Known {
    permissions: true,
    node: true,
    secrets: true,
    no_token: false,
};

fn state(o: &Outside, v: Option<&VulnView>, fs: &[Finding]) -> (State, String) {
    let got = view(Some(o), v, fs, ALL).unwrap();
    (got.state, got.reason)
}

#[test]
fn it_takes_all_three_steps() {
    let risky = [f("rbac.secretsAccess", "high")];
    let some = vulns("complete", Some(2));
    let o = open(Scope::Private);
    assert!(
        view(None, Some(&some), &risky, ALL).is_none(),
        "never reported"
    );
    assert_eq!(state(&o, Some(&some), &risky).0, State::Path);
    assert_eq!(state(&o, Some(&some), &[]).0, State::Exposed);
    assert_eq!(
        state(&o, Some(&vulns("complete", Some(0))), &risky).0,
        State::None
    );
    let closed = outside(Access::None, vec![], "");
    assert_eq!(state(&closed, Some(&some), &risky).0, State::None);
}

#[test]
fn a_step_that_could_not_be_judged_is_not_a_missing_step() {
    let risky = [f("rbac.secretsAccess", "high")];
    let some = vulns("complete", Some(2));
    let o = open(Scope::Private);
    let unscanned = "not every running image has a current vulnerability scan";
    for (o, v, why) in [
        (&o, None, unscanned),
        (&o, Some(vulns("not_scanned", None)), unscanned),
        (&o, Some(vulns("partial", Some(0))), unscanned),
        (
            &outside(Access::Unknown, vec![], "why"),
            Some(some.clone()),
            "why",
        ),
        (
            &outside(
                Access::Open,
                vec![way("HostNetwork", &[], Scope::Private)],
                "",
            ),
            Some(some.clone()),
            "it is on the node's network and does not say which ports it listens on",
        ),
    ] {
        assert_eq!(
            state(o, v.as_ref(), &risky),
            (State::Unknown, why.to_string())
        );
    }
    // What was found in a partial scan stands.
    assert_eq!(
        state(&o, Some(&vulns("partial", Some(1))), &risky).0,
        State::Path
    );
    // Nothing to exploit: how it is reached does not matter.
    let away = outside(Access::Unknown, vec![], "why");
    assert_eq!(
        state(&away, Some(&vulns("complete", Some(0))), &risky).0,
        State::None
    );
    let named = outside(
        Access::Open,
        vec![way("HostNetwork", &["TCP/80"], Scope::Private)],
        "",
    );
    assert_eq!(state(&named, Some(&some), &risky).0, State::Path);
}

#[test]
fn only_what_leads_further_is_a_gain() {
    for (id, severity, want) in [
        ("rbac.superuser", "high", Some(GainKind::Permissions)),
        ("rbac.workloadWrite", "medium", None),
        ("podSecurity.privileged/app", "high", Some(GainKind::Node)),
        (
            "podSecurity.capabilitiesAdded/app",
            "high",
            Some(GainKind::Node),
        ),
        ("podSecurity.capabilitiesAdded/app", "low", None),
        ("podSecurity.hostNetwork", "high", None),
        ("podSecurity.seccompUnconfined", "high", None),
        (
            "podSecurity.configMapSecrets",
            "high",
            Some(GainKind::Secrets),
        ),
        ("images.vulnerabilitiesP0/app", "critical", None),
    ] {
        assert_eq!(gain(&f(id, severity)), want, "{id} {severity}");
    }
}

#[test]
fn the_finding_names_the_steps() {
    let some = vulns("complete", Some(1));
    let risky: Vec<Finding> = [
        "rbac.superuser",
        "rbac.podExec",
        "podSecurity.privileged/app",
        "podSecurity.imageSecrets",
    ]
    .iter()
    .map(|id| f(id, "high"))
    .collect();
    let at = |scope| finding(&view(Some(&open(scope)), Some(&some), &risky, ALL).unwrap());
    let got = at(Scope::Private).unwrap();
    assert_eq!((got.severity, got.id.as_str()), ("high", FINDING_ID));
    assert_eq!(
        got.title,
        "An attacker from outside could get in and gain Kubernetes permissions, access to its node and secrets"
    );
    assert!(
        got.detail.contains("has 1 vulnerability known"),
        "{}",
        got.detail
    );
    assert!(got.detail.contains("; and 1 more."), "{}", got.detail);
    assert_eq!(at(Scope::Public).unwrap().severity, "critical");
    assert_eq!(at(Scope::Unknown).unwrap().severity, "high");
    let exposed = view(Some(&open(Scope::Public)), Some(&some), &[], ALL).unwrap();
    assert!(finding(&exposed).is_none());
}

#[test]
fn gains_nobody_looked_for_are_named() {
    let some = vulns("complete", Some(1));
    let o = open(Scope::Private);
    let got = view(Some(&o), Some(&some), &[], Known::default()).unwrap();
    assert_eq!(got.state, State::Exposed);
    assert_eq!(
        got.not_judged,
        [GainKind::Permissions, GainKind::Node, GainKind::Secrets]
    );
    // Permissions without a token to use them with.
    let k = Known {
        no_token: true,
        ..ALL
    };
    let got = view(Some(&o), Some(&some), &[f("rbac.secretsAccess", "high")], k).unwrap();
    assert_eq!((got.state, got.gains.len()), (State::Exposed, 0));
    assert!(got.not_judged.is_empty());
}
