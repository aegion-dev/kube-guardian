use super::*;
use crate::outside_access::Way;
use crate::profile_vulns::{ImageVulnView, TierCounts};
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

fn image(state: &'static str, rated: bool, likely: i64) -> ImageVulnView {
    ImageVulnView {
        container: "app".into(),
        digest: "sha256:1".into(),
        state,
        sources: vec![],
        scanned_at: None,
        counts: Some(TierCounts {
            likely_exploited: likely,
            exploited_not_in_use: 0,
            ..Default::default()
        }),
        rated,
        not_compared: None,
        top: Value::Null,
    }
}

fn vulns(status: &'static str, likely: Option<i64>) -> VulnView {
    VulnView {
        status,
        counts: likely.map(|n| TierCounts {
            p1: 40,
            likely_exploited: n,
            exploited_not_in_use: 0,
            ..Default::default()
        }),
        images: likely
            .map(|n| image("scanned", true, n))
            .into_iter()
            .collect(),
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

fn all() -> Known {
    Known {
        permissions: true,
        node: true,
        secrets: true,
        ..Default::default()
    }
}

fn state(o: &Outside, v: Option<&VulnView>, fs: &[Finding]) -> (State, String) {
    let got = view(Some(o), v, fs, all(), Some(&Neighbours::default())).unwrap();
    (got.state, got.reason)
}

#[test]
fn it_takes_all_three_steps() {
    let risky = [f("rbac.secretsAccess", "high")];
    let some = vulns("complete", Some(2));
    let o = open(Scope::Private);
    assert!(
        view(None, Some(&some), &risky, all(), None).is_none(),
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
    let unscanned = "its images were not scanned for vulnerabilities";
    let partly = "not every running image has a current Grype scan";
    for (o, v, why) in [
        (&o, None, unscanned),
        (&o, Some(vulns("not_scanned", None)), unscanned),
        (&o, Some(vulns("partial", Some(0))), partly),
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
        ("rbac.workloadWrite", "medium", Some(GainKind::Permissions)),
        ("rbac.csrApprove", "medium", None),
        ("podSecurity.privileged/app", "high", Some(GainKind::Node)),
        (
            "podSecurity.capabilitiesAdded/app",
            "high",
            Some(GainKind::Node),
        ),
        // IPC_LOCK and the like: beyond the baseline, but not to the node.
        ("podSecurity.capabilitiesAdded/vault", "high", None),
        ("podSecurity.hostIPC", "high", None),
        ("podSecurity.hostNetwork", "high", None),
        ("podSecurity.seccompUnconfined", "high", None),
        (
            "podSecurity.configMapSecrets",
            "high",
            Some(GainKind::Secrets),
        ),
        ("images.vulnerabilitiesP0/app", "critical", None),
    ] {
        let mut finding = f(id, severity);
        finding.container = id.split_once('/').map(|x| x.1.to_string());
        let known = Known {
            node_capabilities: vec!["app".into()],
            ..all()
        };
        assert_eq!(gain(&finding, &known), want, "{id} {severity}");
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
    let at = |scope| {
        finding(
            &view(Some(&open(scope)), Some(&some), &risky, all(), None).unwrap(),
            "shop",
        )
    };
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
    let exposed = view(Some(&open(Scope::Public)), Some(&some), &[], all(), None).unwrap();
    assert!(finding(&exposed, "shop").is_none());
}

#[test]
fn gains_nobody_looked_for_are_named() {
    let some = vulns("complete", Some(1));
    let o = open(Scope::Private);
    let got = view(Some(&o), Some(&some), &[], Known::default(), None).unwrap();
    assert_eq!(got.state, State::Exposed);
    assert_eq!(
        got.not_judged,
        [GainKind::Permissions, GainKind::Node, GainKind::Secrets]
    );
    // Permissions without a token to use them with. One may be mounted in an
    // unusual place, which only matters when there is something to use it for.
    let risky = [f("rbac.secretsAccess", "high")];
    for (token, fs, not_judged) in [
        (Token::Absent, &risky[..], vec![]),
        (Token::Elsewhere, &risky[..], vec![GainKind::Permissions]),
        (Token::Elsewhere, &[][..], vec![]),
    ] {
        let got = view(Some(&o), Some(&some), fs, Known { token, ..all() }, None).unwrap();
        assert_eq!((got.state, got.gains.len()), (State::Exposed, 0));
        assert_eq!(got.not_judged, not_judged, "{token:?}");
    }
}

#[test]
fn the_node_is_judged_only_on_everything_about_it() {
    let known = |change: fn(&mut Analysis)| {
        let v = json!({
            "hostNetwork": false, "hostPID": false, "hostIPC": false, "containerCount": 0,
            "serviceAccountTokenMounted": false, "volumeTypes": ["emptyDir"]
        });
        let mut a = crate::pod_security::analyse(
            "Deployment",
            serde_json::from_value(v).ok().as_ref(),
            &[],
        );
        a.pod.known = true;
        a.unreported_containers = Some(0);
        a.unevaluated_checks = vec!["seLinux"];
        change(&mut a);
        Known::of(&a, true, true)
    };
    let sure = known(|_| ());
    assert!(sure.node);
    assert_eq!(sure.token, Token::Absent);
    let gaps: [fn(&mut Analysis); 6] = [
        |a| a.pod.host_network = Some(true),
        |a| a.pod.host_ipc = Some(true),
        |a| a.pod.known = false,
        |a| a.unreported_containers = None,
        |a| a.unreported_containers = Some(1),
        |a| a.unevaluated_checks.push("hostPathVolumes"),
    ];
    for change in gaps {
        assert!(!known(change).node);
    }
    assert_eq!(
        known(|a| a.pod.volume_types = Some(vec!["projected".into()])).token,
        Token::Elsewhere
    );
    assert_eq!(known(|a| a.pod.volume_types = None).token, Token::Elsewhere);
    assert_eq!(
        known(|a| a.pod.service_account_token_mounted = None).token,
        Token::Assumed
    );
}

#[test]
fn a_directory_of_the_node_is_not_judged() {
    let v = json!({ "volumeTypes": ["hostPath"], "containerCount": 0 });
    let mut a =
        crate::pod_security::analyse("DaemonSet", serde_json::from_value(v).ok().as_ref(), &[]);
    a.pod.known = true;
    a.unreported_containers = Some(0);
    a.unevaluated_checks.clear();
    assert!(a.pod.failing.iter().any(|f| f.check == "hostPathVolumes"));
    assert!(!Known::of(&a, true, true).node);
}

#[test]
fn a_capability_counts_however_it_is_written() {
    let leads = |name: &str| {
        let container = crate::pod_security::ContainerInput {
            name: "app".into(),
            kind: "regular".into(),
            source: "running",
            digest: String::new(),
            security: serde_json::from_value(json!({ "capabilitiesAdd": [name] })).unwrap(),
            observed_capabilities: None,
            probed_capabilities: Vec::new(),
            probed_omitted: Vec::new(),
        };
        let a = crate::pod_security::analyse("Deployment", None, &[container]);
        Known::of(&a, true, true).node_capabilities
    };
    // Container runtimes put them in upper case.
    for name in [
        "SYS_ADMIN",
        "sys_admin",
        "CAP_SYS_ADMIN",
        "cap_sys_admin",
        "all",
    ] {
        assert_eq!(leads(name), ["app"], "{name}");
    }
    assert!(leads("ipc_lock").is_empty());
}

#[test]
fn trivy_does_not_say_what_is_exploited() {
    let o = open(Scope::Public);
    let risky = [f("rbac.superuser", "high")];
    let mut v = vulns("complete", Some(0));
    v.images = vec![image("scanned", false, 0)];
    let got = view(Some(&o), Some(&v), &risky, all(), None).unwrap();
    assert_eq!((got.state, got.scan), (State::Unknown, Scan::Unrated));
    assert!(got.reason.contains("only Grype"), "{}", got.reason);
    // Neither does a report on some platform of the image.
    v.status = "partial";
    v.images = vec![image("platform_unknown", false, 0)];
    let got = view(Some(&o), Some(&v), &risky, all(), None).unwrap();
    assert_eq!(got.scan, Scan::Unrated);
    v.images.push(image("scanned", true, 0));
    let got = view(Some(&o), Some(&v), &risky, all(), None).unwrap();
    assert_eq!((got.state, got.scan), (State::Unknown, Scan::Partial));
    let unread = Known {
        vulnerabilities_unread: true,
        ..all()
    };
    let got = view(Some(&o), None, &risky, unread, None).unwrap();
    assert_eq!(got.reason, "reading its vulnerabilities took too long");
}

#[test]
fn doubts_reach_the_finding() {
    let mut o = open(Scope::Private);
    o.reason = "Ingress/a has no address".into();
    let mut v = vulns("partial", Some(1));
    v.images = vec![image("tag_match", false, 1)];
    let risky = [f("rbac.superuser", "high")];
    let got = finding(
        &view(Some(&o), Some(&v), &risky, all(), None).unwrap(),
        "shop",
    )
    .unwrap();
    for part in [
        "Note: there may be other ways in: Ingress/a has no address.",
        "about another build.",
    ] {
        assert!(got.detail.contains(part), "{}", got.detail);
    }
    // Trivy's report is current, but it is not what says "exploited".
    v.images = vec![image("scanned", false, 1)];
    let got = view(Some(&open(Scope::Private)), Some(&v), &risky, all(), None).unwrap();
    assert_eq!(got.doubts.len(), 1);
    // One sure report is enough.
    v.images.push(image("scanned", true, 1));
    let got = view(Some(&open(Scope::Private)), Some(&v), &risky, all(), None).unwrap();
    assert!(got.doubts.is_empty());
}

fn via(name: &str, scope: Scope) -> Via {
    Via {
        namespace: Some("shop".into()),
        kind: Some("Deployment".into()),
        name: Some(name.into()),
        scope,
        ports: vec!["TCP/5432".into()],
    }
}

fn neighbours(via: Vec<Via>, unknown: usize) -> Neighbours {
    Neighbours {
        total: via.len(),
        all: via.iter().filter_map(|v| v.name.clone()).collect(),
        via,
        unknown,
        unnamed: 0,
        truncated: false,
    }
}

#[test]
fn a_neighbour_that_can_be_got_into_is_a_way_in() {
    let risky = [f("rbac.secretsAccess", "high")];
    let some = vulns("complete", Some(2));
    let closed = outside(Access::None, vec![], "");
    let n = neighbours(vec![via("web", Scope::Public)], 0);
    let at = |o: &Outside, v: &VulnView, fs: &[Finding], n: &Neighbours| {
        view(Some(o), Some(v), fs, all(), Some(n)).unwrap()
    };
    let got = at(&closed, &some, &risky, &n);
    assert_eq!((got.state, got.scope), (State::Through, None));
    assert_eq!(got.through_gap, "");
    let found = finding(&got, "shop").unwrap();
    assert_eq!((found.id.as_str(), found.severity), (THROUGH_ID, "high"));
    assert!(
        found
            .detail
            .contains("seen from web (TCP/5432), which can be reached from an internet address"),
        "{}",
        found.detail
    );
    // Who may read this workload need not know the other namespace.
    let told = finding(&got, "billing").unwrap().detail;
    assert!(told.contains("a workload in another namespace"), "{told}");
    assert!(!told.contains("web") && !told.contains("5432"), "{told}");
    let private = neighbours(vec![via("web", Scope::Private)], 0);
    let got = finding(&at(&closed, &some, &risky, &private), "shop").unwrap();
    assert_eq!(got.severity, "medium");

    // The other two steps are still needed.
    assert_eq!(at(&closed, &some, &[], &n).state, State::None);
    let fixed = vulns("complete", Some(0));
    assert_eq!(at(&closed, &fixed, &risky, &n).state, State::None);
    // One that nobody looked for is not one that is missing.
    let unscanned = vulns("not_scanned", None);
    let got = at(&closed, &unscanned, &risky, &n);
    assert_eq!((got.state, got.no_way_in), (State::Unknown, true));
    assert_eq!(
        got.reason,
        "its images were not scanned for vulnerabilities"
    );
    let unseen = Known {
        secrets: false,
        ..all()
    };
    let got = view(Some(&closed), Some(&some), &[], unseen, Some(&n)).unwrap();
    assert_eq!(got.state, State::Unknown);
    assert!(got.reason.contains("could be to gain"), "{}", got.reason);
    let unsure = neighbours(vec![], 1);
    let got = at(&closed, &some, &risky, &unsure);
    assert_eq!(got.state, State::Unknown);
    assert!(got.reason.contains("through another workload, but for one"));
    assert_eq!(at(&closed, &some, &[], &unsure).state, State::None);
    assert_eq!(at(&closed, &fixed, &risky, &unsure).state, State::None);

    // A way in of its own says more.
    let own = at(&open(Scope::Private), &some, &risky, &n);
    assert_eq!((own.state, own.through.len()), (State::Path, 1));
    assert_eq!(finding(&own, "shop").unwrap().id, FINDING_ID);

    // One that could not be judged does not hide the one through a neighbour.
    let unsure = at(&outside(Access::Unknown, vec![], "why"), &some, &risky, &n);
    assert_eq!((unsure.state, unsure.reason.as_str()), (State::Through, ""));
    assert_eq!(
        unsure.doubts,
        ["it may be reachable from outside directly too: why"]
    );
    let told = finding(&unsure, "shop").unwrap().detail;
    assert!(!told.contains("network policy"), "{told}");
}

#[test]
fn neighbours_that_could_not_be_judged_are_said() {
    let closed = outside(Access::None, vec![], "");
    let gap = |n: Option<&Neighbours>| {
        view(Some(&closed), None, &[], all(), n)
            .unwrap()
            .through_gap
    };
    assert_eq!(gap(None), "the connections to it could not be read");
    assert_eq!(gap(Some(&neighbours(vec![], 0))), "");
    assert!(gap(Some(&neighbours(vec![], 1))).starts_with("for one of the"));
    assert!(gap(Some(&neighbours(vec![], 3))).starts_with("for 3 of the"));
    let cut = Neighbours {
        truncated: true,
        ..Default::default()
    };
    assert!(gap(Some(&cut)).contains("more connections"));
    let unnamed = Neighbours {
        unknown: 1,
        unnamed: 2,
        ..Default::default()
    };
    assert_eq!(
        gap(Some(&unnamed)),
        "for one of the workloads that connect to it kguardian cannot tell"
    );
    // Often the node's own health checks: said, and no reason to call it unknown.
    let only = Neighbours {
        unnamed: 2,
        ..Default::default()
    };
    let risky = [f("rbac.secretsAccess", "high")];
    let some = vulns("complete", Some(2));
    let got = view(Some(&closed), Some(&some), &risky, all(), Some(&only)).unwrap();
    assert_eq!(got.state, State::None);
    assert_eq!(
        got.doubts,
        ["it was connected to from 2 private addresses that kguardian could not put a name to"]
    );
    assert!(["127.0.0.1", "169.254.1.1", "::1", "fe80::1"]
        .iter()
        .all(|ip| of_the_node(ip)));
    assert!(!of_the_node("10.0.0.1") && !of_the_node("fd00::1"));
}

#[test]
fn a_reader_of_one_namespace_does_not_learn_who_else_can_be_got_into() {
    let risky = [f("rbac.secretsAccess", "high")];
    let closed = outside(Access::None, vec![], "");
    let n = neighbours(
        vec![via("web", Scope::Public), via("api", Scope::Private)],
        0,
    );
    let some = vulns("complete", Some(2));
    let mut v = view(Some(&closed), Some(&some), &risky, all(), Some(&n)).unwrap();
    // The finding is stored once, for every reader.
    let text = |v: &View| finding(v, "data").unwrap().detail;
    assert!(text(&v).contains("from 2 workloads in other namespaces, which"));
    assert!(!text(&v).contains("web"));
    // Not each of them is as near as the nearest.
    let both = finding(&v, "shop").unwrap().detail;
    assert!(
        both.contains("from outside the cluster, at least one of them from an internet address"),
        "{both}"
    );
    assert!(both.contains("has to cover each of them"), "{both}");
    v.through.pop();
    assert!(text(&v).contains("from 2 other workloads, which"));
    v = view(Some(&closed), Some(&some), &risky, all(), Some(&n)).unwrap();

    let mut stored = serde_json::to_value(&v).unwrap();
    v.keep_to(&Only::default());
    keep_stored_to(&mut stored, &Only::these(&["data", "shop"]));
    assert_eq!(serde_json::to_value(&v).unwrap(), stored);
    assert_eq!(stored["through"][0]["name"], "web");
    v.keep_to(&Only::these(&["data"]));
    keep_stored_to(&mut stored, &Only::these(&["data"]));
    assert_eq!(serde_json::to_value(&v).unwrap(), stored);
    assert_eq!(
        stored["through"][0],
        json!({ "namespace": null, "kind": null, "name": null, "scope": "public", "ports": [] })
    );
    assert_eq!(stored["throughTotal"], 2);
    // One from before there were any.
    for mut old in [json!({ "state": "none" }), Value::Null] {
        let before = old.clone();
        keep_stored_to(&mut old, &Only::these(&["data"]));
        assert_eq!(old, before);
    }
}
