use super::*;
use crate::compliance_frameworks::framework;
use crate::image_inventory::{ContainerSecurity, PodSecurity};
use crate::pod_security::{analyse, ContainerInput};
use crate::rbac_analysis::{self, BoundRole, RbacInput};
use crate::workload_profile::{build, Key, Sources};
use diesel::connection::SimpleConnection;

fn key(ns: &str) -> Key {
    Key::parse(ns.into(), "Deployment".into(), "shop".into()).unwrap()
}

fn container(name: &str, security: Value) -> ContainerInput {
    ContainerInput {
        name: name.into(),
        kind: "regular".into(),
        source: "running",
        digest: "sha256:a".into(),
        security: serde_json::from_value::<ContainerSecurity>(security).unwrap(),
        observed_capabilities: None,
        probed_capabilities: vec![],
        probed_omitted: vec![],
    }
}

fn hardened() -> Value {
    json!({
        "privileged": false, "allowPrivilegeEscalation": false, "runAsNonRoot": true,
        "runAsUser": 1000, "readOnlyRootFilesystem": true, "capabilitiesDrop": ["ALL"],
        "capabilitiesAdd": [], "seccompProfileType": "RuntimeDefault", "hostPorts": [],
        "probeHosts": [],
    })
}

/// A workload whose pod is `pod` with one container `c`.
fn profile(ns: &str, pod: Value, c: Value) -> Profile {
    let mut p = build(&key(ns), &Sources::default(), Utc::now());
    let pod: PodSecurity = serde_json::from_value(pod).unwrap();
    p.dimensions.pod_security.analysis = analyse("Deployment", Some(&pod), &[container("app", c)]);
    p.dimensions.pod_security.analysis.unreported_containers = Some(0);
    p
}

fn with_role(p: &mut Profile, verbs: &[&str], groups: &[&str], resources: &[&str], wide: bool) {
    let roles: Vec<BoundRole> = serde_json::from_value(json!([{
        "role": "r", "kind": "clusterRole", "binding": "ClusterRoleBinding/b", "clusterWide": wide,
        "rules": [{ "verbs": verbs, "apiGroups": groups, "resources": resources, "resourceNames": [] }],
    }]))
    .unwrap();
    p.dimensions.rbac.analysis = Some(rbac_analysis::analyse(&RbacInput {
        service_account: "app".into(),
        bound_roles: roles,
    }));
    p.dimensions.rbac.env.coverage.level = "full";
}

fn status(p: &Profile, id: &str) -> &'static str {
    evaluate(p)[id].status()
}

#[test]
fn every_check_is_evaluated_and_every_mapping_names_a_real_one() {
    let p = build(&key("shop"), &Sources::default(), Utc::now());
    let got: Vec<&str> = evaluate(&p).into_keys().collect();
    let mut known: Vec<&str> = CHECKS.iter().map(|c| c.0).collect();
    known.sort();
    assert_eq!(got, known);
    for f in &FRAMEWORKS {
        let mut ids: Vec<&str> = f.controls.iter().map(|c| c.id).collect();
        ids.extend(f.gaps.iter().map(|g| g.id));
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "{}: a control is listed twice", f.id);
        for c in f.controls {
            assert!(!c.checks.is_empty(), "{} {}", f.id, c.id);
            for k in c.checks {
                assert!(known.binary_search(k).is_ok(), "{} {}: {k}", f.id, c.id);
            }
        }
    }
    // Every check is evidence for something.
    for k in known {
        assert!(
            FRAMEWORKS
                .iter()
                .any(|f| f.controls.iter().any(|c| c.checks.contains(&k))),
            "{k} is in no framework"
        );
    }
}

/// The error and the CLI's help list them by hand.
#[test]
fn an_unknown_framework_is_refused_with_the_known_ones() {
    let e = find_framework(Some("hipaa".into())).err().unwrap();
    for f in &FRAMEWORKS {
        assert!(e.contains(f.id), "{}", f.id);
        assert!(find_framework(Some(f.id.into())).is_ok());
        assert!(!f.gaps.is_empty(), "{} must say what is missing", f.id);
    }
}

/// The profile page's framework view and this report must not disagree.
#[test]
fn attack_mappings_match_the_profile_view() {
    let mitre = framework("mitre-attack").unwrap();
    for (check, _) in crate::pod_security::ALL_CHECKS {
        let mut here: Vec<&str> = mitre
            .controls
            .iter()
            .filter(|c| c.checks.contains(&check))
            .map(|c| c.id)
            .collect();
        let mut there: Vec<&str> = crate::pss_frameworks::frameworks_for(check)
            .mitre_attack
            .iter()
            .map(|t| t.0)
            .collect();
        here.sort();
        there.sort();
        assert_eq!(here, there, "{check}");
    }
}

#[test]
fn nothing_known_is_never_a_pass() {
    let p = build(&key("shop"), &Sources::default(), Utc::now());
    for (id, o) in evaluate(&p) {
        if id != "defaultNamespace" {
            assert_eq!(o.status(), "unknown", "{id}: {o:?}");
        }
    }
    assert_eq!(status(&p, "defaultNamespace"), "pass");
    let p = build(&key("default"), &Sources::default(), Utc::now());
    assert_eq!(status(&p, "defaultNamespace"), "fail");
}

#[test]
fn pod_settings() {
    let pod = json!({
        "serviceAccountName": "app", "automountServiceAccountToken": false,
        "volumeTypes": ["configMap"], "sysctls": [], "hostNetwork": false,
    });
    let p = profile("shop", pod.clone(), hardened());
    for (id, _) in crate::pod_security::ALL_CHECKS {
        let want = if p
            .dimensions
            .pod_security
            .analysis
            .unevaluated_checks
            .contains(&id)
        {
            "unknown"
        } else {
            "pass"
        };
        assert_eq!(status(&p, id), want, "{id}");
    }
    for id in [
        "netRaw",
        "readOnlyRootFilesystem",
        "tokenAutomount",
        "defaultServiceAccount",
        "hostPID",
    ] {
        assert_eq!(status(&p, id), "pass", "{id}");
    }

    let mut bad = pod;
    bad["hostNetwork"] = json!(true);
    bad["serviceAccountName"] = json!("default");
    bad.as_object_mut()
        .unwrap()
        .remove("automountServiceAccountToken");
    let mut c = hardened();
    c["privileged"] = json!(true);
    c["readOnlyRootFilesystem"] = Value::Null;
    let mut p = profile("shop", bad, c);
    for id in [
        "hostNetwork",
        "hostNamespaces",
        "privileged",
        "netRaw",
        "readOnlyRootFilesystem",
        "defaultServiceAccount",
    ] {
        assert_eq!(status(&p, id), "fail", "{id}");
    }
    assert_eq!(evaluate(&p)["privileged"], Fail("container app".into()));
    // Unset may still be turned off on the ServiceAccount.
    assert_eq!(status(&p, "tokenAutomount"), "unknown");
    assert_eq!(status(&p, "hostPID"), "pass");

    // A container nobody reported may fail anything; what fails still does.
    p.dimensions.pod_security.analysis.unreported_containers = Some(1);
    assert_eq!(status(&p, "privilegeEscalation"), "unknown");
    assert_eq!(status(&p, "privileged"), "fail");
    p.dimensions.pod_security.analysis.unreported_containers = None;
    assert_eq!(status(&p, "privilegeEscalation"), "unknown");
}

#[test]
fn permissions() {
    let mut p = profile("shop", json!({}), hardened());
    with_role(&mut p, &["get"], &[""], &["configmaps"], true);
    for (id, _) in RBAC {
        assert_eq!(status(&p, id), "pass", "{id}");
    }
    p.dimensions.rbac.env.coverage.level = "partial";
    assert_eq!(status(&p, "rbacSecrets"), "unknown");

    with_role(&mut p, &["*"], &["*"], &["*"], true);
    for (id, _) in RBAC {
        assert_eq!(status(&p, id), "fail", "{id}");
    }
    // Admin of one namespace is everything but cluster-admin.
    with_role(&mut p, &["*"], &["*"], &["*"], false);
    assert_eq!(status(&p, "rbacClusterAdmin"), "pass");
    assert_eq!(status(&p, "rbacSecrets"), "fail");
    // `get` on every resource reads Secrets, but is reported as a wildcard.
    with_role(&mut p, &["get"], &[""], &["*"], true);
    assert_eq!(status(&p, "rbacWildcards"), "fail");
    assert_eq!(status(&p, "rbacSecrets"), "unknown");
    assert_eq!(status(&p, "rbacClusterAdmin"), "pass");
}

#[test]
fn a_control_passes_only_when_every_workload_does() {
    let t = |pass, fail, unknown| Tally {
        accepted: 0,
        pass,
        fail,
        unknown,
    };
    assert_eq!(t(0, 0, 0).status(false), "unknown");
    assert_eq!(t(3, 0, 0).status(false), "passing");
    assert_eq!(t(3, 0, 0).status(true), "unknown");
    assert_eq!(t(3, 0, 1).status(false), "unknown");
    assert_eq!(t(3, 1, 1).status(false), "failing");
    assert_eq!(worst(["pass", "unknown", "fail"].into_iter()), "fail");
    assert_eq!(worst(["pass", "unknown"].into_iter()), "unknown");
}

#[test]
fn old_or_missing_evidence_is_unknown() {
    let now = Utc::now();
    let row = |compliance, hours| Row {
        ns: "shop".into(),
        kind: "Deployment".into(),
        name: "a".into(),
        compliance,
        computed_at: Some((now - Duration::hours(hours)).naive_utc()),
    };
    let v = json!({ "pass": ["privileged"], "fail": { "netRaw": "app" }, "unknown": { "seLinux": "why" } });
    let r = row(Some(v.clone()), 1);
    assert_eq!(read_check(&r, "privileged", now), Pass);
    assert_eq!(read_check(&r, "netRaw", now), Fail("app".into()));
    assert_eq!(read_check(&r, "seLinux", now), Unknown("why".into()));
    // A check added after the row was stored.
    assert_eq!(read_check(&r, "newCheck", now).status(), "unknown");
    let stale = row(Some(v), STALE_HOURS + 1);
    assert_eq!(read_check(&stale, "privileged", now).status(), "unknown");
    assert_eq!(read_check(&stale, "netRaw", now).status(), "unknown");
    assert_eq!(
        read_check(&row(None, 1), "privileged", now).status(),
        "unknown"
    );
}

#[test]
fn queries_name_real_controls() {
    let q = |s: &str| serde_urlencoded::from_str::<ResultsQuery>(s).unwrap();
    let cis = framework("cis");
    assert_eq!(wanted(&q("control=5.2.2"), cis), Ok(vec!["privileged"]));
    assert!(wanted(&q("control=5.3.1"), cis).is_err());
    assert!(wanted(&q("control=5.2.2"), None).is_err());
    assert!(wanted(&q("check=nope"), None).is_err());
    assert_eq!(wanted(&q(""), None).unwrap().len(), CHECKS.len());
    assert!(find_framework(Some("iso".into())).is_err());
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_compliance_report_counts_every_live_workload() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).unwrap();
    c.run_pending_migrations(M).unwrap();
    let ns = "compliance-live";
    c.batch_execute(&format!(
        "DELETE FROM pod_details WHERE pod_namespace = '{ns}'; \
         DELETE FROM workload_profile_versions WHERE pod_namespace = '{ns}'; \
         DELETE FROM workload_profile_latest WHERE pod_namespace = '{ns}'; \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
         SELECT 'cl-' || w || '-1', '10.9.0.' || i, '{ns}', timezone('UTC', NOW()), 'n1', w = 'gone', 'Deployment', w \
         FROM unnest(ARRAY['bad', 'gone', 'good', 'never', 'old']) WITH ORDINALITY AS t(w, i);"
    ))
    .unwrap();
    let mut save = |name: &str, privileged: bool| {
        let mut s = hardened();
        s["privileged"] = json!(privileged);
        let mut p = profile(ns, json!({ "volumeTypes": [], "sysctls": [] }), s);
        let k = Key::parse(ns.into(), "Deployment".into(), name.into()).unwrap();
        p.content_hash = format!("h-{name}");
        crate::workload_profile::store_snapshot(&mut c, &k, &p, 5).unwrap();
    };
    save("bad", true);
    save("gone", true);
    save("good", false);
    save("old", false);
    c.batch_execute(&format!(
        "UPDATE workload_profile_latest SET computed_at = computed_at - interval '2 days' \
         WHERE pod_namespace = '{ns}' AND workload_name = 'old'"
    ))
    .unwrap();
    let now = Utc::now();
    let none = Exceptions::default();
    let r = report(&mut c, Some(ns), framework("cis"), &none, now).unwrap();
    // `gone` has no live pod; `never` has no profile and still counts.
    assert_eq!(
        r["workloads"],
        json!({ "total": 4, "evaluated": 2, "truncated": false })
    );
    assert_eq!(r["frameworks"].as_array().unwrap().len(), 1);
    let ctl = |id: &str| {
        r["frameworks"][0]["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap()
            .clone()
    };
    let p = ctl("5.2.2");
    assert_eq!(
        (&p["status"], &p["pass"], &p["fail"], &p["unknown"]),
        (&json!("failing"), &json!(1), &json!(1), &json!(2))
    );
    assert_eq!(ctl("5.6.4")["status"], "unknown");
    let cut = report_within(&mut c, Some(ns), None, &none, now, 3).unwrap();
    assert_eq!(cut["workloads"]["truncated"], true);

    let all = results(
        &mut c,
        Some(ns),
        &["privileged"],
        None,
        false,
        None,
        200,
        &none,
        now,
    )
    .unwrap();
    let got: Vec<(String, String)> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap().into(),
                i["results"][0]["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    let want = [
        ("bad", "fail"),
        ("good", "pass"),
        ("never", "unknown"),
        ("old", "unknown"),
    ];
    assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
    // Paging returns every match once, also past rows that do not match.
    let one = results(
        &mut c,
        Some(ns),
        &["privileged"],
        Some("unknown"),
        false,
        None,
        1,
        &none,
        now,
    )
    .unwrap();
    assert_eq!(one["items"][0]["name"], "never");
    let next = crate::workload_profile::parse_after(one["nextAfter"].as_str().unwrap());
    let two = results(
        &mut c,
        Some(ns),
        &["privileged"],
        Some("unknown"),
        false,
        next,
        1,
        &none,
        now,
    )
    .unwrap();
    assert_eq!(
        (&two["items"][0]["name"], &two["nextAfter"]),
        (&json!("old"), &Value::Null)
    );

    // As a control, a workload that fails one check is failing, not unknown.
    c.batch_execute(&format!(
        "UPDATE workload_profile_latest SET compliance = '{{\"fail\": {{\"privileged\": \"x\"}}}}' \
         WHERE pod_namespace = '{ns}' AND workload_name = 'bad'"
    ))
    .unwrap();
    let mut n = |status, as_one| {
        let two = ["privileged", "seLinux"];
        let r = results(
            &mut c,
            Some(ns),
            &two,
            Some(status),
            as_one,
            None,
            200,
            &none,
            now,
        )
        .unwrap();
        let items = r["items"].as_array().unwrap();
        items.iter().filter(|i| i["name"] == "bad").count()
    };
    assert_eq!(
        (n("unknown", false), n("unknown", true), n("fail", true)),
        (1, 0, 1)
    );

    // An accepted failure is neither failing nor passing.
    let ex = exceptions(json!([{
        "namespace": ns, "kind": "Deployment", "name": "bad", "checks": ["privileged", "seLinux"],
        "reason": "needed", "owner": "platform", "expires": "2999-01-01",
    }]));
    let r = report(&mut c, Some(ns), framework("cis"), &ex, now).unwrap();
    let p = &r["frameworks"][0]["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "5.2.2")
        .unwrap()
        .clone();
    assert_eq!(
        (&p["fail"], &p["accepted"], &p["pass"]),
        (&json!(0), &json!(1), &json!(1))
    );
    assert_eq!(p["status"], "unknown");
    // `seLinux` is unknown there, which no exception settles.
    assert_eq!(r["exceptions"][0]["accepted"], 1);
    let got = results(
        &mut c,
        Some(ns),
        &["privileged"],
        Some("accepted"),
        true,
        None,
        200,
        &ex,
        now,
    )
    .unwrap();
    assert_eq!(got["items"][0]["name"], "bad");
    assert_eq!(
        got["items"][0]["results"][0]["exception"]["owner"],
        "platform"
    );
}

fn exceptions(v: Value) -> Exceptions {
    Exceptions::parse(v.to_string().as_bytes()).unwrap()
}

#[test]
fn exceptions_apply_only_to_what_they_name_and_until_they_expire() {
    let now = Utc::now();
    let day = |d: i64| (now + Duration::days(d)).date_naive();
    let one = |over: Value| {
        let mut e = json!({
            "namespace": "shop", "kind": "Deployment", "name": "web", "checks": ["privileged"],
            "reason": "r", "owner": "o", "expires": day(0),
        });
        for (k, v) in over.as_object().unwrap() {
            e[k] = v.clone();
        }
        exceptions(json!([e]))
    };
    let hit =
        |ex: &Exceptions, ns, kind, name, check| ex.find((ns, kind, name), check, now).is_some();
    let e = one(json!({}));
    assert!(
        hit(&e, "shop", "Deployment", "web", "privileged"),
        "its last day counts"
    );
    assert!(!hit(&e, "shop", "Deployment", "web2", "privileged"));
    assert!(!hit(&e, "shop", "DaemonSet", "web", "privileged"));
    assert!(!hit(&e, "other", "Deployment", "web", "privileged"));
    assert!(!hit(&e, "shop", "Deployment", "web", "hostPID"));
    let e = one(json!({ "expires": day(-1) }));
    assert!(!hit(&e, "shop", "Deployment", "web", "privileged"));
    assert_eq!(e.listed(None, &[0], now)[0]["status"], "expired");
    let e = one(json!({ "kind": null, "name": null }));
    assert!(hit(&e, "shop", "Job", "any", "privileged"));
    // Unusable entries are shown and accept nothing.
    for bad in [
        json!({ "owner": " " }),
        json!({ "reason": "" }),
        json!({ "namespace": "" }),
        json!({ "expires": "soon" }),
        json!({ "expires": null }),
        json!({ "checks": [] }),
        json!({ "checks": ["privilegd"] }),
        json!({ "kind": null }),
        json!({ "workload": "web" }),
    ] {
        let e = one(bad.clone());
        assert!(!hit(&e, "shop", "Deployment", "web", "privileged"), "{bad}");
        assert_eq!(
            e.listed(Some("x"), &[0], now)[0]["status"],
            "invalid",
            "{bad}"
        );
    }
    assert!(Exceptions::parse(b"{}").is_err());
    assert_eq!(worst(["pass", "accepted"].into_iter()), "accepted");
    assert_eq!(worst(["unknown", "accepted"].into_iter()), "unknown");
    assert_eq!(worst(["accepted", "fail"].into_iter()), "fail");
    let t = Tally {
        pass: 1,
        fail: 0,
        accepted: 1,
        unknown: 0,
    };
    assert_eq!(t.status(false), "accepted");
    assert_eq!(t.status(true), "unknown");
}
