use super::*;
use crate::compliance_frameworks::framework;
use crate::image_inventory::{ContainerSecurity, PodSecurity};
use crate::node_checks::NodeReport;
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
        "probeHosts": [], "plainSecrets": [], "secretInEnv": false,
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

/// One that fails `privileged`, for risk_acceptance_tests.rs.
pub(crate) fn privileged_profile(ns: &str) -> Profile {
    let mut s = hardened();
    s["privileged"] = json!(true);
    profile(ns, json!({ "volumeTypes": [], "sysctls": [] }), s)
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
                let real = match c.nodes() {
                    true => compliance_nodes::find(k).is_some(),
                    false => known.binary_search(k).is_ok(),
                };
                assert!(real, "{} {}: {k}", f.id, c.id);
            }
        }
    }
    // Every check is evidence for something.
    for k in every_check() {
        assert!(
            FRAMEWORKS
                .iter()
                .any(|f| f.controls.iter().any(|c| c.checks.contains(&k))),
            "{k} is in no framework"
        );
    }
}

#[test]
fn secrets_in_the_settings_are_named_and_silence_is_not_a_pass() {
    let of = |plain: Value, env: Value| {
        let mut c = hardened();
        (c["plainSecrets"], c["secretInEnv"]) = (plain, env);
        let got = evaluate(&profile("shop", json!({}), c));
        (got["plainTextSecrets"].clone(), got["secretsInEnv"].clone())
    };
    assert_eq!(of(json!([]), json!(false)), (Pass, Pass));
    let (a, b) = of(json!(["DB_PASSWORD", "X (AWS access key)"]), json!(true));
    assert_eq!(
        a,
        Fail("container app: DB_PASSWORD, X (AWS access key)".into())
    );
    assert_eq!(b, Fail("container app".into()));
    let (a, b) = of(Value::Null, Value::Null);
    assert!(matches!((a, b), (Unknown(_), Unknown(_))));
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
    // Unset may still be turned off on the ServiceAccount: what is mounted
    // tells, if it was reported.
    for (mounted, want) in [
        (None, "unknown"),
        (Some(true), "fail"),
        (Some(false), "pass"),
    ] {
        p.dimensions
            .pod_security
            .analysis
            .pod
            .service_account_token_mounted = mounted;
        assert_eq!(status(&p, "tokenAutomount"), want);
    }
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
    // `get` on every resource reads Secrets, but creates no tokens.
    with_role(&mut p, &["get"], &[""], &["*"], true);
    assert_eq!(status(&p, "rbacWildcards"), "fail");
    assert_eq!(status(&p, "rbacSecrets"), "fail");
    assert_eq!(status(&p, "rbacTokens"), "pass");
    assert_eq!(status(&p, "rbacClusterAdmin"), "pass");
    with_role(&mut p, &["*"], &[""], &["configmaps"], true);
    assert_eq!(status(&p, "rbacWildcards"), "fail");
    assert_eq!(status(&p, "rbacSecrets"), "pass");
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
        quiet_node: None,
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
    assert_eq!(wanted(&q(""), None).unwrap().len(), every_check().count());
    assert_eq!(parse_cursor("node/n1"), Some(After::Node("n1".into())));
    // A namespace can be called node.
    let key = ("node".into(), "Deployment".into(), "a".into());
    assert_eq!(
        parse_cursor("node/Deployment/a"),
        Some(After::Workload(key))
    );
    assert_eq!(parse_cursor("node"), None);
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
    // The node of `bad` goes quiet and its pod is given up. That fixes nothing.
    // What was deleted earlier stays away, and so does what runs elsewhere too.
    c.batch_execute(&format!(
        "UPDATE pod_details SET node_name = 'cl-n2', is_dead = true, \
             time_stamp = timezone('UTC', NOW()) - interval '3 hours' \
          WHERE pod_namespace = '{ns}' AND workload_name = 'bad'; \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
         VALUES ('cl-before', '10.9.0.8', '{ns}', timezone('UTC', NOW()) - interval '4 hours', 'cl-n2', true, 'Deployment', 'before'), \
                ('cl-good-2', '10.9.0.9', '{ns}', timezone('UTC', NOW()) - interval '3 hours', 'cl-n2', true, 'Deployment', 'good')"
    ))
    .unwrap();
    let quiet = report(&mut c, Some(ns), framework("cis"), &none, now).unwrap();
    assert_eq!(
        quiet["workloads"],
        json!({ "total": 4, "evaluated": 1, "truncated": false })
    );
    let l = quiet["frameworks"][0]["controls"].as_array().unwrap();
    let q = l.iter().find(|x| x["id"] == "5.2.2").unwrap();
    assert_eq!(
        (&q["status"], &q["pass"], &q["fail"], &q["unknown"]),
        (&json!("unknown"), &json!(1), &json!(0), &json!(3))
    );
    // After a day the node counts as removed.
    c.batch_execute(&format!(
        "UPDATE pod_details SET time_stamp = time_stamp - interval '1 day' \
         WHERE pod_namespace = '{ns}' AND node_name = 'cl-n2'"
    ))
    .unwrap();
    let removed = report(&mut c, Some(ns), framework("cis"), &none, now).unwrap();
    assert_eq!(removed["workloads"]["total"], 3);
    c.batch_execute(&format!(
        "DELETE FROM pod_details WHERE pod_namespace = '{ns}' AND pod_name IN ('cl-before', 'cl-good-2'); \
         UPDATE pod_details SET node_name = 'n1', is_dead = false, time_stamp = timezone('UTC', NOW()) \
         WHERE pod_namespace = '{ns}' AND workload_name = 'bad'"
    ))
    .unwrap();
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
    // The mail counts those that end soon, where its reader may look.
    let ends = |e: &Exceptions, only: Option<&[String]>| e.ending(only, day(0), day(14));
    let shop = ["shop".to_string()];
    assert_eq!(ends(&one(json!({ "expires": day(14) })), Some(&shop)), 1);
    assert_eq!(
        ends(&one(json!({ "expires": day(14) })), Some(&["pay".into()])),
        0
    );
    assert_eq!(ends(&one(json!({ "expires": day(15) })), None), 0);
    assert_eq!(ends(&e, None), 0, "that one is over");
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
        json!({ "node": "n1" }),
        json!({ "treatment": "mitigated" }),
        json!({ "treatment": "waved through" }),
        json!({ "record": {"id": 1} }),
        json!({ "namespace": null, "node": "n1" }),
        json!({ "checks": ["kubeletAnonymousAuth"] }),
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
    let on = |node: &str, checks: Value| {
        one(json!({
            "namespace": null, "kind": null, "name": null, "node": node, "checks": checks,
        }))
    };
    let e = on("n1", json!(["kubeletAnonymousAuth", "nodeVulnerabilities"]));
    assert!(e.find_node("n1", "nodeVulnerabilities", now).is_some());
    assert!(e.find_node("n10", "nodeVulnerabilities", now).is_none());
    assert!(e.find_node("n1", "kubeletAuthorization", now).is_none());
    assert!(e
        .find_node("n1", "nodeVulnerabilities", now + Duration::days(1))
        .is_none());
    assert_eq!(e.listed(None, &[2], now)[0]["node"], "n1");
    assert!(e.listed(Some("shop"), &[0], now).is_empty());
    let all = on("*", json!(["nodeVulnerabilities"]));
    assert!(all.find_node("n10", "nodeVulnerabilities", now).is_some());
    for checks in [json!(["privileged"]), json!(["nope"])] {
        assert_eq!(
            on("*", checks).listed(None, &[0], now)[0]["status"],
            "invalid"
        );
    }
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

fn node(name: &str, components: &[&str], results: Value) -> NodeReport {
    NodeReport {
        node: name.into(),
        components: components.iter().map(|c| c.to_string()).collect(),
        results: serde_json::from_value(results).unwrap(),
        updated_at: Utc::now().naive_utc(),
    }
}

fn node_tally(control: &str, reports: &[NodeReport]) -> (usize, usize, usize) {
    let nodes = Nodes {
        reports: reports.to_vec(),
        ..Default::default()
    };
    let f = framework("nist-800-53").unwrap();
    let mut t = vec![vec![Tally::default(); f.controls.len()]];
    count_nodes(&[f], &mut t, &nodes, &Exceptions::default(), Utc::now());
    let i = f.controls.iter().position(|c| c.id == control).unwrap();
    // Nothing about the nodes is counted for a workload's control.
    assert!(f
        .controls
        .iter()
        .zip(&t[0])
        .all(|(c, t)| c.nodes() || t.is_empty()));
    (t[0][i].pass, t[0][i].fail, t[0][i].unknown)
}

#[test]
fn kubelets_alone_do_not_pass_for_the_control_plane() {
    let ok = json!({ "status": "pass" });
    let worker = |n| node(n, &["kubelet"], json!({ "kubeletAuthorization": ok }));
    assert_eq!(node_tally("AC-3", &[]), (0, 0, 0));
    // A managed control plane: one unknown beside the nodes that pass.
    assert_eq!(node_tally("AC-3", &[worker("a"), worker("b")]), (2, 0, 1));
    let both = json!({ "kubeletAuthorization": ok, "apiServerAuthorization": ok });
    let plane = node("p", &["kubelet", "kube-apiserver"], both);
    assert_eq!(node_tally("AC-3", &[worker("a"), plane]), (2, 0, 0));
    let bad = json!({ "kubeletAuthorization": ok, "apiServerAuthorization": { "status": "fail" } });
    let plane = node("p", &["kubelet", "kube-apiserver"], bad);
    assert_eq!(node_tally("AC-3", &[worker("a"), plane]), (1, 1, 0));
    // The provider of a managed one can answer for it.
    let eks = node(
        "EKS cluster prod",
        &["cloud provider"],
        json!({ "apiServerAuditLog": ok, "cloudApiEndpoint": { "status": "fail" } }),
    );
    assert_eq!(node_tally("AU-12", &[worker("a"), eks.clone()]), (1, 0, 0));
    assert_eq!(node_tally("AC-17", &[worker("a"), eks.clone()]), (0, 1, 0));
    assert_eq!(node_tally("IA-2", &[worker("a"), eks]), (0, 0, 0));
    // Without one, nobody expects its answers.
    let unseen = |reports: Vec<NodeReport>| -> Vec<(&str, String)> {
        let nodes = Nodes {
            reports,
            ..Default::default()
        };
        let checks = [
            "kubeletAuthorization",
            "apiServerAuditLog",
            "cloudPrivateNodes",
        ];
        let none = Exceptions::default();
        let mut r = node_results(&checks, &nodes, &none, Utc::now());
        let r = r.remove(NOT_SEEN).unwrap_or_default();
        r.into_iter().map(|x| (x.0, x.2)).collect()
    };
    let got = unseen(vec![worker("a")]);
    assert_eq!((got.len(), got[0].0), (1, "apiServerAuditLog"));
    let eks = || {
        node(
            "EKS cluster prod",
            &["cloud provider"],
            json!({ "apiServerAuditLog": ok }),
        )
    };
    let got = unseen(vec![worker("a"), eks()]);
    assert_eq!((got.len(), got[0].0), (1, "cloudPrivateNodes"));
    let got = unseen(vec![eks()]);
    assert_eq!((got.len(), got[0].0), (2, "kubeletAuthorization"));
    assert!(got[0].1.contains("controller.nodeChecks"), "{}", got[0].1);
    // Only the control plane's own check: nobody saw it, so it is not assessed.
    assert_eq!(node_tally("AU-12", &[worker("a")]), (0, 0, 0));
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_node_controls_are_reported_listed_and_kept() {
    use diesel_migrations::MigrationHarness;
    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).expect("connect");
    c.run_pending_migrations(MIGRATIONS).expect("migrations");
    c.begin_test_transaction().unwrap();
    c.batch_execute(
        "DELETE FROM node_checks; DELETE FROM compliance_history; \
         DELETE FROM pod_details; DELETE FROM node_compute_latest; \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
           VALUES ('nc-1', '10.99.0.9', 'kg-nc', timezone('UTC', NOW()), 'n1', false, 'Deployment', 'nc');",
    )
    .unwrap();
    let (none, now) = (Exceptions::default(), Utc::now());
    let cis = framework("cis").unwrap();
    let gap = |v: &Value, id: &str| -> Option<String> {
        let l = v["frameworks"][0]["notAssessed"].as_array().unwrap();
        l.iter()
            .find(|g| g["id"] == id)
            .map(|g| g["reason"].to_string())
    };
    let control = |v: &Value, id: &str| -> Value {
        let l = v["frameworks"][0]["controls"].as_array().unwrap();
        l.iter()
            .find(|x| x["id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let off = report(&mut c, None, Some(cis), &none, now).unwrap();
    assert!(gap(&off, "4.2.1").unwrap().contains("nodeChecks.enabled"));
    assert_eq!(control(&off, "4.2.1"), Value::Null);
    for (n, st) in [("n1", "pass"), ("n2", "fail"), ("n3", "fail")] {
        sql_query(format!(
            "INSERT INTO node_checks VALUES ('primary', '{n}', '[\"kubelet\"]', \
             '{{\"kubeletAnonymousAuth\": {{\"status\": \"{st}\", \"detail\": \"why\"}}}}', timezone('UTC', NOW()))"
        ))
        .execute(&mut c)
        .unwrap();
    }
    let on = report(&mut c, None, Some(cis), &none, now).unwrap();
    let k = control(&on, "4.2.1");
    assert_eq!(
        (&k["status"], &k["counts"]),
        (&json!("failing"), &json!("nodes"))
    );
    assert_eq!((&k["pass"], &k["fail"]), (&json!(1), &json!(2)));
    assert_eq!(control(&on, "5.2.2")["counts"], "workloads");
    assert!(gap(&on, "1.2.1").unwrap().contains("provider"));
    let one = report(&mut c, Some("kg-nc"), Some(cis), &none, now).unwrap();
    assert!(gap(&one, "4.2.1").unwrap().contains("all namespaces"));

    // One failing node accepted, the other not; then both.
    let accept = |node: &str| {
        exceptions(json!([{
            "node": node, "checks": ["kubeletAnonymousAuth"], "reason": "r", "owner": "o",
            "expires": now.date_naive(),
        }]))
    };
    for (node, status, fail, accepted) in [("n2", "failing", 1, 1), ("*", "accepted", 0, 2)] {
        let ex = accept(node);
        let v = report(&mut c, None, Some(cis), &ex, now).unwrap();
        let k = control(&v, "4.2.1");
        assert_eq!(
            (&k["status"], &k["pass"], &k["fail"], &k["accepted"]),
            (&json!(status), &json!(1), &json!(fail), &json!(accepted)),
            "{node}"
        );
        assert_eq!(v["exceptions"][0]["accepted"], accepted);
        let check = v["checks"].as_array().unwrap().iter();
        let check = check.clone().find(|x| x["id"] == "kubeletAnonymousAuth");
        assert_eq!(check.unwrap()["accepted"], accepted);
    }
    let ex = accept("n2");
    let checks = ["kubeletAnonymousAuth"];
    let p = all_results(
        &mut c,
        None,
        &checks,
        Some("accepted"),
        true,
        None,
        9,
        &ex,
        now,
    )
    .unwrap();
    assert_eq!(p["items"].as_array().unwrap().len(), 1);
    assert_eq!(p["items"][0]["name"], "n2");
    assert_eq!(p["items"][0]["results"][0]["exception"]["owner"], "o");

    // Pages: the failing ones of a control, then everything, workloads first.
    let ids = cis
        .controls
        .iter()
        .find(|x| x.id == "4.2.1")
        .unwrap()
        .checks;
    let mut ask =
        |ns: Option<&str>, ids: &[&'static str], st, as_one, after: Option<&str>, limit| {
            let after = after.map(|a| parse_cursor(a).unwrap());
            all_results(&mut c, ns, ids, st, as_one, after, limit, &none, now).unwrap()
        };
    let p = ask(None, ids, Some("fail"), true, None, 1);
    assert_eq!(
        (&p["items"][0]["name"], &p["nextAfter"]),
        (&json!("n2"), &json!("node/n2"))
    );
    let p = ask(None, ids, Some("fail"), true, Some("node/n2"), 1);
    assert_eq!(
        (&p["items"][0]["name"], &p["nextAfter"]),
        (&json!("n3"), &Value::Null)
    );
    assert_eq!(
        ask(Some("kg-nc"), ids, None, true, None, 9)["items"],
        json!([])
    );
    let every: Vec<&'static str> = every_check().collect();
    let (mut after, mut names) = (None::<String>, vec![]);
    loop {
        let p = ask(None, &every, None, false, after.as_deref(), 1);
        for i in p["items"].as_array().unwrap() {
            names.push(format!(
                "{}/{}",
                i["namespace"].as_str().unwrap(),
                i["name"].as_str().unwrap()
            ));
        }
        match p["nextAfter"].as_str() {
            Some(a) => after = Some(a.into()),
            None => break,
        }
    }
    let nodes: Vec<&String> = names.iter().filter(|n| n.starts_with('/')).collect();
    assert_eq!(nodes, ["/(not seen)", "/n1", "/n2", "/n3"]);
    assert!(names.contains(&"kg-nc/nc".to_string()));

    // The nodes' software: a control of its own, from another report.
    let nist = framework("nist-800-190").unwrap();
    let software = nist.controls.iter().find(|x| x.id == "4.5.3").unwrap();
    let v = report(&mut c, None, Some(nist), &none, now).unwrap();
    assert!(gap(&v, "4.5.3").unwrap().contains("nodePackages"));
    c.batch_execute(
        "INSERT INTO node_package_lists (id, packages, total, not_compared, seen_at, matched_at, db_built, counts, findings) VALUES \
           ('l1', '[]', 3, 0, timezone('UTC', NOW()), timezone('UTC', NOW()), timezone('UTC', NOW()), \
            '{\"critical\":0,\"high\":1,\"medium\":0,\"low\":0,\"unknown\":0,\"kev\":0,\"urgent\":1}', '[]'); \
         INSERT INTO node_packages (cluster_id, node_name, os, kernel, source, complete, reason, list_id, updated_at) VALUES \
           ('primary', 'n1', '{}', '', 'dpkg', true, '', 'l1', timezone('UTC', NOW()));",
    )
    .unwrap();
    let v = report(&mut c, None, Some(nist), &none, now).unwrap();
    let k = control(&v, "4.5.3");
    // n2 and n3 were checked but sent no packages.
    assert_eq!(
        (&k["fail"], &k["unknown"], &k["counts"]),
        (&json!(1), &json!(2), &json!("nodes"))
    );
    let p = all_results(
        &mut c,
        None,
        software.checks,
        Some("fail"),
        true,
        None,
        9,
        &none,
        now,
    )
    .unwrap();
    assert_eq!(
        p["items"][0]["results"][0]["evidence"],
        "1 urgent vulnerability"
    );

    // History: with the cluster, not with a namespace.
    crate::compliance_history::record(&mut c, &none, now, 400).unwrap();
    let mut day = |ns| {
        let h = crate::compliance_history::history(&mut c, ns, cis, 9, now.date_naive()).unwrap();
        h["days"][0]["controls"].clone()
    };
    assert_eq!(day(None)["4.2.1"]["fail"], 2);
    assert_eq!(day(None)["1.2.1"], Value::Null);
    let ns = day(Some("kg-nc"));
    assert_eq!((&ns["4.2.1"], ns["5.2.2"].is_null()), (&Value::Null, false));
}

#[test]
fn missing_provenance_fails_only_where_it_was_looked_for() {
    let view = |states: &[&str]| -> SupplyChainView {
        let digests = states
            .iter()
            .map(|s| crate::workload_profile::SignatureView {
                container: "app".into(),
                digest: "sha256:0".into(),
                verdict: None,
                reason: None,
                signers: json!([]),
                signers_omitted: 0,
                provenance: s.to_string(),
                builds: json!([]),
                checked_at: None,
            })
            .collect();
        SupplyChainView {
            status: "configured",
            verdict: "unknown".into(),
            reason: None,
            container: None,
            digest: None,
            signers: json!([]),
            signers_omitted: 0,
            checked_at: None,
            counts: Default::default(),
            image_trust: None,
            digests,
            truncated: false,
        }
    };
    let status = |v: &SupplyChainView| provenance(Some(v)).status();
    assert_eq!(status(&view(&["verified", "verified"])), "pass");
    assert_eq!(status(&view(&["verified", "unknown"])), "unknown");
    assert_eq!(status(&view(&["none", "unknown"])), "fail");
    assert_eq!(status(&view(&["invalid"])), "fail");
    assert_eq!(status(&view(&[])), "unknown");
    let mut cut = view(&["verified"]);
    cut.truncated = true;
    assert_eq!(status(&cut), "unknown");
    let mut off = view(&["none"]);
    off.status = "not_configured";
    assert_eq!(status(&off), "unknown");
    assert_eq!(provenance(None).status(), "unknown");
}

#[test]
fn what_an_older_image_fails_counts_while_it_runs() {
    let pod = json!({ "volumeTypes": [], "sysctls": [], "automountServiceAccountToken": false });
    let good = profile("shop", pod.clone(), hardened());
    let mut bad = hardened();
    bad["privileged"] = json!(true);
    let mut p = good.clone();
    p.dimensions.pod_security.also_running =
        vec![profile("shop", pod, bad).dimensions.pod_security.analysis];
    p.dimensions.pod_security.all_compared = true;
    assert_eq!(evaluate(&good)["privileged"], Pass);
    let got = evaluate(&p);
    assert!(
        matches!(&got["privileged"], Fail(e) if e.contains("app") && e.contains("older image")),
        "{:?}",
        got["privileged"]
    );
    assert_eq!(got["readOnlyRootFilesystem"], Pass);
    p.dimensions.pod_security.all_compared = false;
    assert_eq!(evaluate(&p)["readOnlyRootFilesystem"].status(), "unknown");
    p.dimensions.pod_security.all_compared = true;
    // One nobody could read is not a pass.
    p.dimensions.pod_security.also_running[0].unevaluated_checks = vec!["sysctls"];
    assert_eq!(evaluate(&p)["sysctls"].status(), "unknown");
}

#[test]
fn a_sidecar_nobody_measured_is_not_a_memory_limit_that_was_seen() {
    let mut p = profile(
        "shop",
        json!({ "volumeTypes": [], "sysctls": [] }),
        hardened(),
    );
    let view = |name: &str| crate::workload_profile::ComputeView {
        pod: "a-1".into(),
        container: name.into(),
        cpu_request_millis: None,
        cpu_limit_millis: None,
        mem_request_bytes: None,
        mem_limit_bytes: Some(1 << 20),
        cpu_usage_millis: 0.0,
        mem_working_set_bytes: 0,
        oom_kills: 0,
        throttled_ratio: 0.0,
        updated_at: Utc::now(),
    };
    p.dimensions.compute.containers = vec![view("app")];
    assert_eq!(evaluate(&p)["memoryLimit"], Pass);
    let mut sidecar = container("proxy", hardened());
    sidecar.kind = "init".into();
    let all = [container("app", hardened()), sidecar];
    let pod: PodSecurity = serde_json::from_value(json!({ "volumeTypes": [] })).unwrap();
    let mut a = analyse("Deployment", Some(&pod), &all);
    a.unreported_containers = Some(0);
    p.dimensions.pod_security.analysis = a;
    // One that ran before the others and is done.
    assert_eq!(evaluate(&p)["memoryLimit"], Pass);
    let mut image = crate::workload_profile::test_image("proxy");
    image.running = vec![crate::workload_profile::DigestView {
        digest: "sha256:b".into(),
        image_ref: "proxy:1".into(),
        state: Some("running".into()),
        state_reason: None,
        ran_as_init: false,
        last_pod_name: None,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
    }];
    p.dimensions.images.containers = vec![image];
    assert_eq!(evaluate(&p)["memoryLimit"].status(), "unknown");
    p.dimensions.compute.containers.push(view("proxy"));
    assert_eq!(evaluate(&p)["memoryLimit"], Pass);
}
