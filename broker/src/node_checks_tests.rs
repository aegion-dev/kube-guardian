use super::*;
use chrono::Duration;

fn report(node: &str, age_mins: i64, components: &[&str], results: &[(&str, &str)]) -> NodeReport {
    NodeReport {
        node: node.into(),
        components: components.iter().map(|c| c.to_string()).collect(),
        results: results
            .iter()
            .map(|(k, s)| {
                let o = json!({ "status": s, "detail": "why" });
                (k.to_string(), serde_json::from_value(o).unwrap())
            })
            .collect(),
        updated_at: (Utc::now() - Duration::minutes(age_mins)).naive_utc(),
    }
}

fn status(reports: &[NodeReport], id: &str) -> (&'static str, usize, usize, usize) {
    let v = view(reports, Utc::now());
    let c = v.checks.iter().find(|c| c.id == id).unwrap();
    (c.status, c.pass, c.fail, c.unknown)
}

#[test]
fn a_check_passes_only_when_every_node_passed_recently() {
    const ID: &str = "kubeletReadOnlyPort";
    let ok = |n: &str, age| report(n, age, &[KUBELET], &[(ID, "pass")]);
    assert_eq!(status(&[], ID), ("notSeen", 0, 0, 0));
    assert_eq!(
        status(&[ok("a", 1), ok("b", 119)], ID),
        ("passing", 2, 0, 0)
    );
    assert_eq!(
        status(&[ok("a", 1), ok("b", 121)], ID),
        ("unknown", 1, 0, 1)
    );
    let bad = report("c", 1, &[KUBELET], &[(ID, "fail")]);
    assert_eq!(status(&[ok("a", 1), bad], ID), ("failing", 1, 1, 0));
    // A status from a newer controller, and none from an older one.
    let odd = report("c", 1, &[KUBELET], &[(ID, "warn")]);
    assert_eq!(status(&[ok("a", 1), odd], ID), ("unknown", 1, 0, 1));
    let none = report("c", 1, &[], &[]);
    assert_eq!(status(&[ok("a", 1), none], ID), ("unknown", 1, 0, 1));
}

#[test]
fn a_control_plane_nobody_reported_is_not_seen() {
    const ID: &str = "etcdPeerAuth";
    let worker = report("w", 1, &[KUBELET], &[]);
    assert_eq!(
        status(std::slice::from_ref(&worker), ID),
        ("notSeen", 0, 0, 0)
    );
    // The worker has no etcd, so it is not counted.
    let plane = report("p", 1, &[KUBELET, ETCD], &[(ID, "pass")]);
    assert_eq!(status(&[worker.clone(), plane], ID), ("passing", 1, 0, 0));
    let older = report("p", 1, &[KUBELET, ETCD], &[]);
    assert_eq!(status(&[worker, older], ID), ("unknown", 0, 0, 1));
}

#[test]
fn failing_nodes_are_named_first_and_the_list_is_bounded() {
    const ID: &str = "kubeletFiles";
    let mut all: Vec<_> = (0..60)
        .map(|i| report(&format!("n{i:02}"), 1, &[KUBELET], &[(ID, "pass")]))
        .collect();
    all.push(report("z", 1, &[KUBELET], &[(ID, "fail")]));
    let v = view(&all, Utc::now());
    let c = v.checks.iter().find(|c| c.id == ID).unwrap();
    assert_eq!((c.pass, c.fail, c.nodes.len()), (60, 1, MAX_NAMED));
    assert_eq!(c.nodes[0].node, "z");
}

#[test]
fn ingest_keeps_only_what_is_known() {
    let i = |v| sanitise(serde_json::from_value(v).unwrap());
    assert!(i(json!({ "node_name": " ", "checks": {} })).is_none());
    assert!(i(json!({ "node_name": "n".repeat(254), "checks": {} })).is_none());
    let (node, components, checks) = i(json!({
        "node_name": "n1", "components": ["etcd", "other", "kubelet", "etcd"],
        "checks": {
            "etcdPeerAuth": { "status": "pass", "detail": "x".repeat(5000) },
            "somethingNew": { "status": "pass" },
        },
    }))
    .unwrap();
    assert_eq!((node.as_str(), components), ("n1", vec![KUBELET, ETCD]));
    assert_eq!(checks.len(), 1);
    assert!(checks["etcdPeerAuth"].detail.len() < 1000);
}

/// The controller lists them by hand as well.
#[test]
fn the_controller_has_the_same_checks() {
    let src = include_str!("../../controller/src/node_checks.rs");
    let ids = &src[src.find("fn ids(").unwrap()..];
    let ids = &ids[..ids.find("\n}\n").unwrap()];
    for c in &CHECKS {
        assert!(ids.contains(&format!("\"{}\"", c.id)), "{}", c.id);
    }
    assert_eq!(ids.matches('"').count(), CHECKS.len() * 2);
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_node_checks_replace_and_forget() {
    use diesel::connection::SimpleConnection;
    use diesel_migrations::MigrationHarness;
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).expect("connect");
    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("db/migrations");
    c.run_pending_migrations(MIGRATIONS).expect("migrations");
    c.begin_test_transaction().unwrap();
    c.batch_execute(
        "DELETE FROM node_checks; INSERT INTO node_checks VALUES \
         ('primary', 'gone', '[]', '{}', timezone('UTC', NOW()) - interval '25 hours');",
    )
    .unwrap();
    let put = |c: &mut PgConnection, status: &str| {
        let body = json!({ "node_name": "n1", "components": ["kubelet"],
            "checks": { "kubeletFiles": { "status": status, "detail": "d" } } });
        let (n, k, r) = sanitise(serde_json::from_value(body).unwrap()).unwrap();
        upsert(c, &n, &k, &r).unwrap();
        read(c).unwrap()
    };
    assert_eq!(
        status(&put(&mut c, "fail"), "kubeletFiles"),
        ("failing", 0, 1, 0)
    );
    let rows = put(&mut c, "pass");
    assert_eq!(rows.len(), 1, "the node that is gone was removed");
    assert_eq!(status(&rows, "kubeletFiles"), ("passing", 1, 0, 0));
}
