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
    let v = view(reports, &[], Utc::now());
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

/// The evaluator's test sends this same file.
fn managed() -> ManagedIngest {
    serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/managed-cluster-post.json"
    ))
    .unwrap()
}

#[test]
fn a_provider_answers_for_the_control_plane_and_not_for_the_nodes() {
    let (row, results) = sanitise_managed(managed()).unwrap();
    assert_eq!((row.as_str(), results.len()), ("EKS cluster prod", 3));
    let m = NodeReport {
        node: row,
        components: vec![PROVIDER.into()],
        results: results.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        updated_at: Utc::now().naive_utc(),
    };
    let all = [report("w", 1, &[KUBELET], &[("kubeletFiles", "pass")]), m];
    assert_eq!(status(&all, "apiServerAuditLog"), ("passing", 1, 0, 0));
    assert_eq!(status(&all, "apiServerEncryption"), ("unknown", 0, 0, 1));
    assert_eq!(status(&all, "cloudApiEndpoint"), ("failing", 0, 1, 0));
    // It does not say, and it is not a kubelet.
    assert_eq!(status(&all, "cloudPrivateNodes"), ("notSeen", 0, 0, 0));
    assert_eq!(status(&all, "kubeletFiles"), ("passing", 1, 0, 0));
    let v = view(&all, &[], Utc::now());
    assert_eq!((v.nodes.len(), v.nodes[0].name.as_str()), (1, "w"));
    assert_eq!(v.managed_cluster.unwrap().name, "EKS cluster prod");
    let mut old = all;
    old[1].updated_at -= Duration::hours(3);
    assert_eq!(status(&old, "apiServerAuditLog"), ("unknown", 0, 0, 1));
}

#[test]
fn neither_can_speak_for_the_other() {
    let with = |f: &dyn Fn(&mut ManagedIngest)| {
        let mut i = managed();
        f(&mut i);
        sanitise_managed(i)
    };
    let o = Outcome {
        status: Status::Pass,
        detail: String::new(),
    };
    let kubelet = with(&|i| {
        i.checks.insert("kubeletFiles".into(), o.clone());
    });
    assert_eq!(kubelet.unwrap().1.len(), 3);
    assert!(with(&|i| i.provider = "eks".into()).is_none());
    assert!(with(&|i| i.name = " ".into()).is_none());
    assert!(with(&|i| i.name = "a\nb".into()).is_none());
    let node = |name: &str| {
        sanitise(Ingest {
            node_name: name.into(),
            components: vec![PROVIDER.into(), KUBELET.into()],
            checks: BTreeMap::from([("cloudApiEndpoint".into(), o.clone())]),
        })
    };
    assert_eq!(
        node("w"),
        Some(("w".into(), vec![KUBELET], BTreeMap::new()))
    );
    assert_eq!(node("EKS cluster prod"), None);
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_a_managed_cluster_has_one_row_and_needs_its_token() {
    use actix_web::{test as atest, App};
    use diesel::connection::SimpleConnection;
    use diesel_migrations::MigrationHarness;
    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&url).unwrap();
    conn.run_pending_migrations(MIGRATIONS).unwrap();
    let clean = "DELETE FROM node_checks WHERE node_name LIKE '%kgtest-managed%'";
    conn.batch_execute(clean).unwrap();
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::<PgConnection>::new(url))
        .unwrap();
    let auth = crate::auth::AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_INGEST" => Some("ingest-token-0123456789".to_string()),
        "BROKER_TOKEN_RBAC" => Some("rbac-token-0123456789".to_string()),
        _ => None,
    })
    .unwrap();
    let app = atest::init_service(
        App::new()
            .app_data(web::Data::new(pool))
            .app_data(web::Data::new(auth))
            .wrap(actix_web::middleware::from_fn(crate::auth::authenticate))
            .service(add_managed_cluster),
    )
    .await;
    for (token, name, code) in [
        ("ingest-token-0123456789", "kgtest-managed-a", 403),
        ("rbac-token-0123456789", "kgtest-managed-a", 200),
        ("rbac-token-0123456789", "kgtest-managed-b", 200),
        ("rbac-token-0123456789", "kgtest-managed-b", 200),
    ] {
        let body = json!({ "provider": "GKE", "name": name,
            "checks": { "cloudApiEndpoint": { "status": "pass", "detail": "x" } } });
        let req = atest::TestRequest::post()
            .uri("/cloud/cluster")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request();
        let got = match atest::try_call_service(&app, req).await {
            Ok(r) => r.status(),
            Err(e) => e.as_response_error().status_code(),
        };
        assert_eq!(got, code, "{name}");
    }
    let rows: Vec<_> = read(&mut conn).unwrap();
    let rows: Vec<&str> = rows
        .iter()
        .filter(|r| r.managed())
        .map(|r| r.node.as_str())
        .collect();
    assert_eq!(rows, ["GKE cluster kgtest-managed-b"]);
    conn.batch_execute(clean).unwrap();
}

#[test]
fn failing_nodes_are_named_first_and_the_list_is_bounded() {
    const ID: &str = "kubeletFiles";
    let mut all: Vec<_> = (0..60)
        .map(|i| report(&format!("n{i:02}"), 1, &[KUBELET], &[(ID, "pass")]))
        .collect();
    all.push(report("z", 1, &[KUBELET], &[(ID, "fail")]));
    let v = view(&all, &[], Utc::now());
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

/// The controller lists them by hand as well, and the evaluator its own.
#[test]
fn the_controller_has_the_same_checks() {
    let src = include_str!("../../controller/src/node_checks.rs");
    let ids = &src[src.find("fn ids(").unwrap()..];
    let ids = &ids[..ids.find("\n}\n").unwrap()];
    let judge = include_str!("../../evaluator/pkg/managedcluster/judge.go");
    let judge = &judge[judge.find("apiEndpoint ").unwrap()..];
    let judge = &judge[..judge.find("\n)\n").unwrap()];
    let (cloud, own): (Vec<&Check>, Vec<_>) = CHECKS.iter().partition(|c| c.component == PROVIDER);
    for c in &own {
        assert!(ids.contains(&format!("\"{}\"", c.id)), "{}", c.id);
    }
    assert_eq!(ids.matches('"').count(), own.len() * 2);
    for id in cloud.iter().map(|c| c.id).chain(ANSWERED) {
        assert!(judge.contains(&format!("\"{id}\"")), "{id}");
    }
    assert_eq!(
        judge.matches('"').count(),
        (cloud.len() + ANSWERED.len()) * 2
    );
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

#[test]
fn a_node_that_was_not_checked_is_unknown() {
    let good = Outcome {
        status: Status::Pass,
        detail: "".into(),
    };
    let one = NodeReport {
        node: "a".into(),
        components: vec!["kubelet".into()],
        results: BTreeMap::from([("kubeletAnonymousAuth".to_string(), good)]),
        updated_at: Utc::now().naive_utc(),
    };
    let c = find("kubeletAnonymousAuth").unwrap();
    let seen = ["a".to_string(), "b".to_string()];
    let got = per_node(c, &[one], &seen, Utc::now());
    let got: Vec<_> = got.iter().map(|n| (n.node.as_str(), n.status)).collect();
    assert_eq!(got, [("a", Status::Pass), ("b", Status::Unknown)]);
    assert!(per_node(c, &[], &seen, Utc::now()).is_empty(), "off");
}
