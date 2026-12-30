use super::*;
use diesel::connection::SimpleConnection;

fn body(node: &str, packages: Value) -> Ingest {
    serde_json::from_value(json!({
        "node_name": node, "os": { "id": "debian", "version": "12", "name": "Debian 12" },
        "kernel": "6.1.0", "source": "dpkg", "status": "complete", "packages": packages,
    }))
    .unwrap()
}

fn finding(id: &str, package: &str, severity: &str, kev: bool, epss: Option<f64>) -> Value {
    json!({ "id": id, "package": { "name": package, "version": "1" }, "severity": severity,
            "kev": kev, "epss": epss, "primary_url": "https://example.org/x" })
}

fn found(v: Vec<Value>) -> Findings {
    serde_json::from_value(json!({
        "db_built": "2026-12-28T01:02:03Z", "scanner": "grype 1", "vulnerabilities": v,
    }))
    .unwrap()
}

#[test]
fn equal_packages_in_another_order_are_the_same_list() {
    let a = json!({ "name": "a", "version": "1", "purl": "pkg:deb/debian/a@1" });
    let b = json!({ "name": "b" });
    let x = sanitise(body("n", json!([a, b, a]))).unwrap();
    let y = sanitise(body("n", json!([b, a]))).unwrap();
    assert_eq!(x.packages, y.packages);
    assert_eq!(x.packages.len(), 2);
}

#[test]
fn a_bad_report_is_refused_and_a_nameless_package_is_not_hidden() {
    assert!(sanitise(body(" ", json!([]))).is_err());
    assert!(sanitise(body(&"n".repeat(254), json!([]))).is_err());
    let many: Vec<_> = (0..=MAX_PACKAGES).map(|_| json!({ "name": "a" })).collect();
    assert!(sanitise(body("n", json!(many))).is_err());
    let i = sanitise(body("n", json!([{ "name": "" }, { "name": "a" }]))).unwrap();
    assert_eq!((i.status.as_str(), i.packages.len()), ("partial", 1));
}

#[test]
fn the_most_urgent_findings_come_first() {
    let (c, f) = settle(
        serde_json::from_value(json!([
            finding("CVE-1", "a", "LOW", false, None),
            finding("CVE-2", "a", "CRITICAL", false, Some(0.1)),
            finding("CVE-3", "a", "CRITICAL", false, Some(0.9)),
            finding("CVE-4", "a", "MEDIUM", true, None),
            finding("CVE-5", "a", "NONE", false, Some(7.0)),
            finding("CVE-6", "a", "surprising", false, None),
            finding("CVE-3", "a", "CRITICAL", false, Some(0.9)),
        ]))
        .unwrap(),
    );
    let ids: Vec<_> = f.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["CVE-4", "CVE-3", "CVE-2", "CVE-1", "CVE-5", "CVE-6"]);
    assert_eq!(
        (c.critical, c.medium, c.low, c.unknown, c.kev),
        (2, 1, 2, 1, 1)
    );
    assert_eq!(f[4].epss, None);
    assert_eq!(c.urgent, Some(3));
}

#[test]
fn a_high_one_is_urgent_only_with_a_fix() {
    let urgent = |severity: &str, fix: &str, epss| {
        let mut v = finding("CVE-1", "a", severity, false, epss);
        v["fixed_version"] = json!(fix);
        let (_, f) = settle(vec![serde_json::from_value(v).unwrap()]);
        f[0].urgent
    };
    assert!(urgent("HIGH", "2", None));
    assert!(!urgent("HIGH", "", None));
    assert!(urgent("CRITICAL", "", None));
    assert!(!urgent("MEDIUM", "2", Some(0.09)));
    assert!(urgent("LOW", "", Some(0.5)));
}

#[test]
fn only_a_secure_link_is_kept() {
    let mut v = finding("CVE-1", "a", "LOW", false, None);
    v["primary_url"] = json!("javascript:alert(1)");
    let (_, f) = settle(vec![serde_json::from_value(v).unwrap()]);
    assert_eq!(f[0].url, "");
}

fn live_conn() -> PgConnection {
    use diesel_migrations::MigrationHarness;
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut conn = PgConnection::establish(&url).expect("connect");
    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("db/migrations");
    conn.run_pending_migrations(MIGRATIONS).expect("migrations");
    conn.begin_test_transaction().unwrap();
    conn.batch_execute("DELETE FROM node_packages; DELETE FROM node_package_lists;")
        .unwrap();
    conn
}

#[test]
fn a_newer_kernel_that_does_not_run_is_named() {
    let newer = |running: &str, installed: &[(&str, &str)]| {
        let installed: Vec<_> = installed
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        newer_kernel(running, &installed)
    };
    let some = |s: &str| Some(s.to_string());
    let deb = [
        ("linux-image-6.1.0-9-amd64", "6.1.27-1"),
        ("linux-image-6.1.0-28-amd64", "6.1.119-1"),
        ("linux-image-6.1.0-10-amd64", "6.1.38-1"),
        ("linux-image-6.1.0-31-cloud-amd64", "6.1.128-1"),
    ];
    assert_eq!(newer("6.1.0-9-amd64", &deb), some("6.1.0-28-amd64"));
    assert_eq!(newer("6.1.0-28-amd64", &deb), None);
    assert_eq!(newer("6.1.0-32-amd64", &deb), None, "one that was removed");
    let ubuntu = [("linux-image-unsigned-6.8.0-51-generic", "6.8.0-51.52")];
    assert_eq!(newer("6.8.0-45-generic", &ubuntu), some("6.8.0-51-generic"));
    let rpm = [
        ("kernel-core", "5.14.0-427.el9"),
        ("kernel-core", "0:5.14.0-427.13.1.el9_4"),
    ];
    assert_eq!(
        newer("5.14.0-427.el9.x86_64", &rpm),
        some("5.14.0-427.13.1.el9_4")
    );
    assert_eq!(newer("5.14.0-427.13.1.el9_4.x86_64", &rpm), None);
    assert_eq!(newer("5.14.0-427.el9.aarch64+64k", &rpm), None);
    let amazon = [("kernel", "6.1.119-129.201.amzn2023")];
    assert_eq!(
        newer("6.1.79-99.164.amzn2023.x86_64", &amazon),
        some("6.1.119-129.201.amzn2023")
    );
    // Nothing to go by.
    assert_eq!(newer("", &deb), None);
    assert_eq!(newer("6.12.4-talos", &[]), None);
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_a_kernel_that_waits_for_a_restart() {
    let mut conn = live_conn();
    let c = &mut conn;
    let mut put = |node: &str, kernel: &str| {
        let p = json!([
            { "name": "linux-image-6.1.0-28-amd64", "version": "6.1.119-1" },
            { "name": "linux-image-amd64", "version": "6.1.200-1" },
            { "name": "kernel-headers", "version": "9.9.9-1" },
        ]);
        let mut b = body(node, p);
        b.kernel = kernel.into();
        store(c, &sanitise(b).unwrap()).unwrap()
    };
    put("n1", "6.1.0-9-amd64");
    put("n2", "6.1.0-28-amd64");
    let n = read(c, None, Utc::now()).unwrap();
    assert_eq!(n[0].newer_kernel.as_deref(), Some("6.1.0-28-amd64"));
    assert_eq!(n[1].newer_kernel, None);
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_node_packages_are_stored_and_compared_once() {
    let mut conn = live_conn();
    let c = &mut conn;
    let put = |c: &mut PgConnection, node: &str, p: Value| {
        store(c, &sanitise(body(node, p)).unwrap()).unwrap()
    };
    let a = json!({ "name": "a", "version": "1", "purl": "pkg:deb/debian/a@1" });
    let b = json!({ "name": "b", "version": "2" });
    put(c, "n1", json!([a, b]));
    put(c, "n2", json!([b, a]));
    let due = lists(c).unwrap();
    assert_eq!(due.len(), 1, "both nodes have the same list");
    assert!(due[0].matched_at.is_none());

    // Not compared is not the same as nothing found.
    let now = Utc::now();
    let n = &read(c, None, now).unwrap()[0];
    assert_eq!((n.packages, n.not_compared, n.counts.clone()), (2, 1, None));

    let id = due[0].id.clone();
    let v = found(vec![finding("CVE-1", "a", "HIGH", false, None)]);
    assert!(store_findings(c, &id, v).unwrap());
    assert!(!store_findings(c, "other", found(vec![])).unwrap());
    let d = detail(c, "n2", now).unwrap().unwrap();
    assert_eq!(d.node.counts.as_ref().unwrap().high, 1);
    assert_eq!((d.findings.len(), d.total_findings), (1, 1));
    assert_eq!(d.not_compared_packages, ["b 2"]);
    assert_eq!(
        d.node.db_built.unwrap().to_rfc3339(),
        "2026-12-28T01:02:03+00:00"
    );
    assert!(detail(c, "n9", now).unwrap().is_none());

    // The same report again keeps the findings; a changed one has none yet.
    put(c, "n1", json!([a, b]));
    put(c, "n2", json!([a]));
    let nodes = read(c, None, now).unwrap();
    assert!(nodes[0].counts.is_some() && nodes[1].counts.is_none());

    // Lists nobody uses go, but not at once; so do nodes that are gone.
    c.batch_execute(
        "UPDATE node_packages SET updated_at = updated_at - interval '49 hours' WHERE node_name = 'n1'; \
         UPDATE node_package_lists SET seen_at = seen_at - interval '2 hours';",
    )
    .unwrap();
    put(c, "n2", json!([a]));
    let nodes = read(c, None, now).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(lists(c).unwrap().len(), 1);
    assert!(
        !store_findings(c, &id, found(vec![])).unwrap(),
        "the old list is gone"
    );
    assert!(read(c, None, now + chrono::Duration::hours(14)).unwrap()[0].stale);
}
