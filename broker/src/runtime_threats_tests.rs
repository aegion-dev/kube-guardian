use super::*;
use diesel::connection::SimpleConnection;

fn now() -> DateTime<Utc> {
    "2026-12-28T12:00:00Z".parse().unwrap()
}

/// `path` first seen `first` hours and last seen `last` hours ago in a
/// container that has run for 100 hours.
fn ran(container: &str, path: &str, first: i64, last: i64) -> Program {
    let ago = |h| now().naive_utc() - Duration::hours(h);
    Program {
        container: container.into(),
        name: path.rsplit('/').next().unwrap().to_lowercase(),
        path: path.into(),
        paths: 1,
        since: ago(100),
        first_seen: ago(first),
        last_seen: ago(last),
    }
}

fn kinds(p: &[Program]) -> Vec<(String, &'static str)> {
    detect(p, vec![], now())
        .1
        .into_iter()
        .map(|f| (f.id, f.severity))
        .collect()
}

#[test]
fn hostile_programs_fire_whenever_they_ran() {
    assert_eq!(
        kinds(&[
            ran("app", "/tmp/xmrig", 100, 90),
            ran("app", "/usr/bin/NMAP", 100, 1),
            ran("side", "/usr/bin/nmapper", 1, 1),
        ]),
        [
            ("runtime.attackTool/app".to_string(), "high"),
            ("runtime.malware/app".to_string(), "critical"),
        ]
    );
}

#[test]
fn a_dual_use_tool_fires_only_when_it_is_late_and_recent() {
    assert!(kinds(&[ran("app", "/usr/bin/nc", 100, 1)]).is_empty());
    assert!(kinds(&[ran("app", "/usr/bin/nc", 77, 1)]).is_empty());
    assert_eq!(
        kinds(&[ran("app", "/usr/bin/nc", 76, 1)]),
        [("runtime.lateTool/app".to_string(), "medium")]
    );
    let mut old = ran("app", "/usr/bin/nc", 200, 169);
    old.since -= Duration::hours(1000);
    assert!(kinds(&[old]).is_empty());
}

#[test]
fn programs_are_merged_listed_newest_first_and_counted() {
    let mut p: Vec<Program> = ATTACK_TOOLS
        .iter()
        .enumerate()
        .map(|(i, n)| ran("app", &format!("/tmp/{n}"), 60 - i as i64, 1))
        .collect();
    // The same program on a second digest: the oldest one now.
    p.push(ran("app", &format!("/tmp/{}", ATTACK_TOOLS[23]), 90, 0));
    let (v, f) = detect(&p, vec![], now());
    assert!(v.evaluated);
    assert_eq!(
        (v.items[0].programs.len(), v.items[0].programs_total),
        (20, ATTACK_TOOLS.len())
    );
    assert_eq!(v.items[0].programs[0].name, ATTACK_TOOLS[22]);
    assert_eq!(
        f[0].title,
        format!(
            "Container app ran an attack tool: /tmp/{}, /tmp/{}, /tmp/{} and 21 more",
            ATTACK_TOOLS[22], ATTACK_TOOLS[21], ATTACK_TOOLS[20]
        )
    );
}

#[test]
fn a_capture_gap_is_not_a_clean_result() {
    let gap = NotEvaluated {
        kind: "runtime",
        container: None,
        reason: "no_inventory".into(),
    };
    let (v, f) = detect(&[], vec![gap], now());
    assert!(!v.evaluated && v.items.is_empty() && f.is_empty());
}

#[test]
fn lists_are_lowercase_and_do_not_overlap() {
    let all = [MALWARE, ATTACK_TOOLS, DUAL_USE].concat();
    let unique: std::collections::BTreeSet<_> = all.iter().collect();
    assert_eq!(unique.len(), all.len());
    assert!(all.iter().all(|n| *n == n.to_lowercase()));
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_reads_only_current_digests_and_watched_programs() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    const NS: &str = "threats-live";
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).unwrap();
    c.run_pending_migrations(M).unwrap();
    let clean = format!("DELETE FROM runtime_executables WHERE pod_namespace = '{NS}'");
    c.batch_execute(&clean).unwrap();
    for (digest, kind, path, first) in [
        ("now", "exec", "/app/server", 90),
        ("now", "exec", "/usr/bin/nc", 2),
        ("now", "exec", "/usr/bin/xmrig", 3),
        ("now", "exec", "/usr/bin/ls", 1),
        ("now", "exec", "/usr/bin/socat", 90),
        ("now", "exec", "/data/socat", 2),
        ("now", "exec", "/usr/bin/telnet", 90),
        ("now", "exec", "/memfd:Kinsing", 1),
        ("now", "exec", "john", 1),
        ("now", "lib", "/usr/lib/nmap", 1),
        ("old", "exec", "/usr/bin/nmap", 99),
    ] {
        c.batch_execute(&format!(
            "INSERT INTO runtime_executables (pod_namespace, workload_kind, workload_name, \
                container_name, image_digest, kind, path, source, origin, first_seen, last_seen) \
             VALUES ('{NS}', 'Deployment', 'web', 'app', '{digest}', '{kind}', '{path}', 'ebpf', \
                'image', timezone('UTC', now()) - interval '{first} hours', timezone('UTC', now()))"
        ))
        .unwrap();
    }
    // A flood of other watched programs hides nothing.
    c.batch_execute(&format!(
        "INSERT INTO runtime_executables (pod_namespace, workload_kind, workload_name, \
            container_name, image_digest, kind, path, source, origin, first_seen, last_seen) \
         SELECT '{NS}', 'Deployment', 'web', 'app', 'now', 'exec', '/tmp/' || i || '/hydra', 'ebpf', \
            'image', timezone('UTC', now()), timezone('UTC', now()) FROM generate_series(1, 3000) i"
    ))
    .unwrap();
    let key = Key {
        namespace: NS.into(),
        kind: "Deployment".into(),
        name: "web".into(),
    };
    let got = load(&mut c, &key, &[("app".into(), "now".into())]).unwrap();
    let names: Vec<_> = got.iter().map(|p| (p.name.as_str(), p.paths)).collect();
    assert_eq!(
        names,
        [
            ("hydra", 3000),
            ("john", 1),
            ("kinsing", 1),
            ("nc", 1),
            ("socat", 1),
            ("xmrig", 1)
        ]
    );
    assert_eq!(got[4].path, "/data/socat");
    let ids: Vec<_> = detect(&got, vec![], Utc::now())
        .1
        .into_iter()
        .map(|f| f.id)
        .collect();
    assert_eq!(
        ids,
        [
            "runtime.attackTool/app",
            "runtime.lateTool/app",
            "runtime.malware/app"
        ]
    );
    assert!(load(&mut c, &key, &[]).unwrap().is_empty());
    c.batch_execute(&clean).unwrap();
}
