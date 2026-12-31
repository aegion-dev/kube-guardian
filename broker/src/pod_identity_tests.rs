//! Two pods of one name in two namespaces, as a StatefulSet installed twice
//! makes them, and a third pod beside them.

use crate::add::{create_pod_syscalls, mark_pod_as_dead, upsert_pod_details};
use crate::get::{pod_details, pod_name, pod_syscalls_by_name, pod_traffic_by_name, Found, Page};
use crate::namespace_limit::Only;
use crate::{PodDetail, PodInputSyscalls};
use actix_web::web::Json;
use diesel::connection::SimpleConnection;
use diesel::{Connection, PgConnection};
use diesel_migrations::MigrationHarness;
use serde_json::json;

const M: diesel_migrations::EmbeddedMigrations =
    diesel_migrations::embed_migrations!("./db/migrations");

fn conn() -> PgConnection {
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut conn = PgConnection::establish(&url).unwrap();
    conn.run_pending_migrations(M).unwrap();
    conn
}

fn pod(ns: &str, name: &str, ip: &str) -> Json<PodDetail> {
    Json(
        serde_json::from_value(json!({
            "pod_name": name, "pod_ip": ip, "pod_namespace": ns, "node_name": "n1",
            "is_dead": false, "time_stamp": "2026-12-31T00:00:00",
            "pod_obj": {"metadata": {"labels": {"env": ns}}, "spec": {}},
            "workload_kind": "StatefulSet", "workload_name": "twin",
        }))
        .unwrap(),
    )
}

fn calls(ns: &str, name: &str, calls: &[&str]) -> PodInputSyscalls {
    serde_json::from_value(json!({
        "pod_name": name, "pod_namespace": ns, "syscalls": calls, "arch": "x86_64",
        "time_stamp": "2026-12-31T00:00:00",
    }))
    .unwrap()
}

fn one<T>(f: Found<T>) -> T {
    match f {
        Found::One(t) => t,
        Found::Nothing => panic!("nothing found"),
        Found::Several(ns) => panic!("several: {ns:?}"),
        Found::Cannot(why) => panic!("{why}"),
    }
}

fn several<T>(f: Found<T>) -> Vec<String> {
    match f {
        Found::Several(ns) => ns,
        _ => panic!("the name alone was enough"),
    }
}

#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_pods_of_one_name_are_kept_apart() {
    let mut conn = conn();
    conn.begin_test_transaction().unwrap();
    let c = &mut conn;
    c.batch_execute("DELETE FROM pod_details; DELETE FROM pod_syscalls; DELETE FROM pod_traffic;")
        .unwrap();
    let all = Only::default();

    upsert_pod_details(c, pod("prod", "twin-0", "10.9.0.1")).unwrap();
    upsert_pod_details(c, pod("staging", "twin-0", "10.9.0.2")).unwrap();
    upsert_pod_details(c, pod("prod", "other-0", "10.9.0.3")).unwrap();
    // The same pod again is one record.
    upsert_pod_details(c, pod("prod", "twin-0", "10.9.0.4")).unwrap();
    let list = |c: &mut PgConnection, limit, after: Option<(&str, &str)>| -> Vec<String> {
        let page = Page {
            limit,
            after: after.map(|(a, b)| (a.into(), b.into())),
        };
        let rows = pod_details(c, true, &Only::default(), &page).unwrap();
        rows.unwrap()
            .into_iter()
            .map(|p| format!("{}/{}", p.pod_namespace.unwrap(), p.pod_name))
            .collect()
    };
    let every = ["prod/other-0", "prod/twin-0", "staging/twin-0"];
    assert_eq!(list(c, None, None), every);
    assert_eq!(
        list(c, Some(1), None),
        every[..2],
        "one more, to know of it"
    );
    assert_eq!(list(c, Some(1), Some(("prod", "other-0"))), every[1..]);
    assert_eq!(list(c, Some(1), Some(("prod", "twin-0"))), every[2..]);

    let get = pod_name(c, "twin-0", Some("prod"), &all).unwrap();
    assert_eq!(one(get).pod_ip, "10.9.0.4");
    assert_eq!(
        several(pod_name(c, "twin-0", None, &all).unwrap()),
        ["prod", "staging"]
    );
    // Someone who may see one of the two is not told of the other.
    let mine = Only::these(&["staging"]);
    let get = pod_name(c, "twin-0", None, &mine).unwrap();
    assert_eq!(one(get).pod_ip, "10.9.0.2");
    assert!(matches!(
        pod_name(c, "twin-0", Some("prod"), &mine).unwrap(),
        Found::Nothing
    ));

    let batch = vec![
        calls("prod", "twin-0", &["read", "write"]),
        calls("staging", "twin-0", &["ptrace"]),
        calls("prod", "other-0", &["close"]),
    ];
    create_pod_syscalls(c, Json(batch)).unwrap();
    create_pod_syscalls(c, Json(vec![calls("prod", "twin-0", &["read", "openat"])])).unwrap();
    let mut of = |ns: &str| {
        let rows = pod_syscalls_by_name(c, "twin-0", Some(ns), &all).unwrap();
        one(rows)[0].syscalls.clone()
    };
    assert_eq!(
        (of("prod"), of("staging")),
        ("close,openat,read,write".into(), "ptrace".into())
    );
    let rows = pod_syscalls_by_name(c, "twin-0", None, &all).unwrap();
    assert_eq!(several(rows), ["prod", "staging"]);
    let rows = pod_syscalls_by_name(c, "nobody", None, &all).unwrap();
    assert!(one(rows).is_empty());
    // A Controller before 1.18.0 says '' for the namespace: fine while one pod
    // has the name, and nobody's when two do.
    let old = vec![
        calls("", "other-0", &["close", "dup"]),
        calls("", "twin-0", &["reboot"]),
        calls("", "nobody", &["reboot"]),
    ];
    create_pod_syscalls(c, Json(old)).unwrap();
    let rows = one(pod_syscalls_by_name(c, "other-0", Some("prod"), &all).unwrap());
    assert_eq!(rows[0].syscalls, "close,dup,openat,read,write");
    let mut all_calls = pod_syscalls_by_name(c, "twin-0", Some("prod"), &all).unwrap();
    assert_eq!(one(all_calls)[0].syscalls, "close,dup,openat,read,write");
    all_calls = pod_syscalls_by_name(c, "nobody", None, &all).unwrap();
    assert!(one(all_calls).is_empty());
    // A list that started again keeps what the workload is known to make.
    diesel::sql_query(
        "UPDATE pod_details SET workload_kind = 'StatefulSet', workload_name = 'other' \
         WHERE pod_name = 'other-0' AND pod_namespace = 'prod'",
    )
    .execute(c)
    .unwrap();
    for list in [vec!["execve", "close"], vec!["dup"]] {
        create_pod_syscalls(c, Json(vec![calls("prod", "other-0", &list)])).unwrap();
    }
    let rows = one(pod_syscalls_by_name(c, "other-0", Some("prod"), &all).unwrap());
    assert_eq!(rows[0].syscalls, "close,dup,execve");
    // Both are of a workload of one name too: its profile is its own.
    use crate::schema::workload_syscalls::dsl as ws;
    use diesel::prelude::*;
    let of_workload: Vec<(String, String)> = ws::workload_syscalls
        .filter(ws::workload_name.eq("twin"))
        .select((ws::pod_namespace, ws::syscalls))
        .order(ws::pod_namespace)
        .load(c)
        .unwrap();
    assert_eq!(of_workload.len(), 2);
    assert!(!of_workload[0].1.contains("ptrace"), "{of_workload:?}");
    assert_eq!(of_workload[1].1, "ptrace");

    c.batch_execute(
        "INSERT INTO pod_traffic (uuid, pod_name, pod_namespace, pod_ip, time_stamp) VALUES \
         ('twin-a', 'twin-0', 'prod', '10.9.0.4', now()), \
         ('twin-b', 'twin-0', 'staging', '10.9.0.2', now())",
    )
    .unwrap();
    let rows = one(pod_traffic_by_name(c, "twin-0", Some("prod"), &all).unwrap());
    assert_eq!(
        rows.iter().map(|r| r.uuid.as_str()).collect::<Vec<_>>(),
        ["twin-a"]
    );
    let rows = pod_traffic_by_name(c, "twin-0", None, &all).unwrap();
    assert_eq!(several(rows), ["prod", "staging"]);
    assert_eq!(
        one(pod_traffic_by_name(c, "twin-0", None, &mine).unwrap()).len(),
        1
    );

    // An older Controller leaves the namespace out. Its address decides; with
    // neither, nobody is marked.
    assert_eq!(mark_pod_as_dead(c, None, "twin-0", None).unwrap(), 0);
    assert_eq!(
        mark_pod_as_dead(c, None, "twin-0", Some("10.9.0.2")).unwrap(),
        1
    );
    assert_eq!(
        mark_pod_as_dead(c, Some("prod"), "twin-0", Some("10.9.0.1")).unwrap(),
        0
    );
    let dead = |c: &mut PgConnection, ns: &str| {
        one(pod_name(c, "twin-0", Some(ns), &Only::default()).unwrap()).is_dead
    };
    assert_eq!((dead(c, "prod"), dead(c, "staging")), (false, true));
    assert_eq!(
        mark_pod_as_dead(c, Some("prod"), "twin-0", None).unwrap(),
        1
    );
    assert!(dead(c, "prod"));
}

/// Back to one record for each name, and forward again.
#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_the_key_can_be_taken_back() {
    use diesel::prelude::*;
    let mut conn = conn();
    conn.begin_test_transaction().unwrap();
    let c = &mut conn;
    c.batch_execute("DELETE FROM pod_details; DELETE FROM pod_syscalls;")
        .unwrap();
    for (ns, ip) in [("a", "10.9.1.1"), ("b", "10.9.1.2")] {
        upsert_pod_details(c, pod(ns, "twin-0", ip)).unwrap();
        create_pod_syscalls(c, Json(vec![calls(ns, "twin-0", &[ns])])).unwrap();
    }
    mark_pod_as_dead(c, Some("a"), "twin-0", None).unwrap();
    c.batch_execute(include_str!(
        "../db/migrations/2026-12-31-000000_pod_identity/down.sql"
    ))
    .unwrap();
    use crate::schema::{pod_details::dsl as pd, pod_syscalls::dsl as ps};
    let left: Vec<Option<String>> = pd::pod_details.select(pd::pod_namespace).load(c).unwrap();
    assert_eq!(left, [Some("b".to_string())], "the one that runs stays");
    let left: Vec<(String, String)> = ps::pod_syscalls
        .select((ps::pod_namespace, ps::syscalls))
        .load(c)
        .unwrap();
    assert_eq!(left, [("".to_string(), "b".to_string())]);
    c.batch_execute(
        "INSERT INTO pod_syscalls (pod_name, pod_namespace, syscalls, arch, time_stamp) \
         VALUES ('gone-0', '', 'read', 'x86_64', now())",
    )
    .unwrap();
    c.batch_execute(include_str!(
        "../db/migrations/2026-12-31-000000_pod_identity/up.sql"
    ))
    .unwrap();
    // What had no namespace got that of its pod.
    let rows = one(pod_syscalls_by_name(c, "twin-0", Some("b"), &Only::default()).unwrap());
    assert_eq!(rows[0].syscalls, "b");
    let n: i64 = ps::pod_syscalls.count().get_result(c).unwrap();
    assert_eq!(n, 1, "one of no known pod is gone");
    upsert_pod_details(c, pod("a", "twin-0", "10.9.1.1")).unwrap();
}
