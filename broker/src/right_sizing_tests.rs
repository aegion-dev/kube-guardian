use super::*;
use diesel::connection::SimpleConnection;

const MI: i64 = 1 << 20;

fn row() -> Row {
    Row {
        pod_namespace: "shop".into(),
        workload_kind: "Deployment".into(),
        workload_name: "web".into(),
        container_name: "app".into(),
        measured: true,
        pods: 2,
        silent_pods: 0,
        cpu_request_millis: Some(100),
        cpu_limit_millis: None,
        mem_request: Some(256 * MI),
        mem_limit: Some(512 * MI),
        hours: 168.0,
        cpu_p95_millis: 80.0,
        cpu_peak_millis: 400.0,
        mem_peak: 200 * MI,
        oom_kills: 0,
        oom_limit: None,
        throttled_ratio: 0.0,
    }
}

/// CPU state and request, memory state, request (Mi) and limit (Mi).
fn said(r: Row) -> (State, Option<i64>, State, Option<i64>, Option<i64>) {
    let i = item(r);
    let mi = |b: Option<i64>| b.map(|b| b / MI);
    (
        i.cpu.advice.state,
        i.cpu.advice.suggested_request,
        i.memory.advice.state,
        mi(i.memory.advice.suggested_request),
        mi(i.suggested_memory_limit),
    )
}

#[test]
fn what_a_container_should_request() {
    assert_eq!(said(row()), ("ok", Some(95), "ok", Some(232), Some(512)));

    // Too little history says nothing, not that all is well.
    let r = Row {
        hours: 23.9,
        ..row()
    };
    assert_eq!(said(r), ("unknown", None, "unknown", None, None));
    // Nor does one that is not measured now, whose requests are not known.
    let r = Row {
        measured: false,
        cpu_request_millis: None,
        ..row()
    };
    assert_eq!(said(r), ("unknown", None, "unknown", None, None));

    let r = Row {
        cpu_request_millis: None,
        mem_request: None,
        mem_limit: None,
        ..row()
    };
    assert_eq!(said(r), ("unset", Some(95), "unset", Some(232), None));

    // Under what it used, and far over it.
    let r = Row {
        cpu_request_millis: Some(79),
        mem_request: Some(199 * MI),
        ..row()
    };
    assert_eq!(said(r), ("low", Some(95), "low", Some(232), Some(512)));
    let r = Row {
        cpu_request_millis: Some(1000),
        mem_request: Some(1024 * MI),
        mem_limit: Some(1024 * MI),
        ..row()
    };
    assert_eq!(said(r), ("high", Some(95), "high", Some(232), Some(1024)));

    // Its limit holds it back: it may want all that it requests.
    let r = Row {
        cpu_request_millis: Some(1000),
        throttled_ratio: 0.2,
        ..row()
    };
    assert_eq!(said(r.clone()).0, "throttled");
    assert_eq!(said(r).1, Some(1000));

    // Several times too much, but of next to nothing.
    let r = Row {
        cpu_request_millis: Some(50),
        cpu_p95_millis: 0.2,
        mem_request: Some(64 * MI),
        mem_peak: 3 * MI,
        ..row()
    };
    assert_eq!(said(r), ("ok", Some(10), "ok", Some(32), Some(512)));
}

#[test]
fn a_container_that_was_killed_needs_more_than_it_had() {
    let killed = Row {
        oom_kills: 1,
        oom_limit: Some(512 * MI),
        ..row()
    };
    assert_eq!(
        said(killed.clone()),
        ("ok", Some(95), "low", Some(640), Some(640))
    );
    // Its limit was raised since: it is not told to raise it again and again.
    let raised = Row {
        mem_request: Some(700 * MI),
        mem_limit: Some(1024 * MI),
        ..killed.clone()
    };
    assert_eq!(
        said(raised.clone()),
        ("ok", Some(95), "ok", Some(640), Some(1024))
    );
    let near = Row {
        mem_peak: 900 * MI,
        mem_request: Some(1024 * MI),
        ..raised
    };
    assert_eq!(said(near).2, "ok");
    // At its limit, whether or not a kill was seen.
    let at_limit = Row {
        mem_request: Some(512 * MI),
        mem_peak: 490 * MI,
        ..row()
    };
    assert_eq!(said(at_limit).2, "low");
    // The node ran out: there was no limit to go by.
    let node = Row {
        mem_limit: None,
        oom_limit: None,
        ..killed
    };
    assert_eq!(said(node).3, Some(256));
}

#[test]
fn totals_are_of_all_pods_and_leave_out_what_is_not_known() {
    let over = Row {
        cpu_request_millis: Some(1095),
        mem_request: Some(1256 * MI),
        ..row()
    };
    let under = Row {
        cpu_request_millis: None,
        mem_request: Some(132 * MI),
        pods: 3,
        ..row()
    };
    let new = Row {
        hours: 1.0,
        cpu_request_millis: Some(8000),
        ..row()
    };
    let items: Vec<Item> = [over, under, new].into_iter().map(item).collect();
    assert_eq!(
        totals(&items),
        Totals {
            containers: 3,
            unknown: 1,
            cpu_over_millis: 2 * 1000,
            memory_over_bytes: 2 * 1024 * MI,
            cpu_under_millis: 3 * 95,
            memory_under_bytes: 3 * 100 * MI,
        }
    );
}

#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_database_usage_is_worked_out_per_workload() {
    use diesel_migrations::MigrationHarness;
    const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).expect("connect");
    c.run_pending_migrations(MIGRATIONS).expect("migrations");
    c.begin_test_transaction().unwrap();
    let none = load(&mut c, Some("kg-size"), 7, Utc::now()).unwrap();
    assert!(none.items.is_empty());
    // Two pods of a Deployment now, one that is gone, and a Pod on its own.
    // `web-1` has a day of rows of five minutes at 100m; `web-old` had 1200m for
    // two hours, and was killed at a limit of 128 MiB. `web-2` has 900m in the
    // minute rows of six hours.
    let row = "INSERT INTO pod_compute_history (container_uid, pod_uid, namespace, pod_name, container, node, ts, \
        resolution_secs, cpu_usage_millis_avg, cpu_usage_millis_max, cpu_usage_millis_last, cpu_period_usec, \
        cpu_nr_periods, cpu_nr_throttled, cpu_throttled_usec, cpu_psi_some10_avg, cpu_psi_some10_max, \
        cpu_psi_full10_avg, cpu_psi_full10_max, mem_current_avg, mem_current_max, mem_current_last, \
        mem_working_set_avg, mem_working_set_max, mem_working_set_last, mem_limit, cpu_limit_millis, mem_psi_some10_avg, \
        mem_psi_some10_max, mem_psi_full10_avg, mem_psi_full10_max, mem_events_high, mem_events_max, \
        mem_oom_kill, mem_refault, mem_pgmajfault)";
    let rows = |pod: &str, res: i64, from: i64, to: i64, cpu: i64, mem: i64, more: &str| {
        format!(
            "{row} SELECT '{pod}/app', '{pod}', 'kg-size', '{pod}', 'app', 'n', \
             date_trunc('hour', timezone('UTC', NOW())) - make_interval(secs => {res} * i), {res}, \
             {cpu}, {cpu}, {cpu}, 100000, {more}, 0, 0, 0, 0, 0, {mem}, {mem}, {mem}, {mem}, {mem}, {mem}, \
             134217728, 1000, 0, 0, 0, 0, 0, 0, (i = {from} AND '{pod}' = 'web-old')::int, 0, 0 \
             FROM generate_series({from}, {to}) i;"
        )
    };
    let latest = |pod: &str, cpu: &str| {
        let app = if pod == "stray" { "db" } else { "app" };
        format!(
            "INSERT INTO pod_compute_latest (container_uid, pod_uid, namespace, pod_name, container, node, cgroup_id, \
             ts, interval_ms, cpu_usage_millis, cpu_period_usec, cpu_request_millis, cpu_limit_millis, cpu_nr_periods, cpu_nr_throttled, \
             cpu_throttled_usec, cpu_psi_some10, cpu_psi_full10, mem_current, mem_working_set, mem_psi_some10, \
             mem_psi_full10, mem_events_high, mem_events_max, mem_oom_kill, mem_refault, mem_pgmajfault) \
             VALUES ('{pod}/app', '{pod}', 'kg-size', '{pod}', '{app}', 'n', 1, timezone('UTC', NOW()), 15000, 1, 100000, \
             {cpu}, 1000, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0);"
        )
    };
    let pod = |pod: &str, dead: bool, of: &str| {
        format!(
            "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
             VALUES ('{pod}', '10.99.1.1', 'kg-size', timezone('UTC', NOW()), 'n', {dead}, {of});"
        )
    };
    let web = "'Deployment', 'web'";
    c.batch_execute(
        &[
            pod("web-1", false, web),
            pod("web-2", false, web),
            pod("web-old", true, web),
            pod("alone", false, "NULL, NULL"),
            "INSERT INTO workload_containers (cluster_id, pod_namespace, workload_kind, workload_name, container_name, \
              image_digest, container_kind, image_ref, security_context, pod_security, first_seen, last_seen, state) \
              SELECT 'primary', 'kg-size', 'Deployment', n, 'app', 'sha256:' || n || v, k, 'x', '{}', '{}', \
              timezone('UTC', NOW()), timezone('UTC', NOW()), s FROM (VALUES ('web', '1', 'regular', 'running'), \
              ('silent', '1', 'regular', 'running'), ('silent', '2', 'regular', 'running'), \
              ('done', '1', 'regular', 'terminated'), ('first', '1', 'init', 'running')) x(n, v, k, s);"
                .into(),
            latest("web-1", "200"),
            latest("web-2", "250"),
            latest("alone", "NULL"),
            rows("web-1", 300, 1, 288, 100, 1000, "10, 0"),
            rows("web-2", 60, 1, 360, 900, 2000, "10, 8"),
            rows("web-old", 300, 289, 312, 1200, 3000, "0, 0"),
        ]
        .concat(),
    )
    .unwrap();
    refresh(&mut c, 7).unwrap();
    // Twice is no more than once.
    refresh(&mut c, 7).unwrap();
    let got = load(&mut c, Some("kg-size"), 7, Utc::now()).unwrap();
    assert!(got.enabled && !got.stale && !got.truncated && got.computed_at.is_some());
    let [silent, web, alone] = got.items.as_slice() else {
        panic!("{:?}", got.items)
    };
    // The inventory has it and no node reports it. It is not left out.
    assert_eq!((silent.name.as_str(), silent.measured), ("silent", false));
    assert_eq!(
        (silent.cpu.advice.state, got.totals.unknown),
        ("unknown", 2)
    );
    assert_eq!((web.kind.as_str(), web.pods), ("Deployment", 2));
    assert_eq!(web.cpu.request, Some(250));
    // The hours of web-2 are among those of web-1.
    assert_eq!(web.hours, 26.0);
    // The busiest pod counts, not the average one, and not one that only started.
    assert_eq!((web.cpu_p95, web.cpu_peak), (900.0, 1200.0));
    assert_eq!((web.memory_peak, web.oom_kills), (3000, 1));
    assert_eq!(web.memory.advice.suggested_request, Some(160 * MI));
    assert!((web.throttled_ratio - 0.8).abs() < 1e-9 && web.throttled);
    // It runs and nothing was sampled yet.
    assert_eq!((alone.kind.as_str(), alone.name.as_str()), ("Pod", "alone"));
    assert_eq!((alone.cpu.advice.state, alone.hours), ("unknown", 0.0));

    // The node of these pods reports nothing.
    assert_eq!((web.silent_pods, alone.silent_pods), (2, 1));

    let web = |c: &mut PgConnection| {
        let got = load(c, Some("kg-size"), 7, Utc::now()).unwrap();
        got.items.into_iter().find(|i| i.name == "web").unwrap()
    };
    // Its limit was changed, and a pod can keep its name through that. Only what
    // the limit it has now held back counts, whichever of them is higher.
    c.batch_execute(
        "DELETE FROM pod_compute_history WHERE pod_name = 'web-2'; \
         UPDATE pod_compute_history SET cpu_nr_throttled = 5 WHERE pod_name = 'web-1'; \
         UPDATE pod_compute_history SET cpu_nr_throttled = 2, cpu_limit_millis = 500 \
         WHERE pod_name = 'web-1' AND ts < timezone('UTC', NOW()) - INTERVAL '12 hours';",
    )
    .unwrap();
    for (limit, held) in [(1000, 0.5), (500, 0.2), (2000, 0.0)] {
        c.batch_execute(&format!(
            "UPDATE pod_compute_latest SET cpu_limit_millis = {limit} WHERE namespace = 'kg-size'"
        ))
        .unwrap();
        refresh(&mut c, 7).unwrap();
        let got = web(&mut c).throttled_ratio;
        assert!((got - held).abs() < 1e-9, "{limit}: {got}");
    }

    // A pod whose name one in another namespace took may be any workload's here
    // that has such a container.
    c.batch_execute(&latest("stray", "NULL")).unwrap();
    refresh(&mut c, 7).unwrap();
    assert!(web(&mut c).measured, "its container is another");
    c.batch_execute("UPDATE pod_compute_latest SET container = 'app' WHERE pod_name = 'stray'")
        .unwrap();
    refresh(&mut c, 7).unwrap();
    assert_eq!(web(&mut c).cpu.advice.state, "unknown");

    // A pass that fails is said, next to the numbers of the one before.
    assert!(!got.failed);
    passed(&mut c, false).unwrap();
    let got = load(&mut c, Some("kg-size"), 7, Utc::now()).unwrap();
    assert!(got.failed && got.items.len() == 3);

    let later = Utc::now() + chrono::Duration::hours(4);
    assert!(load(&mut c, Some("kg-size"), 7, later).unwrap().stale);
}
