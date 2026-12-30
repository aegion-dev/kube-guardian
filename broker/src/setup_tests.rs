use super::*;
use crate::node_status::NodeStatus;

fn t(h: i64) -> NaiveDateTime {
    Utc::now().naive_utc() - Duration::hours(h)
}

fn feed(id: &str) -> &'static Feed {
    FEEDS.iter().find(|f| f.id == id).unwrap()
}

#[test]
fn silence_is_a_problem_only_for_what_is_on() {
    let now = Utc::now().naive_utc();
    let f = feed("rbac");
    let state = |on, last| of_feed(f, on, last, now).state;
    assert_eq!(state(Some(true), Some(t(1))), State::Ok);
    assert_eq!(state(Some(true), Some(t(4))), State::Problem);
    assert_eq!(state(Some(true), None), State::Waiting);
    assert_eq!(state(Some(false), None), State::Off);
    assert_eq!(state(Some(false), Some(t(1))), State::Off);
    // Data that arrives says enough; its absence does not.
    assert_eq!(state(None, Some(t(1))), State::Ok);
    assert_eq!(state(None, Some(t(4))), State::Unknown);
    assert_eq!(state(None, None), State::Unknown);
    assert_eq!(state(Some(true), Some(t(-1))), State::Ok);
    assert_eq!(
        of_feed(f, Some(true), Some(t(4)), now).detail,
        "Nothing new in the last 3 hours, so the RBAC findings may be out of date. Look at its log."
    );
}

#[test]
fn the_chart_says_what_is_on() {
    let p = Parts::read(Some("rbac, malware,"));
    assert_eq!(p.on("rbac"), Some(true));
    assert_eq!(p.on("malware"), Some(true));
    assert_eq!(p.on("signatures"), Some(false));
    assert_eq!(p.on(""), Some(true));
    // Nothing is on, which is not the same as not being told.
    assert_eq!(Parts::read(Some("")).on("rbac"), Some(false));
    assert_eq!(Parts::read(None).on("rbac"), None);
    assert_eq!(Parts::read(None).on(""), Some(true));
}

#[test]
fn the_chart_knows_every_part() {
    let tpl = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../charts/kguardian/templates/_helpers.tpl"),
    )
    .unwrap();
    let (_, def) = tpl.split_once(r#"define "kguardian.setupParts""#).unwrap();
    let def = def.split("define ").next().unwrap();
    for f in FEEDS.iter().filter(|f| !f.part.is_empty()) {
        assert!(
            def.contains(&format!("append $on \"{}\"", f.part)),
            "{}",
            f.id
        );
    }
}

#[test]
fn names_the_silent_nodes() {
    let node = |n: usize, stale| NodeStatus {
        node: format!("n{n}"),
        last_pod_post_at: Some(t(n as i64)),
        alive_pods: 3,
        last_heartbeat_at: None,
        stale,
    };
    let now = Utc::now().naive_utc();
    assert_eq!(of_nodes(&[], now).state, State::Waiting);
    let p = of_nodes(&[node(1, false)], now);
    assert_eq!((p.state, p.detail.as_str()), (State::Ok, "1 node reports."));
    let all: Vec<_> = (0..9).map(|n| node(n, n > 1)).collect();
    let p = of_nodes(&all, now);
    assert_eq!(p.state, State::Problem);
    assert!(
        p.detail
            .starts_with("7 of 9 nodes went silent: n2, n3, n4, n5, n6 and 2 more."),
        "{}",
        p.detail
    );
    // One that left long ago is not silent, and one that just sent is not
    // either, whatever the sweep is set to.
    let p = of_nodes(&[node(1, false), node(30, true), node(0, true)], now);
    assert_eq!((p.state, p.detail.as_str()), (State::Ok, "2 nodes report."));
}

#[test]
fn one_node_without_checks_is_named() {
    let now = Utc::now().naive_utc();
    let n = |node: &str, at: Option<i64>, first: i64| NodeChecks {
        node: node.into(),
        at: at.map(t),
        first: Some(t(first)),
    };
    let state = |on, all: &[NodeChecks]| of_node_checks(on, all, now).state;
    assert_eq!(state(Some(true), &[n("a", None, 9)]), State::Waiting);
    assert_eq!(state(None, &[n("a", None, 9)]), State::Unknown);
    assert_eq!(state(Some(false), &[n("a", Some(0), 9)]), State::Off);
    // New ones have a while.
    let all = [n("a", Some(0), 9), n("b", None, 1)];
    assert_eq!(state(Some(true), &all), State::Ok);
    let all = [n("a", Some(0), 99), n("b", None, 9), n("c", Some(5), 99)];
    let p = of_node_checks(Some(true), &all, now);
    assert_eq!(p.state, State::Problem);
    assert!(
        p.detail
            .starts_with("2 of 3 nodes sent none in the last 2 hours: b, c."),
        "{}",
        p.detail
    );
}

#[test]
fn a_quiet_network_and_a_part_that_cannot_be_read_are_no_problem() {
    let now = Utc::now().naive_utc();
    let p = of_feed(feed("traffic"), Some(true), Some(t(400)), now);
    assert_eq!(p.state, State::Ok);
    assert!(p.detail.contains("quiet"), "{}", p.detail);
    let p = or_unknown("x", "X", "broker", Err("timeout".into()));
    assert_eq!((p.state, p.logs), (State::Unknown, "broker"));
}

#[test]
fn an_old_vulnerability_database_is_a_problem() {
    let now = Utc::now().naive_utc();
    let f = feed("vulnerabilities");
    let mut p = of_feed(f, Some(true), Some(t(1)), now);
    check_age(&mut p, Some(t(30)), OLD_DB_DAYS, "database", now);
    assert_eq!(p.state, State::Ok);
    check_age(&mut p, Some(t(24 * 9 + 1)), OLD_DB_DAYS, "database", now);
    assert_eq!(p.state, State::Problem);
    assert!(p.detail.contains("from 9 days ago"), "{}", p.detail);
    // Off stays off.
    let mut p = of_feed(f, Some(false), Some(t(1)), now);
    check_age(&mut p, Some(t(24 * 9 + 1)), OLD_DB_DAYS, "database", now);
    assert_eq!(p.state, State::Off);
}

#[test]
fn a_backup_that_stopped_is_a_problem() {
    let now = Utc::now().naive_utc();
    let of = |on, last| of_backup(on, last, Duration::hours(48), now);
    assert_eq!(of(Some(true), Some(t(47))).state, State::Ok);
    let p = of(Some(true), Some(t(49)));
    assert_eq!(p.state, State::Problem);
    assert!(p.detail.contains("last 2 days"), "{}", p.detail);
    assert_eq!(of(Some(true), None).state, State::Waiting);
    // Restored from a cluster that had it on.
    assert_eq!(of(Some(false), Some(t(1))).state, State::Off);
    assert_eq!(of(None, None).state, State::Unknown);
}

#[test]
fn people_are_sent_only_when_something_changes() {
    assert_eq!(of_people(Some(true), Some(t(9000))).state, State::Ok);
    assert_eq!(of_people(Some(true), None).state, State::Waiting);
    assert_eq!(of_people(Some(false), Some(t(1))).state, State::Off);
    assert_eq!(of_people(None, None).state, State::Unknown);
}

#[test]
fn profiles_need_a_recent_pass() {
    let now = Utc::now().naive_utc();
    assert_eq!(of_profiles(None, 0, now).state, State::Waiting);
    assert_eq!(of_profiles(Some(t(0)), 0, now).state, State::Ok);
    assert_eq!(of_profiles(Some(t(2)), 0, now).state, State::Problem);
    let p = of_profiles(Some(t(0)), 1, now);
    assert_eq!(p.state, State::Problem);
    assert!(p.detail.contains("1 workload could not"), "{}", p.detail);
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_every_part_can_be_read() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let mut c = PgConnection::establish(&std::env::var("KG_TEST_DATABASE_URL").unwrap()).unwrap();
    c.run_pending_migrations(M).unwrap();
    let r = read(&mut c, &Parts::read(None), Utc::now().naive_utc()).unwrap();
    assert_eq!(r.parts.len(), FEEDS.len() + 6);
    assert!(r
        .parts
        .iter()
        .all(|p| !p.detail.contains("could not") && !p.detail.contains("Could not")));
    assert!(r.bytes > 0);
    assert_eq!(r.tables.len(), TABLES as usize);
    assert!(r.tables.windows(2).all(|w| w[0].bytes >= w[1].bytes));
}
