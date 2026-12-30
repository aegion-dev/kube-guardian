use super::*;
use serde_json::json;

fn ready(v: Value) -> Result<Vec<Ready>, String> {
    parse(Some(&json!([v]).to_string()))
}

fn at(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

#[test]
fn a_mistake_in_a_report_is_said() {
    let ok = json!({"name": "week", "every": "week", "to": ["ann@example.com"]});
    assert_eq!(ready(ok.clone()).unwrap().len(), 1);
    assert!(parse(None).unwrap().is_empty() && parse(Some(" ")).unwrap().is_empty());
    for (k, v) in [
        ("name", json!("")),
        ("every", json!("year")),
        ("hour", json!(24)),
        ("weekday", json!("someday")),
        ("to", json!([])),
        ("to", json!(["ann"])),
        ("namespaces", json!([])),
        ("namespaces", json!(["a,b"])),
        ("too", json!(1)),
    ] {
        let mut bad = ok.clone();
        bad[k] = v;
        assert!(ready(bad.clone()).is_err(), "{bad}");
    }
    assert!(parse(Some(&json!([ok, ok]).to_string())).is_err());
}

#[test]
fn the_scheduled_time_is_the_last_one_that_passed() {
    let r = |v: Value| ready(v).unwrap().remove(0);
    let to = ["a@example.com"];
    let day = r(json!({"name": "a", "every": "day", "hour": 6, "to": to}));
    let week = r(json!({"name": "a", "every": "week", "weekday": "friday", "to": to}));
    let month = r(json!({"name": "a", "every": "month", "hour": 0, "to": to}));
    // 30 December 2026 is a Wednesday.
    let now = at("2026-12-30 05:59");
    assert_eq!(slot(&day, now), at("2026-12-29 06:00"));
    assert_eq!(slot(&day, at("2026-12-30 06:00")), at("2026-12-30 06:00"));
    assert_eq!(slot(&week, now), at("2026-12-25 07:00"));
    assert_eq!(slot(&week, at("2026-12-25 06:59")), at("2026-12-18 07:00"));
    assert_eq!(slot(&month, now), at("2026-12-01 00:00"));
    assert_eq!(slot(&month, at("2027-01-31 23:59")), at("2027-01-01 00:00"));
    assert_eq!(next(&day, slot(&day, now)), at("2026-12-30 06:00"));
    assert_eq!(next(&week, slot(&week, now)), at("2027-01-01 07:00"));
    assert_eq!(next(&month, slot(&month, now)), at("2027-01-01 00:00"));
}

fn item(name: &str, title: &str) -> Item {
    Item {
        ns: "shop".into(),
        kind: "Deployment".into(),
        name: name.into(),
        id: "rbac.x".into(),
        title: title.into(),
    }
}

#[test]
fn a_mail_says_what_is_new_what_is_late_and_what_it_may_miss() {
    let r = ready(json!({"name": "weekly", "every": "week", "to": ["a@example.com"]}))
        .unwrap()
        .remove(0)
        .report;
    let mut f = Facts {
        workloads: 12,
        urgent: vec![
            item("cart", "Known"),
            item("web", "Reads <b> http://bad.example"),
        ],
        frameworks: vec![Framework {
            id: "cis",
            name: "CIS",
            failing: 3,
            unknown: 2,
            total: 20,
        }],
        late: vec![Late {
            who: "shop/web".into(),
            title: "Runs as root".into(),
            owner: String::new(),
            due: NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(),
        }],
        soon: 1,
        exceptions: (1, 2),
        problems: vec![("Vulnerability scans".into(), "node-1 is silent".into())],
        ..Facts::default()
    };
    let mut before = Snapshot {
        at: at("2026-12-23 07:00"),
        namespaces: None,
        urgent: vec![item("cart", "Known"), item("old", "Gone")],
        cut: false,
        unread: BTreeSet::new(),
        failing: BTreeMap::from([("cis".to_string(), 5)]),
    };
    let m = write(&r, &f, Some(&before), Some("https://ui.example"));
    assert_eq!(
        m.subject,
        "kguardian weekly: 2 P0 findings, 1 new, 1 overdue"
    );
    for want in [
        "2 P0 findings in 12 running workloads. 1 is new since 23 December.",
        "1 finding was listed on 23 December and is no longer",
        "- shop/web (Deployment): Reads <b> http:\u{200b}//bad.\u{200b}example",
        "- shop/web: Runs as root (due 1 December, nobody)",
        "1 is due in the next 7 days.",
        "CIS: 3 of 20 controls failing (was 5), 2 not known",
        "1 exception waits for a decision.",
        "2 exceptions end in the next 14 days.",
        "Vulnerability scans: node-1 is silent",
        "https://ui.example/#/risks",
    ] {
        assert!(m.text.contains(want), "{want} in {}", m.text);
    }
    assert!(!m.text.contains("Known\n"), "only what is new is listed");
    assert!(m.html.contains("Reads &lt;b&gt;") && !m.html.contains("Reads <b>"));

    // For some namespaces: which part, and not which node.
    let some = Report {
        namespaces: Some(vec!["shop".into()]),
        ..r.clone()
    };
    let m = write(&some, &f, Some(&before), None);
    assert!(m.text.contains("Vulnerability scans") && !m.text.contains("node-1"));
    assert!(m.text.starts_with("For the namespaces shop.") && !m.text.contains("ui.example"));

    // More than can be compared: nothing is called gone.
    f.more_urgent = true;
    let m = write(&r, &f, Some(&before), None);
    assert!(m.text.contains("More than 2 P0") && !m.text.contains("no longer:"));
    assert!(m.subject.contains("more than 2 P0"), "{}", m.subject);
    f.more_urgent = false;

    // Not known then: not new. Not known now: not gone.
    before.unread.insert(item("web", "").workload());
    f.unread.insert(item("old", "").workload());
    let m = write(&r, &f, Some(&before), None);
    assert!(m.text.contains("None is new since") && !m.text.contains("no longer:"));
    assert!(m
        .text
        .contains("The findings of 1 workload are not known yet."));

    // Nothing to compare with, or not all of it.
    before.cut = true;
    for b in [None, Some(&before)] {
        let m = write(&r, &f, b, None);
        assert!(m.text.contains("Which are new is not known"), "{}", m.text);
        assert_eq!(m.subject, "kguardian weekly: 2 P0 findings, 1 overdue");
    }
    assert!(!write(&r, &f, None, None).text.contains("(was"));

    let m = write(&r, &Facts::default(), None, None);
    assert_eq!(m.subject, "kguardian weekly: no P0 finding known");
    assert!(m.text.contains("None is known in 0 running workloads."));
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_the_first_mail_waits_for_its_time_and_then_says_what_is_new() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let c = &mut PgConnection::establish(&std::env::var("KG_TEST_DATABASE_URL").unwrap()).unwrap();
    c.run_pending_migrations(M).unwrap();
    let clean = |c: &mut PgConnection| {
        for t in ["workload_profile_latest", "pod_details", "follow_ups"] {
            sql_query(format!("DELETE FROM {t} WHERE pod_namespace LIKE 'kgr-%'"))
                .execute(c)
                .unwrap();
        }
        sql_query("DELETE FROM report_runs WHERE name LIKE 'kgr-%'")
            .execute(c)
            .unwrap();
    };
    clean(c);
    let r = ready(
        json!({"name": "kgr-a", "every": "day", "to": ["a@example.com"],
        "namespaces": ["kgr-shop"]}),
    )
    .unwrap()
    .remove(0);
    let add = |c: &mut PgConnection, ns: &str, name: &str, ip: &str| {
        sql_query(
            "INSERT INTO pod_details (pod_ip, pod_name, pod_namespace, workload_kind, \
                 workload_name, is_dead, time_stamp, node_name) \
             VALUES ($3, $2 || '-1', $1, 'Deployment', $2, false, timezone('UTC', NOW()), 'n')",
        )
        .bind::<Text, _>(ns)
        .bind::<Text, _>(name)
        .bind::<Text, _>(ip)
        .execute(c)
        .unwrap();
        sql_query(
            "INSERT INTO workload_profile_latest (cluster_id, pod_namespace, workload_kind, \
                 workload_name, revision, content_hash, posture_status, summary) \
             VALUES ($4, $1, 'Deployment', $2, 1, 'x', 'risk', $3)",
        )
        .bind::<Text, _>(ns)
        .bind::<Text, _>(name)
        .bind::<Jsonb, _>(
            json!({"urgent": [{"id": "rbac.x", "title": format!("Finding of {name}")}]}),
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .execute(c)
        .unwrap();
    };
    add(c, "kgr-shop", "cart", "10.9.9.1");
    let now = at("2026-12-30 09:00").and_utc();
    let first = prepare(c, &r, None, now).unwrap();
    assert!(first.is_none(), "nothing to compare with yet");
    add(c, "kgr-shop", "web", "10.9.9.2");
    add(c, "kgr-other", "secret", "10.9.9.3");
    assert!(prepare(c, &r, None, now + Days::hours(20))
        .unwrap()
        .is_none());
    let next_day = now + Days::hours(23);
    let (mail, seen) = prepare(c, &r, None, next_day).unwrap().unwrap();
    assert!(mail.text.contains("Finding of web"), "{}", mail.text);
    assert!(!mail.text.contains("Finding of cart") && !mail.text.contains("secret"));
    // Not sent: the same again. Sent: not before the next day.
    assert!(prepare(c, &r, None, next_day).unwrap().is_some());
    let t = next_day.naive_utc();
    done(c, "kgr-a", slot(&r, t), &seen, Some(t)).unwrap();
    assert!(prepare(c, &r, None, next_day).unwrap().is_none());
    let (mail, _) = prepare(c, &r, None, next_day + Days::days(1))
        .unwrap()
        .unwrap();
    assert!(
        mail.subject.contains("2 P0 findings, none new"),
        "{}",
        mail.subject
    );
    // Other namespaces: nothing of the last mail is in the next.
    let mut other = ready(
        json!({"name": "kgr-a", "every": "day", "to": ["a@example.com"],
        "namespaces": ["kgr-other"]}),
    )
    .unwrap()
    .remove(0);
    let (mail, _) = prepare(c, &other, None, next_day + Days::days(1))
        .unwrap()
        .unwrap();
    assert!(mail.text.contains("Which are new is not known"));
    assert!(!mail.text.contains("no longer") && !mail.text.contains("(was"));
    // A first look that failed is said, and tried again.
    other.report.name = "kgr-b".into();
    failed(c, &other, "no database", t).unwrap();
    assert_eq!(run(c, "kgr-b").unwrap().unwrap().error, "no database");
    assert!(prepare(c, &other, None, next_day).unwrap().is_none());
    assert_eq!(run(c, "kgr-b").unwrap().unwrap().error, "");
    // Last computed by an older Broker.
    sql_query(
        "UPDATE workload_profile_latest SET summary = '{}' WHERE pod_namespace = 'kgr-other'",
    )
    .execute(c)
    .unwrap();
    let f = facts(c, Some(&["kgr-other".to_string()]), next_day).unwrap();
    assert_eq!((f.unread.len(), f.urgent.len()), (1, 0));
    clean(c);
}
