use super::*;
use crate::workload_profile::mk_finding;
use diesel::connection::SimpleConnection;
use std::io::{Read, Write};

/// A mistake in one of them is an error here too.
fn all(vars: &[(&str, &str)]) -> Result<Vec<Config>, String> {
    let (all, wrong) = usable(vars)?;
    wrong.into_iter().next().map_or(Ok(all), Err)
}

fn usable(vars: &[(&str, &str)]) -> Result<(Vec<Config>, Vec<String>), String> {
    parse(|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    })
}

/// The one destination there is.
fn cfg(vars: &[(&str, &str)]) -> Result<Option<Config>, String> {
    let mut v = all(vars)?;
    assert!(v.len() < 2);
    Ok(v.pop())
}

const U: (&str, &str) = ("ALERT_WEBHOOK_URL", "https://hooks.example.com/s3cret");

fn one(p0_only: bool) -> Vec<Config> {
    all(&[U, ("ALERT_MIN_TIER", if p0_only { "P0" } else { "P1" })]).unwrap()
}

fn next(conn: &mut PgConnection, limit: usize, now: DateTime<Utc>) -> Option<Batch> {
    take(conn, &one(false), DEFAULT, limit, now).unwrap()
}

fn finding(id: &str, severity: &'static str) -> Finding {
    mk_finding(
        "images",
        id.into(),
        severity,
        None,
        format!("title {id}"),
        "why".into(),
    )
}

fn alert(name: &str, title: &str) -> Alert {
    Alert {
        ns: "shop".into(),
        kind: "Deployment".into(),
        name: name.into(),
        finding_id: "x".into(),
        dimension: "images".into(),
        severity: "critical".into(),
        tier: Some("P0".into()),
        title: title.into(),
        detail: "why".into(),
        queued_at: Utc::now().naive_utc(),
        gone_at: None,
    }
}

#[test]
fn configuration() {
    assert!(cfg(&[]).unwrap().is_none());
    assert!(cfg(&[("ALERT_WEBHOOK_URL", " ")]).unwrap().is_none());
    let c = cfg(&[U, ("ALERT_UI_URL", "https://kg.example.com/")])
        .unwrap()
        .unwrap();
    assert_eq!((c.format, c.p0_only), (Format::Slack, false));
    assert_eq!(c.ui_url.as_deref(), Some("https://kg.example.com"));
    let c = cfg(&[U, ("ALERT_FORMAT", "webhook"), ("ALERT_MIN_TIER", "P0")])
        .unwrap()
        .unwrap();
    assert_eq!((c.format, c.p0_only), (Format::Webhook, true));
    let c = cfg(&[U, ("ALERT_FORMAT", "teams")]).unwrap().unwrap();
    assert_eq!(c.format, Format::Teams);
    assert!(cfg(&[U, ("ALERT_FORMAT", "discord")]).is_err());
    // PagerDuty has one address, and is nothing without a key.
    let key = ("ALERT_WEBHOOK_TOKEN", "k3y");
    let main = ("ALERT_MAIN", "true");
    let c = cfg(&[("ALERT_FORMAT", "pagerduty"), main, key])
        .unwrap()
        .unwrap();
    assert_eq!(c.url.unwrap().as_str(), PAGERDUTY_URL);
    assert!(cfg(&[main, ("ALERT_FORMAT", "pagerduty")]).is_err());
    // Not to an address that is another's: the key is in the message.
    assert!(cfg(&[U, ("ALERT_FORMAT", "pagerduty"), key]).is_err());
    // Meant to be there, and no address.
    assert!(cfg(&[main]).is_err());
    assert!(cfg(&[U, ("ALERT_MIN_TIER", "P3")]).is_err());
    for bad in [
        "hooks.example.com/s3cret",
        "file:///s3cret",
        "ftp://h/s3cret",
    ] {
        let e = cfg(&[("ALERT_WEBHOOK_URL", bad)]).err().expect(bad);
        assert!(!e.contains("s3cret"), "{e}");
    }
}

#[test]
fn only_serious_findings_and_real_drift_are_eligible() {
    for (id, severity, p1, p0) in [
        ("rbac.wildcard", "critical", true, true),
        ("rbac.secrets", "high", true, false),
        ("rbac.minor", "medium", false, false),
        ("drift.tagMoved/app", "medium", true, false),
        ("drift.unshippedExecutable/app", "high", true, false),
        ("drift.imageChangedSinceExport/app", "medium", false, false),
    ] {
        let f = finding(id, severity);
        assert_eq!(
            (
                eligible(&f.id, f.tier, false),
                eligible(&f.id, f.tier, true)
            ),
            (p1, p0),
            "{id}"
        );
    }
}

#[test]
fn slack_text_cannot_carry_links_or_mentions() {
    let a = alert("web", "<!channel> & <https://evil.example|ok>\nsecond line");
    let body = slack_body(&[a], 3, Some("https://kg.example.com"));
    let text = body["text"].as_str().unwrap();
    assert_eq!(
        text,
        "*kguardian: 3 new security findings*\n\
         • *P0* <https://kg.example.com/#/workload?ns=shop&amp;kind=Deployment&amp;name=web|shop/web> \
         (Deployment): &lt;!channel&gt; &amp; &lt;https:\u{200b}//evil.example|ok&gt; second line\n\
         …and 2 more"
    );
}

#[test]
fn slack_text_is_inert_as_markdown_too() {
    assert_eq!(
        slack_escape("[ok](https://evil.example) @channel [a][b]"),
        "[ok]\u{200b}(https:\u{200b}//evil.example) @\u{200b}channel [a]\u{200b}[b]"
    );
}

#[test]
fn growth_is_news_once_an_hour_and_a_worse_severity_at_once() {
    let now = Utc::now().naive_utc();
    let v = |f: &[&str]| f.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let k = |alerted: Option<i64>, facts: &[&str]| Known {
        finding_id: "x".into(),
        weight: 2,
        severity: "medium".into(),
        facts: v(facts),
        alerted_at: alerted.map(|m| now - ChronoDuration::minutes(m)),
        resolved_at: None,
    };
    let ask = |k: &Known, sev: &str, w, f: &[&str]| news(Some(k), sev, w, &v(f), now);
    assert_eq!(ask(&k(None, &["a", "b"]), "medium", 2, &["b"]), News::No);
    assert_eq!(ask(&k(None, &["a"]), "medium", 2, &["a", "c"]), News::Yes);
    assert_eq!(ask(&k(None, &["a"]), "medium", 3, &["a"]), News::Yes);
    assert_eq!(ask(&k(Some(59), &["a"]), "medium", 2, &["c"]), News::Held);
    assert_eq!(ask(&k(Some(61), &["a"]), "medium", 2, &["c"]), News::Yes);
    assert_eq!(ask(&k(Some(1), &["a"]), "high", 2, &["a"]), News::Yes);
    // Too many to list before, listed now: not growth.
    assert_eq!(ask(&k(None, &[]), "medium", 1, &["a"]), News::No);
    let many: Vec<String> = (0..600).map(|i| i.to_string()).collect();
    let kept = remember(&v(&["old"]), many);
    assert_eq!((kept.len(), kept[499].as_str()), (MAX_FACTS, "599"));
}

#[test]
fn link_values_are_encoded_and_cut_keeps_characters_whole() {
    let a = alert("a&b|c>d é", "t");
    assert!(link("https://kg", &a).ends_with("&name=a%26b%7Cc%3Ed%20%C3%A9"));
    assert_eq!(cut("éé", 1), "é");
    assert_eq!(cut("éé", 5), "éé");
}

/// Answer each request with the next status; hand back the raw requests.
fn receiver(answers: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/s3cret", l.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        answers
            .into_iter()
            .map(|answer| {
                let (mut c, _) = l.accept().unwrap();
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                loop {
                    let n = c.read(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap();
                    if body.len() >= len {
                        break;
                    }
                }
                write!(
                    c,
                    "HTTP/1.1 {answer}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
                .unwrap();
                String::from_utf8(buf).unwrap()
            })
            .collect()
    });
    (url, h)
}

#[actix_web::test]
async fn a_redirect_is_a_failure_and_errors_hide_the_url() {
    let (url, h) = receiver(vec![
        "302 Found\r\nlocation: http://127.0.0.1:1/",
        "204 No Content",
    ]);
    let c = cfg(&[("ALERT_WEBHOOK_URL", &url), ("ALERT_WEBHOOK_TOKEN", "tok")])
        .unwrap()
        .unwrap();
    let b = Batch {
        at: Utc::now().naive_utc(),
        alerts: vec![alert("web", "t")],
        total: 1,
        upto: Utc::now().naive_utc(),
    };
    let http = client().unwrap();
    assert_eq!(
        send(&http, &c, &b).await.unwrap_err(),
        "the receiver answered 302"
    );
    send(&http, &c, &b).await.unwrap();
    let got = h.join().unwrap();
    assert!(got[1].to_lowercase().contains("authorization: bearer tok"));
    let e = send(&http, &c, &b).await.unwrap_err();
    assert!(!e.contains("s3cret") && !e.contains("127.0.0.1"), "{e}");
}

const NS: &str = "alerts-live";

fn pending(conn: &mut PgConnection) -> Vec<String> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Text)]
        id: String,
    }
    sql_query("SELECT finding_id AS id FROM alert_findings WHERE pending ORDER BY 1")
        .load::<R>(conn)
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect()
}

fn latest(conn: &mut PgConnection, name: &str) {
    conn.batch_execute(&format!(
        "INSERT INTO workload_profile_latest (cluster_id, pod_namespace, workload_kind, \
            workload_name, revision, content_hash, posture_status, summary, computed_at, \
            last_changed_at) \
         VALUES ('{DEFAULT_CLUSTER_ID}', '{NS}', 'Deployment', '{name}', 1, 'h', 'risk', '{{}}', \
            now(), now())"
    ))
    .unwrap();
}

fn found<'a>(f: &[(&'a Finding, i64)]) -> Vec<Found<'a>> {
    f.iter()
        .map(|(finding, weight)| Found {
            finding,
            weight: *weight,
            facts: vec![],
        })
        .collect()
}

fn key(kind: &str, name: &str) -> Key {
    Key {
        namespace: NS.into(),
        kind: kind.into(),
        name: name.into(),
    }
}

#[actix_web::test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
async fn live_database_alerts_once_per_new_finding() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::new(url))
        .unwrap();
    let mut c = pool.get().unwrap();
    c.run_pending_migrations(M).unwrap();
    c.batch_execute(&format!(
        "DELETE FROM alert_findings; DELETE FROM alert_workloads; DELETE FROM alert_state; \
         DELETE FROM workload_profile_latest WHERE pod_namespace = '{NS}'"
    ))
    .unwrap();
    let c = &mut *c;
    for n in ["web", "late"] {
        latest(c, n);
    }
    let t0 = Utc::now();
    let at = |mins: i64| t0 + ChronoDuration::minutes(mins);
    let (web, late, new) = (
        key("Deployment", "web"),
        key("Deployment", "late"),
        key("Deployment", "new"),
    );
    let old = finding("rbac.old", "high");
    let added = finding("rbac.added", "high");
    let vulns = finding("images.vulnerabilitiesP0/app", "critical");
    let put = |c: &mut PgConnection, k: &Key, f: &[(&Finding, i64)], p0: bool, t| {
        record_with(c, k, &found(f), &one(p0), t).unwrap();
    };

    // Learning: recorded, not queued. A first visit after learning is still
    // silent for a workload that was there when it began.
    put(c, &web, &[(&old, 1)], false, at(0));
    assert!(next(c, 20, at(1)).is_none());
    put(c, &late, &[(&old, 1)], false, at(90));
    assert!(pending(c).is_empty());
    // A workload that appeared since is news; one-off runs never are.
    latest(c, "new");
    put(c, &new, &[(&old, 1)], false, at(91));
    put(c, &key("Job", "run-1"), &[(&vulns, 1)], false, at(91));
    put(c, &key("Pod", "bare"), &[(&vulns, 1)], false, at(91));
    assert_eq!(pending(c), ["rbac.old"]);
    let b = next(c, 20, at(92)).unwrap();
    assert_eq!((b.total, b.alerts[0].name.as_str()), (1, "new"));
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    assert!(next(c, 20, at(92)).is_none());

    // New finding once; more P0s again, fewer never.
    put(
        c,
        &web,
        &[(&old, 1), (&added, 1), (&vulns, 3)],
        false,
        at(95),
    );
    assert_eq!(pending(c), ["images.vulnerabilitiesP0/app", "rbac.added"]);
    // The webhook clears only what it listed, worst first.
    let b = next(c, 1, at(96)).unwrap();
    assert_eq!(
        (b.total, b.alerts[0].finding_id.as_str()),
        (2, "images.vulnerabilitiesP0/app")
    );
    mark_sent(c, DEFAULT, Format::Webhook, &b).unwrap();
    assert_eq!(pending(c), ["rbac.added"]);
    let b = next(c, 1, at(96)).unwrap();
    mark_sent(c, DEFAULT, Format::Webhook, &b).unwrap();
    put(
        c,
        &web,
        &[(&old, 1), (&added, 1), (&vulns, 2)],
        false,
        at(100),
    );
    assert!(pending(c).is_empty());
    put(
        c,
        &web,
        &[(&old, 1), (&added, 1), (&vulns, 4)],
        false,
        at(105),
    );
    assert!(pending(c).is_empty());
    put(
        c,
        &web,
        &[(&old, 1), (&added, 1), (&vulns, 4)],
        false,
        at(156),
    );
    assert_eq!(pending(c), ["images.vulnerabilitiesP0/app"]);
    // Fixed before it was sent: not sent.
    put(c, &web, &[(&old, 1), (&added, 1)], false, at(157));
    assert!(pending(c).is_empty());

    // Back within a day: quiet. Back after a day: news.
    put(c, &web, &[(&old, 1)], false, at(160));
    put(c, &web, &[(&old, 1), (&added, 1)], false, at(170));
    assert!(pending(c).is_empty());
    put(c, &web, &[(&old, 1)], false, at(180));
    next(c, 20, at(1000));
    next(c, 20, at(1500));
    put(c, &web, &[(&old, 1), (&added, 1)], false, at(180 + 1441));
    assert_eq!(pending(c), ["rbac.added"]);
    let b = next(c, 20, at(1622)).unwrap();
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();

    // Rising to P0 is news at either minimum; a P1 is not at P0, and
    // lowering the minimum later does not announce it.
    let worse = finding("rbac.old", "critical");
    let p1 = finding("rbac.p1", "high");
    put(
        c,
        &web,
        &[(&worse, 1), (&added, 1), (&p1, 1)],
        true,
        at(1623),
    );
    assert_eq!(pending(c), ["rbac.old"]);
    put(
        c,
        &web,
        &[(&worse, 1), (&added, 1), (&p1, 1)],
        false,
        at(1624),
    );
    assert_eq!(pending(c), ["rbac.old"]);

    // A second unshipped file in a container that already had one, found
    // while an older alert is on its way: that send does not clear it.
    let drift = finding("drift.unshippedExecutable/app", "high");
    let files = |f: &[&str]| {
        vec![Found {
            finding: &drift,
            weight: 1,
            facts: f.iter().map(|s| s.to_string()).collect(),
        }]
    };
    latest(c, "drops");
    let drops = key("Deployment", "drops");
    record_with(c, &drops, &files(&["/tmp/a"]), &one(false), at(1624)).unwrap();
    let b = next(c, 20, at(1625)).unwrap();
    record_with(c, &drops, &files(&["/tmp/b"]), &one(false), at(1690)).unwrap();
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    assert_eq!(pending(c), ["drift.unshippedExecutable/app"]);
    let b = next(c, 20, at(1691)).unwrap();
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    record_with(
        c,
        &drops,
        &files(&["/tmp/a", "/tmp/b"]),
        &one(false),
        at(1800),
    )
    .unwrap();
    assert!(pending(c).is_empty());
    put(c, &web, &[(&old, 1), (&vulns, 9)], false, at(1801));
    assert_eq!(pending(c), ["images.vulnerabilitiesP0/app"]);

    // Undeliverable for a day: dropped. Workload gone: forgotten.
    for t in [2550, 3242] {
        next(c, 20, at(t));
    }
    assert!(pending(c).is_empty());
    c.batch_execute(&format!(
        "DELETE FROM workload_profile_latest WHERE pod_namespace = '{NS}' AND workload_name = 'web'"
    ))
    .unwrap();
    next(c, 20, at(3243));
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let n: N = sql_query("SELECT count(*) AS n FROM alert_findings WHERE workload_name = 'web'")
        .get_result(c)
        .unwrap();
    assert_eq!(n.n, 0);

    // Off for over a day: learns again instead of announcing the backlog.
    put(c, &new, &[(&old, 1), (&added, 1)], false, at(3243 + 1500));
    assert!(pending(c).is_empty());

    // End to end: a refused message stays queued and goes out next time.
    c.batch_execute(&format!(
        "UPDATE alert_state SET last_pass = timezone('UTC', now()), \
            learning_until = timezone('UTC', now()) - interval '1 minute'; \
         DELETE FROM alert_findings; UPDATE alert_workloads SET silent = false \
         WHERE pod_namespace = '{NS}'"
    ))
    .unwrap();
    record_with(
        c,
        &new,
        &found(&[(&added, 1), (&vulns, 1)]),
        &one(false),
        Utc::now(),
    )
    .unwrap();
    let (url, h) = receiver(vec!["500 Oops", "200 OK"]);
    let conf = cfg(&[("ALERT_WEBHOOK_URL", &url), ("ALERT_FORMAT", "webhook")])
        .unwrap()
        .unwrap();
    let http = client().unwrap();
    assert!(deliver(&pool, &http, std::slice::from_ref(&conf), &conf)
        .await
        .is_err());
    assert_eq!(pending(c).len(), 2);
    assert_eq!(
        deliver(&pool, &http, std::slice::from_ref(&conf), &conf)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        deliver(&pool, &http, std::slice::from_ref(&conf), &conf)
            .await
            .unwrap(),
        0
    );
    let got = h.join().unwrap();
    let body: Value = serde_json::from_str(got[1].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["remaining"], 0);
    assert_eq!(body["alerts"][0]["tier"], "P0");
    assert_eq!(body["alerts"][1]["namespace"], NS);
    c.batch_execute(&format!(
        "DELETE FROM alert_findings; DELETE FROM alert_workloads; DELETE FROM alert_state; \
         DELETE FROM workload_profile_latest WHERE pod_namespace = '{NS}'"
    ))
    .unwrap();
}

/// What a real profile's findings cover, through the real detectors.
#[test]
fn facts_come_from_what_the_profile_lists() {
    use crate::workload_profile::{build, Sources};
    let mut p = build(&key("Deployment", "web"), &Sources::default(), Utc::now());
    let drift = |id: &str, kind, detail| crate::profile_drift::DriftItem {
        kind,
        finding_id: id.into(),
        severity: "high",
        container: Some("app".into()),
        detail,
    };
    p.drift.items = vec![
        drift(
            "drift.unshippedExecutable/app",
            "unshippedExecutable",
            json!({"files": [{"path": "/tmp/a", "origin": "memfd", "digest": "d"}],
                   "filesTotal": 40, "truncated": true}),
        ),
        drift(
            "drift.tagMoved/app",
            "tagMoved",
            json!({"digests": ["d1", "d2"]}),
        ),
        drift(
            "drift.securityContextRegression/app",
            "securityContextRegression",
            json!({"newlyFailing": ["privileged"]}),
        ),
    ];
    let seen = Utc::now();
    let program = |name: &str, paths| crate::runtime_threats::ProgramView {
        name: name.into(),
        path: format!("/tmp/{name}"),
        paths,
        first_seen: seen,
        last_seen: seen,
    };
    p.detections.items = vec![crate::runtime_threats::Detection {
        kind: "attackTool",
        finding_id: "runtime.attackTool/app".into(),
        severity: "high",
        container: "app".into(),
        programs: vec![program("nmap", 2), program("hydra", 1)],
        programs_total: 2,
    }];
    let guard: crate::exec_guard::Read = crate::exec_guard::test_read(&["/tmp/b", "/tmp/a"]);
    p.exec_guard = crate::exec_guard::view(&guard, &[], seen);
    let guard = crate::connection_guard::tests::to_peers(&["db", "db"]);
    p.connection_guard = crate::connection_guard::view(&guard, seen);
    for (id, weight, facts) in [
        ("runtime.attackTool/app", 3, vec!["nmap", "hydra"]),
        (
            "drift.unshippedExecutable/app",
            40,
            vec![r#"["memfd","/tmp/a"]"#],
        ),
        ("drift.tagMoved/app", 1, vec![r#""d1""#, r#""d2""#]),
        (
            "drift.securityContextRegression/app",
            1,
            vec![r#""privileged""#],
        ),
        ("runtime.blockedProgram/app", 2, vec!["/tmp/a", "/tmp/b"]),
        (
            "runtime.blockedConnection/app",
            1,
            vec!["Deployment shop/db port 5432/TCP"],
        ),
        ("compute.oomKilled/app", 1, vec![]),
    ] {
        let f = finding(id, "high");
        let c = covers(&f, &p);
        assert_eq!(
            (c.weight, c.facts),
            (weight, facts.iter().map(|s| s.to_string()).collect()),
            "{id}"
        );
    }
}

fn routes() -> Vec<Config> {
    all(&[
        U,
        (
            "ALERT_ROUTES",
            r#"[{"name":"shop team","namespaces":["shop","alerts-live"],"format":"teams","minTier":"P0"},
                {"name":"on call","format":"pagerduty","minTier":"P0"}]"#,
        ),
        ("ALERT_ROUTE_0_URL", "https://teams.example.com/s3cret"),
        ("ALERT_ROUTE_1_TOKEN", "k3y"),
        ("ALERT_UI_URL", "https://kg.example.com"),
    ])
    .unwrap()
}

#[test]
fn a_finding_goes_to_everyone_it_is_for() {
    let (p0, p1) = (
        mk_finding(
            "rbac",
            "a".into(),
            "critical",
            Some("P0".into()),
            "t".into(),
            "d".into(),
        ),
        mk_finding(
            "rbac",
            "b".into(),
            "high",
            Some("P1".into()),
            "t".into(),
            "d".into(),
        ),
    );
    let to =
        |all: &[Config], ns: &str, f: &Finding| destinations(all, ns, f.dimension, &f.id, f.tier);
    let mut all = routes();
    assert_eq!(to(&all, "shop", &p0), [DEFAULT, "shop team", "on call"]);
    assert_eq!(to(&all, "pay", &p0), [DEFAULT, "on call"]);
    assert_eq!(to(&all, "shop", &p1), [DEFAULT]);
    // The main one only for what is left over.
    all[0].unrouted_only = true;
    assert_eq!(to(&all, "shop", &p0), ["shop team", "on call"]);
    assert_eq!(to(&all, "shop", &p1), [DEFAULT]);
    // By what it is about, and then it is not left over.
    all[1].p0_only = false;
    all[1].dimensions = Some(vec!["images".into()]);
    assert_eq!(to(&all, "shop", &p0), ["on call"]);
    assert_eq!(to(&all, "shop", &p1), [DEFAULT]);
    all[1].dimensions = Some(vec!["images".into(), "rbac".into()]);
    assert_eq!(to(&all, "shop", &p1), ["shop team"]);
    assert_eq!(to(&all, "pay", &p1), [DEFAULT]);
    all.remove(0);
    all[0].p0_only = true;
    assert!(to(&all, "shop", &p1).is_empty());
}

#[test]
fn a_mistake_in_a_route_is_an_error_without_the_address() {
    let url = ("ALERT_ROUTE_0_URL", "https://x.example.com/s3cret");
    for (bad, u) in [
        (r#"[{"name":""}]"#, url),
        (r#"[{"name":"default"}]"#, url),
        (r#"[{"name":"a","namespaces":[]}]"#, url),
        (r#"[{"name":"a","namespaces":["team-*"]}]"#, url),
        (r#"[{"name":"a","namespaces":["Shop"]}]"#, url),
        (r#"[{"name":"a","namespace":["x"]}]"#, url),
        (r#"[{"name":"a","dimensions":[]}]"#, url),
        (r#"[{"name":"a","dimensions":["images","cost"]}]"#, url),
        (r#"[{"name":"a","format":"fax"}]"#, url),
        (r#"[{"name":"a","minTier":"P2"}]"#, url),
        (r#"[{"name":"a","format":"pagerduty"}]"#, url),
        (
            r#"[{"name":"a"}]"#,
            ("ALERT_ROUTE_0_URL", "x.example.com/s3cret"),
        ),
        (r#"[{"name":"a"}]"#, ("ALERT_ROUTE_1_URL", url.1)),
        ("nonsense", url),
    ] {
        let e = all(&[U, ("ALERT_ROUTES", bad), u]).err().expect(bad);
        assert!(!e.contains("s3cret"), "{e}");
    }
    // One team's mistake is not everyone's.
    let two = r#"[{"name":"a"},{"name":"b"}]"#;
    let (ok, wrong) = usable(&[U, ("ALERT_ROUTES", two), ("ALERT_ROUTE_1_URL", url.1)]).unwrap();
    let on: Vec<(&str, bool)> = ok
        .iter()
        .map(|c| (c.name.as_str(), c.url.is_some()))
        .collect();
    // What is for it waits, and the main one takes it over if it is for the rest.
    assert_eq!(on, [(DEFAULT, true), ("a", false), ("b", true)]);
    assert!(wrong.len() == 1 && wrong[0].starts_with("a:"), "{wrong:?}");
    let twice = r#"[{"name":"a"},{"name":"a"}]"#;
    assert!(all(&[("ALERT_ROUTES", twice), url, ("ALERT_ROUTE_1_URL", url.1)]).is_err());
}

#[test]
fn teams_and_pagerduty_get_what_they_take() {
    let a = alert("web", "[click](https://evil) <at>all</at>");
    let ui = Some("https://kg.example.com");
    let t = teams_body(std::slice::from_ref(&a), 3, ui);
    let card = &t["attachments"][0]["content"];
    assert_eq!(
        card["body"][0]["text"],
        "kguardian: 3 new security findings"
    );
    // In a text run, which is no Markdown; a text block is.
    let line = &card["body"][1];
    assert_eq!(line["type"], "RichTextBlock");
    assert!(line["inlines"][2]["text"]
        .as_str()
        .unwrap()
        .contains("[click]"));
    assert_eq!(
        line["inlines"][1]["selectAction"]["url"],
        "https://kg.example.com/#/workload?ns=shop&kind=Deployment&name=web"
    );
    assert_eq!(card["body"][2]["text"], "…and 2 more");

    // However long: what does not fit is counted.
    let mut long = alert(&"n".repeat(253), &"\u{1f512}".repeat(MAX_TITLE));
    long.ns = "s".repeat(63);
    let t = teams_body(&vec![long; 20], 20, ui);
    assert!(t.to_string().len() <= MAX_TEAMS_BYTES);
    let body = t["attachments"][0]["content"]["body"].as_array().unwrap();
    let shown = body.len() - 2;
    assert!(shown > 5);
    assert_eq!(
        body.last().unwrap()["text"],
        format!("…and {} more", 20 - shown)
    );

    let p = pagerduty_body(&a, "k3y", ui);
    assert_eq!(
        (&p["routing_key"], &p["event_action"]),
        (&json!("k3y"), &json!("trigger"))
    );
    assert_eq!(p["payload"]["severity"], "critical");
    assert_eq!(p["payload"]["source"], "shop/Deployment/web");
    let key = p["dedup_key"].as_str().unwrap();
    assert!(key.len() <= 255);
    // The same finding is the same incident, whatever it says now.
    let mut later = a.clone();
    later.title = "other".into();
    assert_eq!(pagerduty_body(&later, "k3y", None)["dedup_key"], key);
    // Worse is another: an acknowledged one would tell nobody.
    later.severity = "high".into();
    assert_ne!(pagerduty_body(&later, "k3y", None)["dedup_key"], key);
    later.severity = a.severity.clone();
    later.name = "api".into();
    assert_ne!(pagerduty_body(&later, "k3y", None)["dedup_key"], key);
}

/// In a transaction that is never committed, beside the other live test.
#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_one_destination_does_not_wait_for_another() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).unwrap();
    c.run_pending_migrations(M).unwrap();
    c.begin_test_transaction().unwrap();
    let c = &mut c;
    c.batch_execute(
        "DELETE FROM alert_findings; DELETE FROM alert_workloads; DELETE FROM alert_state; \
         INSERT INTO alert_state VALUES (1, timezone('UTC', now()) - interval '1 hour', \
             timezone('UTC', now()))",
    )
    .unwrap();
    latest(c, "web");
    let to = routes();
    let names: Vec<String> = to.iter().map(|c| c.name.clone()).collect();
    let web = key("Deployment", "web");
    let p0 = mk_finding(
        "rbac",
        "rbac.x".into(),
        "critical",
        Some("P0".into()),
        "t".into(),
        "d".into(),
    );
    let t0 = Utc::now();
    let at = |m: i64| t0 + ChronoDuration::minutes(m);
    let put = |c: &mut PgConnection, f: &[(&Finding, i64)], t| {
        record_with(c, &web, &found(f), &to, t).unwrap();
    };
    let get = |c: &mut PgConnection, d: &str, t| take(c, &to, d, 20, t).unwrap();
    put(c, &[(&p0, 1)], at(0));
    // The team gets it; PagerDuty is down and keeps its turn.
    let b = get(c, "shop team", at(1)).unwrap();
    mark_sent(c, "shop team", Format::Teams, &b).unwrap();
    let b = get(c, DEFAULT, at(1)).unwrap();
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    assert!(get(c, "shop team", at(2)).is_none() && get(c, DEFAULT, at(2)).is_none());
    assert_eq!(get(c, "on call", at(2)).unwrap().total, 1);
    // It goes: nobody is told what is not true. It comes back: whoever got it
    // is not told twice, and whoever did not is told now.
    put(c, &[], at(3));
    assert!(get(c, "on call", at(4)).is_none());
    put(c, &[(&p0, 1)], at(5));
    assert!(get(c, "shop team", at(6)).is_none() && get(c, DEFAULT, at(6)).is_none());
    let b = get(c, "on call", at(6)).unwrap();
    mark_sent(c, "on call", Format::PagerDuty, &b).unwrap();
    put(c, &[], at(7));
    put(c, &[(&p0, 1)], at(8));
    for d in &names {
        assert!(get(c, d, at(9)).is_none(), "{d}");
    }
    // Less bad while one is down: not for those who only want the worst.
    let p1 = mk_finding(
        "rbac",
        "rbac.x".into(),
        "high",
        Some("P1".into()),
        "t".into(),
        "d".into(),
    );
    put(c, &[(&p0, 9)], at(80));
    let b = get(c, "shop team", at(80)).unwrap();
    mark_sent(c, "shop team", Format::Teams, &b).unwrap();
    put(c, &[(&p1, 9)], at(81));
    assert!(get(c, "on call", at(82)).is_none());
    let b = get(c, DEFAULT, at(82)).unwrap();
    // It goes while the message is on its way: told is told.
    put(c, &[], at(83));
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    put(c, &[(&p1, 9)], at(84));
    assert!(get(c, DEFAULT, at(85)).is_none());
    // One that had gone before the message was put together is not in it.
    let other = mk_finding(
        "rbac",
        "rbac.y".into(),
        "critical",
        Some("P0".into()),
        "t".into(),
        "d".into(),
    );
    put(c, &[(&other, 1)], at(85));
    let b = get(c, "shop team", at(85)).unwrap();
    mark_sent(c, "shop team", Format::Teams, &b).unwrap();
    put(c, &[(&p1, 90)], at(150));
    let b = get(c, DEFAULT, at(151)).unwrap();
    assert_eq!((b.total, b.alerts[0].finding_id.as_str()), (1, "rbac.x"));
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    put(c, &[(&other, 1)], at(152));
    assert_eq!(
        get(c, DEFAULT, at(153)).unwrap().alerts[0].finding_id,
        "rbac.y"
    );
    // Everything from here is about a finding seen for the first time.
    c.batch_execute("DELETE FROM alert_findings").unwrap();
    put(c, &[(&p0, 1)], at(86));
    for d in &names {
        let b = get(c, d, at(87)).unwrap();
        mark_sent(c, d, Format::Slack, &b).unwrap();
    }
    // It grows: news for all again.
    put(c, &[(&p0, 2)], at(150));
    let b = get(c, "on call", at(151)).unwrap();
    mark_sent(c, "on call", Format::PagerDuty, &b).unwrap();
    assert_eq!(get(c, DEFAULT, at(151)).unwrap().total, 1);
    // A destination that was taken out of the settings holds nothing up.
    let left = one(false);
    let b = take(c, &left, DEFAULT, 20, at(152)).unwrap().unwrap();
    mark_sent(c, DEFAULT, Format::Slack, &b).unwrap();
    assert!(pending(c).is_empty());
    // Queued by a Broker that knows no destinations, over names from before:
    // to all it is for.
    c.batch_execute(
        "UPDATE alert_findings SET pending = true, waiting = '{gone}', \
             queued_at = queued_at + interval '1 minute'",
    )
    .unwrap();
    for d in &names {
        assert_eq!(get(c, d, at(153)).unwrap().total, 1, "{d}");
    }
}

#[test]
fn only_who_wants_to_is_told_what_is_gone() {
    let who = |vars: &[(&str, &str)]| -> Vec<bool> {
        usable(vars).unwrap().0.iter().map(|c| c.resolved).collect()
    };
    assert_eq!(who(&[U]), [false]);
    assert_eq!(who(&[U, ("ALERT_SEND_RESOLVED", "true")]), [true]);
    assert!(usable(&[U, ("ALERT_SEND_RESOLVED", "yes")]).is_err());
    // PagerDuty, even while its key is missing: what it was told is kept.
    let routes = r#"[{"name":"a","format":"pagerduty"},{"name":"b","format":"pagerduty","sendResolved":false},
        {"name":"c","sendResolved":true}]"#;
    assert_eq!(who(&[("ALERT_ROUTES", routes)]), [true, false, true]);
}

#[test]
fn every_format_says_that_it_is_gone() {
    let open = alert("web", "t");
    let mut a = open.clone();
    a.gone_at = Some(a.queued_at);
    let one = std::slice::from_ref(&a);
    let text = |v: Value| v.to_string();
    assert!(text(slack_body(one, 1, None)).contains("1 security finding is gone"));
    assert!(text(teams_body(one, 2, None)).contains("2 security findings are gone"));
    let (gone, new) = (
        email(one, 1, None),
        email(std::slice::from_ref(&open), 1, None),
    );
    assert!(gone.subject.contains("is gone") && gone.id != new.id);
    let w = webhook_body(one, 1, None, Utc::now());
    assert_eq!(w["alerts"][0]["status"], "resolved");
    assert!(w["alerts"][0]["resolvedAt"].is_string());
    let w = webhook_body(std::slice::from_ref(&open), 1, None, Utc::now());
    assert_eq!(
        (&w["alerts"][0]["status"], &w["alerts"][0]["resolvedAt"]),
        (&json!("new"), &Value::Null)
    );
    // The same incident as the one it opened, and nothing else in it.
    let p = pagerduty_body(&a, "k3y", Some("https://kg.example.com"));
    assert_eq!(
        p,
        json!({"routing_key": "k3y", "event_action": "resolve",
        "dedup_key": pagerduty_body(&open, "k3y", None)["dedup_key"]})
    );
}

/// In a transaction that is never committed, beside the other live tests.
#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_says_what_is_gone_once_it_is_sure() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).unwrap();
    c.run_pending_migrations(M).unwrap();
    c.begin_test_transaction().unwrap();
    let c = &mut c;
    c.batch_execute(&format!(
        "DELETE FROM alert_findings; DELETE FROM alert_workloads; DELETE FROM alert_state; DELETE FROM alert_told; \
         INSERT INTO alert_state VALUES (1, timezone('UTC', now()) - interval '1 hour', timezone('UTC', now())); \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, workload_kind, workload_name) \
         VALUES ('alerts-web-1', '10.99.0.1', '{NS}', timezone('UTC', now()), 'n1', false, 'Deployment', 'web')"
    ))
    .unwrap();
    latest(c, "web");
    let mut to = routes();
    to.retain(|c| c.name != "shop team");
    to[0].resolved = true;
    assert!(to[1].resolved);
    let web = key("Deployment", "web");
    let make =
        |s: &'static str| mk_finding("rbac", "rbac.x".into(), s, None, "t".into(), "d".into());
    let (p0, p1) = (make("critical"), make("high"));
    let t0 = Utc::now();
    let at = |m: i64| t0 + ChronoDuration::minutes(m);
    // One visit. `known`: whether the check ran.
    let visit = |c: &mut PgConnection, f: Option<&Finding>, known: bool, t: DateTime<Utc>| {
        let list: Vec<_> = f.into_iter().map(|f| (f, 1)).collect();
        record_with(c, &web, &found(&list), &to, t).unwrap();
        let look = match (f, known) {
            (Some(f), _) => Look::There(destinations(&to, NS, f.dimension, &f.id, f.tier)),
            (None, true) => Look::Gone,
            (None, false) => Look::Unknown,
        };
        note_gone(c, &web, |_| look.clone(), t.naive_utc()).unwrap();
    };
    let tell = |c: &mut PgConnection, d: &str, format, t| -> usize {
        let Some(b) = take(c, &to, d, 20, t).unwrap() else {
            return 0;
        };
        mark_sent(c, d, format, &b).unwrap();
        b.total
    };
    let both = |c: &mut PgConnection, t| {
        (
            tell(c, DEFAULT, Format::Slack, t),
            tell(c, "on call", Format::PagerDuty, t),
        )
    };
    let gone = |c: &mut PgConnection, d: &str, f| take_gone(c, d, f, at(0).naive_utc()).unwrap();
    let say = |c: &mut PgConnection, d: &str, f, g: &[Alert]| say_gone(c, d, f, g, at(0)).unwrap();

    visit(c, Some(&p1), true, at(0));
    assert_eq!(both(c, at(1)), (1, 0));
    visit(c, Some(&p0), true, at(2));
    assert_eq!(both(c, at(3)), (1, 1));
    // Not seen, but nobody looked; then an hour that is interrupted by that.
    visit(c, None, false, at(10));
    visit(c, None, true, at(20));
    visit(c, None, false, at(60));
    visit(c, None, true, at(90));
    assert!(gone(c, DEFAULT, Format::Slack).is_empty());
    visit(c, None, true, at(140));
    assert!(gone(c, DEFAULT, Format::Slack).is_empty());
    visit(c, None, true, at(150));
    // Two severities are one finding, at its worst, and one alert each in PagerDuty.
    let g = gone(c, DEFAULT, Format::Slack);
    assert_eq!(
        (g.len(), g[0].severity.as_str(), g[0].gone_at.is_some()),
        (1, "critical", true)
    );
    assert!(say(c, DEFAULT, Format::Slack, &g));
    mark_gone(c, DEFAULT, Format::Slack, &g).unwrap();
    assert!(gone(c, DEFAULT, Format::Slack).is_empty());
    // Known before the Broker started, so not known now.
    let later = take_gone(c, "on call", Format::PagerDuty, at(150).naive_utc()).unwrap();
    assert!(later.is_empty());
    // PagerDuty was not reached. It comes back: the open alert there is right
    // again, and whoever heard that it is gone hears of it anew.
    let g = gone(c, "on call", Format::PagerDuty);
    assert_eq!(g.len(), 1);
    visit(c, Some(&p0), true, at(160));
    assert!(!say(c, "on call", Format::PagerDuty, &g));
    assert!(gone(c, "on call", Format::PagerDuty).is_empty());
    assert_eq!(both(c, at(161)), (1, 0));
    // It comes back while the message is on its way.
    visit(c, None, true, at(200));
    visit(c, None, true, at(261));
    let g = gone(c, "on call", Format::PagerDuty);
    assert!(say(c, "on call", Format::PagerDuty, &g));
    visit(c, Some(&p0), true, at(262));
    mark_gone(c, "on call", Format::PagerDuty, &g).unwrap();
    assert_eq!(both(c, at(264)), (0, 1));
    // The Broker dies after it sent one, with a visit that knows nothing between.
    visit(c, None, true, at(270));
    visit(c, None, true, at(331));
    let g = gone(c, "on call", Format::PagerDuty);
    assert!(say(c, "on call", Format::PagerDuty, &g));
    visit(c, None, false, at(332));
    visit(c, Some(&p0), true, at(333));
    assert_eq!(both(c, at(334)), (0, 1));
    // PagerDuty may not have heard, and it comes back less bad: not for a
    // destination that only wants the worst, and what is open there is resolved
    // once it is gone.
    visit(c, None, true, at(335));
    visit(c, None, true, at(396));
    let g = gone(c, "on call", Format::PagerDuty);
    assert!(say(c, "on call", Format::PagerDuty, &g));
    visit(c, Some(&p1), true, at(397));
    assert_eq!(tell(c, "on call", Format::PagerDuty, at(398)), 0);
    visit(c, None, true, at(399));
    visit(c, None, true, at(460));
    let g = gone(c, "on call", Format::PagerDuty);
    assert_eq!((g.len(), g[0].severity.as_str()), (1, "critical"));
    visit(c, Some(&p0), true, at(461));
    both(c, at(462));
    // Alerts were off for over a day: nothing from before is believed.
    visit(c, None, true, at(470));
    visit(c, None, true, at(531));
    c.batch_execute("UPDATE alert_state SET last_pass = last_pass - interval '2 days'")
        .unwrap();
    assert_eq!(both(c, at(532)), (0, 0));
    assert!(gone(c, "on call", Format::PagerDuty).is_empty());
    c.batch_execute("UPDATE alert_state SET learning_until = learning_until - interval '1 day'")
        .unwrap();
    visit(c, Some(&p0), true, at(533));

    // Its workload is deleted. What had happened is not said to be over.
    c.batch_execute(
        "INSERT INTO alert_told SELECT cluster_id, pod_namespace, workload_kind, workload_name, 'runtime.malware/app', \
             destination, severity, 'runtime', tier, title, detail, queued_at FROM alert_told WHERE destination = 'on call'; \
         UPDATE pod_details SET is_dead = true WHERE pod_name = 'alerts-web-1'; \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead) \
         VALUES ('alerts-other-1', '10.99.0.2', 'alerts-other', timezone('UTC', now()), 'n2', false)",
    )
    .unwrap();
    let week = 8 * 24 * 60;
    let pass = |c: &mut PgConnection, m: i64| {
        c.batch_execute(&format!(
            "UPDATE alert_state SET last_pass = '{}'",
            at(m).naive_utc()
        ))
        .unwrap();
        take(c, &to, DEFAULT, 20, at(m)).unwrap();
        note_deleted(c, "on call", at(m)).unwrap();
        gone(c, "on call", Format::PagerDuty).len()
    };
    // Its node is silent: it may well run.
    assert_eq!((pass(c, 540), pass(c, 540 + week)), (0, 0));
    // Or it went silent just now, and not all of its pods are taken for dead yet.
    c.batch_execute("UPDATE pod_details SET node_name = 'n1' WHERE pod_name = 'alerts-other-1'")
        .unwrap();
    assert_eq!((pass(c, 541), pass(c, 541 + week)), (0, 0));
    c.batch_execute(
        "UPDATE pod_details SET time_stamp = time_stamp + interval '16 minutes' \
         WHERE pod_name = 'alerts-other-1'",
    )
    .unwrap();
    assert_eq!(pass(c, 541 + week), 0);
    // The profile still has it.
    assert_eq!(pass(c, 542 + 2 * week), 0);
    visit(c, None, false, at(543 + 2 * week));
    assert_eq!(pass(c, 544 + 2 * week), 1);
    let g = gone(c, "on call", Format::PagerDuty);
    assert_eq!(g[0].finding_id, "rbac.x");
    assert!(say(c, "on call", Format::PagerDuty, &g));
    mark_gone(c, "on call", Format::PagerDuty, &g).unwrap();
    assert_eq!(pass(c, 545 + 2 * week), 0);
    visit(c, Some(&p0), true, at(546 + 2 * week));
    assert_eq!(tell(c, "on call", Format::PagerDuty, at(547 + 2 * week)), 1);
    // Turned off: forgotten.
    to_off(c, at(548 + 2 * week));
}

fn to_off(c: &mut PgConnection, t: DateTime<Utc>) {
    take(c, &one(false), DEFAULT, 20, t).unwrap();
    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let n: N = sql_query("SELECT count(*) AS n FROM alert_told")
        .get_result(c)
        .unwrap();
    assert_eq!(n.n, 0);
}

#[actix_web::test]
async fn a_test_message_says_what_it_is_and_how_it_went() {
    let now = Utc::now().naive_utc();
    let a = Alert::test(now);
    let one = std::slice::from_ref(&a);
    let slack = slack_body(one, 1, None).to_string();
    assert!(slack.contains("kguardian: test message") && slack.contains("Nothing was found"));
    assert!(!slack.contains("finding"));
    let w = webhook_body(one, 1, None, Utc::now());
    assert_eq!(w["alerts"][0]["status"], "test");
    assert_eq!(w["alerts"][0]["tier"], Value::Null);
    let p = pagerduty_body(&a, "k3y", None);
    assert_eq!(
        (&p["event_action"], &p["payload"]["severity"]),
        (&json!("trigger"), &json!("info"))
    );

    let (url, h) = receiver(vec!["200 OK", "403 Forbidden", "200 OK"]);
    let (all, wrong) = usable(&[
        ("ALERT_WEBHOOK_URL", &url),
        ("ALERT_FORMAT", "webhook"),
        ("ALERT_UI_URL", "https://kg.example.com"),
        (
            "ALERT_ROUTES",
            r#"[{"name":"team"},{"name":"on call","format":"pagerduty"}]"#,
        ),
        ("ALERT_ROUTE_0_URL", &url),
    ])
    .unwrap();
    let http = client().unwrap();
    let mut lines = Vec::new();
    let mut say = |l: String| lines.push(l);
    assert!(!send_tests(&http, &all, &wrong, &[], &mut say)
        .await
        .unwrap());
    assert!(send_tests(&http, &all, &wrong, &["team".into()], &mut say)
        .await
        .unwrap());
    let e = send_tests(&http, &all, &wrong, &["nobody".into()], &mut say).await;
    assert!(e.unwrap_err().contains("team, on call"));
    assert!(send_tests(&http, &[], &[], &[], &mut say).await.is_err());
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines[0].starts_with("default: accepted"));
    assert_eq!(lines[1], "team: the receiver answered 403");
    assert!(lines[2].starts_with("on call: ") && lines[2].contains("integration key"));
    assert!(lines[3].starts_with("team: accepted"));
    let got = h.join().unwrap();
    // No link to a workload that is not there.
    assert!(got.iter().all(|g| !g.contains("kg.example.com")));

    // PagerDuty gets it resolved again, so that nothing stays open.
    let pd = |url: &str| Config {
        url: Some(reqwest::Url::parse(url).unwrap()),
        format: Format::PagerDuty,
        token: Some("k3y".into()),
        ..Config::off("pd", None)
    };
    let (url, h) = receiver(vec![
        "202 Accepted",
        "202 Accepted",
        "202 Accepted",
        "500 Oops",
    ]);
    assert!(test_one(&http, &pd(&url))
        .await
        .unwrap()
        .contains("resolved again"));
    let e = test_one(&http, &pd(&url)).await.unwrap_err();
    assert!(e.contains("close it by hand"), "{e}");
    let got = h.join().unwrap();
    assert!(got[0].contains("trigger") && got[1].contains("resolve"));
    // Refused: nothing is open. Not reached: nobody knows, and it says why.
    let (url, h) = receiver(vec!["400 Bad Request"]);
    assert_eq!(
        test_one(&http, &pd(&url)).await.unwrap_err(),
        "the receiver answered 400"
    );
    h.join().unwrap();
    let e = test_one(&http, &pd(&url)).await.unwrap_err();
    assert!(
        e.contains("refused") && e.contains("If the test alert did arrive"),
        "{e}"
    );
    assert!(!e.contains("s3cret") && !e.contains("k3y"), "{e}");
}
