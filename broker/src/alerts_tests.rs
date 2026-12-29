use super::*;
use crate::workload_profile::mk_finding;
use diesel::connection::SimpleConnection;
use std::io::{Read, Write};

fn cfg(vars: &[(&str, &str)]) -> Result<Option<Config>, String> {
    Config::parse(|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    })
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
    }
}

#[test]
fn configuration() {
    const U: (&str, &str) = ("ALERT_WEBHOOK_URL", "https://hooks.example.com/s3cret");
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
    assert!(cfg(&[U, ("ALERT_FORMAT", "teams")]).is_err());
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
        assert_eq!((eligible(&f, false), eligible(&f, true)), (p1, p0), "{id}");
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
        record_with(c, k, &found(f), p0, t).unwrap();
    };

    // Learning: recorded, not queued. A first visit after learning is still
    // silent for a workload that was there when it began.
    put(c, &web, &[(&old, 1)], false, at(0));
    assert!(take(c, 20, at(1)).unwrap().is_none());
    put(c, &late, &[(&old, 1)], false, at(90));
    assert!(pending(c).is_empty());
    // A workload that appeared since is news; one-off runs never are.
    latest(c, "new");
    put(c, &new, &[(&old, 1)], false, at(91));
    put(c, &key("Job", "run-1"), &[(&vulns, 1)], false, at(91));
    put(c, &key("Pod", "bare"), &[(&vulns, 1)], false, at(91));
    assert_eq!(pending(c), ["rbac.old"]);
    let b = take(c, 20, at(92)).unwrap().unwrap();
    assert_eq!((b.total, b.alerts[0].name.as_str()), (1, "new"));
    mark_sent(c, Format::Slack, &b).unwrap();
    assert!(take(c, 20, at(92)).unwrap().is_none());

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
    let b = take(c, 1, at(96)).unwrap().unwrap();
    assert_eq!(
        (b.total, b.alerts[0].finding_id.as_str()),
        (2, "images.vulnerabilitiesP0/app")
    );
    mark_sent(c, Format::Webhook, &b).unwrap();
    assert_eq!(pending(c), ["rbac.added"]);
    let b = take(c, 1, at(96)).unwrap().unwrap();
    mark_sent(c, Format::Webhook, &b).unwrap();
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
    take(c, 20, at(1000)).unwrap();
    take(c, 20, at(1500)).unwrap();
    put(c, &web, &[(&old, 1), (&added, 1)], false, at(180 + 1441));
    assert_eq!(pending(c), ["rbac.added"]);
    let b = take(c, 20, at(1622)).unwrap().unwrap();
    mark_sent(c, Format::Slack, &b).unwrap();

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
    record_with(c, &drops, &files(&["/tmp/a"]), false, at(1624)).unwrap();
    let b = take(c, 20, at(1625)).unwrap().unwrap();
    record_with(c, &drops, &files(&["/tmp/b"]), false, at(1690)).unwrap();
    mark_sent(c, Format::Slack, &b).unwrap();
    assert_eq!(pending(c), ["drift.unshippedExecutable/app"]);
    let b = take(c, 20, at(1691)).unwrap().unwrap();
    mark_sent(c, Format::Slack, &b).unwrap();
    record_with(c, &drops, &files(&["/tmp/a", "/tmp/b"]), false, at(1800)).unwrap();
    assert!(pending(c).is_empty());
    put(c, &web, &[(&old, 1), (&vulns, 9)], false, at(1801));
    assert_eq!(pending(c), ["images.vulnerabilitiesP0/app"]);

    // Undeliverable for a day: dropped. Workload gone: forgotten.
    for t in [2550, 3242] {
        take(c, 20, at(t)).unwrap();
    }
    assert!(pending(c).is_empty());
    c.batch_execute(&format!(
        "DELETE FROM workload_profile_latest WHERE pod_namespace = '{NS}' AND workload_name = 'web'"
    ))
    .unwrap();
    take(c, 20, at(3243)).unwrap();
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
        false,
        Utc::now(),
    )
    .unwrap();
    let (url, h) = receiver(vec!["500 Oops", "200 OK"]);
    let conf = cfg(&[("ALERT_WEBHOOK_URL", &url), ("ALERT_FORMAT", "webhook")])
        .unwrap()
        .unwrap();
    let http = client().unwrap();
    assert!(deliver(&pool, &http, &conf).await.is_err());
    assert_eq!(pending(c).len(), 2);
    assert_eq!(deliver(&pool, &http, &conf).await.unwrap(), 2);
    assert_eq!(deliver(&pool, &http, &conf).await.unwrap(), 0);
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
