use super::*;
use crate::auth::AuthConfig;
use crate::namespace_limit::HEADER;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};
use diesel::connection::SimpleConnection;
use serde_json::Value;

const NS: &str = "kgf-shop";

fn wanted(v: Value) -> Result<Wanted, &'static str> {
    serde_json::from_value::<Wanted>(v).unwrap().check()
}

#[test]
fn what_is_not_an_owner_a_date_or_an_address_is_refused() {
    let w = wanted(
        json!({"findingId": "a", "owner": " ann ", "due": "2027-01-10",
        "ticketUrl": "https://jira.example.com/browse/SEC-1"}),
    )
    .unwrap();
    assert_eq!(w.owner.as_deref(), Some("ann"));
    let two = json!({"findingId": "images.vulnerabilitiesP0/web@sha256:abc"});
    assert_eq!(
        wanted(two).unwrap().finding_id,
        "images.vulnerabilitiesP0/web"
    );
    assert!(wanted(json!({"findingId": "a"})).is_ok());
    for bad in [
        json!({"findingId": ""}),
        json!({"findingId": "a", "owner": "x".repeat(101)}),
        json!({"findingId": "a", "owner": "a\nb"}),
        json!({"findingId": "a", "owner": "ann\u{202e}"}),
        json!({"findingId": "a", "due": "1999-01-01"}),
        json!({"findingId": "a", "ticketUrl": "javascript:alert(1)"}),
        json!({"findingId": "a", "ticketUrl": "SEC-1"}),
        json!({"findingId": "a", "due": "soon"}),
        json!({"findingId": "a\u{0}"}),
        json!({"findingId": "a", "ticketUrl": "https://jira.example.com/1\nOwner removed"}),
        json!({"findingId": "a", "ticketUrl": "https://jira.example.com/\u{202e}1"}),
        json!({"findingId": "a", "ticketUrl": "https://ann:pw@jira.example.com"}),
    ] {
        assert!(wanted(bad.clone()).is_err(), "{bad}");
    }
    assert!(serde_json::from_value::<Wanted>(json!({"findingId": "a", "ower": "b"})).is_err());
    let say = |t: &str| {
        let c = Comment {
            finding_id: "a".into(),
            text: t.into(),
        };
        c.check().map(|c| c.text)
    };
    assert_eq!(say(" one\r\ntwo\u{200b} ").unwrap(), "one\ntwo");
    assert!(say("\u{200b}").is_err() && say(" \n ").is_err() && say(&"x".repeat(4001)).is_err());
}

const FINDING: &str = "podSecurity.root";

/// Give the workload a follow-up as if the profile had such a finding.
fn finding(id: &str, title: &str, severity: &'static str) -> Finding {
    crate::workload_profile::mk_finding(
        "podSecurity",
        id.into(),
        severity,
        None,
        title.into(),
        "why".into(),
    )
}

#[actix_web::test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
async fn live_database_a_finding_is_taken_on_and_talked_about() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::new(
            std::env::var("KG_TEST_DATABASE_URL").unwrap(),
        ))
        .unwrap();
    let mut conn = pool.get().unwrap();
    let c = &mut *conn;
    c.run_pending_migrations(M).unwrap();
    let clean = "DELETE FROM follow_ups WHERE pod_namespace LIKE 'kgf-%'; \
         DELETE FROM pod_details WHERE pod_namespace LIKE 'kgf-%'; \
         DELETE FROM workload_profile_latest WHERE pod_namespace LIKE 'kgf-%'";
    c.batch_execute(clean).unwrap();
    // A pod whose spec has something to find.
    c.batch_execute(&format!(
        "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, \
             workload_kind, workload_name) \
         VALUES ('web-1', '10.77.0.9', '{NS}', timezone('UTC', now()), 'n1', false, 'Deployment', 'web')"
    ))
    .unwrap();

    const READ: &str = "read-token-0123456789";
    const FOLLOW: &str = "follow-token-0123456789";
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(READ.into()),
        "BROKER_TOKEN_FOLLOWUPS" => Some(FOLLOW.into()),
        _ => None,
    })
    .unwrap();
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(auth))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    let call = |method: &str, path: &str, token: &str, only: Option<&str>, body: Option<Value>| {
        let mut r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(path)
            .insert_header((crate::access_log::USER_HEADER, "ann@example.com"))
            .insert_header(("authorization", format!("Bearer {token}")));
        if let Some(o) = only {
            r = r.insert_header((HEADER, o));
        }
        if let Some(b) = body {
            r = r.set_json(b);
        }
        let app = &app;
        async move {
            match atest::try_call_service(app, r.to_request()).await {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let body = atest::read_body(r).await;
                    (status, serde_json::from_slice(&body).unwrap_or(json!(null)))
                }
                Err(e) => (e.as_response_error().status_code().as_u16(), json!(null)),
            }
        }
    };
    let at = format!("/workloads/{NS}/Deployment/web/follow-ups");
    let say = format!("{at}/comments");
    let key = Key::parse(NS.into(), "Deployment".into(), "web".into()).unwrap();

    // Only for what the profile has: whatever this one has first.
    let want = |id: &str| json!({"findingId": id, "owner": "ann", "due": "2027-01-10"});
    let (status, body) = call("PUT", &at, FOLLOW, None, Some(want("no.such"))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (404, Some("finding_not_found"))
    );
    let gone = "/workloads/kgf-shop/Deployment/nope/follow-ups";
    assert_eq!(
        call("PUT", gone, FOLLOW, None, Some(want("a"))).await.0,
        404
    );
    let (_, p) = call(
        "GET",
        &format!("/workloads/{NS}/Deployment/web/profile"),
        READ,
        None,
        None,
    )
    .await;
    if let Some(id) = p["findings"][0]["id"].as_str() {
        let (status, body) = call("PUT", &at, FOLLOW, None, Some(want(id))).await;
        assert_eq!(
            (status, &body["item"]["title"]),
            (200, &p["findings"][0]["title"])
        );
        sql_query("DELETE FROM follow_ups WHERE pod_namespace = 'kgf-shop'")
            .execute(c)
            .unwrap();
    }
    // One of our own making, from here on.
    let f = finding(FINDING, "Runs as root", "high");
    let first = Act::Say(Comment {
        finding_id: FINDING.into(),
        text: "looking".into(),
    });
    assert!(matches!(
        act(c, &key, &first, "ann@example.com", None).unwrap(),
        Done::Unknown
    ));
    assert!(matches!(
        act(c, &key, &first, "ann@example.com", Some(&f)).unwrap(),
        Done::Item(_)
    ));

    // The read token reads, and no more; a limited one only its own.
    for (m, p) in [("PUT", &at), ("POST", &say)] {
        assert_eq!(call(m, p, READ, None, Some(want(FINDING))).await.0, 403);
        assert_eq!(
            call(m, p, FOLLOW, Some("kgf-other"), Some(want(FINDING)))
                .await
                .0,
            403
        );
    }
    let (status, body) = call(
        "PUT",
        &at,
        FOLLOW,
        Some("kgf-other,kgf-shop"),
        Some(want(FINDING)),
    )
    .await;
    let item = &body["item"];
    assert_eq!(
        (status, item["owner"].as_str(), item["due"].as_str()),
        (200, Some("ann"), Some("2027-01-10"))
    );
    let mut next = want(FINDING);
    next["owner"] = json!("bob");
    next["ticketUrl"] = json!("https://jira.example.com/browse/SEC-1");
    next["due"] = json!("");
    assert_eq!(
        call("PUT", &at, FOLLOW, None, Some(next.clone())).await.0,
        200
    );
    // The same again is no change, and what is left out stays.
    assert_eq!(call("PUT", &at, FOLLOW, None, Some(next)).await.0, 200);
    for (done, is) in [(true, true), (false, false)] {
        let b = json!({"findingId": FINDING, "done": done});
        let (_, b) = call("PUT", &at, FOLLOW, None, Some(b)).await;
        assert_eq!(
            (b["item"]["owner"].as_str(), !b["item"]["doneAt"].is_null()),
            (Some("bob"), is)
        );
    }
    let (_, all) = call(
        "GET",
        &format!("{say}?findingId={FINDING}"),
        READ,
        Some(NS),
        None,
    )
    .await;
    let lines: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["body"].as_str().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "looking",
            "Owner set to ann\nDue date set to 2027-01-10",
            "Owner changed from ann to bob\nDue date removed (was 2027-01-10)\n\
             Ticket set to https://jira.example.com/browse/SEC-1",
            "Marked as done",
            "Opened again",
        ]
    );
    assert_eq!(all["items"][0]["author"], "ann@example.com");

    let count = |v: &Value| v["items"].as_array().unwrap().len();
    let (_, list) = call("GET", "/follow-ups?namespace=kgf-shop", READ, None, None).await;
    assert_eq!(
        (count(&list), list["items"][0]["comments"].as_i64()),
        (1, Some(1))
    );
    assert_eq!(
        count(
            &call("GET", "/follow-ups", READ, Some("kgf-other"), None)
                .await
                .1
        ),
        0
    );
    assert_eq!(
        count(&call("GET", "/follow-ups", READ, Some(NS), None).await.1),
        1
    );
    assert_eq!(count(&call("GET", &at, READ, None, None).await.1), 1);

    // Gone from the profile, unless that could not tell.
    let (_, p) = call(
        "GET",
        &format!("/workloads/{NS}/Deployment/web/profile"),
        READ,
        None,
        None,
    )
    .await;
    assert_ne!(p, json!(null));
    let mut profile = crate::workload_profile::test_profile(&key);
    profile.findings.clear();
    // Missing, but nobody looked: no pod runs, then the check has no answer.
    let state = |c: &mut PgConnection| {
        let f = one(c, &key, FINDING).unwrap().unwrap();
        (f.gone_since, f.gone_checked)
    };
    note(c, &key, &profile).unwrap();
    let (since, sure) = state(c);
    assert!(since.is_some() && !sure);
    profile.workload.pods.live = 1;
    profile.dimensions.pod_security.env.status = "ok";
    profile
        .dimensions
        .pod_security
        .analysis
        .unreported_containers = Some(0);
    profile
        .dimensions
        .pod_security
        .analysis
        .unevaluated_checks
        .clear();
    note(c, &key, &profile).unwrap();
    assert_eq!(state(c), (since, true));
    profile.dimensions.pod_security.env.status = "unknown";
    note(c, &key, &profile).unwrap();
    // It was looked for once, and is not back: still closed.
    assert_eq!(state(c), (since, true));
    let b = json!({"findingId": FINDING, "done": true});
    assert_eq!(call("PUT", &at, FOLLOW, None, Some(b)).await.0, 200);
    profile.findings = vec![finding(FINDING, "Still runs as root", "critical")];
    note(c, &key, &profile).unwrap();
    let now = one(c, &key, FINDING).unwrap().unwrap();
    assert_eq!(
        (now.gone_since, now.title.as_str(), now.severity.as_str()),
        (None, "Still runs as root", "critical")
    );
    assert!(now.done_at.is_none(), "it is back, so not done");
    assert_eq!(
        entries(c, &key, FINDING).unwrap().last().unwrap().body,
        "Found again, so it is open again"
    );
    // What comes and goes has to stay away for a day.
    let flap = "images.crashLoop/web";
    let f = finding(flap, "Restarts", "high");
    let say = Act::Say(Comment {
        finding_id: flap.into(),
        text: "x".into(),
    });
    act(c, &key, &say, "ann@example.com", Some(&f)).unwrap();
    profile.dimensions.images.containers = vec![crate::workload_profile::test_image("web")];
    note(c, &key, &profile).unwrap();
    note(c, &key, &profile).unwrap();
    let gone = |c: &mut PgConnection| one(c, &key, flap).unwrap().unwrap().gone_checked;
    assert!(!gone(c));
    sql_query("UPDATE follow_ups SET gone_since = gone_since - interval '25 hours' WHERE finding_id = 'images.crashLoop/web'")
        .execute(c)
        .unwrap();
    note(c, &key, &profile).unwrap();
    assert!(gone(c));
    // Nothing to do and nothing said: no follow-up of it.
    let none = finding("podSecurity.other", "Other", "low");
    let w = wanted(json!({"findingId": "podSecurity.other", "owner": ""})).unwrap();
    act(c, &key, &Act::Set(w), "ann@example.com", Some(&none)).unwrap();
    assert!(one(c, &key, "podSecurity.other").unwrap().is_none());

    // Full: neither said nor changed.
    sql_query("INSERT INTO follow_up_entries (follow_up_id, author, kind, body) SELECT $1, '', 'comment', 'x' FROM generate_series(1, 200)")
        .bind::<BigInt, _>(now.id)
        .execute(c)
        .unwrap();
    assert_eq!(
        call("PUT", &at, FOLLOW, None, Some(want(FINDING))).await.0,
        409
    );
    assert_eq!(one(c, &key, FINDING).unwrap().unwrap().owner, "bob");
    let b = json!({"findingId": FINDING, "done": true});
    assert_eq!(call("PUT", &at, FOLLOW, None, Some(b)).await.0, 200);

    // Without its pod the workload is gone; after a while, forgotten.
    assert!(!now.workload_gone);
    c.batch_execute("DELETE FROM pod_details WHERE pod_namespace = 'kgf-shop'")
        .unwrap();
    assert!(one(c, &key, FINDING).unwrap().unwrap().workload_gone);
    prune(c).unwrap();
    assert!(one(c, &key, FINDING).unwrap().is_some());
    sql_query("UPDATE follow_ups SET updated_at = updated_at - interval '91 days' WHERE id = $1")
        .bind::<BigInt, _>(now.id)
        .execute(c)
        .unwrap();
    prune(c).unwrap();
    assert!(one(c, &key, FINDING).unwrap().is_some());
    sql_query("UPDATE follow_ups SET seen_at = seen_at - interval '91 days' WHERE id = $1")
        .bind::<BigInt, _>(now.id)
        .execute(c)
        .unwrap();
    prune(c).unwrap();
    assert!(one(c, &key, FINDING).unwrap().is_none());
    c.batch_execute(clean).unwrap();
}

#[test]
fn a_missing_finding_is_gone_only_if_its_check_ran() {
    let key = Key::parse(NS.into(), "Deployment".into(), "web".into()).unwrap();
    let mut p = crate::workload_profile::test_profile(&key);
    let all = [
        "network.wouldDeny",
        "attackPath.open",
        "attackPath.through",
        "syscalls.denials",
        "podSecurity.root",
        "podSecurity.configMapSecrets",
        "podSecurity.imageSecrets",
        "podSecurity.malware/web",
        "images.vulnerabilitiesP0/web",
        "images.unsigned/web",
        "compute.oomKilled/web",
        "rbac.secrets",
        "runtime.malware/web",
        "drift.tagMoved",
        "something.new",
    ];
    p.workload.pods.live = 1;
    for id in all {
        assert!(!checked(&p, id), "{id}");
    }
    assert!(
        !checked(&p, "images.crashLoop/web"),
        "no image was reported"
    );
    for e in [
        &mut p.dimensions.network.env,
        &mut p.dimensions.syscalls.env,
        &mut p.dimensions.pod_security.env,
        &mut p.dimensions.images.env,
        &mut p.dimensions.compute.env,
        &mut p.dimensions.rbac.env,
    ] {
        e.status = "ok";
    }
    p.dimensions.pod_security.analysis.unreported_containers = Some(1);
    assert!(!checked(&p, "podSecurity.root"), "one is not reported yet");
    p.dimensions.pod_security.analysis.unreported_containers = Some(0);
    p.dimensions
        .pod_security
        .analysis
        .unevaluated_checks
        .clear();
    let ran: Vec<&str> = all.into_iter().filter(|id| checked(&p, id)).collect();
    // The others have an answer of their own, which is still missing.
    assert_eq!(
        ran,
        [
            "network.wouldDeny",
            "podSecurity.root",
            "compute.oomKilled/web",
            "rbac.secrets"
        ]
    );
    p.workload.pods.live = 0;
    assert!(all.into_iter().all(|id| !checked(&p, id)));
}

#[test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
fn live_database_two_clicks_create_one_ticket() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let c = &mut PgConnection::establish(&std::env::var("KG_TEST_DATABASE_URL").unwrap()).unwrap();
    c.run_pending_migrations(M).unwrap();
    let clean = "DELETE FROM follow_ups WHERE pod_namespace = 'kgt-shop'";
    c.batch_execute(clean).unwrap();
    let key = Key::parse("kgt-shop".into(), "Deployment".into(), "web".into()).unwrap();
    let f = finding("images.vulnerabilitiesP0/web@sha256:abc", "Old", "high");
    let id = bare(&f.id);
    assert!(matches!(claim(c, &key, &f, "ann").unwrap(), Claim::Mine));
    assert!(matches!(claim(c, &key, &f, "ann").unwrap(), Claim::Taken));
    // Jira said no: nothing is left behind, and the next try may begin.
    unclaim(c, &key, id).unwrap();
    assert!(one(c, &key, id).unwrap().is_none());
    assert!(matches!(claim(c, &key, &f, "ann").unwrap(), Claim::Mine));
    // Nobody knows how it ended: later.
    let said = |c: &mut PgConnection| -> Vec<String> {
        let all = entries(c, &key, id).unwrap();
        all.into_iter().map(|e| e.body).collect()
    };
    assert_eq!(said(c), [BEGAN]);
    c.batch_execute("UPDATE follow_ups SET ticket_claimed_at = ticket_claimed_at - interval '121 seconds' WHERE pod_namespace = 'kgt-shop'").unwrap();
    assert!(matches!(claim(c, &key, &f, "ann").unwrap(), Claim::Mine));
    let w = wanted(json!({"findingId": id, "ticketUrl": "https://jira.example.com/browse/SEC-7"}));
    act(c, &key, &Act::Set(w.unwrap()), "ann", None).unwrap();
    unclaim(c, &key, id).unwrap();
    // Of the first try that is still not known.
    let left = said(c);
    assert!(
        left.len() == 2 && left[0] == BEGAN && left[1].contains("SEC-7"),
        "{left:?}"
    );
    assert!(matches!(claim(c, &key, &f, "ann").unwrap(), Claim::Has));
    c.batch_execute(clean).unwrap();
}

/// The pool connects to nothing: the answer comes before the database is asked.
#[actix_web::test]
async fn nothing_is_written_while_auth_is_off() {
    let nowhere = diesel::r2d2::ConnectionManager::new("postgres://127.0.0.1:1/none");
    let pool: DbPool = diesel::r2d2::Pool::builder().build_unchecked(nowhere);
    let off = AuthConfig::from_lookup(|_| None).unwrap();
    assert!(!off.enabled());
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(pool))
            .app_data(web::Data::new(off))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    let at = "/workloads/kgf-shop/Deployment/web/follow-ups";
    let id = "runAsNonRoot";
    for (method, path, body) in [
        (
            "PUT",
            at.to_string(),
            json!({"findingId": id, "owner": "ann"}),
        ),
        (
            "POST",
            format!("{at}/comments"),
            json!({"findingId": id, "text": "hi"}),
        ),
        ("POST", format!("{at}/ticket"), json!({"findingId": id})),
    ] {
        let r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(&path)
            .set_json(body)
            .to_request();
        let r = atest::call_service(&app, r).await;
        assert_eq!(r.status(), 403, "{method} {path}");
        let said: Value = atest::read_body_json(r).await;
        assert!(said.to_string().contains("auth_disabled"), "{said}");
    }
}

#[test]
fn a_ticket_says_what_it_is_about_and_who_made_it() {
    let key = Key::parse(NS.into(), "Deployment".into(), "web".into()).unwrap();
    let i = issue(
        &key,
        &finding("a", "Runs as root", "high"),
        "ann@example.com",
    );
    assert_eq!(i.summary, "kgf-shop/web: Runs as root");
    let all = i.lines.join("|");
    assert!(all.starts_with("why|Deployment web in the namespace kgf-shop. Severity: high"));
    assert!(
        all.ends_with("Created from kguardian by ann@example.com."),
        "{all}"
    );
}
