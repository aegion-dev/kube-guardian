use super::*;
use crate::watch_modes::MAX_PATH_LEN;
use diesel::connection::SimpleConnection;

fn row(path: &str, blocked: bool, seen: &str) -> Row {
    let at = NaiveDateTime::parse_from_str(seen, "%Y-%m-%d %H:%M").unwrap();
    Row {
        container_name: "web".into(),
        path: path.into(),
        blocked,
        by_loader: false,
        origin: "writableLayer".into(),
        process: "sh".into(),
        count: 1,
        first_seen: at,
        last_seen: at,
    }
}

fn now() -> DateTime<Utc> {
    utc(row("", true, "2026-12-28 12:00").first_seen)
}

fn ids(r: &Read, drift: &[DriftItem]) -> Vec<(String, &'static str)> {
    let f = findings(r, drift, now());
    f.into_iter().map(|f| (f.id, f.severity)).collect()
}

#[test]
fn what_it_says_and_what_it_does_not_know() {
    assert_eq!(view(&Read::default(), &[], now()), None, "never covered");
    let mode = |modes: &[&str]| {
        let r = Read {
            modes: Modes {
                lately: modes.iter().map(|m| m.to_string()).collect(),
                ever: true,
                more: false,
            },
            ..Default::default()
        };
        view(&r, &[], now()).unwrap().mode
    };
    assert_eq!(mode(&[]), None, "its nodes went quiet");
    assert_eq!(mode(&["block"]), Some("block"));
    assert_eq!(mode(&["block", "audit"]), Some("audit"));
    assert_eq!(
        mode(&["audit", "unavailable", "block"]),
        Some("unavailable")
    );

    let mut r = Read {
        programs: vec![row("/tmp/x", true, "2026-12-28 10:00")],
        ..Default::default()
    };
    let v = view(&r, &[], now()).unwrap();
    assert_eq!(
        (v.mode, v.programs_total, v.programs_complete),
        (None, 1, true)
    );
    r.modes.more = true;
    assert!(!view(&r, &[], now()).unwrap().programs_complete);
    r.modes.more = false;
    r.programs = (0..KEPT_FIRST + KEPT_LATEST)
        .map(|i| row(&format!("/tmp/{i}"), true, "2026-12-28 10:00"))
        .collect();
    let v = view(&r, &[], now()).unwrap();
    assert_eq!(
        (v.programs.len(), v.programs_total, v.programs_complete),
        (LISTED, 100, false)
    );
    // The alerts know them all.
    assert_eq!(v.paths["runtime.blockedProgram/web"].len(), 100);
}

#[test]
fn a_finding_per_container_and_no_second_one_for_the_same_program() {
    let mut r = Read {
        programs: vec![
            row("/tmp/d", true, "2026-12-28 11:00"),
            row("/tmp/a", true, "2026-12-28 08:00"),
            row("/tmp/b", true, "2026-12-28 09:00"),
            row("/tmp/c", true, "2026-12-28 10:00"),
            row("/tmp/y", false, "2026-12-28 10:00"),
            row("/tmp/old", false, "2026-12-20 10:00"),
        ],
        ..Default::default()
    };
    let f = findings(&r, &[], now());
    let titles: Vec<&str> = f.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(
        titles,
        [
            "Container web ran a program its image does not have: /tmp/y",
            "Container web was stopped from running a program its image does not have: /tmp/d, and before that /tmp/a, /tmp/b and 1 more",
        ]
    );
    // Drift names one program that ran: only that one is not said twice.
    let drift = |container: &str, path: &str| DriftItem {
        kind: "unshippedExecutable",
        finding_id: format!("drift.unshippedExecutable/{container}"),
        severity: "high",
        container: Some(container.into()),
        detail: json!({ "files": [{ "path": path }] }),
    };
    let blocked = ("runtime.blockedProgram/web".to_string(), "high");
    let ran = ("runtime.unshippedProgram/web".to_string(), "high");
    assert_eq!(
        ids(&r, &[drift("web", "/tmp/y")]),
        std::slice::from_ref(&blocked)
    );
    let v = view(&r, &[drift("web", "/tmp/y")], now()).unwrap();
    assert!(v.paths.keys().eq([&blocked.0]), "nor an alert");
    for other in [drift("web", "/tmp/a"), drift("db", "/tmp/y")] {
        assert_eq!(ids(&r, &[other]), [ran.clone(), blocked.clone()]);
    }
    r.programs = vec![row("/tmp/old", true, "2026-12-20 10:00")];
    assert_eq!(ids(&r, &[]), [], "a week ago");
}

/// The controller's test writes this same file.
fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-guard-post.json"
    ))
    .unwrap()
}

#[test]
fn entries_are_bounded_and_merged() {
    let mut i: Ingest = serde_json::from_value(fixture()).unwrap();
    let e = i.events[0].clone();
    let with = |f: &dyn Fn(&mut Event)| {
        let mut e = e.clone();
        f(&mut e);
        e
    };
    i.events.extend([
        e.clone(),
        with(&|e| e.origin = "elsewhere".into()),
        with(&|e| e.workload_name = " ".into()),
        with(&|e| e.count = 0),
        with(&|e| e.path = format!("/a\n{}", "é".repeat(2000))),
    ]);
    i.guarded.push(Guarded {
        mode: "maybe".into(),
        ..i.guarded[0].clone()
    });
    let b = prepare(i);
    assert_eq!((b.guarded.len(), b.events.len(), b.dropped), (1, 2, 4));
    assert!(b.events[0].path.starts_with("/a?é") && b.events[0].path.len() <= MAX_PATH_LEN);
    assert_eq!(
        (b.events[1].path.as_str(), b.events[1].count),
        ("/tmp/x", 10)
    );
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_a_post_reaches_the_profile() {
    let url = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&url).unwrap();
    let ns = "kgtest-exec-guard";
    conn.batch_execute(&format!(
        "DELETE FROM exec_guard_events WHERE pod_namespace = '{ns}'; \
         DELETE FROM exec_guard_modes WHERE pod_namespace = '{ns}';"
    ))
    .unwrap();
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::<PgConnection>::new(url))
        .unwrap();
    let auth = crate::auth::AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_INGEST" => Some("ingest-token-0123456789".to_string()),
        "BROKER_TOKEN_READ" => Some("read-token-0123456789".to_string()),
        _ => None,
    })
    .unwrap();
    let app = actix_web::test::init_service(
        actix_web::App::new()
            .app_data(web::Data::new(pool))
            .app_data(web::Data::new(auth))
            .wrap(actix_web::middleware::from_fn(crate::auth::authenticate))
            .service(runtime_guard_resource()),
    )
    .await;
    let mut post = fixture();
    post["guarded"][0]["pod_namespace"] = ns.into();
    post["events"][0]["pod_namespace"] = ns.into();
    let at = Utc::now().naive_utc() - chrono::Duration::hours(1);
    let send = |body: &serde_json::Value, token: &str| {
        actix_web::test::TestRequest::post()
            .uri("/runtime/guard")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request()
    };
    let refused =
        actix_web::test::try_call_service(&app, send(&post, "read-token-0123456789")).await;
    let status = match refused {
        Ok(r) => r.status(),
        Err(e) => e.as_response_error().status_code(),
    };
    assert_eq!(status, 403);

    post["events"][0]["first_seen"] = json!(at);
    post["events"][0]["last_seen"] = json!(at);
    let key = Key {
        namespace: ns.into(),
        kind: "Deployment".into(),
        name: "web".into(),
    };
    for total in [5, 10] {
        let r = actix_web::test::call_service(&app, send(&post, "ingest-token-0123456789")).await;
        assert_eq!(r.status(), 200);
        let v = view(&read(&mut conn, &key).unwrap(), &[], Utc::now()).unwrap();
        assert_eq!(
            (v.mode, v.programs.len(), v.programs_complete),
            (Some("block"), 1, true)
        );
        assert_eq!(
            (v.programs[0].path.as_str(), v.programs[0].count),
            ("/tmp/x", total)
        );
    }

    // A flood keeps the first one, and what was only reported.
    let mut flood = post.clone();
    flood["guarded"][0]["more"] = true.into();
    let one = post["events"][0].clone();
    flood["events"] = (0..300)
        .map(|i| {
            let mut e = one.clone();
            e["path"] = format!("/tmp/flood{i}").into();
            e["last_seen"] = json!(at + chrono::Duration::seconds(i + 1));
            e["first_seen"] = e["last_seen"].clone();
            e["blocked"] = (i != 7).into();
            e
        })
        .collect::<Vec<_>>()
        .into();
    let r = actix_web::test::call_service(&app, send(&flood, "ingest-token-0123456789")).await;
    assert_eq!(r.status(), 200);
    let r = read(&mut conn, &key).unwrap();
    let has = |p: &str| r.programs.iter().any(|x| x.path == p);
    assert_eq!(r.programs.len(), 101);
    assert!(has("/tmp/x") && has("/tmp/flood7") && has("/tmp/flood299") && !has("/tmp/flood100"));
    assert!(r.modes.more && !view(&r, &[], Utc::now()).unwrap().programs_complete);
    // The next report says there is no more, but the list is as short.
    let _ = actix_web::test::call_service(&app, send(&post, "ingest-token-0123456789")).await;
    assert!(read(&mut conn, &key).unwrap().modes.more);

    for (_, sql) in crate::watch_modes::PRUNES {
        let n = sql_query(sql)
            .bind::<Text, _>("3650 days")
            .bind::<BigInt, _>(10)
            .execute(&mut conn)
            .unwrap();
        assert_eq!(n, 0);
    }
    conn.batch_execute(&format!(
        "DELETE FROM exec_guard_events WHERE pod_namespace = '{ns}'; \
         DELETE FROM exec_guard_modes WHERE pod_namespace = '{ns}';"
    ))
    .unwrap();
}
