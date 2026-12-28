use super::*;
use crate::auth::{Access, AuthConfig, Scope, ROUTES};
use actix_web::{middleware::from_fn, test as atest, App};
use diesel_migrations::MigrationHarness;

const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
    diesel_migrations::embed_migrations!("./db/migrations");

fn on() -> AccessLog {
    AccessLog::new(Some("30"), true)
}

fn seen<'a>(route: &'a str, status: u16, credential: Option<&'static str>) -> Seen<'a> {
    Seen {
        method: &Method::GET,
        route,
        path: route,
        query: "",
        status: StatusCode::from_u16(status).unwrap(),
        credential,
        admin: false,
        user: None,
        client: "10.0.0.1".into(),
    }
}

fn entries(l: &AccessLog) -> Vec<(Key, i64)> {
    let mut v: Vec<_> = l
        .state
        .lock()
        .unwrap()
        .entries
        .iter()
        .map(|(k, e)| (k.clone(), e.pending))
        .collect();
    v.sort();
    v
}

#[test]
fn every_read_route_is_logged_or_says_it_is_not() {
    for r in ROUTES {
        if r.access != Access::Requires(Scope::Read) {
            continue;
        }
        let logged = LOGGED
            .iter()
            .any(|(m, p, _)| *m == r.method && *p == r.pattern);
        assert_ne!(
            logged,
            NOT_LOGGED.contains(&r.pattern),
            "{} {}: list it in access_log::LOGGED or NOT_LOGGED, not both",
            r.method,
            r.pattern
        );
    }
    for (m, p, _) in LOGGED {
        assert!(
            ROUTES.iter().any(|r| r.method == *m && r.pattern == *p),
            "{m} {p} does not exist"
        );
    }
}

#[test]
fn what_is_logged_and_as_what() {
    let ok = StatusCode::OK;
    let get = |r: &str, s, admin| action(&Method::GET, r, s, admin);
    assert_eq!(get("/compliance", ok, false), Some(VIEW));
    assert_eq!(
        get("/images/{digest}/sbom/cyclonedx", ok, false),
        Some(EXPORT)
    );
    assert_eq!(get("/pod/info", ok, false), None);
    // Everything the admin token does, and every refusal.
    assert_eq!(get("/pod/info", ok, true), Some(VIEW));
    assert_eq!(
        get("/pod/info", StatusCode::FORBIDDEN, false),
        Some(REFUSED)
    );
    assert_eq!(
        get("/compliance", StatusCode::UNAUTHORIZED, false),
        Some(REFUSED)
    );
    let accept = "/workloads/{namespace}/{kind}/{name}/export";
    assert_eq!(action(&Method::POST, accept, ok, true), Some(CHANGE));
    assert_eq!(action(&Method::POST, "/pod/spec", ok, false), None);
}

#[test]
fn it_needs_days_and_tokens() {
    assert!(on().enabled());
    for (days, auth) in [
        (None, true),
        (Some(""), true),
        (Some("0"), true),
        (Some("-1"), true),
        (Some("x"), true),
        (Some("30"), false),
    ] {
        let l = AccessLog::new(days, auth);
        assert!(!l.enabled(), "{days:?} {auth}");
        l.note(seen("/compliance", 200, Some("read")));
        assert!(entries(&l).is_empty());
    }
}

#[test]
fn repeats_are_counted_and_strangers_choose_no_words() {
    let l = on();
    let now = DateTime::from_timestamp(300_000, 0).unwrap();
    let s = || {
        let mut s = seen("/compliance", 200, Some("read"));
        s.user = Some(b"ann@example.com\r\n\xffx");
        s.query = "framework=cis&namespace=shop";
        s
    };
    l.note_at(s(), now);
    l.note_at(s(), now + chrono::Duration::seconds(299));
    l.note_at(s(), now + chrono::Duration::seconds(300));
    let got = entries(&l);
    assert_eq!(got.iter().map(|(_, n)| *n).collect::<Vec<_>>(), [2, 1]);
    assert_eq!(got[0].0.target, "/compliance?namespace=shop");
    assert_eq!(got[0].0.user, "ann@example.com??\u{fffd}x");

    let l = on();
    let mut s = seen("/images/{digest}", 401, None);
    s.path = "/images/anything-they-like";
    s.user = Some(b"root");
    l.note(s);
    let k = &entries(&l)[0].0;
    assert_eq!(
        (
            k.route.as_str(),
            k.target.as_str(),
            k.user.as_str(),
            k.credential
        ),
        ("/images/{digest}", "", "", "none")
    );
    // Whole characters, within the bytes the index can hold.
    assert_eq!(tidy(&"é".repeat(300), 11).len(), 10);
    assert_eq!(tidy("a\u{202e}b\u{200b}", 20), "a?b?");
}

#[test]
fn a_flood_is_bounded_and_says_so() {
    let l = on();
    let now = Utc::now();
    let note = |i: usize, status: u16| {
        let path = format!("/x/{i}");
        let mut s = seen("/ci/scans/{id}", status, Some("read"));
        s.path = &path;
        l.note_at(s, now);
    };
    for i in 0..MAX_REFUSED + 7 {
        note(i, 403);
    }
    let lost = |l: &AccessLog| {
        entries(l)
            .iter()
            .filter(|(k, _)| k.action == LOST)
            .map(|(_, n)| *n)
            .sum::<i64>()
    };
    assert_eq!((entries(&l).len(), lost(&l)), (MAX_REFUSED + 1, 7));
    // Refusals leave room for the rest.
    note(0, 200);
    assert_eq!(lost(&l), 7);
    for i in 0..MAX_ENTRIES {
        note(i, 200);
    }
    // And the entry that says how many are missing.
    assert_eq!(entries(&l).len(), MAX_ENTRIES + 1);
    let total: i64 = entries(&l).iter().map(|(_, n)| n).sum();
    assert_eq!(total as usize, MAX_REFUSED + 7 + 1 + MAX_ENTRIES);

    // The database is away for hours.
    for b in 0..50i64 {
        for i in 0..MAX_ENTRIES {
            let path = format!("/x/{i}");
            let mut s = seen("/ci/scans/{id}", 200, Some("read"));
            s.path = &path;
            l.note_at(s, now + chrono::Duration::seconds(b * BUCKET_SECS));
        }
    }
    assert!(entries(&l).len() <= 4 * MAX_ENTRIES + 4);
    let total: i64 = entries(&l).iter().map(|(_, n)| n).sum();
    assert_eq!(total as usize, MAX_REFUSED + 7 + 1 + 51 * MAX_ENTRIES);
}

fn live() -> PgConnection {
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut c = PgConnection::establish(&url).expect("connect");
    c.run_pending_migrations(MIGRATIONS).expect("migrations");
    c
}

#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_database_access_log_is_written_once_and_pruned() {
    let mut c = live();
    c.begin_test_transaction().unwrap();
    sql_query("DELETE FROM access_log").execute(&mut c).unwrap();
    let now = Utc::now();
    let (a, b) = (on(), on()); // two brokers
    let path = "/compliance";
    for l in [&a, &a, &b] {
        l.note_at(seen(path, 200, Some("read")), now);
    }
    assert_eq!(a.flush(&mut c, now).unwrap(), 1);
    assert_eq!(a.flush(&mut c, now).unwrap(), 0);
    b.flush(&mut c, now).unwrap();
    a.note_at(seen(path, 200, Some("read")), now);
    a.flush(&mut c, now).unwrap();
    // The longest entry fits the index.
    let long: String = (0..3000u32)
        .map(|i| char::from_u32(0x4e00 + (i * 7919) % 20000).unwrap())
        .collect();
    let mut s = seen("/ci/scans/{id}", 200, Some("supplychain"));
    (s.path, s.user) = (&long, Some(long.as_bytes()));
    a.note_at(s, now);
    a.flush(&mut c, now).unwrap();

    let all = list(&mut c, &LogQuery::default(), 10).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!((all[1].count, all[1].target.as_str()), (4, path));
    let q = |f: &dyn Fn(&mut LogQuery)| {
        let mut q = LogQuery::default();
        f(&mut q);
        q
    };
    let mut n = |q: LogQuery| list(&mut c, &q, 10).unwrap().len();
    assert_eq!(n(q(&|q| q.action = Some(EXPORT.into()))), 0);
    assert_eq!(n(q(&|q| q.user = Some(String::new()))), 1);
    assert_eq!(
        n(q(&|q| q.since = Some(now + chrono::Duration::seconds(1)))),
        0
    );
    assert_eq!(
        n(q(&|q| q.until = Some(now + chrono::Duration::seconds(1)))),
        2
    );
    assert_eq!(n(q(&|q| q.before = Some(all[0].id))), 1);

    // Once its bucket is over, a written entry leaves memory.
    a.flush(&mut c, now + chrono::Duration::seconds(BUCKET_SECS))
        .unwrap();
    assert!(entries(&a).is_empty());

    sql_query(
        "UPDATE access_log SET last_at = last_at - interval '31 days' WHERE target = '/compliance'",
    )
    .execute(&mut c)
    .unwrap();
    assert_eq!(prune(&mut c, 30).unwrap(), 1);
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_database_access_log_records_requests_through_auth() {
    drop(live());
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::new(
            std::env::var("KG_TEST_DATABASE_URL").unwrap(),
        ))
        .unwrap();
    let (read, admin) = ("read-token-0123456789", "admin-token-0123456789");
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(read.into()),
        "BROKER_TOKEN_ADMIN" => Some(admin.into()),
        _ => None,
    })
    .unwrap();
    let log = on();
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(auth))
            .app_data(web::Data::new(log.clone()))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    let call = |path: &str, token: Option<&str>, user: &str| {
        let mut r = atest::TestRequest::get()
            .uri(path)
            .insert_header((USER_HEADER, user))
            .peer_addr("10.1.2.3:5".parse().unwrap());
        if let Some(t) = token {
            r = r.insert_header(("authorization", format!("Bearer {t}")));
        }
        let app = &app;
        async move {
            match atest::try_call_service(app, r.to_request()).await {
                Ok(r) => r.status().as_u16(),
                Err(e) => e.as_response_error().status_code().as_u16(),
            }
        }
    };
    let ns = "/compliance/history?framework=cis&namespace=kg-access";
    assert_eq!(call(ns, Some(read), "kg-ann").await, 200);
    // The report's own errors are logged as what was asked for.
    assert_eq!(call("/compliance/history", Some(read), "kg-ann").await, 400);
    assert_eq!(call("/access-log", Some(read), "kg-ann").await, 403);
    assert_eq!(call("/access-log", Some("wrong"), "kg-ann").await, 401);
    assert_eq!(call("/access-log", None, "kg-ann").await, 401);
    assert_eq!(call("/version", Some(read), "kg-ann").await % 100, 0);
    assert_eq!(call("/access-log?action=nope", Some(admin), "").await, 400);
    let got: Vec<_> = entries(&log)
        .into_iter()
        .map(|(k, n)| {
            assert_eq!(k.client, "10.1.2.3");
            (k.action, k.target, k.status, k.credential, k.user, n)
        })
        .collect();
    let e = |a, t: &str, s, c, u: &str, n| (a, t.to_string(), s, c, u.to_string(), n);
    assert_eq!(
        got,
        [
            e(REFUSED, "", 401, "none", "", 2),
            e(REFUSED, "/access-log", 403, "read", "kg-ann", 1),
            e(VIEW, "/access-log", 400, "admin", "", 1),
            e(VIEW, "/compliance/history", 400, "read", "kg-ann", 1),
            e(
                VIEW,
                "/compliance/history?namespace=kg-access",
                200,
                "read",
                "kg-ann",
                1
            ),
        ]
    );
    log.flush_now(&pool).await;
    let req = atest::TestRequest::get()
        .uri("/access-log?user=kg-ann&action=refused")
        .insert_header(("authorization", format!("Bearer {admin}")))
        .to_request();
    let body: serde_json::Value = atest::call_and_read_body_json(&app, req).await;
    assert_eq!(
        (&body["enabled"], &body["keptDays"]),
        (&json!(true), &json!(30))
    );
    assert_eq!(body["items"][0]["reportedUser"], "kg-ann");
    assert!(!body.to_string().contains(read));
    sql_query("DELETE FROM access_log WHERE client = '10.1.2.3'")
        .execute(&mut pool.get().unwrap())
        .unwrap();
}
