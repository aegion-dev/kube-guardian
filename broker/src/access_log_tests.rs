use super::*;
use crate::auth::{Access, AuthConfig, Scope, ROUTES};
use actix_web::{middleware::from_fn, test as atest, App};
use diesel_migrations::MigrationHarness;

const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
    diesel_migrations::embed_migrations!("./db/migrations");

fn on() -> AccessLog {
    AccessLog::new(true, Some("30"), true)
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
        component: None,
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
fn it_needs_to_be_on_and_tokens() {
    for (on, auth, want) in [
        (true, true, true),
        (false, true, false),
        (true, false, false),
    ] {
        let l = AccessLog::new(on, None, auth);
        l.note(seen("/compliance", 200, Some("read")));
        assert_eq!((l.enabled(), entries(&l).len()), (want, usize::from(want)));
    }
    for (days, want) in [
        (None, 365),
        (Some("30"), 30),
        (Some("0"), 365),
        (Some("x"), 365),
    ] {
        assert_eq!(AccessLog::new(false, days, true).keep_days, want);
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
    // Nor through an invented method.
    let made_up = Method::from_bytes(b"ROOT-WAS-HERE").unwrap();
    let mut s = seen("/compliance", 401, None);
    s.method = &made_up;
    let l = on();
    l.note(s);
    assert_eq!(entries(&l)[0].0.method, "OTHER");
    let mut s = seen("/compliance", 200, Some("read"));
    s.query = "namespace=%20shop%20";
    let l = on();
    l.note(s);
    assert_eq!(entries(&l)[0].0.target, "/compliance?namespace=shop");
    let mut s = seen("/compliance", 200, Some("read"));
    s.query = "namespace=Not%20one";
    let l = on();
    l.note(s);
    assert_eq!(entries(&l)[0].0.target, "/compliance?namespace=(invalid)");
    // Whole characters, within the bytes the index can hold.
    assert_eq!(tidy(&"é".repeat(300), 11).len(), 10);
    assert_eq!(tidy("a\u{202e}b\u{200b}", 20), "a?b?");
}

/// Posing as a component must not hide anything but the time of day.
#[test]
fn a_components_views_are_one_entry_a_day() {
    let l = on();
    let day = DateTime::from_timestamp(86_400 * 20_000, 0).unwrap();
    let hour = |h: i64| day + chrono::Duration::hours(h);
    let ask = |credential, admin, status, at| {
        let mut s = seen("/compliance", status, Some(credential));
        (s.component, s.user, s.admin) = (Some(&b"evaluator"[..]), Some(&b"ann"[..]), admin);
        l.note_at(s, at);
    };
    for h in [0, 5, 23, 24] {
        ask("read", false, 200, hour(h));
    }
    let got = entries(&l);
    assert_eq!(got.iter().map(|(_, n)| *n).collect::<Vec<_>>(), [3, 1]);
    assert_eq!(got[0].0.target, "/compliance");
    assert_eq!(got[0].0.user, "component:evaluator");
    assert!(!over(got[0].0.bucket, hour(23)) && over(got[0].0.bucket, hour(24)));
    // Not what was refused, and never the admin token.
    for h in [25, 26] {
        ask("read", false, 403, hour(h));
        ask("admin", true, 200, hour(h));
    }
    assert_eq!(entries(&l).len(), 6);
    assert_eq!(listed(&l, |k| k.credential == ADMIN && k.user == "ann"), 2);
    // One address posing as it leaves room for the real one.
    let l2 = on();
    for i in 0..MAX_ENTRIES {
        let path = format!("/x/{i}");
        let mut s = seen("/compliance", 200, Some("read"));
        (s.path, s.component) = (&path, Some(&b"evaluator"[..]));
        l2.note_at(s, day);
    }
    let mut s = seen("/compliance", 200, Some("read"));
    (s.component, s.client) = (Some(&b"evaluator"[..]), "real".into());
    l2.note_at(s, day);
    assert_eq!(listed(&l2, |k| k.client == "real"), 1);
    assert_eq!(listed(&l2, |k| k.bucket >= DAILY), MAX_ADDRESS + 1);
    // Beyond that it has what everyone has.
    assert_eq!(listed(&l2, |k| k.bucket < DAILY), MAX_CALLER_VIEWS);
    // Any other name is ignored.
    let mut s = seen("/compliance", 200, Some("read"));
    s.component = Some(b"else");
    l.note_at(s, hour(25));
    assert_eq!(listed(&l, |k| k.user.is_empty() && k.bucket < DAILY), 1);
}

/// One request, different for each `i`.
fn hit(
    l: &AccessLog,
    i: usize,
    status: u16,
    who: Option<&'static str>,
    client: &str,
    at: DateTime<Utc>,
) {
    let path = format!("/x/{i}");
    let route = if who.is_none() {
        path.as_str()
    } else {
        "/ci/scans/{id}"
    };
    let mut s = seen(route, status, who);
    s.path = &path;
    s.admin = who == Some("admin");
    s.client = client.into();
    l.note_at(s, at);
}

fn listed(l: &AccessLog, f: impl Fn(&Key) -> bool) -> usize {
    entries(l)
        .iter()
        .filter(|(k, _)| k.action != LOST && f(k))
        .count()
}

#[test]
fn a_flood_is_bounded_and_says_whose() {
    let l = on();
    let now = Utc::now();
    for i in 0..MAX_CALLER_VIEWS + 7 {
        hit(&l, i, 200, Some("read"), "mallory", now);
    }
    assert_eq!(listed(&l, |k| k.client == "mallory"), MAX_CALLER_VIEWS);
    // Their own flood does not hide what they were refused.
    hit(&l, 0, 403, Some("read"), "mallory", now);
    assert_eq!(listed(&l, |k| k.action == REFUSED), 1);
    // Nor do refusals hide an export, or a query string a change.
    for i in 1..MAX_CALLER {
        hit(&l, i, 403, Some("read"), "mallory", now);
    }
    let post = Method::POST;
    for query in ["namespace=a", "namespace=b"] {
        let mut s = seen("/ci/scans", 201, Some("ci"));
        (s.method, s.query) = (&post, query);
        l.note_at(s, now);
    }
    let mut s = seen("/images/{digest}/sbom/cyclonedx", 200, Some("read"));
    s.client = "mallory".into();
    l.note_at(s, now);
    assert_eq!(listed(&l, |k| k.action == EXPORT), 1);
    assert_eq!(listed(&l, |k| k.action == CHANGE), 1);
    let lost: Vec<_> = entries(&l)
        .into_iter()
        .filter(|(k, _)| k.action == LOST && k.target == VIEW)
        .collect();
    assert_eq!(lost.len(), 1);
    assert_eq!(
        (
            lost[0].0.client.as_str(),
            lost[0].0.credential,
            lost[0].0.target.as_str(),
            lost[0].1
        ),
        ("mallory", "read", VIEW, 7)
    );
    // Others still have room, and strangers little of it.
    hit(&l, 0, 200, Some("read"), "ann", now);
    assert_eq!(listed(&l, |k| k.client == "ann"), 1);
    for c in 0..20 {
        for i in 0..MAX_STRANGER + 5 {
            hit(&l, i, 401, None, &format!("s{c}"), now);
        }
    }
    assert_eq!(listed(&l, |k| k.client == "s0"), MAX_STRANGER);
    assert_eq!(listed(&l, |k| k.credential == NOBODY), MAX_STRANGERS);
    // Naming many users does not get one address all the room.
    let l2 = on();
    for i in 0..2 * MAX_ENTRIES {
        let user = format!("u{i}");
        let mut s = seen("/compliance", 200, Some("read"));
        s.user = Some(user.as_bytes());
        l2.note_at(s, now);
    }
    assert_eq!(listed(&l2, |_| true), MAX_ADDRESS);
    hit(&l2, 0, 200, Some("read"), "ann", now);
    assert_eq!(listed(&l2, |k| k.client == "ann"), 1);
    // Past the first users, the address is still named.
    let at_address = |k: &Key| k.action == LOST && k.user.is_empty() && k.client == "10.0.0.1";
    assert_eq!(
        entries(&l2).iter().filter(|(k, _)| at_address(k)).count(),
        1
    );

    // However many callers one poses as, exports and changes have theirs.
    for c in 0..MAX_ENTRIES {
        hit(&l, c, 200, Some("read"), &format!("c{c}"), now);
    }
    assert_eq!(listed(&l, |_| true), MAX_VIEWS);
    let mut s = seen("/images/{digest}/sbom/cyclonedx", 200, Some("read"));
    s.client = "ann".into();
    l.note_at(s, now);
    assert_eq!(listed(&l, |k| k.action == EXPORT), 2);
    hit(&l, 1, 200, Some("admin"), "op", now);
    assert_eq!(listed(&l, |k| k.credential == ADMIN), 1);
    // Every request is counted somewhere, in a bounded number of entries.
    assert!(entries(&l).len() <= MAX_ENTRIES + 2 * MAX_NAMED_LOST + 1);
    let total: i64 = entries(&l).iter().map(|(_, n)| n).sum();
    let sent =
        MAX_CALLER_VIEWS + 7 + MAX_CALLER + 3 + 1 + 20 * (MAX_STRANGER + 5) + MAX_ENTRIES + 2;
    assert_eq!(total as usize, sent);
}

#[test]
fn an_outage_and_a_full_table_are_bounded() {
    let l = on();
    let now = Utc::now();
    for b in 0..50i64 {
        for i in 0..MAX_ENTRIES {
            let at = now + chrono::Duration::seconds(b * BUCKET_SECS);
            hit(&l, i, 200, Some("read"), &format!("c{}", i % 9), at);
        }
    }
    assert!(entries(&l).len() <= MAX_WAITING + 1);
    let total: i64 = entries(&l).iter().map(|(_, n)| n).sum();
    assert_eq!(total as usize, 50 * MAX_ENTRIES);

    let post = Method::POST;
    let when = |rows| {
        let l = on();
        l.state.lock().unwrap().rows = rows;
        hit(&l, 0, 200, Some("read"), "ann", now);
        hit(&l, 0, 401, None, "x", now);
        hit(&l, 0, 403, Some("read"), "ann", now);
        l.note_at(
            seen("/images/{digest}/sbom/cyclonedx", 200, Some("read")),
            now,
        );
        let mut s = seen("/ci/scans", 201, Some("ci"));
        s.method = &post;
        l.note_at(s, now);
        let total: i64 = entries(&l).iter().map(|(_, n)| n).sum();
        assert_eq!(total, 5);
        let mut listed: Vec<_> = entries(&l)
            .iter()
            .map(|(k, _)| k.action)
            .filter(|a| *a != LOST)
            .collect();
        listed.sort();
        listed
    };
    assert_eq!(when(STRANGER_ROWS - 1).len(), 5);
    assert_eq!(when(STRANGER_ROWS), [CHANGE, EXPORT, REFUSED, VIEW]);
    assert_eq!(when(VIEW_ROWS), [CHANGE, EXPORT, REFUSED]);
    assert_eq!(when(MAX_ROWS), [CHANGE]);
    assert!(when(HARD_MAX_ROWS).is_empty());
    let l = on();
    l.state.lock().unwrap().rows = HARD_MAX_ROWS;
    hit(&l, 0, 200, Some("admin"), "op", now);
    assert_eq!(listed(&l, |_| true), 1);

    // Trouble that can pass is not held against an entry.
    use diesel::result::{DatabaseErrorKind as K, Error};
    let err = |k, m: &str| Error::DatabaseError(k, Box::new(m.to_string()));
    assert!(refused(&err(K::CheckViolation, "x")));
    assert!(refused(&err(
        K::Unknown,
        "invalid byte sequence for encoding \"UTF8\""
    )));
    assert!(!refused(&err(
        K::Unknown,
        "canceling statement due to statement timeout"
    )));
    assert!(!refused(&err(K::ClosedConnection, "x")));
}

/// The caller hangs up while the handler works.
#[actix_web::test]
async fn an_abandoned_request_is_logged() {
    let auth = AuthConfig::from_lookup(|k| {
        (k == "BROKER_TOKEN_READ").then(|| "read-token-0123456789".into())
    })
    .unwrap();
    let log = on();
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(auth))
            .app_data(web::Data::new(log.clone()))
            .service(
                web::resource("/compliance")
                    .wrap(from_fn(crate::auth::authorize))
                    .route(web::get().to(std::future::pending::<HttpResponse>)),
            ),
    )
    .await;
    let req = atest::TestRequest::get()
        .uri("/compliance")
        .insert_header(("authorization", "Bearer read-token-0123456789"))
        .to_request();
    let call = atest::try_call_service(&app, req);
    assert!(tokio::time::timeout(Duration::from_millis(50), call)
        .await
        .is_err());
    let got = entries(&log);
    assert_eq!(
        (got.len(), got[0].0.action, got[0].0.status),
        (1, VIEW, 499)
    );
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
    let mut s = seen("/ci/scans/{id}", 200, Some("read"));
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

    // One the database refuses does not stop the others, and is not silent.
    let mut bad = seen(path, 200, Some("read"));
    bad.client = "bad".into();
    a.note_at(bad, now);
    a.note_at(seen("/vulnerabilities", 200, Some("read")), now);
    sql_query("ALTER TABLE access_log ADD CONSTRAINT kg_test CHECK (client <> 'bad')")
        .execute(&mut c)
        .unwrap();
    assert_eq!(lost(&mut c, &LogQuery::default()).unwrap(), 0);
    assert_eq!(a.flush(&mut c, now).unwrap(), 1);
    a.flush(&mut c, now).unwrap();
    // Said whatever the filter.
    let mut f = q(&|q| q.user = Some("ann".into()));
    assert_eq!(lost(&mut c, &f).unwrap(), 1);
    f.since = Some(now + chrono::Duration::hours(1));
    assert_eq!(lost(&mut c, &f).unwrap(), 0);

    a.measure(&mut c).unwrap();
    assert_eq!(a.state.lock().unwrap().rows, 4);

    // Once its bucket is over, a written entry leaves memory.
    a.flush(&mut c, now + chrono::Duration::seconds(BUCKET_SECS))
        .unwrap();
    assert!(entries(&a).is_empty());

    sql_query(
        "UPDATE access_log SET last_at = last_at - interval '31 days' WHERE target = '/compliance'",
    )
    .execute(&mut c)
    .unwrap();
    assert_eq!(prune(&mut c, 30, false).unwrap(), (1, 1));

    // Not sent on yet: a day longer, and then it is said to be lost.
    let age = |c: &mut PgConnection, days: i32| {
        sql_query(
            "UPDATE access_log SET last_at = timezone('UTC', now()) - make_interval(days => $1, mins => 1)",
        )
        .bind::<Integer, _>(days)
        .execute(c)
        .unwrap();
    };
    age(&mut c, 30);
    sql_query(
        "UPDATE access_log SET forwarded = count WHERE id = (SELECT min(id) FROM access_log)",
    )
    .execute(&mut c)
    .unwrap();
    assert_eq!(prune(&mut c, 30, true).unwrap(), (1, 0));
    age(&mut c, 31);
    assert_eq!(prune(&mut c, 30, true).unwrap(), (2, 2));

    // Another Broker saw an earlier one. Once it was sent on, the entry keeps
    // the time it was sent with: that is how a repeat is recognised.
    let k = Key {
        bucket: 1,
        action: VIEW,
        method: "GET",
        route: "/r".into(),
        target: "/r".into(),
        status: 200,
        credential: "read",
        user: String::new(),
        client: String::new(),
    };
    let first = |c: &mut PgConnection| list(c, &LogQuery::default(), 1).unwrap()[0].first_at;
    let earlier = |s: i64| Entry {
        first: now - chrono::Duration::seconds(s),
        last: now,
        pending: 1,
    };
    write(&mut c, &k, &earlier(0)).unwrap();
    write(&mut c, &k, &earlier(1)).unwrap();
    let was = first(&mut c);
    sql_query("UPDATE access_log SET sending = 1")
        .execute(&mut c)
        .unwrap();
    write(&mut c, &k, &earlier(2)).unwrap();
    assert_eq!(first(&mut c), was);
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
    let audit = "audit-token-0123456789";
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(read.into()),
        "BROKER_TOKEN_AUDIT" => Some(audit.into()),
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
    // The audit token has the log, who read it is in it, and it has nothing else.
    assert_eq!(call("/access-log", Some(audit), "kg-bea").await, 200);
    assert_eq!(call(ns, Some(audit), "kg-bea").await, 403);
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
            e(
                REFUSED,
                "/compliance/history?namespace=kg-access",
                403,
                "audit",
                "kg-bea",
                1
            ),
            e(VIEW, "/access-log", 200, "audit", "kg-bea", 1),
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
    let res = atest::call_service(&app, req).await;
    assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
    let body: serde_json::Value = atest::read_body_json(res).await;
    assert_eq!(
        (&body["enabled"], &body["keptDays"]),
        (&json!(true), &json!(30))
    );
    assert_eq!(body["items"][0]["reportedUser"], "kg-ann");
    assert!(!body.to_string().contains(read));
    // Auth was turned off later: what was logged is not for everyone.
    let open = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(AuthConfig::default()))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    let req = atest::TestRequest::get().uri("/access-log").to_request();
    assert_eq!(atest::call_service(&open, req).await.status(), 403);
    sql_query("DELETE FROM access_log WHERE client = '10.1.2.3'")
        .execute(&mut pool.get().unwrap())
        .unwrap();
}

/// One request of an API key, or with `None` of someone in the UI.
fn seen_by(l: &AccessLog, key: Option<&str>, path: &str, now: DateTime<Utc>) {
    l.note_at(
        Seen {
            method: &Method::GET,
            route: "/compliance",
            path,
            query: "",
            status: StatusCode::OK,
            credential: Some(if key.is_some() { API_KEY } else { "read" }),
            admin: false,
            user: Some(key.unwrap_or("ann").as_bytes()),
            component: None,
            client: "10.0.0.8".into(),
        },
        now,
    );
}

#[test]
fn an_api_key_takes_no_room_from_people() {
    let l = on();
    let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    for i in 0..2000 {
        seen_by(&l, Some("busy"), &format!("/x/{i}"), now);
    }
    seen_by(&l, Some("other"), "/a", now);
    // The same an hour's fraction later is the same entry.
    seen_by(
        &l,
        Some("other"),
        "/a",
        now + chrono::TimeDelta::minutes(20),
    );
    seen_by(&l, None, "/a", now);
    assert_eq!(
        listed(&l, |k| k.user == "busy" && k.action == VIEW),
        MAX_CALLER_VIEWS
    );
    // The rest is counted under its name.
    let lost = |k: &Key| k.action == LOST;
    let all = entries(&l);
    let of = |f: &dyn Fn(&Key) -> bool| -> Vec<_> {
        all.iter()
            .filter(|(k, _)| f(k))
            .map(|(k, n)| (k.user.clone(), *n))
            .collect()
    };
    let left = (2000 - MAX_CALLER_VIEWS) as i64;
    assert_eq!(of(&lost), [("busy".to_string(), left)]);
    assert_eq!(of(&|k| k.user == "other"), [("other".to_string(), 2)]);
    assert_eq!(of(&|k| k.user == "ann").len(), 1);

    // With their share of the table used up, people are still listed.
    let l = on();
    l.state.lock().unwrap().key_rows = KEY_ROWS;
    seen_by(&l, Some("busy"), "/a", now);
    seen_by(&l, None, "/a", now);
    assert_eq!(listed(&l, |k| k.action == VIEW && k.user == "ann"), 1);
    let lost = |l: &AccessLog| -> Vec<String> {
        let of = entries(l).into_iter().filter(|(k, _)| k.action == LOST);
        of.map(|(k, _)| k.user).collect()
    };
    assert_eq!(lost(&l), ["busy"]);
    l.state.lock().unwrap().key_rows = KEY_MAX_ROWS;
    seen_by(&l, Some("new"), "/a", now);
    // Counted still, but no longer by name.
    assert_eq!(listed(&l, |k| k.user == "new"), 0);
    let mut all = lost(&l);
    all.sort();
    assert_eq!(all, ["", "busy"]);
}

#[test]
fn an_hour_is_over_when_it_is() {
    let at = |s| DateTime::from_timestamp(s, 0).unwrap();
    assert!(!over(HOURLY + 500_000, at(500_000 * 3600 + 3599)));
    assert!(over(HOURLY + 500_000, at(500_001 * 3600)));
}

#[test]
fn a_key_on_its_way_to_another_cluster_is_noted_with_what_it_asks_there() {
    for (query, credential, target) in [
        (
            "cluster=staging&path=%2Fworkloads&namespace=shop",
            API_KEY,
            "/clusters/staging/workloads?namespace=shop",
        ),
        (
            "cluster=staging&path=%2Fimages",
            API_KEY,
            "/clusters/staging/images",
        ),
        (
            "cluster=No%2F..&path=%2Fimages",
            API_KEY,
            "/clusters/(invalid)/images",
        ),
        ("", API_KEY, "/api-key"),
        // Nobody else says where a request went.
        ("cluster=staging&path=%2Fimages", "read", "/api-key"),
    ] {
        for status in [200, 403] {
            let l = on();
            let mut s = seen("/api-key", status, Some(credential));
            s.query = query;
            l.note(s);
            let all = entries(&l);
            if credential == API_KEY {
                assert_eq!(all[0].0.target, target, "{query} {status}");
            } else {
                assert!(all.iter().all(|e| e.0.target == target), "{query}");
            }
        }
    }
}
