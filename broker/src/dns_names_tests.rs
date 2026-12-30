use super::*;
use diesel::connection::SimpleConnection;

fn at(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
}

fn row(name: &str, address: &str, seen: &str) -> Row {
    Row {
        name: name.into(),
        address: address.into(),
        first_seen: at(seen),
        last_seen: at(seen),
    }
}

fn of(names: Vec<Row>) -> Read {
    Read {
        names,
        ..Default::default()
    }
}

#[test]
fn what_it_says_and_what_it_does_not_know() {
    assert_eq!(view(&Read::default()), None, "never watched");
    let mode = |modes: &[&str], more| {
        let v = view(&Read {
            modes: Modes {
                lately: modes.iter().map(|m| m.to_string()).collect(),
                ever: true,
                more,
            },
            ..Default::default()
        });
        v.map(|v| (v.mode, v.names_complete)).unwrap()
    };
    assert_eq!(mode(&[], false), (None, true), "its nodes went quiet");
    assert_eq!(mode(&["on"], true), (Some("on"), false));
    assert_eq!(
        mode(&["on", "unavailable"], false),
        (Some("unavailable"), true)
    );

    let many = |n: i64| {
        let one = |i| {
            row(
                "cdn.example.com",
                &format!("203.0.113.{i}"),
                "2026-06-29 10:00",
            )
        };
        view(&of((0..n).map(one).collect())).unwrap()
    };
    assert!(many(KEPT_ADDRESSES - 1).names_complete);
    let v = many(KEPT_ADDRESSES);
    assert!(!v.names_complete, "older ones can have been let go");
    assert_eq!((v.names.len(), v.names_total), (1, 1));
    assert_eq!(v.names[0].addresses.len(), LISTED_ADDRESSES);
    assert_eq!(v.names[0].addresses_total, KEPT_ADDRESSES as usize);
}

#[test]
fn a_name_has_all_its_addresses_and_an_address_all_its_names() {
    let r = of(vec![
        row("api.example.com", "203.0.113.9", "2026-06-29 10:00"),
        row("www.example.com", "203.0.113.9", "2026-06-29 09:00"),
        row("api.example.com", "2001:db8::7", "2026-06-28 10:00"),
        row("a.example.com", "203.0.113.9", "2026-06-27 10:00"),
        row("b.example.com", "203.0.113.9", "2026-06-26 10:00"),
    ]);
    let v = view(&r).unwrap();
    let api = &v.names[0];
    assert_eq!(api.addresses, ["203.0.113.9", "2001:db8::7"]);
    assert_eq!(api.last_seen, utc(at("2026-06-29 10:00")));
    assert_eq!(api.first_seen, utc(at("2026-06-28 10:00")));
    assert_eq!(v.names_total, 4);

    let by = ByAddress::of(&r);
    let latest = ["api.example.com", "www.example.com", "a.example.com"].map(String::from);
    assert_eq!(by.names(Some("203.0.113.9")), (latest.to_vec(), 4));
    // As the kernel may write the same address.
    assert_eq!(by.names(Some("::ffff:203.0.113.9")).1, 4);
    assert_eq!(by.names(Some("2001:0db8:0::7")).1, 1);
    for none in [None, Some("203.0.113.10"), Some("?")] {
        assert_eq!(by.names(none), (vec![], 0));
    }
}

fn fixture() -> serde_json::Value {
    json!({
        "node": "node-1",
        "watched": [{ "pod_namespace": "shop", "workload_kind": "Deployment",
            "workload_name": "web", "mode": "on", "more": false }],
        "events": [{ "pod_namespace": "shop", "pod_name": "web-7d9f-abcde",
            "workload_kind": "Deployment", "workload_name": "web", "container_name": "web",
            "image_digest": "", "name": "api.example.com",
            "addresses": ["203.0.113.9", "2001:db8::7"], "count": 1,
            "first_seen": "2026-06-29T10:00:00", "last_seen": "2026-06-29T10:00:05" }]
    })
}

#[test]
fn entries_are_checked_and_merged() {
    let mut i: Ingest = serde_json::from_value(fixture()).unwrap();
    let e = i.events[0].clone();
    let with = |f: &dyn Fn(&mut Event)| {
        let mut e = e.clone();
        f(&mut e);
        e
    };
    let names = [
        "",
        "*",
        "*.example.com",
        "API.example.com",
        "a..example.com",
        ".",
        "a b",
        "a\n",
        "<b>",
    ];
    let bad = names.len() + 5;
    i.events
        .extend(names.map(|n| with(&|e| e.name = n.to_string())));
    i.events.extend([
        with(&|e| e.name = "a".repeat(64)),
        with(&|e| e.addresses.clear()),
        with(&|e| e.addresses = vec!["203.0.113.9".into(), "x".into()]),
        with(&|e| e.addresses = vec!["203.0.113.9".into(); MAX_ADDRESSES + 1]),
        with(&|e| e.workload_name = " ".into()),
        // The same again, later, and with an IPv4 address written as IPv6.
        with(&|e| {
            e.addresses = vec!["::ffff:203.0.113.9".into()];
            e.last_seen = at("2026-06-29 11:00");
        }),
    ]);
    let b = prepare(i);
    assert_eq!((b.accepted, b.dropped, b.rows.len()), (3, bad, 2));
    let (key, times) = b.rows.first_key_value().unwrap();
    assert_eq!(key.4.to_string(), "203.0.113.9");
    assert_eq!(*times, (at("2026-06-29 10:00"), at("2026-06-29 11:00")));
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_names_reach_the_profile() {
    let url = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&url).unwrap();
    let ns = "kgtest-dns-names";
    let clean = format!(
        "DELETE FROM dns_names WHERE pod_namespace = '{ns}'; \
         DELETE FROM dns_name_modes WHERE pod_namespace = '{ns}';"
    );
    conn.batch_execute(&clean).unwrap();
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
            .service(runtime_dns_resource()),
    )
    .await;
    let send = |body: &serde_json::Value, token: &str| {
        actix_web::test::TestRequest::post()
            .uri("/runtime/dns")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request()
    };
    let mut post = fixture();
    post["watched"][0]["pod_namespace"] = ns.into();
    post["events"][0]["pod_namespace"] = ns.into();
    let refused =
        actix_web::test::try_call_service(&app, send(&post, "read-token-0123456789")).await;
    let status = match refused {
        Ok(r) => r.status(),
        Err(e) => e.as_response_error().status_code(),
    };
    assert_eq!(status, 403);

    let key = Key {
        namespace: ns.into(),
        kind: "Deployment".into(),
        name: "web".into(),
    };
    for _ in 0..2 {
        let r = actix_web::test::call_service(&app, send(&post, "ingest-token-0123456789")).await;
        assert_eq!(r.status(), 200);
        let v = view(&read(&mut conn, &key).unwrap()).unwrap();
        assert_eq!((v.mode, v.names_total), (Some("on"), 1));
        assert_eq!(v.names[0].addresses, ["2001:db8::7", "203.0.113.9"]);
    }

    // One name that leads to ever new addresses does not push out the others.
    let one = post["events"][0].clone();
    let mut pool_of = post.clone();
    pool_of["events"] = (0..30)
        .map(|i| {
            let mut e = one.clone();
            e["name"] = "cdn.example.com".into();
            e["last_seen"] = "2026-06-29T10:30:00".into();
            let ip = |n: i32| format!("198.51.{i}.{n}");
            e["addresses"] = json!((0..60).map(ip).collect::<Vec<_>>());
            e
        })
        .collect::<Vec<_>>()
        .into();
    let r = actix_web::test::call_service(&app, send(&pool_of, "ingest-token-0123456789")).await;
    assert_eq!(r.status(), 200);
    let r = read(&mut conn, &key).unwrap();
    assert_eq!(r.names.len() as i64, KEPT_ADDRESSES + 2);
    assert!(r.names.iter().any(|n| n.name == "api.example.com"));

    // The latest stay when a program looks up ever new names.
    let mut flood = post.clone();
    flood["events"] = (0..1_000)
        .map(|i| {
            let mut e = one.clone();
            e["name"] = format!("x{i:04}.example.com").into();
            e["last_seen"] = json!(at("2026-06-29 11:00") + chrono::Duration::seconds(i));
            e
        })
        .collect::<Vec<_>>()
        .into();
    let r = actix_web::test::call_service(&app, send(&flood, "ingest-token-0123456789")).await;
    assert_eq!(r.status(), 200);
    let r = read(&mut conn, &key).unwrap();
    assert_eq!(r.names.len() as i64, KEPT);
    assert_eq!(r.names[0].name, "x0999.example.com");
    assert!(!r.names.iter().any(|n| n.name == "api.example.com"));
    assert!(!view(&r).unwrap().names_complete);
    conn.batch_execute(&clean).unwrap();
}
