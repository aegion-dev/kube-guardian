use super::*;
use crate::watch_modes::MAX_PATH_LEN;
use diesel::connection::SimpleConnection;

fn row(address: &str, peer: Option<(&str, &str)>, blocked: bool, seen: &str) -> Row {
    let at = NaiveDateTime::parse_from_str(seen, "%Y-%m-%d %H:%M").unwrap();
    Row {
        container_name: "app".into(),
        address: address.into(),
        port: 5432,
        protocol: "TCP".into(),
        blocked,
        process: "curl".into(),
        peer_kind: peer.map(|(k, _)| k.into()),
        peer_namespace: peer.map(|_| "shop".into()),
        peer_workload_kind: peer
            .filter(|(k, _)| *k != "service")
            .map(|_| "Deployment".into()),
        peer_name: peer.map(|(_, n)| n.into()),
        count: 1,
        first_seen: at,
        last_seen: at,
    }
}

/// Container `app` was just refused these, each at an address of its own.
pub(crate) fn to_peers(names: &[&str]) -> Read {
    let at = Utc::now().format("%Y-%m-%d %H:%M").to_string();
    let row = |(i, n): (usize, &&str)| row(&format!("10.0.0.{i}"), Some(("pod", n)), true, &at);
    Read {
        connections: names.iter().enumerate().map(row).collect(),
        ..Default::default()
    }
}

fn now() -> DateTime<Utc> {
    utc(row("", None, true, "2026-12-28 12:00").first_seen)
}

#[test]
fn what_it_says_and_what_it_does_not_know() {
    assert_eq!(view(&Read::default(), now()), None, "never covered");
    let mode = |modes: &[&str]| {
        let r = Read {
            modes: Modes {
                lately: modes.iter().map(|m| m.to_string()).collect(),
                ever: true,
                more: false,
            },
            ..Default::default()
        };
        view(&r, now()).unwrap().mode
    };
    assert_eq!(mode(&[]), None, "its nodes went quiet");
    assert_eq!(mode(&["block", "audit"]), Some("audit"));
    assert_eq!(mode(&["block", "noPolicy"]), Some("noPolicy"));
    assert_eq!(mode(&["noPolicy", "unavailable"]), Some("unavailable"));

    let mut r = Read {
        connections: vec![row("", None, true, "2026-12-28 10:00")],
        ..Default::default()
    };
    let v = view(&r, now()).unwrap();
    assert_eq!((v.mode, v.connections_complete), (None, true));
    assert_eq!(
        (&v.connections[0].address, &v.connections[0].peer),
        (&None, &None)
    );
    r.modes.more = true;
    assert!(!view(&r, now()).unwrap().connections_complete);
    r.modes.more = false;
    r.connections = (0..KEPT_FIRST + KEPT_LATEST)
        .map(|i| row(&format!("10.0.0.{i}"), None, true, "2026-12-28 10:00"))
        .collect();
    let v = view(&r, now()).unwrap();
    assert_eq!(
        (
            v.connections.len(),
            v.connections_total,
            v.connections_complete
        ),
        (LISTED, 100, false)
    );
    // A hundred addresses outside are one piece of news, and a program cannot
    // make more than a few by calling itself something else.
    assert_eq!(v.news["runtime.blockedConnection/app"].len(), 1);
    for (i, c) in r.connections.iter_mut().enumerate() {
        c.process = format!("job{i}");
    }
    // Those above the number are one more, for each port.
    let news = |r: &Read| view(r, now()).unwrap().news["runtime.blockedConnection/app"].len();
    assert_eq!(news(&r), NEWS_PROGRAMS + 1);
    r.connections[50].port = 4444;
    assert_eq!(news(&r), NEWS_PROGRAMS + 2);
}

#[test]
fn a_finding_per_container_that_names_who_it_went_to() {
    let db = Some(("pod", "db"));
    let mut r = Read {
        connections: vec![
            row("203.0.113.7", None, true, "2026-12-28 11:00"),
            row("10.0.0.2", db, true, "2026-12-28 08:00"),
            row("10.0.0.3", db, true, "2026-12-28 09:00"),
            row(
                "10.96.0.1",
                Some(("service", "api")),
                true,
                "2026-12-28 10:00",
            ),
            row(
                "192.168.0.4",
                Some(("node", "proxy")),
                true,
                "2026-12-28 11:30",
            ),
            row("10.0.0.2", db, false, "2026-12-28 10:00"),
            row("10.0.0.9", db, false, "2026-12-20 10:00"),
        ],
        ..Default::default()
    };
    r.connections[5].protocol = "raw".into();
    let f = findings(&r, now());
    let said: Vec<_> = f
        .iter()
        .map(|f| (f.id.as_str(), f.severity, f.title.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            ("runtime.unallowedConnection/app", "medium",
             "Container app connected to what no policy allows: Deployment shop/db (raw packets)"),
            ("runtime.blockedConnection/app", "high",
             "Container app was stopped from connecting to a node (port 5432/TCP), and before that to Deployment shop/db (port 5432/TCP), Service shop/api (port 5432/TCP) and 1 more"),
        ]
    );
    let news = view(&r, now()).unwrap().news;
    let news: Vec<&str> = news["runtime.blockedConnection/app"]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        news,
        [
            "Deployment shop/db port 5432/TCP",
            "Service shop/api port 5432/TCP",
            "a node port 5432/TCP",
            "port 5432/TCP by curl",
        ]
    );
    r.connections = vec![row("10.0.0.9", db, true, "2026-12-20 10:00")];
    assert!(findings(&r, now()).is_empty(), "a week ago");
}

/// The controller's test writes this same file.
fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-connections-post.json"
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
        with(&|e| e.address = Some("::ffff:203.0.113.7".parse().unwrap())),
        with(&|e| e.workload_name = " ".into()),
        with(&|e| e.count = 0),
        with(&|e| {
            e.address = None;
            e.process = format!("a\n{}", "é".repeat(2000));
        }),
    ]);
    i.guarded.push(Guarded {
        mode: "maybe".into(),
        ..i.guarded[0].clone()
    });
    let b = prepare(i);
    assert_eq!((b.guarded.len(), b.events.len(), b.dropped), (1, 2, 3));
    assert_eq!(b.events[0].address(), "");
    assert!(b.events[0].process.starts_with("a?é") && b.events[0].process.len() <= MAX_PATH_LEN);
    assert_eq!(
        (b.events[1].address().as_str(), b.events[1].count),
        ("203.0.113.7", 10)
    );
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_a_post_reaches_the_profile_with_who_had_the_address() {
    let url = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&url).unwrap();
    let ns = "kgtest-connection-guard";
    let clean = format!(
        "DELETE FROM connection_guard_events WHERE pod_namespace = '{ns}'; \
         DELETE FROM connection_guard_modes WHERE pod_namespace = '{ns}'; \
         DELETE FROM svc_details WHERE svc_ip = '198.18.7.7';"
    );
    conn.batch_execute(&clean).unwrap();
    conn.batch_execute(&format!(
        "INSERT INTO svc_details (svc_ip, svc_name, svc_namespace, time_stamp) \
         VALUES ('198.18.7.7', 'db', '{ns}', timezone('UTC', NOW()))"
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
            .service(runtime_connections_resource()),
    )
    .await;
    let send = |body: &serde_json::Value, token: &str| {
        actix_web::test::TestRequest::post()
            .uri("/runtime/connections")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request()
    };
    let mut post = fixture();
    let at = Utc::now().naive_utc() - chrono::Duration::hours(1);
    post["guarded"][0]["pod_namespace"] = ns.into();
    post["events"][0]["pod_namespace"] = ns.into();
    post["events"][0]["first_seen"] = json!(at);
    post["events"][0]["last_seen"] = json!(at);
    let refused =
        actix_web::test::try_call_service(&app, send(&post, "read-token-0123456789")).await;
    let status = match refused {
        Ok(r) => r.status(),
        Err(e) => e.as_response_error().status_code(),
    };
    assert_eq!(status, 403);
    // The same port of a Service, and packets that name nobody.
    let one = post["events"][0].clone();
    let with = |address: serde_json::Value| {
        let mut e = one.clone();
        e["address"] = address;
        e
    };
    post["events"] = json!([one, with(json!("198.18.7.7")), with(json!(null))]);
    let key = Key {
        namespace: ns.into(),
        kind: "Deployment".into(),
        name: "web".into(),
    };
    for total in [5, 10] {
        let r = actix_web::test::call_service(&app, send(&post, "ingest-token-0123456789")).await;
        assert_eq!(r.status(), 200);
        let v = view(&read(&mut conn, &key).unwrap(), Utc::now()).unwrap();
        assert_eq!((v.mode, v.connections_complete), (Some("audit"), true));
        let got: Vec<_> = v
            .connections
            .iter()
            .map(|c| {
                let peer = c.peer.as_ref().map(|p| (p.kind.as_str(), p.name.as_str()));
                (c.address.as_deref(), peer, c.count)
            })
            .collect();
        assert_eq!(
            got,
            [
                (None, None, total),
                (Some("198.18.7.7"), Some(("service", "db")), total),
                (Some("203.0.113.7"), None, total),
            ]
        );
    }

    // A scan keeps the first ones, and what was only reported.
    let mut flood = post.clone();
    flood["events"] = (0..300)
        .map(|i| {
            let mut e = with(json!(format!("198.18.{}.{}", 100 + i / 250, i % 250)));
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
    let has = |a: &str| r.connections.iter().any(|x| x.address == a);
    assert_eq!(r.connections.len(), 104);
    assert!(has("203.0.113.7") && has("198.18.100.7") && has("198.18.101.49"));
    assert!(has("198.18.100.0") && !has("198.18.100.100"));
    assert!(!view(&r, Utc::now()).unwrap().connections_complete);
    conn.batch_execute(&clean).unwrap();
}
