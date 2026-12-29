use super::*;
use diesel::connection::SimpleConnection;

fn row(path: &str, change: &str, kind: &str, seen: &str) -> Row {
    let at = NaiveDateTime::parse_from_str(seen, "%Y-%m-%d %H:%M").unwrap();
    Row {
        container_name: "web".into(),
        path: path.into(),
        change: change.into(),
        kind: kind.into(),
        process: "sh".into(),
        count: 1,
        first_seen: at,
        last_seen: at,
    }
}

const AT: &str = "2026-12-28 10:00";

fn now() -> DateTime<Utc> {
    utc(row("", "", "", "2026-12-28 12:00").first_seen)
}

fn of(changes: Vec<Row>) -> Read {
    Read {
        changes,
        ..Default::default()
    }
}

#[test]
fn what_it_says_and_what_it_does_not_know() {
    assert_eq!(view(&Read::default(), now()), None, "never watched");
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
    assert_eq!(mode(&["on"]), Some("on"));
    assert_eq!(mode(&["on", "writesOnly"]), Some("writesOnly"));
    assert_eq!(mode(&["on", "unavailable"]), Some("unavailable"));

    let mut r = of(vec![row("/etc/passwd", "write", "logins", AT)]);
    let v = view(&r, now()).unwrap();
    assert_eq!(
        (v.mode, v.changes_total, v.changes_complete),
        (None, 1, true)
    );
    r.modes.more = true;
    assert!(!view(&r, now()).unwrap().changes_complete);
    r.modes.more = false;
    r.changes = (0..KEPT_FIRST + KEPT_LATEST)
        .map(|i| row(&format!("/usr/bin/{i}"), "create", "programs", AT))
        .collect();
    let v = view(&r, now()).unwrap();
    assert_eq!(
        (v.changes.len(), v.changes_total, v.changes_complete),
        (LISTED, 100, false)
    );
    // The alerts know them all.
    assert_eq!(v.paths["runtime.fileChange.programs/web"].len(), 100);
    // The first ones may also be the latest: no more than these are sure to be
    // left when some were dropped.
    let mut fewer = r.clone();
    fewer.changes.truncate(KEPT_LATEST as usize);
    assert!(!view(&fewer, now()).unwrap().changes_complete);
    fewer.changes.pop();
    assert!(view(&fewer, now()).unwrap().changes_complete);
    // One change of another container is not lost among them.
    let mut old = row("/etc/shadow", "write", "logins", "2026-12-28 01:00");
    old.container_name = "side".into();
    r.changes.push(old);
    let v = view(&r, now()).unwrap();
    assert_eq!(v.changes.len(), LISTED);
    assert_eq!(v.changes[LISTED - 1].path, "/etc/shadow");
}

#[test]
fn a_passing_name_is_news_once() {
    let paths = |rows: &[(&str, &str, &str)]| -> Vec<String> {
        let row = |(path, change, at): &(&str, &str, &str)| {
            row(path, change, "logins", &format!("2026-12-28 {at}"))
        };
        let r = of(rows.iter().map(row).collect());
        assert_eq!(findings(&r, now()).len(), 1);
        let paths = view(&r, now()).unwrap().paths;
        paths["runtime.fileChange.logins/web"]
            .iter()
            .cloned()
            .collect()
    };
    let sed = [
        ("/etc/ssh/sedAbC", "create", "10:00"),
        ("/etc/ssh/sedAbC", "rename", "10:00"),
        ("/etc/ssh/sedDeF", "create", "10:05"),
        ("/etc/ssh/sedDeF", "permissions", "10:05"),
        ("/etc/ssh/sedDeF", "rename", "10:06"),
        ("/etc/ssh/sshd_config", "replace", "10:06"),
    ];
    assert_eq!(paths(&sed), ["/etc/ssh/", "/etc/ssh/sshd_config"]);
    // Moved away and back.
    let back = [
        ("/etc/shadow", "rename", "10:00"),
        ("/etc/shadow", "create", "10:01"),
    ];
    assert_eq!(paths(&back), ["/etc/shadow"]);
    // Made, deleted, and made again.
    let keys = "/root/.ssh/authorized_keys";
    let mut again = [(keys, "create", "10:00"), (keys, "delete", "10:01")]
        .map(|(p, c, at)| row(p, c, "logins", &format!("2026-12-28 {at}")));
    again[0].last_seen = row("", "", "", "2026-12-28 10:02").last_seen;
    let v = view(&of(again.to_vec()), now()).unwrap();
    assert!(v.paths["runtime.fileChange.logins/web"].contains(keys));
}

#[test]
fn a_finding_per_container_and_kind() {
    let mut other = row("/usr/bin/x", "create", "programs", AT);
    other.container_name = String::new();
    let r = of(vec![
        row("/usr/bin/a", "create", "programs", "2026-12-28 07:00"),
        row("/usr/bin/b", "create", "programs", "2026-12-28 08:00"),
        row("/usr/bin/c", "create", "programs", "2026-12-28 11:00"),
        row("/usr/bin/ls", "replace", "programs", "2026-12-28 10:00"),
        row("/etc/shadow", "write", "logins", AT),
        row("/etc/hosts", "write", "trust", AT),
        row("/etc/crontab", "write", "startup", "2026-12-20 10:00"),
        other,
    ]);
    let f = findings(&r, now());
    let got: Vec<(&str, &str)> = f.iter().map(|f| (f.severity, f.title.as_str())).collect();
    assert_eq!(
        got,
        [
            ("high", "Container web changed files that decide who may log in while it ran: /etc/shadow (opened for writing)"),
            ("medium", "A container changed its programs or libraries while it ran: /usr/bin/x (new)"),
            ("high", "Container web changed its programs or libraries while it ran: /usr/bin/c (new), and before that /usr/bin/ls (replaced), /usr/bin/a (new) and 1 more"),
            ("medium", "Container web changed certificates or files that decide where names lead while it ran: /etc/hosts (opened for writing)"),
        ]
    );
    assert!(f[2]
        .detail
        .starts_with("/usr/bin/c was first seen 2026-12-28 11:00 UTC and last done by sh."));
    // The alerts find the paths by the finding's id.
    let v = view(&r, now()).unwrap();
    let mut ids: Vec<&String> = f.iter().map(|f| &f.id).collect();
    ids.sort();
    assert!(v.paths.keys().eq(ids));
}

#[test]
fn a_new_passing_name_does_not_change_the_title() {
    let mut rows = vec![row("/etc/passwd", "write", "logins", "2026-12-28 09:00")];
    let mut sed = |name: &str, at: &str| {
        for change in ["create", "rename"] {
            rows.push(row(&format!("/etc/{name}"), change, "logins", at));
        }
        let f = findings(&of(rows.clone()), now());
        assert_eq!(f.len(), 1);
        f[0].title.clone()
    };
    let before = sed("sedA", "2026-12-28 08:00");
    assert_eq!(before, "Container web changed files that decide who may log in while it ran: /etc/passwd (opened for writing), and before that /etc/sedA (new)");
    assert_eq!(sed("sedB", "2026-12-28 10:00"), before);

    // Nor when the first of them is a week old.
    for r in rows.iter_mut().filter(|r| r.path == "/etc/sedA") {
        r.first_seen -= chrono::Duration::days(20);
        r.last_seen -= chrono::Duration::days(20);
    }
    let f = findings(&of(rows), now());
    assert!(f[0]
        .title
        .contains("ran: /etc/passwd (opened for writing), and before that /etc/sedB"));
}

#[test]
fn a_worse_change_to_a_known_file_leads() {
    let mut rows = vec![
        row("/usr/bin/x", "create", "programs", "2026-12-28 07:00"),
        row("/usr/bin/y", "create", "programs", "2026-12-28 08:00"),
    ];
    let title = |rows: &[Row]| findings(&of(rows.to_vec()), now())[0].title.clone();
    assert!(title(&rows).ends_with("/usr/bin/y (new), and before that /usr/bin/x (new)"));
    rows.push(row("/usr/bin/x", "write", "programs", "2026-12-28 09:00"));
    assert!(
        title(&rows).ends_with("/usr/bin/x (opened for writing), and before that /usr/bin/y (new)")
    );
}

#[test]
fn how_bad_a_change_is() {
    let of = |path, change, kind| severity(&row(path, change, kind, AT));
    assert_eq!(of("/usr/bin/x", "create", "programs"), "medium");
    assert_eq!(of("/usr/bin/x", "write", "programs"), "high");
    assert_eq!(of("/usr/bin/x", "link", "programs"), "high");
    // What installing a package does.
    assert_eq!(of("/etc/ld.so.cache", "replace", "programs"), "medium");
    let pyc = "/usr/lib/python3/__pycache__/a.pyc";
    assert_eq!(of(pyc, "replace", "programs"), "medium");
    assert_eq!(of("/etc/ld.so.preload", "create", "programs"), "high");
    assert_eq!(of("/root/.ssh/authorized_keys", "create", "logins"), "high");
    assert_eq!(of("/etc/ssl/x", "write", "trust"), "medium");
    assert_eq!(of("/app/config", "write", "other"), "medium");
}

/// The controller's test writes this same file.
fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-files-post.json"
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
        with(&|e| e.change = "looked at".into()),
        with(&|e| e.kind = "music".into()),
        with(&|e| e.workload_name = " ".into()),
        with(&|e| e.count = 0),
        with(&|e| e.path = "/a\nb".into()),
        with(&|e| e.change = "delete".into()),
    ]);
    i.watched.push(Watched {
        mode: "block".into(),
        ..i.watched[0].clone()
    });
    let b = prepare(i);
    assert_eq!((b.watched.len(), b.events.len(), b.dropped), (1, 3, 5));
    let got: Vec<(&str, &str, u64)> = b
        .events
        .iter()
        .map(|e| (e.path.as_str(), e.change.as_str(), e.count))
        .collect();
    assert_eq!(
        got,
        [
            ("/a?b", "write", 5),
            ("/etc/passwd", "delete", 5),
            ("/etc/passwd", "write", 10)
        ]
    );
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_a_post_reaches_the_profile() {
    let url = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&url).unwrap();
    let ns = "kgtest-file-changes";
    let clean = format!(
        "DELETE FROM file_changes WHERE pod_namespace = '{ns}'; \
         DELETE FROM file_change_modes WHERE pod_namespace = '{ns}';"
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
            .service(runtime_files_resource()),
    )
    .await;
    let at = Utc::now().naive_utc() - chrono::Duration::hours(1);
    let mut post = fixture();
    post["watched"][0]["pod_namespace"] = ns.into();
    post["events"][0]["pod_namespace"] = ns.into();
    post["events"][0]["first_seen"] = json!(at);
    post["events"][0]["last_seen"] = json!(at);
    let send = |body: &serde_json::Value, token: &str| {
        actix_web::test::TestRequest::post()
            .uri("/runtime/files")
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

    let key = Key {
        namespace: ns.into(),
        kind: "Deployment".into(),
        name: "web".into(),
    };
    for total in [5, 10] {
        let r = actix_web::test::call_service(&app, send(&post, "ingest-token-0123456789")).await;
        assert_eq!(r.status(), 200);
        let v = view(&read(&mut conn, &key).unwrap(), Utc::now()).unwrap();
        assert_eq!(
            (v.mode, v.changes.len(), v.changes_complete),
            (Some("on"), 1, true)
        );
        assert_eq!(
            (v.changes[0].path.as_str(), v.changes[0].count),
            ("/etc/passwd", total)
        );
    }

    // A flood of one kind keeps its first one, and what is of another kind.
    let one = post["events"][0].clone();
    let mut flood = post.clone();
    flood["events"] = (0..300)
        .map(|i| {
            let mut e = one.clone();
            e["path"] = format!("/usr/bin/flood{i:03}").into();
            e["kind"] = "programs".into();
            e["change"] = "create".into();
            e["last_seen"] = json!(at + chrono::Duration::seconds(i + 1));
            e["first_seen"] = e["last_seen"].clone();
            e
        })
        .collect::<Vec<_>>()
        .into();
    let r = actix_web::test::call_service(&app, send(&flood, "ingest-token-0123456789")).await;
    assert_eq!(r.status(), 200);
    let r = read(&mut conn, &key).unwrap();
    let has = |p: &str| r.changes.iter().any(|x| x.path == p);
    assert_eq!(r.changes.len(), 101);
    assert!(has("/etc/passwd") && has("/usr/bin/flood000") && has("/usr/bin/flood299"));
    assert!(!has("/usr/bin/flood100"));
    assert!(!view(&r, Utc::now()).unwrap().changes_complete);

    let mut cut = vec![
        row("/etc/passwd", "write", "logins", AT),
        row("/etc/sedX", "create", "logins", AT),
        row("/etc/sedX", "rename", "logins", AT),
    ];
    cut_last(&mut cut);
    assert_eq!(cut.len(), 1, "both of the last file's");

    // What was done to one file is kept or dropped as a whole.
    let mut pairs = post.clone();
    pairs["events"] = (0..130)
        .flat_map(|i| ["create", "permissions", "rename"].map(|c| (i, c)))
        .map(|(i, change)| {
            let mut e = one.clone();
            e["path"] = format!("/etc/ssh/sed{i:03}").into();
            e["kind"] = "logins".into();
            e["change"] = change.into();
            e["last_seen"] = json!(at + chrono::Duration::seconds(i * 3 + change.len() as i64));
            e["first_seen"] = e["last_seen"].clone();
            e
        })
        .collect::<Vec<_>>()
        .into();
    let r = actix_web::test::call_service(&app, send(&pairs, "ingest-token-0123456789")).await;
    assert_eq!(r.status(), 200);
    let mut kept: BTreeMap<String, usize> = BTreeMap::new();
    for c in read(&mut conn, &key).unwrap().changes {
        if c.path.starts_with("/etc/ssh/") {
            *kept.entry(c.path).or_default() += 1;
        }
    }
    assert!((33..=40).contains(&kept.len()), "{}", kept.len());
    assert!(kept.values().all(|n| *n == 3), "{kept:?}");
    conn.batch_execute(&clean).unwrap();
}
