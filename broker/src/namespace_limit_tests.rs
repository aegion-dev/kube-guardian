use super::*;
use actix_web::http::StatusCode;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};

const MINE: &str = "kgn-mine";
/// Everything seeded for the other namespace has this in its name.
const OTHER: &str = "kgn-hidden";
const MARK: &str = "hidden";

fn d(i: u8) -> String {
    format!("sha256:{:064x}", i)
}

#[test]
fn every_limited_read_is_a_read_that_exists() {
    for (pattern, rule) in RULES {
        assert!(
            crate::auth::ROUTES
                .iter()
                .any(|r| r.method == "GET" && r.pattern == *pattern),
            "{pattern} is no route"
        );
        assert_eq!(
            *rule == Rule::Path,
            pattern.contains("{namespace}"),
            "{pattern}"
        );
        assert!(*rule != Rule::Image || pattern.contains("{digest}"));
    }
}

#[test]
fn writes_and_unlisted_reads_have_no_rule() {
    assert_eq!(rule_of(&Method::POST, "/images/{digest}/sbom"), None);
    assert_eq!(rule_of(&Method::GET, "/pod/traffic"), None);
    assert_eq!(rule_of(&Method::GET, ""), None);
    let export = "/seccomp/profiles/{namespace}/{kind}/{name}/export";
    assert_eq!(rule_of(&Method::POST, export), Some(Rule::Path));
}

#[test]
fn a_header_that_cannot_be_read_is_an_error_not_no_limit() {
    let of = |values: &[&str]| {
        let mut r = atest::TestRequest::get();
        for v in values {
            r = r.append_header((HEADER, *v));
        }
        parse(&r.to_srv_request()).map(|o| o.map(|o| o.list().unwrap().join("+")))
    };
    assert_eq!(of(&[]), Ok(None));
    assert_eq!(of(&["a,b-1"]), Ok(Some("a+b-1".into())));
    let long = "x".repeat(64);
    let many = vec!["a"; MAX + 1].join(",");
    for bad in ["", ",", "a,", "a, b", "*", "A", "a/b", &long, &many] {
        assert!(of(&[bad]).is_err(), "{bad:?}");
    }
    assert!(of(&["a", "b"]).is_err());
}

#[test]
fn one_namespace_is_asked_for_or_none_is() {
    assert_eq!(asked("limit=1&namespace=a").as_deref(), Some("a"));
    // As the handler will read it.
    assert_eq!(asked("n%61mespace=%61").as_deref(), Some("a"));
    assert_eq!(asked("namespace=").as_deref(), Some(""));
    assert_eq!(asked("namespace=a&namespace=b"), None);
    assert_eq!(asked("namespace=a&n%61mespace=b"), None);
    assert_eq!(asked("namespaces=a"), None);
    assert_eq!(asked(""), None);
}

#[test]
fn nothing_in_no_namespace_is_allowed() {
    let only = Only::these(&["a"]);
    assert!(only.allows(Some("a")) && !only.allows(Some("b")) && !only.allows(None));
    assert!(Only::default().allows(None));
}

#[actix_web::test]
async fn a_handler_that_ignores_its_limit_does_not_answer() {
    async fn ignores() -> &'static str {
        "everything"
    }
    async fn takes(only: Only) -> String {
        format!("{:?}", only.list())
    }
    let app = atest::init_service(
        App::new()
            .service(
                web::resource("/pod/info")
                    .wrap(from_fn(crate::auth::authorize))
                    .route(web::get().to(ignores)),
            )
            .service(
                web::resource("/svc/info")
                    .wrap(from_fn(crate::auth::authorize))
                    .route(web::get().to(takes)),
            ),
    )
    .await;
    let get = |uri: &str, limited: bool| {
        let r = atest::TestRequest::get().uri(uri);
        if limited {
            r.insert_header((HEADER, "a,b")).to_request()
        } else {
            r.to_request()
        }
    };
    let e = atest::try_call_service(&app, get("/pod/info", true)).await;
    assert_eq!(
        e.err().unwrap().as_response_error().status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let r = atest::call_service(&app, get("/pod/info", false)).await;
    assert!(r.status().is_success() && !r.headers().contains_key(APPLIED));
    let r = atest::call_service(&app, get("/svc/info", true)).await;
    assert_eq!(r.headers().get(APPLIED).unwrap(), "a,b");
    assert_eq!(atest::read_body(r).await, r#"Some(["a", "b"])"#);
}

/// A row of `table`: `with` as given, anything else that must have a value
/// gets one.
fn fill(conn: &mut PgConnection, table: &str, with: &[(&str, &str)]) {
    #[derive(QueryableByName)]
    struct Column {
        #[diesel(sql_type = Text)]
        name: String,
        #[diesel(sql_type = Text)]
        kind: String,
    }
    let rest: Vec<Column> = diesel::sql_query(
        "SELECT column_name::text AS name, data_type::text AS kind \
         FROM information_schema.columns WHERE table_name = $1 AND table_schema = 'public' \
           AND is_nullable = 'NO' AND column_default IS NULL AND is_identity = 'NO'",
    )
    .bind::<Text, _>(table)
    .load(conn)
    .unwrap();
    let mut names: Vec<String> = with.iter().map(|w| w.0.to_string()).collect();
    let mut values: Vec<String> = with.iter().map(|w| w.1.to_string()).collect();
    for c in rest {
        if names.contains(&c.name) {
            continue;
        }
        values.push(match c.kind.as_str() {
            "text" | "character varying" => "'x'".into(),
            "boolean" => "false".into(),
            "jsonb" | "json" => "'{}'".into(),
            k if k.starts_with("timestamp") => "timezone('UTC', NOW())".into(),
            _ => "1".into(),
        });
        names.push(c.name);
    }
    let sql = format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    );
    diesel::sql_query(&sql)
        .execute(conn)
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

const TABLES: &[(&str, &str)] = &[
    ("pod_details", "pod_namespace"),
    ("svc_details", "svc_namespace"),
    ("pod_traffic", "pod_namespace"),
    ("pod_syscalls", "pod_namespace"),
    ("workload_syscalls", "pod_namespace"),
    ("seccomp_denials", "pod_namespace"),
    ("audit_verdicts", "policy_namespace"),
    ("pod_compute_latest", "namespace"),
    ("pod_compute_history", "namespace"),
    ("pod_contention_history", "victim_namespace"),
    ("workload_containers", "pod_namespace"),
    ("workload_profile_latest", "pod_namespace"),
    ("workload_profile_versions", "pod_namespace"),
];

fn clean(conn: &mut PgConnection) {
    for (table, col) in TABLES {
        diesel::sql_query(format!("DELETE FROM {table} WHERE {col} LIKE 'kgn-%'"))
            .execute(conn)
            .unwrap();
    }
    for i in [201, 202] {
        diesel::sql_query(format!(
            "DELETE FROM image_vulnerabilities WHERE digest = '{0}'",
            d(i)
        ))
        .execute(conn)
        .unwrap();
        for t in ["supplychain_image_links", "vuln_sources", "images"] {
            diesel::sql_query(format!("DELETE FROM {t} WHERE digest = '{}'", d(i)))
                .execute(conn)
                .unwrap();
        }
    }
}

/// Two namespaces with one of everything. Both run image 201; only the other
/// runs 202. The pods have the same name in the tables where they can.
fn seed(conn: &mut PgConnection) {
    let now = "timezone('UTC', NOW())";
    for i in [201, 202] {
        let dig = format!("'{}'", d(i));
        let name = if i == 202 { "'hidden'" } else { "'shared'" };
        fill(
            conn,
            "images",
            &[
                ("digest", &dig),
                ("repository", name),
                ("digest_kind", "'repo'"),
                ("tags", "ARRAY['1']"),
            ],
        );
        fill(
            conn,
            "vuln_sources",
            &[
                ("digest", &dig),
                ("source", "'grype'"),
                ("kind", "'vulnerabilities'"),
                ("digest_kind", "'index'"),
            ],
        );
        fill(
            conn,
            "supplychain_image_links",
            &[
                ("digest", &dig),
                ("image_digest", &dig),
                ("source", "'grype'"),
                ("join_kind", "'image_id'"),
            ],
        );
        for cve in ["CVE-2030-1", "CVE-2030-hidden"] {
            if i == 201 && cve != "CVE-2030-1" {
                continue;
            }
            let id = format!("'{cve}'");
            fill(
                conn,
                "image_vulnerabilities",
                &[
                    ("digest", &dig),
                    ("source", "'grype'"),
                    ("vuln_id", &id),
                    ("pkg_name", "'p'"),
                    ("severity", "'HIGH'"),
                    ("severity_rank", "4"),
                    ("class", "'os-pkgs'"),
                ],
            );
        }
    }
    for (n, (ns, name)) in [(MINE, "own"), (OTHER, MARK)].into_iter().enumerate() {
        let (q, app, pod) = (
            format!("'{ns}'"),
            format!("'{name}-app'"),
            format!("'{name}-1'"),
        );
        let (ip, svc) = (format!("'10.250.0.{n}'"), format!("'10.251.0.{n}'"));
        let kind = ("workload_kind", "'Deployment'");
        let of = [("pod_namespace", q.as_str()), kind, ("workload_name", &app)];
        let of = |more: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            of.iter()
                .map(|(a, b)| (*a, b.to_string()))
                .chain(more.iter().map(|(a, b)| (*a, b.to_string())))
                .collect()
        };
        let mut put = |table: &str, cols: Vec<(&'static str, String)>| {
            let cols: Vec<(&str, &str)> = cols.iter().map(|(a, b)| (*a, b.as_str())).collect();
            fill(conn, table, &cols);
        };
        put(
            "pod_details",
            of(&[
                ("pod_name", &pod),
                ("pod_ip", &ip),
                ("is_dead", "false"),
                (
                    "pod_obj",
                    &format!("'{{\"metadata\": {{\"name\": \"{name}-1\"}}}}'"),
                ),
            ]),
        );
        put(
            "svc_details",
            vec![
                ("svc_ip", svc),
                ("svc_name", app.clone()),
                ("svc_namespace", q.clone()),
            ],
        );
        put(
            "pod_traffic",
            vec![
                ("uuid", format!("'kgn-{n}'")),
                ("pod_name", "'twin-0'".into()),
                ("pod_namespace", q.clone()),
                ("pod_ip", ip),
                ("traffic_in_out_ip", format!("'{name}-peer'")),
            ],
        );
        put(
            "pod_syscalls",
            vec![
                ("pod_name", pod.clone()),
                ("pod_namespace", q.clone()),
                ("syscalls", format!("'{name}'")),
                ("arch", "'x86_64'".into()),
            ],
        );
        put(
            "workload_syscalls",
            of(&[("syscalls", "'read'"), ("arches", "'x86_64'")]),
        );
        put(
            "seccomp_denials",
            of(&[
                ("pod_name", &pod),
                ("pod_uid", &pod),
                ("syscall", "'ptrace'"),
                ("action", "'SCMP_ACT_ERRNO'"),
            ]),
        );
        put(
            "audit_verdicts",
            vec![
                // For the whole cluster: whose traffic it was decides.
                ("policy_namespace", "'kgn-hid'".into()),
                ("src_namespace", q.clone()),
                ("src_pod", pod.clone()),
                ("policy_name", app.clone()),
                ("verdict", "'WouldDeny'".into()),
                ("direction", "'Egress'".into()),
            ],
        );
        for t in ["pod_compute_latest", "pod_compute_history"] {
            put(
                t,
                vec![
                    ("namespace", q.clone()),
                    ("pod_name", pod.clone()),
                    ("pod_uid", format!("'uid-{n}'")),
                    ("container_uid", format!("'uid-{n}/app'")),
                    ("container", "'app'".into()),
                ],
            );
        }
        put(
            "pod_contention_history",
            vec![
                ("victim_namespace", q.clone()),
                ("victim_pod_uid", format!("'{name}'")),
                ("victim_container_uid", format!("'{name}/app'")),
            ],
        );
        for i in [201, 202] {
            if n == 0 && i == 202 {
                continue;
            }
            put(
                "workload_containers",
                of(&[
                    ("container_name", &format!("'c{i}'")),
                    ("container_kind", "'regular'"),
                    ("image_digest", &format!("'{}'", d(i))),
                    ("state", "'running'"),
                    ("last_seen", now),
                ]),
            );
        }
        put(
            "workload_profile_latest",
            of(&[
                ("revision", "1"),
                ("content_hash", "'h'"),
                ("posture_status", "'risk'"),
                ("compliance", "'{\"fail\": {\"hostPID\": \"x\"}}'"),
            ]),
        );
        put(
            "workload_profile_versions",
            of(&[("revision", "1"), ("content_hash", "'h'")]),
        );
    }
    crate::supplychain_read::refresh_cve_summary(conn).unwrap();
}

/// `pattern` with the names seeded for one of the two.
fn url(pattern: &str, rule: Rule, name: &str, ns: &str, image: u8) -> String {
    let n = u8::from(name == MARK);
    let p = pattern
        .replace("{namespace}", ns)
        .replace("{kind}", "Deployment")
        .replace("{digest}", &d(image))
        .replace("{pod_uid}", &format!("uid-{n}"))
        .replace("{revision}", "1")
        .replace("/svc/ip/{ip}", &format!("/svc/ip/10.251.0.{n}"))
        .replace("{ip}", &format!("10.250.0.{n}"))
        .replace(
            "{id}",
            if name == MARK {
                "CVE-2030-hidden"
            } else {
                "CVE-2030-1"
            },
        );
    let p = match pattern {
        "/pod/traffic/{name}" => p.replace("{name}", "twin-0"),
        "/pod/name/{name}" | "/pod/syscalls/{name}" => p.replace("{name}", &format!("{name}-1")),
        _ => p.replace("{name}", &format!("{name}-app")),
    };
    if rule == Rule::Query {
        format!("{p}?namespace={ns}&framework=cis")
    } else {
        p
    }
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_a_limited_read_answers_for_its_namespaces_only() {
    use diesel::r2d2::{ConnectionManager, Pool};
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let db = std::env::var("KG_TEST_DATABASE_URL").unwrap();
    let mut conn = PgConnection::establish(&db).unwrap();
    conn.run_pending_migrations(M).unwrap();
    clean(&mut conn);
    seed(&mut conn);
    let pool: DbPool = Pool::builder()
        .max_size(3)
        .build(ConnectionManager::<PgConnection>::new(db))
        .unwrap();
    let app = atest::init_service(
        App::new()
            .app_data(web::Data::new(
                crate::auth::AuthConfig::from_lookup(|_| None).unwrap(),
            ))
            .app_data(web::Data::new(pool))
            .app_data(web::Data::new(crate::ReadBudget::with_budget_kib(
                512 * 1024,
                std::time::Duration::from_secs(1),
            )))
            .app_data(web::Data::new(crate::AuditClient::from_env()))
            .app_data(web::Data::new(crate::VersionCheckState::default()))
            .app_data(web::Data::new(crate::SeccompProfilesCache::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    let call = async |uri: String, limit: Option<&str>| -> (u16, bool, String) {
        let mut r = atest::TestRequest::get().uri(&uri);
        if let Some(l) = limit {
            r = r.insert_header((HEADER, l));
        }
        match atest::try_call_service(&app, r.to_request()).await {
            Ok(r) => {
                let (s, marked) = (r.status().as_u16(), r.headers().contains_key(APPLIED));
                let body = atest::read_body(r).await;
                (s, marked, String::from_utf8_lossy(&body).into_owned())
            }
            Err(e) => (
                e.as_response_error().status_code().as_u16(),
                false,
                e.to_string(),
            ),
        }
    };

    let mut problems = Vec::new();
    for (pattern, rule) in RULES {
        if matches!(rule, Rule::Nothing) {
            continue;
        }
        let own = url(pattern, *rule, "own", MINE, 201);
        let (status, marked, body) = call(own.clone(), Some(MINE)).await;
        // Nothing is seeded for these two.
        let empty = pattern.contains("/sbom") || pattern.contains("/attestation");
        if !(status == 200 && marked || status == 404 && empty) || body.contains(MARK) {
            problems.push(format!("own {own}: {status} {marked} {body:.300}"));
        }
        let theirs = url(pattern, *rule, MARK, OTHER, 202);
        let (status, _, body) = call(theirs.clone(), Some(MINE)).await;
        if theirs != own
            && !matches!(status, 403 | 404)
            && !body.starts_with(r#"{"rows":[]"#)
            && body != "[]"
        {
            problems.push(format!("theirs {theirs}: {status} {body:.300}"));
        }
        if body.contains(MARK) {
            problems.push(format!("theirs {theirs} says: {body:.300}"));
        }
        // Without a limit it is there, so the two above mean something.
        let (status, marked, body) = call(theirs.clone(), None).await;
        let silent = empty
            || pattern.ends_with("/capabilities")
            || matches!(
                *pattern,
                "/image-trust" | "/compute/findings" | "/compliance/history"
            );
        let shown = status == 200 && body.contains(MARK);
        if marked || !(silent || shown) {
            problems.push(format!("open {theirs}: {status} {body:.300}"));
        }
    }
    // What is about the cluster as a whole.
    for r in crate::auth::ROUTES {
        if r.method != "GET" || r.pattern == "/metrics" || r.pattern == "/health" {
            continue;
        }
        if rule_of(&Method::GET, r.pattern).is_none() {
            let u = url(r.pattern, Rule::Query, "own", MINE, 201).replace(['{', '}'], "x");
            let (status, _, _) = call(u.clone(), Some(MINE)).await;
            if status != 403 {
                problems.push(format!("undeclared {u}: {status}"));
            }
        }
    }
    for q in [
        "",
        "?namespace=",
        "?namespace=kgn-hidden",
        "?namespace=kgn-mine&namespace=kgn-hidden",
        "?n%61mespace=kgn-hidden",
        "?policy=x",
    ] {
        for path in [
            "/vulnerabilities",
            "/workloads",
            "/images",
            "/compliance/results",
        ] {
            let (status, _, _) = call(format!("{path}{q}"), Some(MINE)).await;
            if status != 403 {
                problems.push(format!("{path}{q}: {status}"));
            }
        }
    }
    // The other namespace's containers do not count for a shared image.
    let count = async |limit| {
        let v: serde_json::Value =
            serde_json::from_str(&call(format!("/images?namespace={MINE}"), limit).await.2)
                .unwrap();
        v["items"][0]["runningContainers"].clone()
    };
    if count(Some(MINE)).await != 1 {
        problems.push("a shared image counts the other namespace".into());
    }
    // Two of them are both.
    let (_, _, body) = call("/pod/namespaces".into(), Some("kgn-hidden,kgn-mine")).await;
    if body != r#"["kgn-hidden","kgn-mine"]"# {
        problems.push(format!("two namespaces: {body}"));
    }
    clean(&mut conn);
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
