use super::*;
use actix_web::http::{header, StatusCode};
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};
use serde_json::{json, Value};

const CI: &str = "ci-token-0123456789";
const READ: &str = "read-token-0123456789";

fn digest(n: u8) -> String {
    format!("sha256:{n:064x}")
}

fn post(repo: &str, d: Option<String>) -> Value {
    json!({
        "schemaVersion": 1,
        "report": {
            "image": format!("{repo}:1.2.3"), "digest": d, "platform": "linux/amd64",
            "distro": "alpine 3.20", "distroEndOfLife": false, "distroUnknown": false,
            "scanner": "grype", "scannerVersion": "0.124.0", "ignored": 2, "notFixedLeftOut": 1,
            "findings": [
                {"id": "CVE-2099-1", "severity": "LOW", "package": "a", "version": "1", "type": "apk",
                 "score": 3.1, "kev": false, "epss": 0.1, "fixedVersions": ["2"], "url": "https://example.com/1"},
                {"id": "CVE-2099-2", "severity": "CRITICAL", "package": "b", "score": null, "epss": null,
                 "fixedVersions": []},
                {"id": "CVE-2099-3", "severity": "odd", "package": "c", "score": 99.0, "kev": true,
                 "fixedVersions": [], "url": "javascript:alert(1)"},
            ],
        },
        "gate": {"failOn": "high", "result": "fail"},
        "run": {"url": "https://ci.example.com/run/1", "ref": "main", "commit": "abc"},
    })
}

fn prep(v: &Value) -> Result<Scan, PrepareError> {
    prepare(v.to_string().as_bytes(), false)
}

#[test]
fn counts_everything_and_puts_the_worst_first() {
    let s = prep(&post("ghcr.io/example/app", Some(digest(1)))).unwrap();
    assert_eq!(s.repository, "ghcr.io/example/app");
    // unknown, none, low, medium, high, critical
    assert_eq!((s.counts, s.kev), ([1, 0, 1, 0, 0, 1], 1));
    let ids: Vec<&str> = s
        .findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["CVE-2099-3", "CVE-2099-2", "CVE-2099-1"]);
    let odd = &s.findings[0];
    assert_eq!(odd["severity"], "UNKNOWN");
    assert!(odd["score"].is_null() && odd["url"].is_null(), "{odd}");

    let mut many = post("app", None);
    let f = many["report"]["findings"][0].clone();
    let mut list = vec![f; MAX_STORED_FINDINGS + 5];
    list.push(json!({"id": "CVE-2099-9", "severity": "high", "package": "z"}));
    many["report"]["findings"] = json!(list);
    let s = prep(&many).unwrap();
    assert_eq!(
        (s.counts[2], s.omitted),
        (MAX_STORED_FINDINGS as i32 + 5, 6)
    );
    assert_eq!(s.findings[0]["id"], "CVE-2099-9");
    assert_eq!(s.repository, "docker.io/library/app");
}

#[test]
fn what_is_not_a_complete_scan_is_refused() {
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 10] = [
        ("version", |v| v["schemaVersion"] = json!(2)),
        ("no findings", |v| {
            v["report"].as_object_mut().unwrap().remove("findings");
        }),
        ("no distroUnknown", |v| {
            v["report"].as_object_mut().unwrap().remove("distroUnknown");
        }),
        ("image", |v| v["report"]["image"] = json!(" \u{7} ")),
        ("digest", |v| v["report"]["digest"] = json!("sha256:nope")),
        ("gate", |v| v["gate"]["result"] = json!("great")),
        ("fail on", |v| v["gate"]["failOn"] = json!("p0")),
        ("finding id", |v| {
            v["report"]["findings"][0]["id"] = json!("")
        }),
        ("scanner", |v| v["report"]["scanner"] = json!("")),
        ("too many", |v| {
            let f = v["report"]["findings"][0].clone();
            v["report"]["findings"] = json!(vec![f; MAX_FINDINGS + 1]);
        }),
    ];
    for (name, edit) in edits {
        let mut v = post("app", None);
        edit(&mut v);
        let s = prep(&v).expect_err(name).into_response().status();
        assert!(s.is_client_error(), "{name}: {s}");
    }
    assert!(prepare(b"\x1f\x8bnope", true).is_err());
}

#[test]
fn text_and_links_are_made_safe() {
    let mut v = post("app", None);
    v["report"]["distro"] = json!("alp\u{1b}[31mine");
    v["run"] = json!({"url": "https://user:pw@example.com/", "ref": "x\ny"});
    let s = prep(&v).unwrap();
    assert_eq!(s.report.distro.as_deref(), Some("alp[31mine"));
    assert_eq!((s.run.url, s.run.git_ref.as_deref()), (None, Some("xy")));
    for bad in [
        "javascript:alert(1)",
        "data:text/html,x",
        "/relative",
        "https://a b/",
        "ftp://a/",
    ] {
        assert_eq!(link(Some(bad)), None, "{bad}");
    }
    for (image, want) in [
        ("registry:localhost:5000/a/b:1", "localhost:5000/a/b"),
        ("nginx@sha256:00", "docker.io/library/nginx"),
        ("GHCR.io/a/b:1@sha256:00", "ghcr.io/a/b"),
    ] {
        assert_eq!(repository_of(image).as_deref(), Some(want), "{image}");
    }
}

#[test]
fn a_findings_lists_are_capped_while_parsing() {
    let mut v = post("app", None);
    v["report"]["findings"][0]["aliases"] = json!(vec!["a"; 500_000]);
    v["report"]["findings"][0]["fixedVersions"] = json!(vec!["1"; 500_000]);
    let p = super::parse(v.to_string().as_bytes(), false).unwrap();
    let f = &p.report.findings[0];
    assert_eq!(
        (f.aliases.len(), f.fixed_versions.len()),
        (MAX_FIXED, MAX_FIXED)
    );
}

fn auth(vars: &'static [(&'static str, &'static str)]) -> AuthConfig {
    AuthConfig::from_lookup(|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, t)| t.to_string())
    })
    .unwrap()
}

macro_rules! call {
    ($app:expr, $method:ident, $path:expr, $token:expr, $body:expr) => {{
        let r = atest::TestRequest::default()
            .method(actix_web::http::Method::$method)
            .uri($path)
            .insert_header((header::AUTHORIZATION, format!("Bearer {}", $token)))
            .set_payload($body)
            .to_request();
        match atest::try_call_service(&$app, r).await {
            Ok(resp) => {
                let s = resp.status();
                let b = atest::read_body(resp).await;
                (
                    s,
                    serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
                )
            }
            Err(e) => (e.as_response_error().status_code(), Value::Null),
        }
    }};
}

#[actix_web::test]
async fn nothing_is_recorded_without_a_ci_token() {
    for cfg in [auth(&[]), auth(&[("BROKER_TOKEN_ADMIN", CI)])] {
        let app = atest::init_service(
            App::new()
                .wrap(from_fn(crate::auth::authenticate))
                .app_data(web::Data::new(cfg))
                .configure(crate::routes::configure),
        )
        .await;
        let (s, _) = call!(app, POST, "/ci/scans", CI, post("app", None).to_string());
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[actix_web::test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
async fn live_database_ci_scans_are_recorded_bounded_and_kept_apart() {
    use diesel::connection::SimpleConnection;
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let pool: DbPool = Pool::builder()
        .max_size(4)
        .build(ConnectionManager::new(url))
        .unwrap();
    let mut c = pool.get().unwrap();
    c.run_pending_migrations(M).unwrap();
    let running = digest(0xc1);
    let clean = "DELETE FROM ci_scans; DELETE FROM workload_containers WHERE pod_namespace = 'ci-scan-test';";
    c.batch_execute(clean).unwrap();
    c.batch_execute(&format!(
        "INSERT INTO workload_containers (pod_namespace, workload_kind, workload_name, container_name, \
         image_digest, container_kind, image_ref, state) \
         VALUES ('ci-scan-test', 'Deployment', 'web', 'app', '{running}', 'regular', 'app:1', 'running')"
    ))
    .unwrap();
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(auth(&[
                ("BROKER_TOKEN_CI", CI),
                ("BROKER_TOKEN_READ", READ),
            ])))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(ReadBudget::with_budget_kib(
                64 * 1024,
                std::time::Duration::from_secs(1),
            )))
            .configure(crate::routes::configure),
    )
    .await;

    #[derive(QueryableByName)]
    struct N {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let vulns =
        "SELECT (SELECT COUNT(*) FROM image_vulnerabilities) + (SELECT COUNT(*) FROM images) AS n";
    let before = sql_query(vulns).get_result::<N>(&mut c).unwrap().n;

    for d in [Some(running.clone()), Some(digest(0xc2)), None] {
        let (s, b) = call!(
            app,
            POST,
            "/ci/scans",
            CI,
            post("ghcr.io/example/app", d).to_string()
        );
        assert_eq!(s, StatusCode::CREATED, "{b}");
    }
    // The token that writes cannot read, and the reverse.
    assert_eq!(
        call!(app, GET, "/ci/scans", CI, "").0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call!(app, POST, "/ci/scans", READ, "{}").0,
        StatusCode::FORBIDDEN
    );

    let (s, l) = call!(app, GET, "/ci/scans?limit=2", READ, "");
    assert_eq!((s, &l["enabled"]), (StatusCode::OK, &json!(true)));
    assert_eq!(l["items"].as_array().unwrap().len(), 2);
    assert!(
        l["items"][0]["runningContainers"].is_null(),
        "no digest: not known"
    );
    assert_eq!(l["items"][1]["runningContainers"], 0);
    let (_, rest) = call!(
        app,
        GET,
        &format!("/ci/scans?before={}", l["nextBefore"]),
        READ,
        ""
    );
    let first = &rest["items"][0];
    assert_eq!(
        (
            &first["runningContainers"],
            &first["critical"],
            &first["gate"]
        ),
        (&json!(1), &json!(1), &json!("fail"))
    );
    assert!(rest["nextBefore"].is_null());
    let (_, d) = call!(app, GET, &format!("/ci/scans/{}", first["id"]), READ, "");
    assert_eq!(d["findings"].as_array().unwrap().len(), 3);
    assert_eq!(
        call!(app, GET, "/ci/scans/999999999", READ, "").0,
        StatusCode::NOT_FOUND
    );
    // Nothing a running workload is judged by changed.
    assert_eq!(sql_query(vulns).get_result::<N>(&mut c).unwrap().n, before);

    for _ in 0..MAX_PER_REPOSITORY {
        call!(
            app,
            POST,
            "/ci/scans",
            CI,
            post("docker.io/library/busy", None).to_string()
        );
    }
    call!(app, POST, "/ci/scans", CI, post("busy", None).to_string());
    let (_, busy) = call!(app, GET, "/ci/scans?repository=busy&limit=200", READ, "");
    assert_eq!(
        busy["items"].as_array().unwrap().len() as i64,
        MAX_PER_REPOSITORY
    );
    let (_, all) = call!(app, GET, "/ci/scans?limit=200", READ, "");
    assert_eq!(
        all["items"].as_array().unwrap().len() as i64,
        MAX_PER_REPOSITORY + 3
    );

    c.batch_execute("UPDATE ci_scans SET received_at = received_at - interval '91 days' WHERE repository LIKE 'ghcr%'").unwrap();
    assert_eq!(prune_older_than(&mut c, 0).unwrap(), 0);
    assert_eq!(prune_older_than(&mut c, 90).unwrap(), 3);

    // Full of recent scans: refused, and nobody's history goes.
    let new = prep(&post("ghcr.io/example/new", None)).unwrap();
    let n = |c: &mut PgConnection, repo: &str| {
        sql_query("SELECT COUNT(*) AS n FROM ci_scans WHERE repository = $1")
            .bind::<Text, _>(repo)
            .get_result::<N>(c)
            .unwrap()
            .n
    };
    let busy = "docker.io/library/busy";
    assert_eq!(
        store_within(&mut c, &new, MAX_PER_REPOSITORY).unwrap(),
        None
    );
    assert_eq!(n(&mut c, busy), MAX_PER_REPOSITORY);
    // A repository's own next scan still replaces its oldest.
    let again = prep(&post("busy", None)).unwrap();
    assert!(store_within(&mut c, &again, MAX_PER_REPOSITORY)
        .unwrap()
        .is_some());
    // Old scans make room, from the repository with most.
    assert!(store_within(&mut c, &new, MAX_PER_REPOSITORY + 1)
        .unwrap()
        .is_some());
    c.batch_execute("UPDATE ci_scans SET received_at = received_at - interval '8 days'")
        .unwrap();
    let other = prep(&post("ghcr.io/example/other", None)).unwrap();
    assert!(store_within(&mut c, &other, MAX_PER_REPOSITORY + 1)
        .unwrap()
        .is_some());
    assert_eq!(
        (n(&mut c, busy), n(&mut c, "ghcr.io/example/new")),
        (MAX_PER_REPOSITORY - 1, 1)
    );
    c.batch_execute(clean).unwrap();
}

#[actix_web::test]
async fn a_flood_is_refused_before_its_bodies_are_read() {
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(auth(&[("BROKER_TOKEN_CI", CI)])))
            .configure(crate::routes::configure),
    )
    .await;
    let held = slots()
        .0
        .clone()
        .acquire_many_owned(MAX_WAITING as u32)
        .await
        .unwrap();
    let body = post("app", None).to_string();
    assert_eq!(
        call!(app, POST, "/ci/scans", CI, body.clone()).0,
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(held);
    // Reaches the handler's need for a database, which this app lacks.
    assert_eq!(
        call!(app, POST, "/ci/scans", CI, body).0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}
