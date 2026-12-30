use super::*;
use crate::access_log::USER_HEADER;
use crate::auth::{Access, AuthConfig, Scope, ROUTES};
use crate::namespace_limit::{APPLIED, HEADER};
use crate::read_budget::ReadBudget;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};
use chrono::TimeDelta;
use diesel::sql_types::Bool;

fn log() -> AccessLog {
    AccessLog::new(true, Some("30"), true)
}

/// A list with one key in it, just read.
fn with(expires: DateTime<Utc>, at: Instant) -> ApiKeys {
    let k = ApiKeys::new(true, &log());
    let key = Key {
        id: 7,
        name: "grafana".into(),
        namespaces: None,
        clusters: Vec::new(),
        expires: expires.naive_utc(),
    };
    let mut st = k.lock();
    st.keys.insert(hash(b"kgk_one"), Arc::new(key));
    st.read_at = Some(at);
    drop(st);
    k
}

#[test]
fn keys_need_the_access_log() {
    let off = AccessLog::new(false, None, true);
    assert!(!ApiKeys::new(true, &off).enabled());
    assert!(!ApiKeys::new(true, &AccessLog::new(true, None, false)).enabled());
    assert!(!ApiKeys::new(false, &log()).enabled());
    assert!(ApiKeys::new(true, &log()).enabled());
    // Then one is like any other wrong token.
    assert_eq!(ApiKeys::new(false, &log()).find(b"kgk_one"), None);
}

#[test]
fn a_key_is_found_until_it_expires() {
    let (at, now) = (Instant::now(), Utc::now());
    let k = with(now + TimeDelta::minutes(1), at);
    assert!(matches!(k.find_at(b"kgk_one", at, now), Found::Key(key) if key.name == "grafana"));
    assert_eq!(k.find_at(b"kgk_two", at, now), Found::Nothing);
    assert_eq!(k.find_at(b"kgk_", at, now), Found::Nothing);
    let later = now + TimeDelta::minutes(1);
    assert_eq!(k.find_at(b"kgk_one", at, later), Found::Nothing);
    // Broker tokens are not looked up here.
    assert_eq!(k.find(b"read-token-0123456789"), None);
}

#[test]
fn an_old_list_accepts_nothing() {
    let (at, now) = (Instant::now(), Utc::now());
    let k = with(now + TimeDelta::days(1), at);
    let s = |n| at + Duration::from_secs(n);
    assert!(matches!(
        k.find_at(b"kgk_one", s(STALE_SECS - 1), now),
        Found::Key(_)
    ));
    assert_eq!(k.find_at(b"kgk_one", s(STALE_SECS), now), Found::CannotTell);
    let never = ApiKeys::new(true, &log());
    assert_eq!(never.find(b"kgk_one"), Some(Found::CannotTell));
}

#[test]
fn a_key_has_so_many_requests_a_minute() {
    let (at, now) = (Instant::now(), Utc::now());
    let k = with(now + TimeDelta::days(1), at);
    for _ in 0..PER_MINUTE {
        assert!(matches!(k.find_at(b"kgk_one", at, now), Found::Key(_)));
    }
    let in_20 = at + Duration::from_secs(20);
    assert!(matches!(
        k.find_at(b"kgk_one", in_20, now),
        Found::TooMany(_, 40)
    ));
    k.lock().read_at = Some(at + Duration::from_secs(60));
    let in_60 = at + Duration::from_secs(60);
    assert!(matches!(k.find_at(b"kgk_one", in_60, now), Found::Key(_)));
}

#[test]
fn new_keys_are_long_and_never_the_same() {
    let (a, b) = (new_key().unwrap(), new_key().unwrap());
    assert_ne!(a, b);
    assert_eq!(a.len(), PREFIX.len() + 64);
    assert!(a.starts_with(PREFIX) && HINT < 16);
    // As `sha256sum` has it.
    assert_eq!(
        hash(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn what_is_asked_for_is_checked() {
    let of = |v: serde_json::Value| {
        serde_json::from_value::<Wanted>(v)
            .map_err(|e| e.to_string())
            .and_then(|w| w.check().map_err(str::to_string))
    };
    let ok =
        of(json!({"name": " CI report 1 ", "expiresInDays": 90, "namespaces": ["b", "a", "b"]}));
    let ok = ok.unwrap();
    assert_eq!(ok.name, "CI report 1");
    assert_eq!(ok.namespaces.unwrap(), ["a", "b"]);
    assert!(of(json!({"name": "a", "expiresInDays": 366})).is_ok());
    for bad in [
        json!({"name": "a"}),
        json!({"name": "", "expiresInDays": 1}),
        // Could be taken for a person in the access log.
        json!({"name": "ann@example.com", "expiresInDays": 1}),
        json!({"name": "a\nb", "expiresInDays": 1}),
        json!({"name": "x".repeat(61), "expiresInDays": 1}),
        json!({"name": "a", "expiresInDays": 0}),
        json!({"name": "a", "expiresInDays": 367}),
        // Not "all of them" by mistake.
        json!({"name": "a", "expiresInDays": 1, "namespaces": []}),
        json!({"name": "a", "expiresInDays": 1, "namespaces": ["*"]}),
        json!({"name": "a", "expiresInDays": 1, "namespace": ["a"]}),
        json!({"name": "a", "expiresInDays": 1, "scopes": ["admin"]}),
    ] {
        assert!(of(bad.clone()).is_err(), "{bad}");
    }
}

const READ: &str = "read-token-0123456789";
const MANAGE: &str = "apikeys-token-0123456789";

#[actix_web::test]
#[ignore = "needs a database"]
async fn live_database_api_key_from_making_it_to_revoking_it() {
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::new(
            std::env::var("KG_TEST_DATABASE_URL").unwrap(),
        ))
        .unwrap();
    let clean = |c: &mut PgConnection| {
        sql_query("DELETE FROM api_keys WHERE name LIKE 'kgt-%'")
            .execute(c)
            .unwrap();
        sql_query("DELETE FROM access_log WHERE client = '10.9.9.9'")
            .execute(c)
            .unwrap();
    };
    {
        use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
        const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
        pool.get().unwrap().run_pending_migrations(M).unwrap();
    }
    clean(&mut pool.get().unwrap());
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(READ.into()),
        "BROKER_TOKEN_APIKEYS" => Some(MANAGE.into()),
        _ => None,
    })
    .unwrap();
    let log = log();
    let keys = ApiKeys::new(true, &log);
    let app = atest::init_service(
        App::new()
            .wrap(from_fn(crate::auth::authenticate))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(auth))
            .app_data(web::Data::new(log.clone()))
            .app_data(web::Data::new(keys.clone()))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .configure(crate::routes::configure),
    )
    .await;
    // Status, body and the namespaces it was limited to.
    let call = |method: &str, path: &str, token: &str, body: Option<serde_json::Value>| {
        let mut r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(path)
            .insert_header((USER_HEADER, "ann@example.com"))
            .insert_header(("x-kguardian-component", "evaluator"))
            .insert_header(("authorization", format!("Bearer {token}")))
            .peer_addr("10.9.9.9:5".parse().unwrap());
        if let Some(b) = body {
            r = r.set_json(b);
        }
        let app = &app;
        async move {
            match atest::try_call_service(app, r.to_request()).await {
                Ok(r) => {
                    let limited = r
                        .headers()
                        .get(APPLIED)
                        .map(|v| v.to_str().unwrap().to_string());
                    let status = r.status().as_u16();
                    let body = atest::read_body(r).await;
                    let body = serde_json::from_slice(&body).unwrap_or(json!(null));
                    (status, body, limited)
                }
                Err(e) => (
                    e.as_response_error().status_code().as_u16(),
                    json!(null),
                    None,
                ),
            }
        }
    };
    let want = json!({"name": "kgt-one", "expiresInDays": 30, "namespaces": ["kgt-a"],
        "clusters": ["staging", "lab"]});
    assert_eq!(
        call("POST", "/api-keys", READ, Some(want.clone())).await.0,
        403
    );
    let (status, made, _) = call("POST", "/api-keys", MANAGE, Some(want.clone())).await;
    assert_eq!(status, 201, "{made}");
    let key = made["key"].as_str().unwrap().to_string();
    assert_eq!(made["item"]["createdBy"], "ann@example.com");
    assert_eq!(made["item"]["hint"], key[..12]);
    let mut taken = want.clone();
    taken["name"] = json!("KGT-One");
    assert_eq!(call("POST", "/api-keys", MANAGE, Some(taken)).await.0, 409);
    let all = json!({"name": "kgt-all", "expiresInDays": 1});
    let (_, made_all, _) = call("POST", "/api-keys", MANAGE, Some(all)).await;
    let all = made_all["key"].as_str().unwrap().to_string();

    // It works at once, kept to its namespace, and does nothing but read.
    let hist = |ns: &str| format!("/compliance/history?framework=cis&namespace={ns}");
    let (status, _, limited) = call("GET", &hist("kgt-a"), &key, None).await;
    assert_eq!((status, limited.as_deref()), (200, Some("kgt-a")));
    assert_eq!(call("GET", &hist("kgt-b"), &key, None).await.0, 403);
    assert_eq!(
        call("GET", "/compliance/history?framework=cis", &key, None)
            .await
            .0,
        403
    );
    let (status, _, limited) = call("GET", "/pod/namespaces", &all, None).await;
    assert_eq!((status, limited), (200, None));
    for r in ROUTES {
        if matches!(r.access, Access::Open | Access::Requires(Scope::Read)) {
            continue;
        }
        let path = r.pattern.replace(['{', '}'], "").replace("/id", "/1");
        let body = (r.method != "GET").then(|| json!({}));
        assert_eq!(
            call(r.method, &path, &all, body).await.0,
            403,
            "{} {}",
            r.method,
            r.pattern
        );
    }
    // Nor what is open inside the cluster, with a key or something like one.
    let fake = format!("kgk_{}", "0".repeat(64));
    for t in [&key, &all, &fake] {
        for p in ["/metrics", "/health"] {
            assert_eq!(call("GET", p, t, None).await.0, 404, "{p}");
        }
    }
    // The header a limited caller could add to widen it.
    let req = atest::TestRequest::get()
        .uri(&hist("kgt-b"))
        .insert_header((HEADER, "kgt-b"))
        .insert_header(("authorization", format!("Bearer {key}")))
        .to_request();
    let err = atest::try_call_service(&app, req).await.err().unwrap();
    assert_eq!(err.as_response_error().status_code(), 403);

    // The list has no secret, and says when it was used.
    keys.write_used(&mut pool.get().unwrap()).unwrap();
    // Not for a cluster that whoever asks cannot see.
    for (may, status) in [("lab,staging", 409), ("staging", 403), ("", 403)] {
        let r = atest::TestRequest::post()
            .uri("/api-keys")
            .insert_header((CLUSTERS_HEADER, may))
            .insert_header(("authorization", format!("Bearer {MANAGE}")))
            .peer_addr("10.9.9.9:5".parse().unwrap())
            .set_json(&want);
        let got = atest::call_service(&app, r.to_request()).await.status();
        assert_eq!(got.as_u16(), status, "{may:?}");
    }
    // What it is, for the UI's server.
    let own = made["key"].as_str().unwrap();
    let (status, me, _) = call(
        "GET",
        // Whether it may read that namespace there is that Broker's to say.
        "/api-key?cluster=staging&path=%2Fworkloads&namespace=kgt-b",
        own,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(me["name"], "kgt-one");
    assert_eq!(me["namespaces"], json!(["kgt-a"]));
    assert_eq!(me["clusters"], json!(["lab", "staging"]));
    let (status, _, _) = call("GET", "/api-key?cluster=prod&path=%2Fimages", own, None).await;
    assert_eq!(status, 403);
    let (_, me, _) = call("GET", "/api-key", made_all["key"].as_str().unwrap(), None).await;
    assert_eq!(
        (&me["namespaces"], &me["clusters"]),
        (&json!(null), &json!([]))
    );
    let (status, me, _) = call("GET", "/api-key", READ, None).await;
    assert_eq!((status, &me["name"]), (200, &json!(null)));
    let (_, list, _) = call("GET", "/api-keys", MANAGE, None).await;
    let text = list.to_string();
    assert!(
        !text.contains(&key) && !text.contains(&hash(key.as_bytes())),
        "{text}"
    );
    let one = |l: &serde_json::Value| {
        let of = |i: &&serde_json::Value| i["name"] == "kgt-one";
        l["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(of)
            .unwrap()
            .clone()
    };
    assert!(one(&list)["lastUsedAt"].is_string());
    #[derive(QueryableByName)]
    struct B {
        #[diesel(sql_type = Bool)]
        b: bool,
    }
    let stored: B = sql_query("SELECT bool_or(k::text LIKE '%' || $1 || '%') AS b FROM api_keys k")
        .bind::<Text, _>(&key)
        .get_result(&mut pool.get().unwrap())
        .unwrap();
    assert!(!stored.b, "the key itself is in the database");

    // Revoked: at once here, and at another Broker with its next read.
    let other = ApiKeys::new(true, &log);
    other.read(&mut pool.get().unwrap()).unwrap();
    assert!(matches!(other.find(key.as_bytes()), Some(Found::Key(_))));
    let path = format!("/api-keys/{}", made["item"]["id"]);
    assert_eq!(call("DELETE", &path, &all, None).await.0, 403);
    assert_eq!(call("DELETE", &path, MANAGE, None).await.0, 200);
    assert_eq!(call("GET", &hist("kgt-a"), &key, None).await.0, 401);
    other.read(&mut pool.get().unwrap()).unwrap();
    assert_eq!(other.find(key.as_bytes()), Some(Found::Nothing));
    let (_, again, _) = call("DELETE", &path, MANAGE, None).await;
    let (_, list, _) = call("GET", "/api-keys", MANAGE, None).await;
    assert_eq!(again["item"]["revokedAt"], one(&list)["revokedAt"]);
    assert_eq!(
        call("DELETE", "/api-keys/999999999", MANAGE, None).await.0,
        404
    );
    // Its name stays its own.
    assert_eq!(call("POST", "/api-keys", MANAGE, Some(want)).await.0, 409);

    // All of it is in the log, under the key's name and not the one it gave.
    log.flush_now(&pool).await;
    #[derive(QueryableByName, Debug)]
    struct L {
        #[diesel(sql_type = Text)]
        line: String,
    }
    let lines: Vec<L> = sql_query(
        "SELECT credential || ' ' || reported_user || ' ' || action || ' ' || method || ' ' || \
                route || ' ' || status AS line \
         FROM access_log WHERE client = '10.9.9.9'",
    )
    .load(&mut pool.get().unwrap())
    .unwrap();
    let has = |want: &str| {
        assert!(lines.iter().any(|l| l.line == want), "{want}: {lines:#?}");
    };
    has("apikeys ann@example.com change POST /api-keys 201");
    has("apikeys ann@example.com change DELETE /api-keys/{id} 200");
    has("api-key kgt-one view GET /compliance/history 200");
    has("api-key kgt-one refused GET /compliance/history 403");
    // A list nobody else is logged for.
    has("api-key kgt-all view GET /pod/namespaces 200");
    has("none  refused GET /compliance/history 401");
    // Neither passes for one of kguardian's components by saying so.
    let posed = |l: &L| l.line.starts_with("api") && l.line.contains("evaluator");
    assert!(!lines.iter().any(posed), "{lines:#?}");

    // Too often, and then the list too old: neither gets to a handler.
    {
        let id = made_all["item"]["id"].as_i64().unwrap();
        keys.lock().minutes.insert(id, (Instant::now(), PER_MINUTE));
    }
    assert_eq!(call("GET", "/pod/namespaces", &all, None).await.0, 429);
    keys.lock().read_at = None;
    assert_eq!(call("GET", "/pod/namespaces", &all, None).await.0, 503);
    // Broker tokens do not depend on it.
    assert_eq!(call("GET", "/pod/namespaces", READ, None).await.0, 200);

    // Forgotten once the log has forgotten them.
    let c = &mut *pool.get().unwrap();
    sql_query(
        "UPDATE api_keys SET revoked_at = revoked_at - interval '31 days' WHERE name = 'kgt-one'",
    )
    .execute(c)
    .unwrap();
    assert_eq!(prune(c, 30).unwrap(), 1);
    clean(c);
}

#[test]
fn clusters_are_ids_of_others() {
    let check = |c: serde_json::Value| {
        let w = json!({"name": "a", "expiresInDays": 1, "clusters": c});
        serde_json::from_value::<Wanted>(w).unwrap().check()
    };
    let ok = check(json!(["b", "a", "b"])).ok().unwrap();
    assert_eq!(ok.clusters.unwrap(), ["a", "b"]);
    for bad in [
        json!([]),
        json!(["primary"]),
        json!(["A"]),
        json!(["a/b"]),
        json!([""]),
        json!(["*"]),
    ] {
        assert!(check(bad.clone()).is_err(), "{bad}");
    }
}
