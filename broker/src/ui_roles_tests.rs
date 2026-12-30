use super::*;
use crate::access_log::USER_HEADER;
use crate::auth::AuthConfig;
use crate::read_budget::ReadBudget;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};

const READ: &str = "read-token-0123456789";
const EDIT: &str = "roles-token-0123456789";

#[actix_web::test]
#[ignore = "needs a database"]
async fn live_database_ui_roles_are_kept_with_who_changed_them() {
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::new(
            std::env::var("KG_TEST_DATABASE_URL").unwrap(),
        ))
        .unwrap();
    {
        use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
        const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
        pool.get().unwrap().run_pending_migrations(M).unwrap();
    }
    let clean = |p: &DbPool| {
        sql_query("DELETE FROM ui_roles")
            .execute(&mut p.get().unwrap())
            .unwrap()
    };
    clean(&pool);
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(READ.into()),
        "BROKER_TOKEN_ROLES" => Some(EDIT.into()),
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
    let call = |method: &str, path: &str, token: &str, body: Option<Value>| {
        let mut r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(path)
            .insert_header((USER_HEADER, "ann@example.com"))
            .insert_header(("authorization", format!("Bearer {token}")));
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
    let role = json!({"name": "Pay team", "groups": ["pay"], "namespaces": ["pay"]});
    let path = "/ui-roles/Pay%20team";
    // Not with the token everyone in the UI shares.
    assert_eq!(call("GET", "/ui-roles", READ, None).await.0, 403);
    let new = json!({ "role": role });
    assert_eq!(call("PUT", path, READ, Some(new.clone())).await.0, 403);
    let del = format!("{path}?was=1");
    assert_eq!(call("DELETE", &del, READ, None).await.0, 403);

    let (status, made) = call("PUT", path, EDIT, Some(new.clone())).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(made["item"]["role"], role);
    assert_eq!(made["item"]["changedBy"], "ann@example.com");
    // There is one now, so a new one of that name is not what was meant.
    assert_eq!(call("PUT", path, EDIT, Some(new.clone())).await.0, 409);
    let first = made["item"]["id"].as_i64().unwrap();
    let wider = json!({"name": "Pay team", "groups": ["pay"]});
    let change = json!({"role": wider, "was": first});
    let (status, second) = call("PUT", path, EDIT, Some(change.clone())).await;
    assert_eq!(status, 200, "{second}");
    // Whoever still looks at the first one has to look again.
    assert_eq!(call("PUT", path, EDIT, Some(change)).await.0, 409);
    let stale = format!("{path}?was={first}");
    assert_eq!(call("DELETE", &stale, EDIT, None).await.0, 409);
    let (_, all) = call("GET", "/ui-roles", EDIT, None).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 1);
    assert_eq!(all["items"][0]["role"], wider);

    let now = format!("{path}?was={}", second["item"]["id"]);
    assert_eq!(call("DELETE", &now, EDIT, None).await.0, 200);
    let (_, all) = call("GET", "/ui-roles", EDIT, None).await;
    assert_eq!(all["items"], json!([]));
    let history = all["history"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0]["role"], json!(null));
    assert_eq!(history[2]["role"], role);
    // The name is free again.
    assert_eq!(call("PUT", path, EDIT, Some(new)).await.0, 200);

    for (path, body) in [
        ("/ui-roles/Other", json!({ "role": role })),
        ("/ui-roles/Other", json!({ "role": "Other" })),
        ("/ui-roles/a%2Fb", json!({"role": {"name": "a/b"}})),
        ("/ui-roles/a%00b", json!({"role": {"name": "a\u{0}b"}})),
    ] {
        assert_eq!(call("PUT", path, EDIT, Some(body)).await.0, 400, "{path}");
    }
    // With auth off everyone would get here.
    let open = atest::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(ReadBudget::from_env()))
            .service(roles_resource())
            .service(role_resource()),
    )
    .await;
    for (method, path) in [
        ("GET", "/ui-roles"),
        ("PUT", "/ui-roles/Pay%20team"),
        ("DELETE", del.as_str()),
    ] {
        let r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(path);
        let r = r.set_json(json!({ "role": role }));
        assert_eq!(
            atest::call_service(&open, r.to_request()).await.status(),
            403,
            "{method}"
        );
    }
    clean(&pool);
}
