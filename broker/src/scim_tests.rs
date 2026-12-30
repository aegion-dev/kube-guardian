use super::*;
use crate::read_budget::ReadBudget;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};

const READ: &str = "read-token-0123456789";
const SCIM: &str = "scim-token-0123456789";

fn patched_user(ops: Value) -> Res<User> {
    let mut u = User::from_body(
        &json!({"userName": "ann@x.io", "externalId": "e1",
        "emails": [{"value": "ann@x.io", "type": "work", "primary": true}, {"value": "a@home.io", "type": "home"}]}),
        true,
    )?;
    for (op, p, v) in operations(&json!({ "Operations": ops }))? {
        u.set(op, &p, &v)?;
    }
    Ok(u)
}

fn patched_group(ops: Value) -> Res<Vec<String>> {
    let mut g = Group::from_body(
        &json!({"displayName": "ops", "members": [{"value": "1"}, {"value": "2"}]}),
    )?;
    for (op, p, v) in operations(&json!({ "Operations": ops }))? {
        g.set(op, &p, &v)?;
    }
    Ok(g.members.into_iter().collect())
}

#[test]
fn a_person_is_changed_the_way_each_provider_writes_it() {
    // Entra ID: a capital, a path, and a text for false.
    let u = patched_user(json!([{"op": "Replace", "path": "active", "value": "False"}])).unwrap();
    assert!(!u.active);
    // Okta: no path.
    let u = patched_user(json!([{"op": "replace", "value": {"active": false}}])).unwrap();
    assert!(!u.active);
    let u = patched_user(json!([
        {"op": "Add", "path": "emails[type eq \"work\"].value", "value": "Ann.B@x.io"},
        {"op": "Replace", "path": "name.familyName", "value": "B"},
        {"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "IT"},
        {"op": "Replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:displayName", "value": "Ann B"}
    ]))
    .unwrap();
    assert_eq!(u.display_name.as_deref(), Some("Ann B"));
    let names: Vec<String> = u.names().into_iter().collect();
    assert_eq!(names, ["a@home.io", "ann.b@x.io", "ann@x.io"]);
    // One that is not kept does not stop the others.
    let u = patched_user(
        json!([{"op": "replace", "path": "addresses[primary eq true].country", "value": "NZ"},
        {"op": "replace", "path": "active", "value": false}]),
    )
    .unwrap();
    assert!(!u.active);
    let u = patched_user(json!([{"op": "remove", "path": "emails[type eq \"home\"]"}])).unwrap();
    assert_eq!(u.emails.len(), 1);
    let u =
        patched_user(json!([{"op": "replace", "path": "emails", "value": [{"value": "n@x.io"}]}]))
            .unwrap();
    assert_eq!(u.emails.len(), 1);
    assert!(u.active && u.external_id.as_deref() == Some("e1"));

    for wrong in [
        json!([{"op": "replace", "path": "active", "value": "no"}]),
        json!([{"op": "remove", "path": "active"}]),
        json!([{"op": "remove", "path": "userName"}]),
        json!([{"op": "replace", "path": "userName", "value": "a\u{0}b"}]),
        json!([{"op": "move", "path": "active", "value": true}]),
        json!([{"op": "remove"}]),
        json!([{"op": "replace", "path": "emails[primary eq true].value", "value": "x"}]),
        json!([{"op": "replace", "path": "emails[type ne \"work\"]", "value": "x"}]),
        json!("x"),
    ] {
        assert!(
            matches!(
                patched_user(wrong.clone()),
                Err(Fail::No(StatusCode::BAD_REQUEST, ..))
            ),
            "{wrong}"
        );
    }
}

#[test]
fn members_are_changed_the_way_each_provider_writes_it() {
    let g = |ops| patched_group(ops).unwrap();
    assert_eq!(
        g(json!([{"op": "Add", "path": "members", "value": [{"value": "3"}]}])),
        ["1", "2", "3"]
    );
    assert_eq!(
        g(json!([{"op": "Remove", "path": "members", "value": [{"value": "1"}]}])),
        ["2"]
    );
    assert_eq!(
        g(json!([{"op": "remove", "path": "members[value eq \"2\"]"}])),
        ["1"]
    );
    assert_eq!(
        g(json!([{"op": "remove", "path": "members"}])),
        Vec::<String>::new()
    );
    assert_eq!(
        g(json!([{"op": "replace", "value": {"members": [{"value": "9"}]}}])),
        ["9"]
    );
    assert_eq!(
        g(json!([{"op": "replace", "value": {"id": "x", "displayName": "new"}}])),
        ["1", "2"]
    );
    assert!(patched_group(json!([{"op": "remove", "path": "members[display eq \"x\"]"}])).is_err());
    assert!(patched_group(json!([{"op": "remove", "path": "displayName"}])).is_err());
    assert!(
        patched_group(json!([{"op": "add", "path": "members", "value": [{"display": "x"}]}]))
            .is_err()
    );
}

#[test]
fn filters_are_the_one_comparison_there_is() {
    let known = [("username", "u"), ("emails.value", "e")];
    let f = |s: &str| condition(Some(s), &known).ok();
    assert_eq!(f("userName eq \"a b\\\"c\""), Some(("u", "a b\"c".into())));
    assert_eq!(f("USERNAME EQ \"a\""), Some(("u", "a".into())));
    assert_eq!(
        f("emails[type eq \"work\"].value eq \"a@b\""),
        Some(("e", "a@b".into()))
    );
    for no in [
        "userName co \"a\"",
        "title eq \"a\"",
        "userName eq a",
        "userName eq \"a\" or id eq \"b\"",
        "x",
    ] {
        assert_eq!(f(no), None, "{no}");
    }
    assert_eq!(condition(None, &known).unwrap().1, "");
}

#[actix_web::test]
#[ignore = "needs a database"]
async fn live_database_scim_from_the_first_person_to_the_last() {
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
        for t in ["scim_users", "scim_groups", "scim_former"] {
            sql_query(format!("DELETE FROM {t}"))
                .execute(&mut p.get().unwrap())
                .unwrap();
        }
    };
    clean(&pool);
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(READ.into()),
        "BROKER_TOKEN_SCIM" => Some(SCIM.into()),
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
    let call = |method: &str, path: &str, token: &str, body: Value| {
        let r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(path)
            .insert_header(("authorization", format!("Bearer {token}")))
            .insert_header(("content-type", "application/scim+json; charset=utf-8"));
        let r = if body.is_null() {
            r
        } else {
            r.set_payload(body.to_string())
        };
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
    let none = || Value::Null;
    // Its own token, and that one for nothing else.
    for path in [
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/scim/people",
        "/scim/v2/Schemas",
    ] {
        assert_eq!(call("GET", path, READ, none()).await.0, 403, "{path}");
        assert_eq!(call("GET", path, SCIM, none()).await.0, 200, "{path}");
    }
    assert_eq!(call("GET", "/pod/info", SCIM, none()).await.0, 403);

    let ann = json!({"schemas": [USER], "userName": "Ann@x.io", "externalId": "a1", "title": "Dr",
        "name": {"givenName": "Ann"}, "emails": [{"value": "ann@x.io", "type": "work"}]});
    let (status, made) = call("POST", "/scim/v2/Users", SCIM, ann.clone()).await;
    assert_eq!(status, 201, "{made}");
    assert_eq!(made["active"], true);
    let (status, no) = call(
        "POST",
        "/scim/v2/Users",
        SCIM,
        json!({"userName": "ANN@X.IO"}),
    )
    .await;
    assert_eq!((status, &no["scimType"]), (409, &json!("uniqueness")));
    // Letters the database itself would leave as they are.
    let zoe = call(
        "POST",
        "/scim/v2/Users",
        SCIM,
        json!({"userName": "ZOÉ@x.io"}),
    )
    .await
    .1;
    assert_eq!(
        call(
            "POST",
            "/scim/v2/Users",
            SCIM,
            json!({"userName": "zoé@x.io"})
        )
        .await
        .0,
        409
    );
    let (_, all) = call("GET", "/scim/people", SCIM, none()).await;
    let has = |n: &str| {
        all["people"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["userName"] == n)
    };
    assert!(has("zoé@x.io"));
    let zpath = format!("/scim/v2/Users/{}", zoe["id"].as_str().unwrap());
    assert_eq!(call("DELETE", &zpath, SCIM, none()).await.0, 204);
    sql_query("DELETE FROM scim_former")
        .execute(&mut pool.get().unwrap())
        .unwrap();
    let ann_id = made["id"].as_str().unwrap().to_string();
    let bob = call(
        "POST",
        "/scim/v2/Users",
        SCIM,
        json!({"userName": "bob@x.io", "active": false}),
    )
    .await
    .1;
    let bob_id = bob["id"].as_str().unwrap().to_string();

    let (_, found) = call(
        "GET",
        "/scim/v2/Users?filter=userName%20eq%20%22ann@X.io%22",
        SCIM,
        none(),
    )
    .await;
    assert_eq!(
        (&found["totalResults"], &found["Resources"][0]["id"]),
        (&json!(1), &json!(ann_id))
    );
    let (_, found) = call(
        "GET",
        "/scim/v2/Users?filter=externalId%20eq%20%22nobody%22",
        SCIM,
        none(),
    )
    .await;
    assert_eq!(
        (&found["totalResults"], &found["Resources"]),
        (&json!(0), &json!([]))
    );
    let (_, second) = call("GET", "/scim/v2/Users?startIndex=2&count=1", SCIM, none()).await;
    assert_eq!(
        (&second["totalResults"], &second["Resources"][0]["id"]),
        (&json!(2), &json!(bob_id))
    );
    assert_eq!(
        call(
            "GET",
            "/scim/v2/Users?filter=title%20eq%20%22x%22",
            SCIM,
            none()
        )
        .await
        .0,
        400
    );

    let ops = json!({"displayName": "ops", "externalId": "g-77", "members": [{"value": ann_id}]});
    let (status, group) = call("POST", "/scim/v2/Groups", SCIM, ops).await;
    assert_eq!(status, 201, "{group}");
    let gpath = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    assert_eq!(
        call(
            "POST",
            "/scim/v2/Groups",
            SCIM,
            json!({"displayName": "ops"})
        )
        .await
        .0,
        409
    );
    let add = |id: &str| json!({"Operations": [{"op": "Add", "path": "members", "value": [{"value": id}]}]});
    assert_eq!(call("PATCH", &gpath, SCIM, add(&bob_id)).await.0, 204);
    // Somebody unknown is left out, and does not stop what else is asked.
    assert_eq!(call("PATCH", &gpath, SCIM, add("nobody")).await.0, 204);
    // No group can pass for another, by its name or its id.
    let uuid = "7b0d9a3e-1f0c-4d6e-9f0a-2f6f3c1d2e4b";
    for (name, ext) in [
        ("g-77", "x"),
        ("other", "g-77"),
        ("other", "ops"),
        (uuid, "x"),
    ] {
        let g = json!({"displayName": name, "externalId": ext});
        assert_eq!(
            call("POST", "/scim/v2/Groups", SCIM, g).await.0,
            409,
            "{name} {ext}"
        );
    }
    let (_, brief) = call(
        "GET",
        &format!("{gpath}?excludedAttributes=members"),
        SCIM,
        none(),
    )
    .await;
    assert_eq!(brief.get("members"), None);
    assert_eq!(
        call("GET", &gpath, SCIM, none()).await.1["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (_, all) = call("GET", "/scim/people", SCIM, none()).await;
    let who = |all: &Value, name: &str| {
        let list = all["people"].as_array().unwrap();
        list.iter().find(|p| p["userName"] == name).cloned()
    };
    let a = who(&all, "ann@x.io").unwrap();
    assert_eq!((&a["active"], &a["groups"]), (&json!(true), &json!([0])));
    assert_eq!(all["groups"], json!([["ops", "g-77"]]));
    assert_eq!(who(&all, "bob@x.io").unwrap()["active"], false);
    let same = format!("/scim/people?since={}", all["version"]);
    assert_eq!(call("GET", &same, SCIM, none()).await.1["same"], true);

    // A name somebody gives up is nobody's until somebody has it again.
    let apath = format!("/scim/v2/Users/{ann_id}");
    let rename = json!({"Operations": [{"op": "replace", "value": {"userName": "ann.b@x.io", "emails": [{"value": "ann.b@x.io"}]}}]});
    assert_eq!(call("PATCH", &apath, SCIM, rename).await.0, 200);
    let (_, all) = call("GET", &same, SCIM, none()).await;
    assert_eq!(all["former"], json!(["ann@x.io"]));
    // Replaced as a whole: what is not sent is gone, and the groups stay.
    let put = json!({"userName": "ann.b@x.io", "active": false});
    let (_, now) = call("PUT", &apath, SCIM, put).await;
    assert_eq!(
        (&now["active"], &now["emails"], now.get("externalId")),
        (&json!(false), &json!([]), None)
    );

    // Not a word on it brings nobody back.
    let (_, still) = call("PUT", &apath, SCIM, json!({"userName": "ann.b@x.io"})).await;
    assert_eq!(still["active"], false);

    assert_eq!(call("DELETE", &apath, SCIM, none()).await.0, 204);
    assert_eq!(call("DELETE", &apath, SCIM, none()).await.0, 404);
    assert_eq!(call("GET", &apath, SCIM, none()).await.0, 404);
    let (_, all) = call("GET", "/scim/people", SCIM, none()).await;
    let mut former: Vec<&str> = all["former"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    former.sort_unstable();
    assert_eq!(former, ["ann.b@x.io", "ann@x.io"]);
    assert_eq!(
        call("GET", &gpath, SCIM, none()).await.1["members"],
        json!([{"value": bob_id}])
    );
    assert_eq!(call("DELETE", &gpath, SCIM, none()).await.0, 204);
    let (_, all) = call("GET", "/scim/people", SCIM, none()).await;
    assert_eq!(who(&all, "bob@x.io").unwrap()["groups"], json!([]));

    // With auth off everyone would get here.
    let open = atest::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .configure(configure),
    )
    .await;
    for (m, p) in [
        ("GET", "/scim/people"),
        ("POST", "/scim/v2/Users"),
        ("GET", "/scim/v2/Groups"),
    ] {
        let r = atest::TestRequest::default()
            .method(m.parse().unwrap())
            .uri(p)
            .set_payload(ann.to_string());
        assert_eq!(
            atest::call_service(&open, r.to_request()).await.status(),
            403,
            "{m} {p}"
        );
    }
    clean(&pool);
}
