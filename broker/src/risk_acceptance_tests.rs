use super::*;
use crate::auth::AuthConfig;
use crate::compliance_exceptions::Exceptions;
use crate::namespace_limit::HEADER;
use actix_web::middleware::from_fn;
use actix_web::{test as atest, App};
use diesel::connection::SimpleConnection;
use serde_json::Value;

const NS: &str = "kgr-shop";
const RULES: Rules = Rules {
    max_days: 365,
    self_approval: false,
};

fn today() -> NaiveDate {
    Utc::now().date_naive()
}

fn day(n: i64) -> NaiveDate {
    today() + chrono::Duration::days(n)
}

fn asked(over: Value) -> Value {
    let mut v = json!({
        "namespace": NS, "kind": "Deployment", "name": "web", "checks": ["privileged"],
        "reason": "Loads a kernel module", "owner": "ann", "expires": day(30),
    });
    for (k, x) in over.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

#[test]
fn a_request_says_what_why_who_and_until_when() {
    let check = |over: Value| {
        serde_json::from_value::<Wanted>(asked(over))
            .map_err(|e| e.to_string())
            .and_then(|w| w.check(RULES, today()))
    };
    let w = check(json!({
        "checks": ["privileged", "hostPID", "privileged"], "treatment": "mitigated",
        "mitigations": " Only on\r\nits own node\u{200b} ", "evidenceUrl": "https://wiki.example.com/1",
    }))
    .unwrap();
    assert_eq!(w.checks, ["hostPID", "privileged"]);
    assert_eq!(w.mitigations, "Only on\nits own node");
    assert!(
        check(json!({"expires": day(0)})).is_ok() && check(json!({"expires": day(365)})).is_ok()
    );
    assert!(check(json!({"kind": null, "name": null})).is_ok());
    let node = json!({"namespace": null, "kind": null, "name": null, "node": "*", "checks": ["nodeVulnerabilities"]});
    assert!(check(node).is_ok());
    for bad in [
        json!({"expires": day(-1)}),
        json!({"expires": day(366)}),
        json!({"expires": "soon"}),
        json!({"reason": " \u{200b}"}),
        json!({"reason": "x".repeat(501)}),
        json!({"owner": ""}),
        json!({"owner": "ann\nbob"}),
        json!({"checks": []}),
        json!({"checks": ["privilegd"]}),
        json!({"checks": ["nodeVulnerabilities"]}),
        json!({"namespace": null}),
        json!({"namespace": ""}),
        json!({"node": "n1"}),
        json!({"kind": null}),
        json!({"treatment": "mitigated"}),
        json!({"treatment": "ignored"}),
        json!({"evidenceUrl": "javascript:alert(1)"}),
        json!({"evidenceUrl": "https://ann:pw@wiki.example.com"}),
        json!({"state": "approved"}),
        json!({"approvedBy": "bob"}),
    ] {
        assert!(check(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn only_an_approval_needs_no_reason() {
    let d = |v: Value| serde_json::from_value::<Decision>(v).unwrap().check();
    assert!(d(json!({"decision": "approve"})).is_ok());
    assert!(d(json!({"decision": "decline"})).is_err());
    assert!(d(json!({"decision": "revoke", "note": " "})).is_err());
    assert!(d(json!({"decision": "revoke", "note": "The module is gone"})).is_ok());
}

#[test]
fn a_name_in_other_letters_is_the_same_person() {
    assert!(same_person("Ann@Example.com ", "ann@example.com"));
    assert!(!same_person("ann@example.com", "bob@example.com"));
}

#[actix_web::test]
#[ignore = "needs KG_TEST_DATABASE_URL"]
async fn live_database_one_asks_another_approves_and_it_ends() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let pool: DbPool = Pool::builder()
        .max_size(3)
        .build(ConnectionManager::new(
            std::env::var("KG_TEST_DATABASE_URL").unwrap(),
        ))
        .unwrap();
    let mut conn = pool.get().unwrap();
    let c = &mut *conn;
    c.run_pending_migrations(M).unwrap();
    c.batch_execute(&format!(
        "DELETE FROM risk_acceptances WHERE pod_namespace LIKE 'kgr-%' OR node = 'kgr-node'; \
         DELETE FROM pod_details WHERE pod_namespace LIKE 'kgr-%'; \
         DELETE FROM workload_profile_latest WHERE pod_namespace LIKE 'kgr-%'; \
         INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, time_stamp, node_name, is_dead, \
             workload_kind, workload_name) \
         VALUES ('web-1', '10.78.0.9', '{NS}', timezone('UTC', now()), 'n1', false, 'Deployment', 'web')"
    ))
    .unwrap();
    let key =
        crate::workload_profile::Key::parse(NS.into(), "Deployment".into(), "web".into()).unwrap();
    let p = crate::compliance::tests::privileged_profile(NS);
    crate::workload_profile::store_snapshot(c, &key, &p, 5).unwrap();

    const READ: &str = "read-token-0123456789";
    const ASK: &str = "follow-token-0123456789";
    const DECIDE: &str = "exceptions-token-0123456789";
    let auth = AuthConfig::from_lookup(|k| match k {
        "BROKER_TOKEN_READ" => Some(READ.into()),
        "BROKER_TOKEN_FOLLOWUPS" => Some(ASK.into()),
        "BROKER_TOKEN_EXCEPTIONS" => Some(DECIDE.into()),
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
    let call = |method: &str,
                path: String,
                token: &str,
                who: &str,
                only: Option<&str>,
                body: Option<Value>| {
        let mut r = atest::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(&path)
            .insert_header((crate::access_log::USER_HEADER, who))
            .insert_header(("authorization", format!("Bearer {token}")));
        if let Some(o) = only {
            r = r.insert_header((HEADER, o));
        }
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
    let all = "/compliance/exceptions".to_string();
    let decide = |id: &Value| format!("/compliance/exceptions/{id}/decision");
    let approve = || Some(json!({"decision": "approve"}));
    let status = |r: &Value| {
        let items = r["items"].as_array().unwrap();
        items[0]["results"][0]["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let result = || {
        call(
            "GET",
            format!("/compliance/results?namespace={NS}&check=privileged"),
            READ,
            "",
            None,
            None,
        )
    };
    assert_eq!(status(&result().await.1), "fail");

    // Asking: with its token, by someone, and where the role reaches.
    let (code, _) = call(
        "POST",
        all.clone(),
        READ,
        "ann",
        None,
        Some(asked(json!({}))),
    )
    .await;
    assert_eq!(code, 403, "the read token does not ask");
    let (code, _) = call(
        "POST",
        all.clone(),
        DECIDE,
        "ann",
        None,
        Some(asked(json!({}))),
    )
    .await;
    assert_eq!(code, 403, "nor does the one that decides");
    let (code, _) = call("POST", all.clone(), ASK, "", None, Some(asked(json!({})))).await;
    assert_eq!(code, 403, "nobody is not a person");
    for body in [
        asked(json!({})),
        json!({"node": "kgr-node", "checks": ["nodeVulnerabilities"], "reason": "r", "owner": "o", "expires": day(1)}),
    ] {
        let (code, _) = call(
            "POST",
            all.clone(),
            ASK,
            "ann",
            Some("kgr-other"),
            Some(body),
        )
        .await;
        assert_eq!(code, 403, "not outside the role");
    }
    let (code, made) = call(
        "POST",
        all.clone(),
        ASK,
        "ann",
        Some(NS),
        Some(asked(json!({}))),
    )
    .await;
    assert_eq!(
        (code, &made["item"]["state"]),
        (200, &json!("requested")),
        "{made}"
    );
    let id = made["item"]["id"].clone();
    let (code, _) = call(
        "POST",
        all.clone(),
        ASK,
        "cat",
        None,
        Some(asked(json!({}))),
    )
    .await;
    assert_eq!(code, 409, "the same one waits already");
    assert_eq!(status(&result().await.1), "fail", "asking changes nothing");
    let (_, seen) = call("GET", format!("{all}/{id}"), READ, "bob", Some(NS), None).await;
    assert_eq!(
        seen["covers"],
        json!({"failures": 1, "on": 1, "truncated": false})
    );

    // Deciding: with its token, not by who asked, not for another namespace.
    for (token, who, only, want) in [
        (ASK, "bob", None, 403),
        (DECIDE, "ANN", None, 403),
        (DECIDE, "", None, 403),
        (DECIDE, "bob", Some("kgr-other"), 404),
    ] {
        let (code, b) = call("POST", decide(&id), token, who, only, approve()).await;
        assert_eq!(code, want, "{who} {only:?} {b}");
    }
    assert_eq!(status(&result().await.1), "fail");
    let revoke = || Some(json!({"decision": "revoke", "note": "The module is gone"}));
    let (code, _) = call("POST", decide(&id), DECIDE, "bob", None, revoke()).await;
    assert_eq!(code, 409, "it is not in force");
    let (code, b) = call("POST", decide(&id), DECIDE, "bob", Some(NS), approve()).await;
    assert_eq!(
        (code, &b["item"]["approvedBy"]),
        (200, &json!("bob")),
        "{b}"
    );
    let (_, r) = result().await;
    assert_eq!(status(&r), "accepted");
    let said = &r["items"][0]["results"][0]["exception"];
    assert_eq!((&said["id"], &said["approvedBy"]), (&id, &json!("bob")));
    let (_, r) = call(
        "GET",
        format!("/compliance?namespace={NS}"),
        READ,
        "",
        None,
        None,
    )
    .await;
    assert_eq!(
        (&r["exceptions"][0]["id"], &r["exceptions"][0]["accepted"]),
        (&id, &json!(1))
    );
    let (code, _) = call("POST", decide(&id), DECIDE, "bob", None, approve()).await;
    assert_eq!(code, 409, "once");
    let withdraw = |id: &Value| format!("/compliance/exceptions/{id}/withdraw");
    let (code, _) = call("POST", withdraw(&id), ASK, "ann", None, None).await;
    assert_eq!(code, 409, "too late to withdraw");

    // Its last day ends it, and the days it was in force stay known.
    let now = Utc::now();
    let at = |c: &mut PgConnection, days: i64| {
        let then = now + chrono::Duration::days(days);
        let ex = Exceptions::all(c, then).unwrap();
        ex.find((NS, "Deployment", "web"), "privileged", then)
            .is_some()
    };
    assert!(at(c, 30) && !at(c, 31));
    assert_eq!(outstanding(c, Some(&[NS.into()]), day(20)).unwrap(), (0, 1));
    assert_eq!(
        outstanding(c, Some(&["kgr-other".into()]), day(20)).unwrap(),
        (0, 0)
    );

    let say = format!("{all}/{id}/comments");
    let text = Some(json!({"text": "Still needed?"}));
    assert_eq!(
        call(
            "POST",
            say.clone(),
            ASK,
            "cat",
            Some("kgr-other"),
            text.clone()
        )
        .await
        .0,
        404
    );
    assert_eq!(call("POST", say, ASK, "cat", None, text).await.0, 200);
    let (code, b) = call("POST", decide(&id), DECIDE, "bob", None, revoke()).await;
    assert_eq!((code, &b["item"]["state"]), (200, &json!("revoked")), "{b}");
    assert_eq!(
        b["item"]["approvedBy"], "bob",
        "who approved it stays known"
    );
    assert_eq!(status(&result().await.1), "fail", "it counts again at once");
    let (_, seen) = call("GET", format!("{all}/{id}"), READ, "", None, None).await;
    let lines: Vec<String> = seen["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["author"].as_str().unwrap(),
                e["body"].as_str().unwrap()
            )
        })
        .collect();
    let want = [
        "ann Asked for it",
        "bob Approved it",
        "cat Still needed?",
        "bob Revoked it: The module is gone",
    ];
    assert_eq!(lines, want);

    // Only who asked for it can withdraw it.
    let (_, b) = call(
        "POST",
        all.clone(),
        ASK,
        "ann",
        None,
        Some(asked(json!({}))),
    )
    .await;
    let id = b["item"]["id"].clone();
    assert_eq!(
        call("POST", withdraw(&id), ASK, "bob", None, None).await.0,
        403
    );
    assert_eq!(
        call("POST", withdraw(&id), ASK, "ann", None, None).await.0,
        200
    );
    assert_eq!(
        call("POST", decide(&id), DECIDE, "bob", None, approve())
            .await
            .0,
        409
    );

    // Nobody waits for an approval that would come too late, or be too long.
    let n = id.as_i64().unwrap();
    let state = |c: &mut PgConnection, set: &str| {
        c.batch_execute(&format!("UPDATE risk_acceptances SET {set} WHERE id = {n}"))
            .unwrap();
    };
    let go = Decision {
        decision: Step::Approve,
        note: String::new(),
    };
    let any = Only::default();
    state(
        c,
        "state = 'requested', ended_at = NULL, expires = CURRENT_DATE - 2",
    );
    assert!(matches!(
        decide_as(c, n, &any, "bob", &go, RULES),
        Done::Conflict(_)
    ));
    state(c, "expires = CURRENT_DATE + 60");
    let short = Rules {
        max_days: 30,
        ..RULES
    };
    assert!(matches!(
        decide_as(c, n, &any, "bob", &go, short),
        Done::Conflict(_)
    ));
    let alone = Rules {
        self_approval: true,
        ..RULES
    };
    assert!(matches!(
        decide_as(c, n, &any, "ann", &go, alone),
        Done::Item(_)
    ));

    // One nobody decided on in time no longer waits, nor keeps others from asking.
    state(
        c,
        "state = 'requested', approved_by = '', expires = CURRENT_DATE - 2",
    );
    let there = [NS.to_string()];
    assert_eq!(outstanding(c, Some(&there), today()).unwrap().0, 0);
    let now_is = one(c, n, &any).unwrap().unwrap();
    assert_eq!(
        (now_is.state.as_str(), now_is.approved_by.as_str()),
        ("expired", "")
    );
    let another = |reason: &str, name: &str| -> Wanted {
        serde_json::from_value(asked(json!({"reason": reason, "name": name}))).unwrap()
    };
    let mut asked_for = 0;
    while let Done::Item(_) = super::ask(c, &another("r", &format!("w{asked_for}")), "ann").unwrap()
    {
        asked_for += 1;
        assert!(asked_for <= MAX_WAITING_THERE);
    }
    assert_eq!(asked_for, MAX_WAITING_THERE);
    let mut elsewhere = another("r", "web");
    elsewhere.namespace = Some("kgr-other".into());
    assert!(
        matches!(super::ask(c, &elsewhere, "ann").unwrap(), Done::Item(_)),
        "others still can"
    );
    // Asking and withdrawing over and over ends too.
    let empty = |c: &mut PgConnection| {
        c.batch_execute(&format!(
            "UPDATE risk_acceptances SET state = 'withdrawn', ended_at = now() \
             WHERE pod_namespace = '{NS}' AND state = 'requested' AND id <> {n}"
        ))
        .unwrap();
    };
    empty(c);
    while let Done::Item(_) = super::ask(c, &another("r", &format!("w{asked_for}")), "ann").unwrap()
    {
        asked_for += 1;
        assert!(asked_for <= MAX_A_DAY);
        empty(c);
    }
    assert!(asked_for > MAX_WAITING_THERE);
    c.batch_execute(&format!(
        "DELETE FROM risk_acceptances WHERE pod_namespace = '{NS}' AND workload_name ~ '^w[0-9]+$'; \
         UPDATE risk_acceptances SET expires = CURRENT_DATE - 401 WHERE pod_namespace = 'kgr-other'"
    ))
    .unwrap();

    // What was approved is kept; what never counted goes in the end.
    state(
        c,
        "state = 'withdrawn', ended_at = now() - INTERVAL '500 days'",
    );
    assert_eq!(prune(c).unwrap(), 2);
    let left = list(c, Some(NS), &any).unwrap();
    assert_eq!(
        left.iter().map(|a| a.state.as_str()).collect::<Vec<_>>(),
        ["revoked"]
    );
}

fn decide_as(
    c: &mut PgConnection,
    id: i64,
    only: &Only,
    by: &str,
    d: &Decision,
    rules: Rules,
) -> Done {
    decide(c, id, only, by, d, rules, today()).unwrap()
}
