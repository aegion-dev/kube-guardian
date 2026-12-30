use super::*;
use actix_web::{http::StatusCode, test, App, HttpRequest, HttpServer};

/// Says what it was asked, or answers as `since` wants.
async fn evaluator(req: HttpRequest) -> HttpResponse {
    let q = req.query_string();
    if q.contains("since=old") {
        return HttpResponse::NotFound().finish();
    }
    if q.contains("since=secret") {
        return HttpResponse::InternalServerError().body("10.1.2.3 is broken");
    }
    HttpResponse::Ok().json(serde_json::json!({"revision": q}))
}

async fn asked(url: &str, query: &str) -> (StatusCode, String) {
    let audit = {
        let _g = crate::test_support::env_lock();
        std::env::set_var("EVALUATOR_URL", url);
        let c = AuditClient::from_env();
        std::env::remove_var("EVALUATOR_URL");
        c
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(audit))
            .app_data(web::Data::new(ReadBudget::with_budget_kib(
                1024,
                Duration::ZERO,
            )))
            .service(get_connection_rules),
    )
    .await;
    let req = test::TestRequest::get()
        .uri(&format!("/runtime/connection-rules?{query}"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status();
    let body = test::read_body(resp).await;
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[actix_web::test]
async fn hands_on_what_the_evaluator_says() {
    let srv = HttpServer::new(|| App::new().route("/connection-rules", web::get().to(evaluator)))
        .workers(1)
        .bind(("127.0.0.1", 0))
        .unwrap();
    let url = format!("http://{}", srv.addrs()[0]);
    actix_web::rt::spawn(srv.run());

    // Also a node name that means something in a query.
    assert_eq!(
        asked(&url, "node=n1%26since%3Dold&since=abc&have=a%2Cb").await,
        (
            StatusCode::OK,
            r#"{"revision":"node=n1%26since%3Dold&since=abc&have=a%2Cb"}"#.into()
        )
    );
    assert_eq!(asked(&url, "since=abc").await.0, StatusCode::BAD_REQUEST);
    // Not a 404, which would read as "no such route in the Broker".
    let (status, body) = asked(&url, "node=n1&since=old").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("CONNECTION_GUARD_ENABLED"), "{body}");
    let (status, body) = asked(&url, "node=n1&since=secret").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "the evaluator answered with status 500");
    let (status, body) = asked("http://127.0.0.1:1", "node=n1").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "the evaluator did not answer");
    assert_eq!(
        asked("", "node=n1").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}
