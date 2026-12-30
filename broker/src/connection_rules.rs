//! `GET /runtime/connection-rules?node=&since=&have=` (ingest): what the pods of a
//! node may connect to, for the Controller's connection guard. The Evaluator
//! works it out; the Broker hands it on, as the Controller knows only the
//! Broker.
//!
//! The Evaluator answers once the rules are not those of revision `since`, or
//! after 20 seconds that they still are. An error is not "no rules": the
//! Controller keeps those it has for a while.

use crate::audit::AuditClient;
use crate::image_trust::read_token;
use crate::read_budget::{cost_kib, ReadBudget};
use actix_web::http::header::ContentType;
use actix_web::{get, web, HttpResponse};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::warn;

const MAX_BODY: u64 = 32 * 1024 * 1024;
/// More than the Evaluator takes, less than the Controller's 30 seconds.
const TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Debug, Deserialize, Serialize)]
pub struct Query {
    node: String,
    #[serde(default)]
    since: String,
    /// Revisions of the sets the Controller has.
    #[serde(default)]
    have: String,
}

fn client() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Asks the Evaluator. An error is said to the caller, so it has no address in
/// it; that is in the log.
async fn ask(base: &str, q: &Query) -> Result<reqwest::Response, String> {
    let mut req = client()
        .get(format!("{}/connection-rules", base.trim_end_matches('/')))
        .query(q);
    if let Some(t) = read_token() {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.map_err(|e| {
        warn!(error = %e, "connection rules: the evaluator could not be asked");
        "the evaluator did not answer".to_string()
    })?;
    match resp.status().as_u16() {
        200 => Ok(resp),
        404 => Err("the evaluator does not know connection rules: it is older, or CONNECTION_GUARD_ENABLED is not set for it".into()),
        401 | 403 => Err("the evaluator refused the broker's read token".into()),
        s => Err(format!("the evaluator answered with status {s}")),
    }
}

#[get(
    "/runtime/connection-rules",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_connection_rules(
    audit: web::Data<AuditClient>,
    budget: web::Data<ReadBudget>,
    query: web::Query<Query>,
) -> HttpResponse {
    let failed = |why: String| HttpResponse::ServiceUnavailable().body(why);
    if !audit.enabled() {
        return failed("no evaluator is configured (EVALUATOR_URL)".into());
    }
    let mut resp = match ask(audit.base_url(), &query).await {
        Ok(r) => r,
        Err(why) => return failed(why),
    };
    let Some(size) = resp.content_length().filter(|n| *n <= MAX_BODY) else {
        return failed(format!("the evaluator's answer is over {MAX_BODY} bytes"));
    };
    // Only now: the wait before it holds nothing.
    let _permit = match budget.acquire(cost_kib(1, size)).await {
        Ok(p) => p,
        Err(shed) => return shed.into_response(),
    };
    let mut body = Vec::with_capacity(size as usize);
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => body.extend_from_slice(&c),
            Ok(None) => break,
            Err(e) => {
                warn!(error = %e, "connection rules: the evaluator's answer broke off");
                return failed("the evaluator's answer broke off".into());
            }
        }
    }
    HttpResponse::Ok()
        .insert_header(ContentType::json())
        .body(body)
}

#[cfg(test)]
#[path = "connection_rules_tests.rs"]
mod tests;
