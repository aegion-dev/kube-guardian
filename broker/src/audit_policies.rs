//! `GET /audit/policies` (read): the audit policies there are, each with the
//! NetworkPolicies that enforce it, as YAML to review and apply. The evaluator
//! watches the policies and writes them (`evaluator/pkg/promote`).

use crate::audit::AuditClient;
use crate::image_trust::{ask, read_token, MAX_EVALUATOR_BODY};
use crate::namespace_limit::Only;
use crate::read_budget::{cost_kib, ReadBudget};
use actix_web::{get, web, HttpResponse, Responder};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Deserialize, Serialize)]
pub struct AuditPolicy {
    pub kind: String,
    /// None: the policy is about the cluster.
    #[serde(default)]
    pub namespace: Option<String>,
    pub name: String,
    /// Why there are no documents.
    #[serde(default)]
    pub problem: Option<String>,
    pub documents: Vec<Document>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Document {
    pub namespace: String,
    /// The namespace has a NetworkPolicy of this name. None: not known.
    #[serde(default)]
    pub replaces: Option<bool>,
    pub yaml: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Answer {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
    pub policies: Vec<AuditPolicy>,
}

/// What somebody who may see only some namespaces is told: the documents for
/// those, and no policy that has none there.
fn limit(mut policies: Vec<AuditPolicy>, only: &Only) -> Vec<AuditPolicy> {
    if only.list().is_some() {
        for p in &mut policies {
            p.documents.retain(|d| only.allows(Some(&d.namespace)));
        }
        policies.retain(|p| !p.documents.is_empty());
    }
    policies
}

#[get(
    "/audit/policies",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_audit_policies(
    audit: web::Data<AuditClient>,
    budget: web::Data<ReadBudget>,
    only: Only,
) -> actix_web::Result<impl Responder> {
    let unavailable = |reason: String| {
        HttpResponse::Ok().json(Answer {
            reason: Some(reason),
            ..Default::default()
        })
    };
    if !audit.enabled() {
        return Ok(unavailable(
            "no evaluator is configured (EVALUATOR_URL): audit policies are not evaluated".into(),
        ));
    }
    let _permit = match budget.acquire(cost_kib(1, MAX_EVALUATOR_BODY as u64)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let answer: Result<Answer, String> = ask(
        audit.base_url(),
        "/audit-policies",
        "the evaluator is older than 0.6.0 and does not list its policies",
        read_token().as_deref(),
        &[],
        MAX_EVALUATOR_BODY,
        Duration::from_secs(10),
    )
    .await;
    Ok(match answer {
        Ok(a) => HttpResponse::Ok().json(Answer {
            available: true,
            reason: None,
            policies: limit(a.policies, &only),
        }),
        Err(reason) => unavailable(reason),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limited_reader_gets_only_their_namespaces() {
        let made = || {
            serde_json::from_str::<Answer>(
                r#"{"policies":[
                {"kind":"AuditNetworkPolicy","namespace":"shop","name":"a","documents":[{"namespace":"shop","replaces":true,"yaml":"1"}]},
                {"kind":"AuditNetworkPolicy","namespace":"pay","name":"b","documents":[{"namespace":"pay","replaces":null,"yaml":"2"}]},
                {"kind":"AuditClusterNetworkPolicy","name":"c","documents":[{"namespace":"pay","yaml":"3"},{"namespace":"shop","yaml":"4"}]},
                {"kind":"AuditClusterNetworkPolicy","name":"d","problem":"no namespace","documents":[]}]}"#,
            )
            .unwrap()
            .policies
        };
        let seen = |only: &Only| {
            limit(made(), only)
                .iter()
                .map(|p| {
                    let y: String = p.documents.iter().map(|d| d.yaml.as_str()).collect();
                    format!("{}{y}", p.name)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(seen(&Only::default()), ["a1", "b2", "c34", "d"]);
        assert_eq!(seen(&Only::these(&["shop"])), ["a1", "c4"]);
        assert!(seen(&Only::these(&["other"])).is_empty());
    }
}
