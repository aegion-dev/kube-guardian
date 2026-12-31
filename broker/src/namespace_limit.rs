//! Requests limited to some namespaces, for people whose role in the UI is.
//!
//! The UI's server names the namespaces in [`HEADER`], next to the read token.
//! That token can read everything, so the header only ever takes away: whoever
//! holds the token gains nothing by leaving it out.
//!
//! Every route says how it keeps to the header ([`RULES`]), and one that says
//! nothing is refused. [`check`] runs in [`crate::auth::authorize`], after
//! routing. The answer says in [`APPLIED`] what was applied, because a Broker
//! from before this module ignores the header; the UI's server throws away an
//! answer without it.
//!
//! What a workload itself has to do with is not hidden: who it talks to and
//! which neighbour slows it down, by name, whatever namespace that is in.

use std::cell::Cell;
use std::future::{ready, Ready};
use std::rc::Rc;
use std::sync::Arc;

use actix_web::dev::{Payload, ServiceRequest, ServiceResponse};
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::http::Method;
use actix_web::{web, FromRequest, HttpMessage, HttpRequest, HttpResponse};
use diesel::prelude::*;
use diesel::sql_types::{Array, Bool, Text};

type DbPool = diesel::r2d2::Pool<diesel::r2d2::ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const HEADER: &str = "x-kguardian-namespaces";
pub const APPLIED: &str = "x-kguardian-namespaces-applied";
/// Far more than a role names, and well below what a header may hold.
const MAX: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// It says nothing about any namespace.
    Nothing,
    /// `{namespace}` in the path is one of them.
    Path,
    /// `?namespace=` is given, once, and is one of them. The handler already
    /// answers for that namespace only.
    Query,
    /// Some container in one of them has the image `{digest}`.
    Image,
    /// The handler takes [`Only`] and leaves out the rest itself.
    Handler,
}

/// What can be limited. Anything else is refused with the header.
const RULES: &[(&str, Rule)] = &[
    ("/health", Rule::Nothing),
    ("/version", Rule::Nothing),
    ("/cluster/environment", Rule::Nothing),
    ("/pod/namespaces", Rule::Handler),
    ("/pod/info", Rule::Handler),
    ("/pod/name/{name}", Rule::Handler),
    ("/pod/ip/{ip}", Rule::Handler),
    ("/pod/traffic/{name}", Rule::Handler),
    ("/pod/policy/{name}", Rule::Handler),
    ("/pod/syscalls/{name}", Rule::Handler),
    ("/svc/info", Rule::Handler),
    ("/svc/ip/{ip}", Rule::Handler),
    ("/audit/verdicts", Rule::Handler),
    ("/audit/policies", Rule::Handler),
    ("/compute/latest", Rule::Query),
    ("/compute/contention", Rule::Query),
    ("/compute/findings", Rule::Query),
    ("/resources/recommendations", Rule::Query),
    ("/compute/history/{pod_uid}", Rule::Handler),
    ("/seccomp/profiles", Rule::Handler),
    ("/seccomp/profiles/{namespace}/{kind}/{name}", Rule::Path),
    (
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        Rule::Path,
    ),
    ("/seccomp/denials", Rule::Query),
    ("/images", Rule::Query),
    ("/images/{digest}", Rule::Handler),
    ("/images/{digest}/vulnerabilities", Rule::Image),
    ("/images/{digest}/sbom", Rule::Image),
    ("/images/{digest}/sbom/cyclonedx", Rule::Image),
    ("/images/{digest}/attestation", Rule::Image),
    ("/vulnerabilities", Rule::Query),
    ("/vulnerabilities/{id}/exposure", Rule::Handler),
    ("/api-key", Rule::Handler),
    ("/attestations/running", Rule::Query),
    ("/attestations/policy", Rule::Query),
    ("/image-trust", Rule::Query),
    ("/attack-paths", Rule::Handler),
    ("/compliance", Rule::Query),
    ("/compliance/exceptions", Rule::Handler),
    ("/compliance/exceptions/{id}", Rule::Handler),
    ("/compliance/exceptions/{id}/comments", Rule::Handler),
    ("/compliance/exceptions/{id}/withdraw", Rule::Handler),
    ("/compliance/exceptions/{id}/decision", Rule::Handler),
    ("/compliance/results", Rule::Query),
    ("/compliance/history", Rule::Query),
    ("/follow-ups", Rule::Handler),
    (
        "/workloads/{namespace}/{kind}/{name}/follow-ups",
        Rule::Path,
    ),
    (
        "/workloads/{namespace}/{kind}/{name}/follow-ups/comments",
        Rule::Path,
    ),
    (
        "/workloads/{namespace}/{kind}/{name}/follow-ups/ticket",
        Rule::Path,
    ),
    ("/workloads", Rule::Query),
    (
        "/workloads/{namespace}/{kind}/{name}/containers",
        Rule::Path,
    ),
    ("/workloads/{namespace}/{kind}/{name}/runtime", Rule::Path),
    (
        "/workloads/{namespace}/{kind}/{name}/capabilities",
        Rule::Path,
    ),
    ("/workloads/{namespace}/{kind}/{name}/profile", Rule::Path),
    (
        "/workloads/{namespace}/{kind}/{name}/profile/versions",
        Rule::Path,
    ),
    (
        "/workloads/{namespace}/{kind}/{name}/profile/versions/{revision}",
        Rule::Path,
    ),
    (
        "/workloads/{namespace}/{kind}/{name}/profile/diff",
        Rule::Path,
    ),
    ("/workloads/{namespace}/{kind}/{name}/export", Rule::Path),
];

fn rule_of(method: &Method, pattern: &str) -> Option<Rule> {
    let reads = method == Method::GET
        || method == Method::HEAD
        // A read that carries its options in a body (auth.rs).
        || (method == Method::POST
            && pattern == "/seccomp/profiles/{namespace}/{kind}/{name}/export");
    // Writes about the one workload in the path (follow_ups.rs), or about an
    // exception (risk_acceptance.rs).
    let writes = matches!(
        (method.as_str(), pattern),
        ("PUT", "/workloads/{namespace}/{kind}/{name}/follow-ups")
            | (
                "POST",
                "/workloads/{namespace}/{kind}/{name}/follow-ups/comments"
            )
            | (
                "POST",
                "/workloads/{namespace}/{kind}/{name}/follow-ups/ticket"
            )
            // The handler compares with the namespace it is about.
            | (
                "POST",
                "/compliance/exceptions"
                    | "/compliance/exceptions/{id}/comments"
                    | "/compliance/exceptions/{id}/withdraw"
                    | "/compliance/exceptions/{id}/decision"
            )
    );
    if !reads && !writes {
        return None;
    }
    RULES.iter().find(|r| r.0 == pattern).map(|r| r.1)
}

/// The namespaces a request may see; without the header, all of them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Only(Option<Arc<[String]>>);

impl Only {
    #[cfg(test)]
    pub fn these(names: &[&str]) -> Self {
        Only(Some(names.iter().map(|n| n.to_string()).collect()))
    }

    /// Something in no namespace is not among them.
    pub fn allows(&self, namespace: Option<&str>) -> bool {
        match &self.0 {
            None => true,
            Some(list) => namespace.is_some_and(|n| list.iter().any(|x| x == n)),
        }
    }

    /// For `= ANY($n)`, with NULL for all.
    pub fn list(&self) -> Option<&[String]> {
        self.0.as_deref()
    }
}

/// In the request's extensions, while it is limited.
struct Limit {
    only: Only,
    taken: Rc<Cell<bool>>,
}

impl FromRequest for Only {
    type Error = std::convert::Infallible;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let ext = req.extensions();
        ready(Ok(match ext.get::<Limit>() {
            None => Only(None),
            Some(l) => {
                l.taken.set(true);
                l.only.clone()
            }
        }))
    }
}

pub(crate) fn is_name(n: &str) -> bool {
    (1..=63).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The header's names. An error for anything else that is there: a limit that
/// cannot be read must not be no limit.
fn parse(req: &ServiceRequest) -> Result<Option<Only>, &'static str> {
    let mut all = req.headers().get_all(HEADER);
    let Some(first) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err("more than one list of namespaces");
    }
    let names: Vec<String> = first
        .to_str()
        .map_err(|_| "the list of namespaces is not text")?
        .split(',')
        .map(str::to_string)
        .collect();
    if names.len() > MAX || !names.iter().all(|n| is_name(n)) {
        return Err("the list of namespaces has an entry that is none, or too many");
    }
    Ok(Some(Only(Some(names.into()))))
}

/// The one value of `?namespace=`, decoded as actix decodes it.
fn asked(query: &str) -> Option<String> {
    let all = web::Query::<Vec<(String, String)>>::from_query(query).ok()?;
    let mut found = all.into_inner().into_iter().filter(|p| p.0 == "namespace");
    let one = found.next()?.1;
    found.next().is_none().then_some(one)
}

const IMAGE_SQL: &str = "SELECT EXISTS (SELECT 1 FROM workload_containers \
    WHERE image_digest = $1 AND pod_namespace = ANY($2)) AS there";

fn image_is_there(conn: &mut PgConnection, digest: &str, only: &Only) -> Result<bool, DbError> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type = Bool)]
        there: bool,
    }
    Ok(diesel::sql_query(IMAGE_SQL)
        .bind::<Text, _>(digest)
        .bind::<Array<Text>, _>(only.list().unwrap_or_default())
        .get_result::<Row>(conn)?
        .there)
}

fn refused(why: &str) -> actix_web::Error {
    actix_web::error::InternalError::from_response(
        why.to_string(),
        HttpResponse::Forbidden().body(why.to_string()),
    )
    .into()
}

/// What to do with the answer of a limited request.
pub struct Limited {
    header: HeaderValue,
    taken: Rc<Cell<bool>>,
    rule: Rule,
}

/// Whether the request keeps to its header. `None` when it has none.
pub async fn check(req: &ServiceRequest) -> Result<Option<Limited>, actix_web::Error> {
    let Some(only) = parse(req).map_err(refused)? else {
        return Ok(None);
    };
    let pattern = req.match_pattern().unwrap_or_default();
    let Some(rule) = rule_of(req.method(), &pattern) else {
        return Err(refused(
            "this is about the whole cluster, and the request is limited to some namespaces",
        ));
    };
    let elsewhere = || refused("this is about a namespace the request is not limited to");
    match rule {
        Rule::Nothing | Rule::Handler => {}
        Rule::Path => {
            if !only.allows(req.match_info().get("namespace")) {
                return Err(elsewhere());
            }
        }
        Rule::Query => match asked(req.query_string()) {
            None => {
                return Err(refused(
                    "give one namespace: the request is limited to some",
                ))
            }
            Some(n) if !only.allows(Some(&n)) => return Err(elsewhere()),
            Some(_) => {}
        },
        Rule::Image => {
            let digest = req
                .match_info()
                .get("digest")
                .unwrap_or_default()
                .to_string();
            let pool = req
                .app_data::<web::Data<DbPool>>()
                .cloned()
                .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database"))?;
            let o = only.clone();
            let there = web::block(move || -> Result<bool, DbError> {
                image_is_there(&mut *pool.get()?, &digest, &o)
            })
            .await?
            .map_err(crate::db_error_response)?;
            if !there {
                // As for an image that is not known at all.
                return Err(actix_web::error::InternalError::from_response(
                    "",
                    HttpResponse::NotFound().body("No data found"),
                )
                .into());
            }
        }
    }
    let taken = Rc::new(Cell::new(false));
    let header = req.headers().get(HEADER).cloned().expect("parsed above");
    req.extensions_mut().insert(Limit {
        only,
        taken: taken.clone(),
    });
    Ok(Some(Limited {
        header,
        taken,
        rule,
    }))
}

impl Limited {
    /// Marks the answer. A handler that says it leaves out the rest and never
    /// asked what the rest is did not: nothing of it goes out.
    pub fn seal<B>(&self, res: &mut ServiceResponse<B>) -> Result<(), actix_web::Error> {
        if self.rule == Rule::Handler && !self.taken.get() {
            tracing::error!(path = %res.request().path(), "a limited read whose handler does not take the limit");
            return Err(actix_web::error::ErrorInternalServerError(
                "this read cannot be limited",
            ));
        }
        res.headers_mut()
            .insert(HeaderName::from_static(APPLIED), self.header.clone());
        Ok(())
    }
}

#[cfg(test)]
#[path = "namespace_limit_tests.rs"]
mod tests;
