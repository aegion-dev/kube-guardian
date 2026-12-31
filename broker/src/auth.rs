//! Scoped bearer-token authentication for the broker HTTP API.
//!
//! Off unless a token is configured, so existing deployments keep the
//! original no-auth behaviour. When on, every route declares the access
//! it needs in [`ROUTES`], and the middleware enforces it:
//!
//! | scope         | who holds it                         | grants                     |
//! |---------------|--------------------------------------|----------------------------|
//! | `read`        | frontend proxy, llm-bridge, CLI      | read                       |
//! | `ingest`      | controller                           | ingest + read              |
//! | `supplychain` | supply-chain component (vuln/attest) | supplychain + read         |
//! | `catalog`     | controller node catalog (node SBOMs) | catalog                    |
//! | `rbac`        | evaluator (RBAC inventory)           | rbac                       |
//! | `ci`          | CI pipelines (`images scan --record`) | post CI scans              |
//! | `audit`       | frontend proxy, for a role that has it | read the access log      |
//! | `apikeys`     | frontend proxy, for a role that has it | manage API keys          |
//! | `followups`   | frontend proxy, for a role that has it | owners and comments on findings, and asking for exceptions |
//! | `exceptions`  | frontend proxy, for a role that has it | deciding on exceptions of the compliance report |
//! | `roles`       | frontend proxy                       | read and change UI roles |
//! | `scim`        | the identity provider, frontend      | people and groups          |
//! | `admin`       | operators, break-glass               | everything                 |
//!
//! `supplychain` is its own token so a compromised pod holding the
//! ingest (or read) token can't post a forged "clean" scan result.
//! `catalog` is its own token for the same reason, and carries nothing
//! else. The node a claim names is self-asserted (one token serves every
//! node), so a stolen one can post node SBOMs for any digest the
//! inventory sees running on some node, under a grant, and nothing else:
//! no other source, no read (node_catalog.rs).
//! `rbac` is its own token so the evaluator, which otherwise only reads,
//! never holds one that can write flows, pods or syscalls.
//! `ci` is the only token meant to leave the cluster, so it can do one
//! thing: add a row to a list nothing else reads (ci_scans.rs).
//!
//! `audit` is its own token because the log says what other people looked at.
//! The frontend holds it next to the read token, and uses it for people whose
//! role includes the log (frontend/roles.ts).
//!
//! `apikeys` makes and revokes keys for use outside the cluster (api_keys.rs).
//! Those are no tokens of these: they come from the database, only read, and
//! can be limited to some namespaces.
//!
//! `followups` sets owners and due dates and comments on findings (follow_ups.rs),
//! and asks for exceptions; `exceptions` decides on those (risk_acceptance.rs).
//!
//! `roles` reads and changes the roles made in the UI (ui_roles.rs). Whoever has
//! it decides who sees what there.
//!
//! `scim` says who exists, who is active and who is in which group (scim.rs).
//! The identity provider holds it, outside the cluster, so it reads nothing else.
//!
//! Tokens come from the environment (the chart mounts them from one
//! Secret with a key per scope):
//!
//! - `BROKER_TOKEN_READ`, `BROKER_TOKEN_INGEST`,
//!   `BROKER_TOKEN_SUPPLYCHAIN`, `BROKER_TOKEN_CATALOG`, `BROKER_TOKEN_RBAC`,
//!   `BROKER_TOKEN_CI`, `BROKER_TOKEN_AUDIT`, `BROKER_TOKEN_APIKEYS`,
//!   `BROKER_TOKEN_FOLLOWUPS`, `BROKER_TOKEN_EXCEPTIONS`, `BROKER_TOKEN_ROLES`,
//!   `BROKER_TOKEN_SCIM`,
//!   `BROKER_TOKEN_ADMIN`
//! - `BROKER_AUTH_TOKEN`: the pre-scopes single shared token. Grants
//!   read + ingest, i.e. what it granted before scopes existed.
//!
//! Any one of them being set turns auth on. `/health` and `/metrics` stay
//! open (kubelet probes and Prometheus can't carry the header).
//!
//! Two middlewares, split around routing so the decision can never
//! disagree with the router:
//!
//! - [`authenticate`] wraps the App: 404 for a path that matches no
//!   route, 401 without a valid token, else records the token's scopes.
//! - [`authorize`] wraps EACH route (resource-level, after routing) and
//!   checks the matched route's entry in [`ROUTES`]: 403 without the
//!   scope, 403 for everyone on a route with no entry.
//!
//! `tests::every_route_in_the_source_declares_its_access` fails for any
//! route that lacks a [`ROUTES`] entry or the [`AUTHORIZE_WRAP`] wrap.
//! Adding a route means adding one line here and the `wrap` on it.

use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::{header, Method, StatusCode};
use actix_web::middleware::Next;
use actix_web::{web, Error, HttpMessage, HttpResponse};
use std::sync::Arc;
use tracing::{error, warn};

use crate::access_log::{AccessLog, Seen, ABANDONED, API_KEY, COMPONENT_HEADER, USER_HEADER};
use crate::api_keys::{ApiKeys, Found, Key};

/// A permission a token can carry and a route can require.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Read,
    Ingest,
    SupplyChain,
    Admin,
    /// Node catalog claims and node SBOM uploads (node_catalog.rs).
    Catalog,
    /// RBAC inventory posts (rbac_inventory.rs).
    Rbac,
    /// Image scans from CI (ci_scans.rs).
    Ci,
    /// The access log (access_log.rs).
    Audit,
    /// Keys for use outside the cluster (api_keys.rs).
    ApiKeys,
    /// Owners, due dates and comments on findings (follow_ups.rs).
    FollowUps,
    /// Deciding on exceptions of the compliance report (risk_acceptance.rs).
    Exceptions,
    /// Roles made in the UI (ui_roles.rs).
    Roles,
    /// People and groups from the identity provider (scim.rs).
    Scim,
}

impl Scope {
    fn bit(self) -> u16 {
        match self {
            Scope::Read => 1,
            Scope::Ingest => 2,
            Scope::SupplyChain => 4,
            Scope::Admin => 8,
            Scope::Catalog => 16,
            Scope::Rbac => 32,
            Scope::Ci => 64,
            Scope::Audit => 128,
            Scope::ApiKeys => 256,
            Scope::FollowUps => 512,
            Scope::Roles => 1024,
            Scope::Scim => 2048,
            Scope::Exceptions => 4096,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Ingest => "ingest",
            Scope::SupplyChain => "supplychain",
            Scope::Admin => "admin",
            Scope::Catalog => "catalog",
            Scope::Rbac => "rbac",
            Scope::Ci => "ci",
            Scope::Audit => "audit",
            Scope::ApiKeys => "apikeys",
            Scope::FollowUps => "followups",
            Scope::Roles => "roles",
            Scope::Scim => "scim",
            Scope::Exceptions => "exceptions",
        }
    }
}

/// What a route needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// No token needed, even with auth on.
    Open,
    /// A token carrying this scope.
    Requires(Scope),
}

/// One route's declared access. `pattern` is the actix match pattern
/// exactly as registered (full path, scopes included).
#[derive(Debug)]
pub struct RouteRule {
    pub method: &'static str,
    pub pattern: &'static str,
    pub access: Access,
}

const fn rule(method: &'static str, pattern: &'static str, access: Access) -> RouteRule {
    RouteRule {
        method,
        pattern,
        access,
    }
}

const OPEN: Access = Access::Open;
const READ: Access = Access::Requires(Scope::Read);
const INGEST: Access = Access::Requires(Scope::Ingest);
const SUPPLYCHAIN: Access = Access::Requires(Scope::SupplyChain);
const ADMIN: Access = Access::Requires(Scope::Admin);
const CATALOG: Access = Access::Requires(Scope::Catalog);
const RBAC: Access = Access::Requires(Scope::Rbac);
const CI: Access = Access::Requires(Scope::Ci);
const AUDIT: Access = Access::Requires(Scope::Audit);
const APIKEYS: Access = Access::Requires(Scope::ApiKeys);
const FOLLOWUPS: Access = Access::Requires(Scope::FollowUps);
const EXCEPTIONS: Access = Access::Requires(Scope::Exceptions);
const ROLES: Access = Access::Requires(Scope::Roles);
const SCIM: Access = Access::Requires(Scope::Scim);

/// Every broker route and the access it needs. Keep sorted by area.
pub const ROUTES: &[RouteRule] = &[
    // Probes and scrape.
    rule("GET", "/health", OPEN),
    rule("GET", "/metrics", OPEN),
    // Controller writes.
    rule("POST", "/pod/traffic/batch", INGEST),
    rule("POST", "/pod/spec", INGEST),
    rule("POST", "/pod/mark_dead", INGEST),
    rule("POST", "/pod/syscalls", INGEST),
    rule("POST", "/svc/spec", INGEST),
    rule("POST", "/svc/present", INGEST),
    rule("POST", "/node/facts", INGEST),
    rule("POST", "/node/checks", INGEST),
    rule("POST", "/node/packages", INGEST),
    rule("POST", "/pod/compute/batch", INGEST),
    rule("POST", "/pod/compute/history/batch", INGEST),
    rule("POST", "/seccomp/node-status", INGEST),
    rule("POST", "/seccomp/denials", INGEST),
    rule("POST", "/runtime/executables", INGEST),
    rule("POST", "/runtime/coverage", INGEST),
    rule("POST", "/runtime/capabilities", INGEST),
    rule("POST", "/runtime/guard", INGEST),
    rule("POST", "/runtime/connections", INGEST),
    rule("POST", "/runtime/files", INGEST),
    rule("POST", "/runtime/dns", INGEST),
    rule("GET", "/runtime/connection-rules", INGEST),
    rule("PUT", "/seccomp/crs/{namespace}/{name}", INGEST),
    rule("DELETE", "/seccomp/crs/{namespace}/{name}", INGEST),
    // Reads: UI, assistant, CLI (and the controller's reconciler and
    // seccomp distributor, whose ingest token includes read).
    rule("GET", "/pod/traffic", READ),
    rule("GET", "/pod/traffic/{name}", READ),
    rule("GET", "/pod/policy/{name}", READ),
    rule("GET", "/pod/info", READ),
    rule("GET", "/pod/namespaces", READ),
    rule("GET", "/pod/list/{node}", READ),
    rule("GET", "/pod/name/{name}", READ),
    rule("GET", "/pod/ip/{ip}", READ),
    rule("GET", "/pod/syscalls/{name}", READ),
    rule("GET", "/svc/info", READ),
    rule("GET", "/svc/ip/{ip}", READ),
    rule("GET", "/audit/verdicts", READ),
    rule("GET", "/audit/policies", READ),
    rule("GET", "/compute/latest", READ),
    rule("GET", "/compute/history/{pod_uid}", READ),
    rule("GET", "/compute/contention", READ),
    rule("GET", "/compute/findings", READ),
    rule("GET", "/compute/nodes", READ),
    rule("GET", "/resources/recommendations", READ),
    rule("GET", "/node/status", READ),
    rule("GET", "/setup", READ),
    rule("GET", "/version", READ),
    rule("GET", "/cluster/environment", READ),
    rule("GET", "/seccomp/profiles", READ),
    rule("GET", "/seccomp/profiles/{namespace}/{kind}/{name}", READ),
    rule(
        "GET",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        READ,
    ),
    // POST only because the export options travel in a body; it reads.
    rule(
        "POST",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        READ,
    ),
    rule(
        "GET",
        "/seccomp/profile-file/{namespace}/{kind}/{name}/{hash}",
        READ,
    ),
    rule("GET", "/seccomp/denials", READ),
    // Image inventory (#1533).
    rule("GET", "/images", READ),
    rule("GET", "/images/{digest}", READ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/containers",
        READ,
    ),
    // Runtime executable / library inventory (#1533 P1-2).
    rule("GET", "/workloads/{namespace}/{kind}/{name}/runtime", READ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/capabilities",
        READ,
    ),
    rule("GET", "/images/{digest}/runtime", READ),
    // Workload security profile (#1533 P0-5).
    rule("GET", "/workloads", READ),
    rule("GET", "/attack-paths", READ),
    rule("GET", "/compliance", READ),
    rule("GET", "/node/checks", READ),
    rule("GET", "/node/packages", READ),
    rule("GET", "/node/packages/{node}", READ),
    // For supplychain, which sends the findings back.
    rule("GET", "/node/package-lists", READ),
    rule("GET", "/node/package-lists/{id}", READ),
    rule(
        "POST",
        "/node/package-lists/{id}/vulnerabilities",
        SUPPLYCHAIN,
    ),
    rule("GET", "/compliance/results", READ),
    rule("GET", "/compliance/history", READ),
    rule("GET", "/workloads/{namespace}/{kind}/{name}/profile", READ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/versions",
        READ,
    ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/versions/{revision}",
        READ,
    ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/profile/diff",
        READ,
    ),
    // Supply chain (#1533 P1-3). Writes need the supplychain token, which
    // the ingest and read tokens don't carry.
    rule("POST", "/images/{digest}/vulnerabilities", SUPPLYCHAIN),
    rule("POST", "/images/{digest}/sbom", SUPPLYCHAIN),
    rule("GET", "/images/{digest}/vulnerabilities", READ),
    rule("GET", "/images/{digest}/sbom", READ),
    rule("GET", "/images/{digest}/sbom/cyclonedx", READ),
    rule("GET", "/vulnerabilities", READ),
    rule("GET", "/vulnerabilities/{id}/exposure", READ),
    // Export bundle (#1533 P2-4). GET only generates documents, so READ.
    // POST returns the same bundle and records it as the workload's drift
    // baseline: a write that says "this is what the operator accepted", so
    // it takes the operator (admin) token, never the read one.
    rule("GET", "/workloads/{namespace}/{kind}/{name}/export", READ),
    rule("POST", "/workloads/{namespace}/{kind}/{name}/export", ADMIN),
    // Image signatures and attestations (#1533 P2-1).
    rule("POST", "/images/{digest}/attestation", SUPPLYCHAIN),
    rule("GET", "/images/{digest}/attestation", READ),
    rule("GET", "/attestations", READ),
    rule("GET", "/attestations/running", READ),
    rule("GET", "/attestations/policy", READ),
    // ImageTrustPolicy results, from the evaluator (#1533).
    rule("GET", "/image-trust", READ),
    // What the image admission policies warn about; the evaluator reads it.
    rule("GET", "/admission/images", READ),
    // Node catalog (docs/design/node-catalog.md). Claims and uploads take
    // the catalog token, which nothing else carries; the reports are reads.
    rule("POST", "/catalog/claims", CATALOG),
    rule("PUT", "/catalog/claims/{digest}", CATALOG),
    rule("POST", "/catalog/images/{digest}/sbom", CATALOG),
    // Signatures of known malware, from supplychain to the Controllers, and
    // what they found with them.
    rule("POST", "/malware/signatures", SUPPLYCHAIN),
    rule("GET", "/malware/signatures", CATALOG),
    rule("POST", "/malware/scans", CATALOG),
    rule("GET", "/catalog/coverage", READ),
    rule("GET", "/catalog/status", READ),
    // RBAC inventory, from the evaluator (#1533).
    rule("POST", "/rbac/spec", RBAC),
    // The evaluator's other inventories, with the same token.
    rule("POST", "/network/policies", RBAC),
    rule("POST", "/network/outside-access", RBAC),
    rule("POST", "/config/secrets", RBAC),
    rule("POST", "/pod/locations", RBAC),
    rule("POST", "/cloud/cluster", RBAC),
    // Image scans from CI (#1896).
    rule("POST", "/ci/scans", CI),
    rule("GET", "/ci/scans", READ),
    rule("GET", "/ci/scans/{id}", READ),
    // Who read, exported or changed what (access_log.rs): it is about
    // other people, so not for the token everyone in the UI shares.
    rule("GET", "/access-log", AUDIT),
    rule("GET", "/api-key", READ),
    rule("GET", "/api-keys", APIKEYS),
    rule("POST", "/api-keys", APIKEYS),
    rule("DELETE", "/api-keys/{id}", APIKEYS),
    // Who may see what in the UI (ui_roles.rs).
    rule("GET", "/ui-roles", ROLES),
    rule("PUT", "/ui-roles/{name}", ROLES),
    rule("DELETE", "/ui-roles/{name}", ROLES),
    rule("GET", "/scim/v2/Users", SCIM),
    rule("POST", "/scim/v2/Users", SCIM),
    rule("GET", "/scim/v2/Users/{id}", SCIM),
    rule("PUT", "/scim/v2/Users/{id}", SCIM),
    rule("PATCH", "/scim/v2/Users/{id}", SCIM),
    rule("DELETE", "/scim/v2/Users/{id}", SCIM),
    rule("GET", "/scim/v2/Groups", SCIM),
    rule("POST", "/scim/v2/Groups", SCIM),
    rule("GET", "/scim/v2/Groups/{id}", SCIM),
    rule("PUT", "/scim/v2/Groups/{id}", SCIM),
    rule("PATCH", "/scim/v2/Groups/{id}", SCIM),
    rule("DELETE", "/scim/v2/Groups/{id}", SCIM),
    rule("GET", "/scim/v2/ServiceProviderConfig", SCIM),
    rule("GET", "/scim/v2/ResourceTypes", SCIM),
    rule("GET", "/scim/v2/Schemas", SCIM),
    rule("GET", "/scim/people", SCIM),
    // Accepting failures of the compliance report.
    rule("GET", "/compliance/exceptions", READ),
    rule("POST", "/compliance/exceptions", FOLLOWUPS),
    rule("GET", "/compliance/exceptions/{id}", READ),
    rule("POST", "/compliance/exceptions/{id}/comments", FOLLOWUPS),
    rule("POST", "/compliance/exceptions/{id}/withdraw", FOLLOWUPS),
    rule("POST", "/compliance/exceptions/{id}/decision", EXCEPTIONS),
    // Who sees to a finding, and what was said about it.
    rule("GET", "/follow-ups", READ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/follow-ups",
        READ,
    ),
    rule(
        "PUT",
        "/workloads/{namespace}/{kind}/{name}/follow-ups",
        FOLLOWUPS,
    ),
    rule(
        "GET",
        "/workloads/{namespace}/{kind}/{name}/follow-ups/comments",
        READ,
    ),
    rule(
        "POST",
        "/workloads/{namespace}/{kind}/{name}/follow-ups/comments",
        FOLLOWUPS,
    ),
    rule(
        "POST",
        "/workloads/{namespace}/{kind}/{name}/follow-ups/ticket",
        FOLLOWUPS,
    ),
];

/// The declared access for `method` on the registered `pattern`, if any.
pub fn declared_access(method: &Method, pattern: &str) -> Option<Access> {
    ROUTES
        .iter()
        .find(|r| r.pattern == pattern && r.method == method.as_str())
        .map(|r| r.access)
}

/// Env var → the scopes a token from it carries.
const TOKEN_SOURCES: &[(&str, &[Scope])] = &[
    ("BROKER_TOKEN_READ", &[Scope::Read]),
    ("BROKER_TOKEN_INGEST", &[Scope::Ingest, Scope::Read]),
    (
        "BROKER_TOKEN_SUPPLYCHAIN",
        &[Scope::SupplyChain, Scope::Read],
    ),
    ("BROKER_TOKEN_CATALOG", &[Scope::Catalog]),
    ("BROKER_TOKEN_RBAC", &[Scope::Rbac]),
    ("BROKER_TOKEN_CI", &[Scope::Ci]),
    ("BROKER_TOKEN_AUDIT", &[Scope::Audit]),
    ("BROKER_TOKEN_APIKEYS", &[Scope::ApiKeys]),
    ("BROKER_TOKEN_FOLLOWUPS", &[Scope::FollowUps]),
    ("BROKER_TOKEN_EXCEPTIONS", &[Scope::Exceptions]),
    ("BROKER_TOKEN_ROLES", &[Scope::Roles]),
    ("BROKER_TOKEN_SCIM", &[Scope::Scim]),
    (
        "BROKER_TOKEN_ADMIN",
        &[
            Scope::Admin,
            Scope::Read,
            Scope::Ingest,
            Scope::SupplyChain,
            Scope::Catalog,
            Scope::Rbac,
            Scope::Ci,
            Scope::Audit,
            Scope::ApiKeys,
            Scope::FollowUps,
            Scope::Exceptions,
            Scope::Roles,
            Scope::Scim,
        ],
    ),
    // Pre-scopes shared token: exactly what it granted before.
    ("BROKER_AUTH_TOKEN", &[Scope::Read, Scope::Ingest]),
];

/// Tokens shorter than this draw a startup warning.
const MIN_TOKEN_LEN: usize = 16;

#[derive(Clone)]
struct Credential {
    token: Vec<u8>,
    scopes: u16,
}

/// The configured tokens. Cloned into each worker via `app_data`.
#[derive(Clone, Default)]
pub struct AuthConfig {
    credentials: Vec<Credential>,
    /// Env var names that supplied a token, for the startup log.
    sources: Vec<&'static str>,
}

impl AuthConfig {
    /// Read tokens from the environment. Empty or whitespace-only values
    /// count as unset. Errors when two variables carry the same token:
    /// that silently merges their scopes (a read client would gain
    /// ingest), which is a misconfiguration to refuse, not to guess at.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut cfg = AuthConfig::default();
        for (var, scopes) in TOKEN_SOURCES {
            let Some(token) = lookup(var)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
            else {
                continue;
            };
            if let Some(i) = cfg
                .credentials
                .iter()
                .position(|c| ct_eq(&c.token, token.as_bytes()))
            {
                return Err(format!(
                    "{var} and {} hold the same token; each scope needs its own",
                    cfg.sources[i]
                ));
            }
            if token.len() < MIN_TOKEN_LEN {
                warn!(
                    var,
                    "broker auth token is shorter than {MIN_TOKEN_LEN} characters; use `openssl rand -hex 32`"
                );
            }
            cfg.credentials.push(Credential {
                token: token.into_bytes(),
                scopes: scopes.iter().fold(0, |acc, s| acc | s.bit()),
            });
            cfg.sources.push(var);
        }
        Ok(cfg)
    }

    pub fn enabled(&self) -> bool {
        !self.credentials.is_empty()
    }

    /// Whether some configured token carries `scope`. Supply-chain ingest
    /// runs only when one carries `supplychain`, i.e. auth is scoped.
    pub fn configures(&self, scope: Scope) -> bool {
        self.credentials.iter().any(|c| c.scopes & scope.bit() != 0)
    }

    /// Env var names that configured a token (never the tokens).
    pub fn sources(&self) -> &[&'static str] {
        &self.sources
    }

    /// Whether the env var `var` supplied a token.
    pub fn configured_by(&self, var: &str) -> bool {
        self.sources.contains(&var)
    }

    #[cfg(test)]
    fn scopes_for(&self, presented: &[u8]) -> Option<u16> {
        self.granted(presented).map(|g| g.0)
    }

    /// Union of scopes for `presented` and the name of the token, or `None`
    /// if it matches none. No two are the same (see [`Self::from_lookup`]).
    /// Compares against every configured token without short-circuiting,
    /// so the time taken doesn't reveal which (if any) matched.
    fn granted(&self, presented: &[u8]) -> Option<Granted> {
        let mut scopes = 0u16;
        let mut matched = 0u8;
        let mut which = 0usize;
        for (i, c) in self.credentials.iter().enumerate() {
            let hit = ct_eq(&c.token, presented) as u8;
            matched |= hit;
            which |= i & 0usize.wrapping_sub(hit as usize);
            scopes |= c.scopes & 0u16.wrapping_sub(hit.into());
        }
        (matched == 1).then(|| Granted(scopes, credential_name(self.sources[which]), None))
    }
}

/// What the access log calls the token an env var supplied.
fn credential_name(var: &str) -> &'static str {
    match var {
        "BROKER_TOKEN_READ" => "read",
        "BROKER_TOKEN_INGEST" => "ingest",
        "BROKER_TOKEN_SUPPLYCHAIN" => "supplychain",
        "BROKER_TOKEN_CATALOG" => "catalog",
        "BROKER_TOKEN_RBAC" => "rbac",
        "BROKER_TOKEN_CI" => "ci",
        "BROKER_TOKEN_AUDIT" => "audit",
        "BROKER_TOKEN_APIKEYS" => "apikeys",
        "BROKER_TOKEN_FOLLOWUPS" => "followups",
        "BROKER_TOKEN_EXCEPTIONS" => "exceptions",
        "BROKER_TOKEN_ROLES" => "roles",
        "BROKER_TOKEN_SCIM" => "scim",
        "BROKER_TOKEN_ADMIN" => "admin",
        _ => "shared",
    }
}

/// Constant-time equality. Runs over the longer input and folds the
/// length difference into the result, so neither content nor where it
/// first differs leaks through timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u64;
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as u64;
    }
    diff == 0
}

fn bearer(req: &ServiceRequest) -> Option<&[u8]> {
    let value = req.headers().get(header::AUTHORIZATION)?.as_bytes();
    let rest = value
        .strip_prefix(b"Bearer ")
        .or_else(|| value.strip_prefix(b"bearer "))?;
    Some(rest.trim_ascii())
}

fn unauthorized() -> Error {
    actix_web::error::InternalError::from_response(
        "missing or invalid bearer token",
        HttpResponse::Unauthorized()
            .insert_header((header::WWW_AUTHENTICATE, "Bearer"))
            .body("missing or invalid bearer token"),
    )
    .into()
}

fn forbidden(msg: String) -> Error {
    actix_web::error::InternalError::from_response(msg.clone(), HttpResponse::Forbidden().body(msg))
        .into()
}

fn not_found() -> Error {
    actix_web::error::InternalError::from_response("not found", HttpResponse::NotFound().finish())
        .into()
}

/// Scopes the presented token carries, set by [`authenticate`] for
/// [`authorize`] to check, which token it was, and the API key if it was one.
#[derive(Clone)]
struct Granted(u16, &'static str, Option<Arc<Key>>);

/// What the access log needs of a request (access_log.rs). A copy: actix
/// panics when a resource adds its own data to a request someone still holds.
///
/// Dropped before [`Note::ended`] it is logged as abandoned: a caller who hangs
/// up stops the handler, but not a write it has already started.
struct Note {
    log: web::Data<AccessLog>,
    status: StatusCode,
    method: Method,
    pattern: String,
    path: String,
    query: String,
    user: Option<Vec<u8>>,
    component: Option<Vec<u8>>,
    client: String,
    granted: Option<Granted>,
}

impl Note {
    /// `None` when the log is off.
    fn of(req: &ServiceRequest, pattern: &str, granted: Option<Granted>) -> Option<Self> {
        let log = req.app_data::<web::Data<AccessLog>>()?;
        let header = |name: &str| Some(req.headers().get(name)?.as_bytes().to_vec());
        log.enabled().then(|| Note {
            log: log.clone(),
            status: StatusCode::from_u16(ABANDONED).expect("a valid status"),
            method: req.method().clone(),
            pattern: pattern.to_string(),
            path: req.match_info().as_str().to_string(),
            query: req.query_string().to_string(),
            user: match granted.as_ref().and_then(|g| g.2.as_ref()) {
                Some(key) => Some(key.name.clone().into_bytes()),
                None => header(USER_HEADER),
            },
            component: header(COMPONENT_HEADER),
            client: req
                .peer_addr()
                .map_or_else(String::new, |a| a.ip().to_string()),
            granted,
        })
    }

    fn ended(mut self, status: StatusCode) {
        self.status = status;
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.status = StatusCode::INTERNAL_SERVER_ERROR;
        }
        self.log.note(Seen {
            method: &self.method,
            route: &self.pattern,
            path: &self.path,
            query: &self.query,
            status: self.status,
            credential: self.granted.as_ref().map(|g| g.1),
            admin: self
                .granted
                .as_ref()
                .is_some_and(|g| g.1 == Scope::Admin.as_str()),
            user: self.user.as_deref(),
            component: self.component.as_deref(),
            client: std::mem::take(&mut self.client),
        });
    }
}

/// The resource-level middleware every route attaches with
/// `wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"`
/// (or `.wrap(...)` on a builder). The route tests check for exactly
/// this string on every route.
pub const AUTHORIZE_WRAP: &str = "::actix_web::middleware::from_fn(crate::auth::authorize)";

/// App-level half: authentication. Runs BEFORE routing, so it makes no
/// authorisation decision from the path. It only:
///
/// - lets `/health` and `/metrics` through without a token,
/// - answers 404 itself when the path matches no registered pattern,
///   so "no pattern" can never fall through to a handler,
/// - otherwise requires a valid token (401) and records its scopes.
///
/// The path is the one the router matches on (`match_info()`, the
/// requoted path), not the raw request path. The first version of this
/// middleware used `req.match_pattern()`, which before routing falls
/// back to the RAW path: `/pod/traffic/%62atch` matched no pattern there
/// while the router decoded it to `/pod/traffic/batch`, so any valid
/// token reached any handler.
///
/// OPTIONS gets no exemption: real CORS preflights are answered by the
/// Cors middleware outside this one and never get here.
pub async fn authenticate(
    mut req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let Some(cfg) = req.app_data::<web::Data<AuthConfig>>().cloned() else {
        return next.call(req).await;
    };
    if !cfg.enabled() {
        return next.call(req).await;
    }

    let routed_path = req.match_info().as_str().to_owned();
    let Some(pattern) = req.request().resource_map().match_pattern(&routed_path) else {
        return Err(not_found());
    };
    if declared_access(req.method(), &pattern) == Some(Access::Open) {
        // Open for the kubelet and Prometheus. An API key comes from outside,
        // and nobody has checked it here.
        if bearer(&req).is_some_and(|t| t.starts_with(crate::api_keys::PREFIX.as_bytes())) {
            return Err(not_found());
        }
        return next.call(req).await;
    }

    let found = req
        .app_data::<web::Data<ApiKeys>>()
        .and_then(|k| k.find(bearer(&req)?));
    let granted = match found {
        None => bearer(&req).and_then(|t| cfg.granted(t)),
        Some(Found::Nothing) => None,
        Some(Found::Key(key)) => Some(for_key(&mut req, key)),
        Some(Found::TooMany(key, secs)) => {
            let granted = for_key(&mut req, key);
            if let Some(n) = Note::of(&req, &pattern, Some(granted)) {
                n.ended(StatusCode::TOO_MANY_REQUESTS);
            }
            return Err(later(
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests with this API key",
                secs,
            ));
        }
        Some(Found::CannotTell) => {
            return Err(later(
                StatusCode::SERVICE_UNAVAILABLE,
                "API keys cannot be checked right now",
                5,
            ))
        }
    };
    let Some(granted) = granted else {
        if let Some(n) = Note::of(&req, &pattern, None) {
            n.ended(StatusCode::UNAUTHORIZED);
        }
        return Err(unauthorized());
    };
    req.extensions_mut().insert(granted);
    next.call(req).await
}

/// What an API key grants. What the caller says about itself is dropped: the
/// request is the key's, and is limited to the key's namespaces.
fn for_key(req: &mut ServiceRequest, key: Arc<Key>) -> Granted {
    let headers = req.headers_mut();
    headers.remove(USER_HEADER);
    headers.remove(COMPONENT_HEADER);
    headers.remove(crate::namespace_limit::HEADER);
    if let Some(ns) = &key.namespaces {
        // One that is no header is refused as a list that cannot be read.
        let list = header::HeaderValue::from_str(&ns.join(","))
            .unwrap_or_else(|_| header::HeaderValue::from_static(""));
        headers.insert(
            header::HeaderName::from_static(crate::namespace_limit::HEADER),
            list,
        );
    }
    req.extensions_mut().insert(key.clone());
    Granted(Scope::Read.bit(), API_KEY, Some(key))
}

fn later(status: StatusCode, message: &'static str, secs: u64) -> Error {
    actix_web::error::InternalError::from_response(
        message,
        HttpResponse::build(status)
            .insert_header((header::RETRY_AFTER, secs))
            .body(message),
    )
    .into()
}

/// Resource-level half: authorisation. Runs AFTER routing, inside the
/// resource the router actually picked, so `match_pattern()` is that
/// resource's own pattern and cannot disagree with the dispatch.
pub async fn authorize(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let Some(cfg) = req.app_data::<web::Data<AuthConfig>>().cloned() else {
        return limited(req, next).await;
    };
    if !cfg.enabled() {
        return limited(req, next).await;
    }

    let granted = req.extensions().get::<Granted>().cloned();
    let note = Note::of(&req, &req.match_pattern().unwrap_or_default(), granted);
    let result = match check_scope(&req) {
        Ok(()) => limited(req, next).await,
        Err(e) => Err(e),
    };
    if let Some(n) = note {
        n.ended(match &result {
            Ok(res) => res.status(),
            Err(e) => e.as_response_error().status_code(),
        });
    }
    result
}

/// The handler, kept to the namespaces the request is limited to.
async fn limited<B: MessageBody + 'static>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<B>, Error> {
    let limit = crate::namespace_limit::check(&req).await?;
    let mut res = next.call(req).await?;
    if let Some(l) = limit {
        l.seal(&mut res)?;
    }
    Ok(res)
}

/// Whether the request's token may use the route it matched.
fn check_scope(req: &ServiceRequest) -> Result<(), Error> {
    let pattern = req.match_pattern();
    let access = pattern
        .as_deref()
        .and_then(|p| declared_access(req.method(), p));
    let granted = req.extensions().get::<Granted>().map(|g| g.0);

    match access {
        Some(Access::Open) => {}
        Some(Access::Requires(scope)) => {
            // No Granted means authenticate never ran for this request;
            // refuse rather than assume.
            let Some(scopes) = granted else {
                return Err(unauthorized());
            };
            if scopes & scope.bit() == 0 {
                warn!(
                    method = %req.method(),
                    path = %req.path(),
                    required = scope.as_str(),
                    "broker request refused: token lacks the required scope"
                );
                return Err(forbidden(format!(
                    "token lacks the '{}' scope",
                    scope.as_str()
                )));
            }
        }
        None => {
            // A route nobody declared (for this method): refuse it for
            // everyone, admin included, rather than guess.
            error!(
                pattern = pattern.as_deref().unwrap_or("<none>"),
                method = %req.method(),
                "broker route has no declared scope in auth::ROUTES; refusing"
            );
            return Err(forbidden("route has no declared scope".to_string()));
        }
    }

    Ok(())
}

/// The paths the node agents write to.
#[cfg(test)]
pub(crate) fn agent_routes() -> Vec<&'static str> {
    ROUTES
        .iter()
        .filter(|r| matches!(r.access, Access::Requires(Scope::Ingest)))
        .map(|r| r.pattern)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{middleware::from_fn, test as atest, App};

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| owned.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone())
    }

    const READ_TOK: &str = "read-token-0123456789";
    const INGEST_TOK: &str = "ingest-token-0123456789";
    const SC_TOK: &str = "supplychain-token-0123456789";
    const ADMIN_TOK: &str = "admin-token-0123456789";
    const CAT_TOK: &str = "catalog-token-0123456789";
    const RBAC_TOK: &str = "rbac-token-0123456789";
    const CI_TOK: &str = "ci-token-0123456789";
    const AUDIT_TOK: &str = "audit-token-0123456789";
    const KEYS_TOK: &str = "apikeys-token-0123456789";
    const FOLLOW_TOK: &str = "followups-token-0123456789";
    const EXCEPT_TOK: &str = "exceptions-token-0123456789";
    const ROLES_TOK: &str = "roles-token-0123456789";
    const SCIM_TOK: &str = "scim-token-0123456789";

    fn scoped() -> AuthConfig {
        AuthConfig::from_lookup(lookup(&[
            ("BROKER_TOKEN_READ", READ_TOK),
            ("BROKER_TOKEN_INGEST", INGEST_TOK),
            ("BROKER_TOKEN_SUPPLYCHAIN", SC_TOK),
            ("BROKER_TOKEN_CATALOG", CAT_TOK),
            ("BROKER_TOKEN_RBAC", RBAC_TOK),
            ("BROKER_TOKEN_CI", CI_TOK),
            ("BROKER_TOKEN_AUDIT", AUDIT_TOK),
            ("BROKER_TOKEN_APIKEYS", KEYS_TOK),
            ("BROKER_TOKEN_FOLLOWUPS", FOLLOW_TOK),
            ("BROKER_TOKEN_EXCEPTIONS", EXCEPT_TOK),
            ("BROKER_TOKEN_ROLES", ROLES_TOK),
            ("BROKER_TOKEN_SCIM", SCIM_TOK),
            ("BROKER_TOKEN_ADMIN", ADMIN_TOK),
        ]))
        .unwrap()
    }

    #[test]
    fn ct_eq_matches_only_identical_inputs() {
        assert!(ct_eq(b"s3cret-token", b"s3cret-token"));
        assert!(!ct_eq(b"s3cret-token", b"s3cret-toker"));
        assert!(!ct_eq(b"short", b"longer-token"));
        assert!(!ct_eq(b"abc", b"abc\0"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn blank_values_leave_auth_disabled() {
        let cfg = AuthConfig::from_lookup(lookup(&[
            ("BROKER_AUTH_TOKEN", "   "),
            ("BROKER_TOKEN_READ", ""),
        ]))
        .unwrap();
        assert!(!cfg.enabled());
        assert!(!AuthConfig::from_lookup(|_| None).unwrap().enabled());
    }

    #[test]
    fn each_token_carries_its_scopes() {
        let cfg = scoped();
        let s = |t: &str| cfg.scopes_for(t.as_bytes()).unwrap();
        assert_eq!(s(READ_TOK), Scope::Read.bit());
        assert_eq!(s(INGEST_TOK), Scope::Ingest.bit() | Scope::Read.bit());
        assert_eq!(s(SC_TOK), Scope::SupplyChain.bit() | Scope::Read.bit());
        assert_eq!(s(CAT_TOK), Scope::Catalog.bit());
        assert_eq!(s(RBAC_TOK), Scope::Rbac.bit());
        assert_eq!(s(CI_TOK), Scope::Ci.bit());
        assert_eq!(s(AUDIT_TOK), Scope::Audit.bit());
        assert_eq!(s(KEYS_TOK), Scope::ApiKeys.bit());
        assert_eq!(s(FOLLOW_TOK), Scope::FollowUps.bit());
        assert_eq!(s(EXCEPT_TOK), Scope::Exceptions.bit());
        assert_eq!(s(ROLES_TOK), Scope::Roles.bit());
        assert_eq!(s(SCIM_TOK), Scope::Scim.bit());
        assert_eq!(s(ADMIN_TOK), 0b1_1111_1111_1111);
        assert!(cfg.configures(Scope::Catalog));
        assert!(cfg.configured_by("BROKER_TOKEN_CATALOG"));
        assert_eq!(cfg.scopes_for(b"nope"), None);
        assert_eq!(cfg.scopes_for(b""), None);
    }

    #[test]
    fn legacy_shared_token_grants_read_and_ingest_only() {
        let cfg =
            AuthConfig::from_lookup(lookup(&[("BROKER_AUTH_TOKEN", "legacy-token-0123456789")]))
                .unwrap();
        assert!(cfg.enabled());
        let s = cfg.scopes_for(b"legacy-token-0123456789").unwrap();
        assert_eq!(s, Scope::Read.bit() | Scope::Ingest.bit());
        assert_eq!(s & Scope::SupplyChain.bit(), 0);
    }

    #[test]
    fn the_same_token_for_two_scopes_is_refused() {
        let err = AuthConfig::from_lookup(lookup(&[
            ("BROKER_TOKEN_READ", "same-token-0123456789"),
            ("BROKER_TOKEN_INGEST", "same-token-0123456789"),
        ]))
        .err()
        .expect("duplicate tokens must be refused");
        assert!(
            err.contains("BROKER_TOKEN_READ") && err.contains("BROKER_TOKEN_INGEST"),
            "{err}"
        );
    }

    #[test]
    fn from_env_reads_the_process_environment() {
        let _guard = crate::test_support::env_lock();
        let prev = std::env::var("BROKER_TOKEN_READ").ok();
        std::env::set_var("BROKER_TOKEN_READ", "   ");
        assert!(!AuthConfig::from_env()
            .unwrap()
            .sources()
            .contains(&"BROKER_TOKEN_READ"));
        std::env::set_var("BROKER_TOKEN_READ", READ_TOK);
        assert!(AuthConfig::from_env()
            .unwrap()
            .sources()
            .contains(&"BROKER_TOKEN_READ"));
        match prev {
            Some(v) => std::env::set_var("BROKER_TOKEN_READ", v),
            None => std::env::remove_var("BROKER_TOKEN_READ"),
        }
    }

    #[test]
    fn the_route_table_has_no_duplicates() {
        for (i, a) in ROUTES.iter().enumerate() {
            for b in &ROUTES[i + 1..] {
                assert!(
                    !(a.method == b.method && a.pattern == b.pattern),
                    "duplicate route rule {} {}",
                    a.method,
                    a.pattern
                );
            }
        }
    }

    // ---- source scan: every route has a ROUTES entry AND the wrap ------

    struct FoundRoute {
        method: String,
        path: String,
        file: String,
        wrapped: bool,
    }

    /// Every actix route declared in `src`: route attribute macros
    /// (`#[get("..", wrap = "..")]`, `#[actix_web::put(..)]`, ...) and
    /// `web::resource("..")` builders with their `.route(web::<m>())`
    /// verbs and `.wrap(..)`. Paths inside a `web::scope` are relative, so
    /// the check matches them as a suffix of a declared pattern.
    fn routes_in_source() -> Vec<FoundRoute> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            if file == "auth.rs" {
                // This scanner's own string literals look like routes.
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            // Code lines only: comments mention route syntax too.
            let lines: Vec<&str> = src
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with("//"))
                .collect();
            let quoted = |s: &str| s.split('"').nth(1).map(str::to_string);
            let has_authorize = |s: &str| {
                s.contains("from_fn(crate::auth::authorize)")
                    || s.contains("from_fn(api::auth::authorize)")
            };
            for (i, line) in lines.iter().enumerate() {
                for method in ["get", "post", "put", "delete", "patch"] {
                    if line.starts_with(&format!("#[{method}("))
                        || line.starts_with(&format!("#[actix_web::{method}("))
                    {
                        // The attribute may span lines (rustfmt); take it
                        // up to its closing `)]`.
                        let mut attr = String::new();
                        for l in &lines[i..] {
                            attr.push_str(l);
                            if l.ends_with(")]") {
                                break;
                            }
                        }
                        found.push(FoundRoute {
                            method: method.to_uppercase(),
                            path: quoted(&attr).unwrap(),
                            file: file.clone(),
                            wrapped: has_authorize(&attr),
                        });
                    }
                }
                if line.contains("web::resource(\"") {
                    let p = quoted(&line[line.find("web::resource(").unwrap()..]).unwrap();
                    let body: Vec<&str> = lines[i..]
                        .iter()
                        .copied()
                        .take_while(|l| !l.starts_with('}'))
                        .collect();
                    let wrapped = body.iter().any(|l| has_authorize(l));
                    let mut any = false;
                    for next in &body {
                        for method in ["get", "post", "put", "delete", "patch"] {
                            if next.contains(&format!("web::{method}()")) {
                                found.push(FoundRoute {
                                    method: method.to_uppercase(),
                                    path: p.clone(),
                                    file: file.clone(),
                                    wrapped,
                                });
                                any = true;
                            }
                        }
                    }
                    assert!(any, "{file}: resource {p} has no recognisable verb");
                }
            }
        }
        found
    }

    #[test]
    fn every_route_in_the_source_declares_its_access() {
        let found = routes_in_source();
        assert!(
            found.len() >= ROUTES.len(),
            "scan found only {} routes",
            found.len()
        );
        for f in &found {
            assert!(
                ROUTES
                    .iter()
                    .any(|r| r.method == f.method && r.pattern.ends_with(f.path.as_str())),
                "{}: {} {} has no entry in auth::ROUTES. Declare the scope it needs \
                 (read / ingest / supplychain / admin, or Open) before registering it.",
                f.file,
                f.method,
                f.path
            );
            assert!(
                f.wrapped,
                "{}: {} {} lacks the per-route authorisation wrap. Add wrap = \"{}\" \
                 (or .wrap(...) on the resource builder); without it any valid token \
                 of any scope reaches the handler.",
                f.file, f.method, f.path, AUTHORIZE_WRAP
            );
        }
        for r in ROUTES {
            assert!(
                found
                    .iter()
                    .any(|f| f.method == r.method && r.pattern.ends_with(f.path.as_str())),
                "auth::ROUTES has {} {} but no such route exists in the source",
                r.method,
                r.pattern
            );
        }
    }

    // ---- behaviour through the real route registration ----------------

    async fn ok() -> HttpResponse {
        HttpResponse::Ok().body("handler reached")
    }

    fn concrete(pattern: &str) -> String {
        let mut out = String::new();
        let mut in_param = false;
        for ch in pattern.chars() {
            match ch {
                '{' => in_param = true,
                '}' => {
                    in_param = false;
                    out.push('x');
                }
                _ if !in_param => out.push(ch),
                _ => {}
            }
        }
        out
    }

    /// The server's middleware stack (Cors outside authenticate) around
    /// the real `routes::configure`, plus stand-ins for main.rs's
    /// /health and /metrics and one route that is registered but not in
    /// ROUTES.
    macro_rules! app {
        ($cfg:expr) => {
            atest::init_service(
                App::new()
                    .wrap(from_fn(authenticate))
                    .wrap(
                        actix_cors::Cors::default()
                            .allow_any_origin()
                            .allow_any_method()
                            .allow_any_header()
                            .max_age(3600),
                    )
                    .app_data(web::Data::new($cfg))
                    .app_data(web::Data::new(AccessLog::new(true, None, true)))
                    .configure(crate::routes::configure)
                    .service(
                        web::resource("/health")
                            .wrap(from_fn(authorize))
                            .route(web::get().to(ok)),
                    )
                    .service(
                        web::resource("/metrics")
                            .wrap(from_fn(authorize))
                            .route(web::get().to(ok)),
                    )
                    .service(
                        web::resource("/undeclared")
                            .wrap(from_fn(authorize))
                            .route(web::get().to(ok)),
                    ),
            )
            .await
        };
    }

    /// What actix answers itself when no route takes a request: 405 where the
    /// path has a route with another method, else 404. No handler here answers
    /// 405.
    fn no_route(s: StatusCode) -> bool {
        s == StatusCode::NOT_FOUND || s == StatusCode::METHOD_NOT_ALLOWED
    }

    fn request(method: &str, path: &str, token: Option<&str>) -> atest::TestRequest {
        let mut req = atest::TestRequest::default()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path);
        if let Some(t) = token {
            req = req.insert_header((header::AUTHORIZATION, format!("Bearer {t}")));
        }
        req
    }

    /// Status of one request; a middleware refusal comes back as `Err`.
    macro_rules! status_of {
        ($app:expr, $method:expr, $path:expr, $token:expr) => {
            match atest::try_call_service(&$app, request($method, $path, $token).to_request()).await
            {
                Ok(resp) => resp.status(),
                Err(e) => e.as_response_error().status_code(),
            }
        };
    }

    fn allowed(s: StatusCode) -> bool {
        s != StatusCode::UNAUTHORIZED && s != StatusCode::FORBIDDEN && s != StatusCode::NOT_FOUND
    }

    #[actix_web::test]
    async fn every_declared_route_enforces_its_scope() {
        let app = app!(scoped());
        for r in ROUTES {
            let path = concrete(r.pattern);
            let anon = status_of!(app, r.method, &path, None);
            let bad = status_of!(app, r.method, &path, Some("wrong-token-0123456789"));
            let read = status_of!(app, r.method, &path, Some(READ_TOK));
            let ingest = status_of!(app, r.method, &path, Some(INGEST_TOK));
            let sc = status_of!(app, r.method, &path, Some(SC_TOK));
            let cat = status_of!(app, r.method, &path, Some(CAT_TOK));
            let rbac = status_of!(app, r.method, &path, Some(RBAC_TOK));
            let ci = status_of!(app, r.method, &path, Some(CI_TOK));
            let audit = status_of!(app, r.method, &path, Some(AUDIT_TOK));
            let admin = status_of!(app, r.method, &path, Some(ADMIN_TOK));
            let label = format!("{} {}", r.method, r.pattern);
            match r.access {
                Access::Open => {
                    assert!(
                        allowed(anon) && allowed(bad),
                        "{label}: open route refused ({anon}/{bad})"
                    );
                }
                Access::Requires(scope) => {
                    assert_eq!(anon, StatusCode::UNAUTHORIZED, "{label}: no token");
                    assert_eq!(bad, StatusCode::UNAUTHORIZED, "{label}: wrong token");
                    // Handlers here have no DB pool, so "reached" shows
                    // as 400/500 — anything but 401/403/404.
                    assert!(allowed(admin), "{label}: admin refused ({admin})");
                    let expect = |tok_scopes: &[Scope]| tok_scopes.contains(&scope);
                    assert_eq!(
                        allowed(read),
                        expect(&[Scope::Read]),
                        "{label}: read token got {read}"
                    );
                    assert_eq!(
                        allowed(ingest),
                        expect(&[Scope::Ingest, Scope::Read]),
                        "{label}: ingest token got {ingest}"
                    );
                    assert_eq!(
                        allowed(sc),
                        expect(&[Scope::SupplyChain, Scope::Read]),
                        "{label}: supplychain token got {sc}"
                    );
                    assert_eq!(
                        allowed(cat),
                        expect(&[Scope::Catalog]),
                        "{label}: catalog token got {cat}"
                    );
                    assert_eq!(
                        allowed(rbac),
                        expect(&[Scope::Rbac]),
                        "{label}: rbac token got {rbac}"
                    );
                    assert_eq!(
                        allowed(ci),
                        expect(&[Scope::Ci]),
                        "{label}: ci token got {ci}"
                    );
                    assert_eq!(
                        allowed(audit),
                        expect(&[Scope::Audit]),
                        "{label}: audit token got {audit}"
                    );
                    if !allowed(read) {
                        assert_eq!(
                            read,
                            StatusCode::FORBIDDEN,
                            "{label}: valid token, wrong scope"
                        );
                    }
                }
            }
        }
    }

    /// Regression for the review's C1: percent-encoding a character of an
    /// ingest route made the pre-routing check see "no pattern" (raw path)
    /// while the router decoded it and dispatched to the ingest handler,
    /// so a read token could write. Every one of these must be refused
    /// for a read token, and must still route (reach the handler) for an
    /// admin token, proving the decoding really happens.
    #[actix_web::test]
    async fn percent_encoded_paths_get_the_scope_of_the_route_they_decode_to() {
        let app = app!(scoped());
        let cases = [
            ("POST", "/pod/traffic/%62atch"),
            ("POST", "/pod/traffic/%62%61tch"),
            ("POST", "/node/%66acts"),
            ("POST", "/pod/mark%5Fdead"),
            ("POST", "/pod/mark%5fdead"),
            ("POST", "/pod/%73pec"),
            ("POST", "/pod/compute/%62atch"),
            ("POST", "/pod/%63ompute/batch"),
            ("POST", "/seccomp/%64enials"),
            ("POST", "/seccomp/node%2Dstatus"),
            ("PUT", "/seccomp/%63rs/a/b"),
            ("DELETE", "/seccomp/%63rs/a/b"),
            ("POST", "/images/x/%76ulnerabilities"),
            ("POST", "/images/x/%73bom"),
            ("POST", "/catalog/%63laims"),
            ("PUT", "/catalog/claims/%78"),
            ("POST", "/catalog/images/x/%73bom"),
            ("POST", "/%63atalog/images/x/sbom"),
        ];
        for (method, path) in cases {
            let read = status_of!(app, method, path, Some(READ_TOK));
            assert_eq!(
                read,
                StatusCode::FORBIDDEN,
                "{method} {path} with read token"
            );
            let anon = status_of!(app, method, path, None);
            assert_eq!(anon, StatusCode::UNAUTHORIZED, "{method} {path} anonymous");
            let admin = status_of!(app, method, path, Some(ADMIN_TOK));
            assert!(
                allowed(admin),
                "{method} {path} should route for admin, got {admin}"
            );
        }
    }

    #[actix_web::test]
    async fn an_encoded_undeclared_route_is_still_refused_for_admin() {
        let app = app!(scoped());
        for path in [
            "/undeclared",
            "/un%64eclared",
            "/%75ndeclared",
            "/UN%64eclared",
        ] {
            let s = status_of!(app, "GET", path, Some(ADMIN_TOK));
            assert!(
                s == StatusCode::FORBIDDEN || s == StatusCode::NOT_FOUND,
                "GET {path} with admin reached the undeclared handler ({s})"
            );
        }
        assert_eq!(
            status_of!(app, "GET", "/un%64eclared", Some(ADMIN_TOK)),
            StatusCode::FORBIDDEN
        );
    }

    /// Encoded slashes, mixed-case hex and double encoding decode to no
    /// route for the method used (the router keeps %2F and %25 encoded):
    /// 404 for every token, never a handler. Anonymous callers may see
    /// 401 instead where the decoded path matches some route's pattern
    /// for another method (`/pod/traffic/%2562atch` is a valid GET
    /// `/pod/traffic/{name}`); both refuse.
    #[actix_web::test]
    async fn paths_that_decode_to_no_route_are_404_and_never_reach_a_handler() {
        let app = app!(scoped());
        let cases = [
            ("POST", "/pod/traffic%2Fbatch"),
            ("POST", "/pod/traffic%2fbatch"),
            ("POST", "/pod%2Ftraffic%2Fbatch"),
            ("POST", "/pod%2ftraffic/batch"),
            ("POST", "/pod/traffic/%2562atch"),
            ("POST", "/pod/mark%255Fdead"),
            ("POST", "/node%2Ffacts"),
            ("PUT", "/seccomp/crs%2Fa/b"),
            ("GET", "/nope"),
            ("GET", "/%2e%2e/pod/info"),
        ];
        for (method, path) in cases {
            for token in [Some(READ_TOK), Some(INGEST_TOK), Some(ADMIN_TOK)] {
                let s = status_of!(app, method, path, token);
                assert!(no_route(s), "{method} {path} token={token:?}: {s}");
            }
            let anon = status_of!(app, method, path, None);
            assert!(
                no_route(anon) || anon == StatusCode::UNAUTHORIZED,
                "{method} {path} anonymous: {anon}"
            );
        }
    }

    #[actix_web::test]
    async fn auth_disabled_passes_everything_through() {
        let app = app!(AuthConfig::default());
        for r in ROUTES {
            let s = status_of!(app, r.method, &concrete(r.pattern), None);
            if r.access == SUPPLYCHAIN || r.access == CATALOG || r.access == RBAC {
                // The one deliberate exception: supply-chain ingest refuses
                // to run without scoped auth (supplychain::not_scoped), so
                // an open broker can't be fed forged scan results. 503, not
                // 403: the component keeps the payload and retries. The
                // node catalog's writes refuse the same way until its own
                // token is configured (node_catalog::catalog_allowed), and
                // so does the RBAC inventory (rbac_inventory::ingest_allowed).
                assert_eq!(
                    s,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{} {}: supply-chain ingest must refuse with auth disabled",
                    r.method,
                    r.pattern
                );
                continue;
            }
            assert!(
                s != StatusCode::UNAUTHORIZED && s != StatusCode::FORBIDDEN,
                "{} {}: {s} with auth disabled",
                r.method,
                r.pattern
            );
        }
    }

    /// OPTIONS: a CORS preflight is answered by the Cors layer with an
    /// empty body before any auth or handler runs; a bare OPTIONS (not a
    /// preflight) gets no exemption and no route serves it. Neither
    /// reaches a handler.
    #[actix_web::test]
    async fn options_never_reaches_a_handler_or_returns_data() {
        let app = app!(scoped());
        for path in [
            "/pod/traffic/batch",
            "/pod/mark_dead",
            "/pod/info",
            "/undeclared",
        ] {
            let req = atest::TestRequest::default()
                .method(Method::OPTIONS)
                .uri(path)
                .insert_header((header::ORIGIN, "https://evil.example"))
                .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                .to_request();
            let resp = atest::call_service(&app, req).await;
            assert!(
                resp.status().is_success(),
                "preflight {path}: {}",
                resp.status()
            );
            let body = atest::read_body(resp).await;
            assert!(
                body.is_empty(),
                "preflight {path} returned a body: {body:?}"
            );

            assert_eq!(
                status_of!(app, "OPTIONS", path, None),
                StatusCode::UNAUTHORIZED,
                "bare OPTIONS {path} anonymous"
            );
            let with_token = status_of!(app, "OPTIONS", path, Some(ADMIN_TOK));
            assert!(
                no_route(with_token) || with_token == StatusCode::FORBIDDEN,
                "bare OPTIONS {path} with admin: {with_token}"
            );
        }
    }
}
