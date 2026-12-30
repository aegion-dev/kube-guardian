//! Asking to accept a failure of the compliance report, and deciding on it.
//!
//! Someone asks, with a reason, what is done about it instead, who answers for
//! it and until when. Someone else approves. From then on it is an exception
//! like those of the chart ([`crate::compliance_exceptions`]): the failure is
//! `accepted`, never passing, until its last day ends.
//!
//! What was asked for is never edited, so an approval is for exactly what is
//! shown; to change it, one asks again. Every step and comment stays in its
//! history.
//!
//! Asking takes the token of the follow-ups. Deciding takes one of its own
//! (`exceptions`), which the UI's server uses for people whose role lets them.
//! Both only reach the namespaces of that role (namespace_limit.rs).

use std::collections::BTreeSet;

use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Date, Integer, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::compliance_exceptions::{Exception, Record, Treatment};
use crate::follow_ups::{bad, maybe_utc, odd, plain_text, run, too_long, usable_link, utc};
use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::namespace_limit::Only;
use crate::read_budget::{cost_kib, ReadBudget};
use crate::workload_profile::error;

type DbPool = Pool<ConnectionManager<PgConnection>>;

const MAX_OWNER: usize = 100;
const MAX_NAME: usize = 253;
const MAX_REASON: usize = 500;
const MAX_TEXT: usize = 4000;
const MAX_LIST: i64 = 1000;
const MAX_ENTRIES: i64 = 200;
/// So that a full one can still be decided on and revoked.
const DECISION_ENTRIES: i64 = 10;
/// At once. Each failure is compared with every one in force.
const MAX_WAITING: i64 = 500;
/// In one namespace, or about nodes: one team cannot keep the others from asking.
const MAX_WAITING_THERE: i64 = 50;
/// Asked for there in a day, whatever became of them: withdrawn ones are kept for long.
const MAX_A_DAY: i64 = 100;
const MAX_IN_FORCE: i64 = 1000;
const BODY_LIMIT: usize = 64 * 1024;
/// How long one that was declined or withdrawn stays. One that was approved is
/// evidence and always stays.
const KEEP_DAYS: i32 = 400;
/// How long one that is over stays in the report.
const SHOWN_DAYS: i64 = 30;
/// The mail says which end in this many days.
pub(crate) const SOON_DAYS: i64 = 14;

/// What an organisation decides about all of them.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rules {
    /// How far ahead the last day may be.
    max_days: i64,
    /// Whether someone may approve what they asked for.
    self_approval: bool,
}

impl Rules {
    fn from_env() -> Self {
        let var = |n: &str| std::env::var(n).unwrap_or_default();
        Rules {
            max_days: var("COMPLIANCE_EXCEPTION_MAX_DAYS")
                .trim()
                .parse()
                .ok()
                .filter(|d| (1..=3650).contains(d))
                .unwrap_or(365),
            self_approval: var("COMPLIANCE_SELF_APPROVAL").trim() == "true",
        }
    }
}

const COLUMNS: &str = "a.id, a.pod_namespace AS namespace, a.node, a.workload_kind AS kind, \
    a.workload_name AS name, a.checks, a.treatment, a.reason, a.mitigations, a.evidence_url, \
    a.owner, a.expires, a.state, a.requested_by, a.requested_at, a.approved_by, a.approved_at, \
    a.ended_at";

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct Acceptance {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Nullable<Text>)]
    namespace: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    node: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    kind: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    name: Option<String>,
    #[diesel(sql_type = Array<Text>)]
    checks: Vec<String>,
    #[diesel(sql_type = Text)]
    treatment: String,
    #[diesel(sql_type = Text)]
    reason: String,
    /// Empty: none.
    #[diesel(sql_type = Text)]
    mitigations: String,
    #[diesel(sql_type = Text)]
    evidence_url: String,
    #[diesel(sql_type = Text)]
    owner: String,
    #[diesel(sql_type = Date)]
    expires: NaiveDate,
    /// `requested`, `approved`, `declined`, `withdrawn` or `revoked`. An
    /// approved one whose last day is over goes out as `expired`.
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Text)]
    requested_by: String,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    requested_at: NaiveDateTime,
    /// Empty: nobody has.
    #[diesel(sql_type = Text)]
    approved_by: String,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    approved_at: Option<NaiveDateTime>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    #[serde(serialize_with = "maybe_utc")]
    ended_at: Option<NaiveDateTime>,
}

impl Acceptance {
    fn on_day(mut self, today: NaiveDate) -> Self {
        // One nobody decided on in time has no use any more either.
        if matches!(self.state.as_str(), "approved" | "requested") && self.expires < today {
            self.state = "expired".into();
        }
        self
    }

    fn exception(&self) -> Exception {
        Exception {
            namespace: self.namespace.clone(),
            node: self.node.clone(),
            kind: self.kind.clone(),
            name: self.name.clone(),
            checks: self.checks.clone(),
            reason: self.reason.clone(),
            owner: self.owner.clone(),
            expires: self.expires,
            treatment: Treatment::of(&self.treatment),
            mitigations: Some(self.mitigations.clone()).filter(|m| !m.is_empty()),
            record: Some(Record {
                id: self.id,
                approved_by: self.approved_by.clone(),
            }),
        }
    }
}

#[derive(Debug, QueryableByName, Serialize)]
struct Entry {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    at: NaiveDateTime,
    #[diesel(sql_type = Text)]
    author: String,
    /// `comment`, or `change` for a step.
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    body: String,
}

/// What someone asks for.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Wanted {
    namespace: Option<String>,
    node: Option<String>,
    kind: Option<String>,
    name: Option<String>,
    checks: Vec<String>,
    #[serde(default)]
    treatment: Treatment,
    reason: String,
    #[serde(default)]
    mitigations: String,
    #[serde(default)]
    evidence_url: String,
    owner: String,
    expires: NaiveDate,
}

impl Wanted {
    fn check(mut self, rules: Rules, today: NaiveDate) -> Result<Self, String> {
        for v in [
            &mut self.namespace,
            &mut self.node,
            &mut self.kind,
            &mut self.name,
        ] {
            *v = v.take().map(|s| s.trim().to_string());
            if let Some(s) = v {
                if s.is_empty() || too_long(s, MAX_NAME) || one_line_breaks(s) {
                    return Err("namespace, node, kind and name are names, or left out".into());
                }
            }
        }
        self.owner = self.owner.trim().to_string();
        self.reason = plain_text(&self.reason);
        self.mitigations = plain_text(&self.mitigations);
        self.evidence_url = self.evidence_url.trim().to_string();
        if self.owner.is_empty() || too_long(&self.owner, MAX_OWNER) || one_line_breaks(&self.owner)
        {
            return Err("owner is one line of 1 to 100 characters".into());
        }
        if self.reason.is_empty() || too_long(&self.reason, MAX_REASON) {
            return Err("reason is 1 to 500 characters".into());
        }
        if too_long(&self.mitigations, MAX_TEXT) {
            return Err("mitigations is at most 4000 characters".into());
        }
        if self.treatment == Treatment::Mitigated && self.mitigations.is_empty() {
            return Err("say in mitigations what is done about it instead".into());
        }
        if !self.evidence_url.is_empty() && !usable_link(&self.evidence_url) {
            return Err("evidenceUrl is an http(s) address of at most 1000 characters, without a password in it".into());
        }
        let checks: BTreeSet<String> = std::mem::take(&mut self.checks).into_iter().collect();
        self.checks = checks.into_iter().collect();
        if self.expires < today {
            return Err("expires is in the past".into());
        }
        if self.expires > today + chrono::Duration::days(rules.max_days) {
            return Err(format!(
                "expires is more than {} days ahead, the most that is allowed here (broker.compliance.maxExceptionDays)",
                rules.max_days
            ));
        }
        // What the chart's have to be as well: a scope, and checks that exist.
        match self.exception().problem() {
            Some(p) => Err(p),
            None => Ok(self),
        }
    }

    fn exception(&self) -> Exception {
        Exception {
            namespace: self.namespace.clone(),
            node: self.node.clone(),
            kind: self.kind.clone(),
            name: self.name.clone(),
            checks: self.checks.clone(),
            reason: self.reason.clone(),
            owner: self.owner.clone(),
            expires: self.expires,
            treatment: self.treatment,
            mitigations: Some(self.mitigations.clone()),
            record: None,
        }
    }
}

fn one_line_breaks(s: &str) -> bool {
    s.chars().any(|c| odd(c) || c == '\n')
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    text: String,
}

impl Comment {
    fn check(self) -> Result<String, &'static str> {
        let text = plain_text(&self.text);
        if text.is_empty() || too_long(&text, MAX_TEXT) {
            return Err("text is 1 to 4000 characters");
        }
        Ok(text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Step {
    Approve,
    Decline,
    Revoke,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    decision: Step,
    /// Why. Required unless it is approved.
    #[serde(default)]
    note: String,
}

impl Decision {
    fn check(mut self) -> Result<Self, &'static str> {
        self.note = plain_text(&self.note);
        if too_long(&self.note, MAX_TEXT) {
            return Err("note is at most 4000 characters");
        }
        if self.note.is_empty() && self.decision != Step::Approve {
            return Err("note says why it is declined or revoked");
        }
        Ok(self)
    }
}

// ---------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    namespace: Option<String>,
}

async fn get_all(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    only: Only,
    q: web::Query<ListQuery>,
) -> actix_web::Result<HttpResponse> {
    let _permit = match budget
        .acquire(cost_kib(MAX_LIST, 2 * MAX_TEXT as u64))
        .await
    {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let mut items = run(pool, move |c| list(c, q.namespace.as_deref(), &only)).await?;
    let truncated = items.len() as i64 > MAX_LIST;
    items.truncate(MAX_LIST as usize);
    Ok(HttpResponse::Ok()
        .json(json!({ "items": items, "truncated": truncated, "rules": Rules::from_env() })))
}

/// One, with its history and what it covers now.
async fn get_one(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    only: Only,
    id: web::Path<i64>,
) -> actix_web::Result<HttpResponse> {
    let cost = cost_kib(MAX_ENTRIES + DECISION_ENTRIES, 4 * MAX_TEXT as u64)
        .max(crate::compliance::page_cost());
    let _permit = match budget.acquire(cost).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let id = id.into_inner();
    let found = web::block(
        move || -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
            let mut conn = pool.get()?;
            let Some(item) = one(&mut conn, id, &only)? else {
                return Ok(None);
            };
            let entries: Vec<Entry> = sql_query(
                "SELECT id, at, author, kind, body FROM risk_acceptance_entries \
                 WHERE acceptance_id = $1 ORDER BY id LIMIT $2",
            )
            .bind::<BigInt, _>(id)
            .bind::<BigInt, _>(MAX_ENTRIES + DECISION_ENTRIES)
            .load(&mut conn)?;
            let covers = crate::compliance::failures_of(&mut conn, &item.exception(), Utc::now())?;
            Ok(Some(
                json!({ "item": item, "entries": entries, "covers": covers }),
            ))
        },
    )
    .await?
    .map_err(crate::db_error_response)?;
    Ok(found.map_or_else(not_there, |v| HttpResponse::Ok().json(v)))
}

fn not_there() -> HttpResponse {
    error(
        StatusCode::NOT_FOUND,
        "exception_not_found",
        "there is no such exception",
    )
}

/// Who writes. Nothing here may be anonymous: a second person has to be another.
// Boxed: HttpResponse is large (clippy::result_large_err).
fn writer(req: &HttpRequest) -> Result<String, Box<HttpResponse>> {
    if let Some(r) = crate::follow_ups::auth_off(req) {
        return Err(Box::new(r));
    }
    let by = crate::access_log::reported_user(req);
    if by.is_empty() {
        return Err(Box::new(error(
            StatusCode::FORBIDDEN,
            "nobody",
            "the request does not say who it is from",
        )));
    }
    Ok(by)
}

fn answer(done: Done) -> HttpResponse {
    let (status, code, why) = match done {
        Done::Item(item) => return HttpResponse::Ok().json(json!({ "item": item })),
        Done::Missing => return not_there(),
        Done::Refused(why) => (StatusCode::FORBIDDEN, "not_allowed", why),
        Done::Conflict(why) => (StatusCode::CONFLICT, "conflict", why),
    };
    error(status, code, why)
}

async fn post_request(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    only: Only,
    body: web::Json<Wanted>,
) -> actix_web::Result<HttpResponse> {
    let by = match writer(&req) {
        Ok(by) => by,
        Err(r) => return Ok(*r),
    };
    let w = match body
        .into_inner()
        .check(Rules::from_env(), Utc::now().date_naive())
    {
        Ok(w) => w,
        Err(e) => return Ok(bad(&e)),
    };
    // A node is in no namespace, so it is for people who see all of them.
    if !only.allows(w.namespace.as_deref()) {
        return Ok(answer(Done::Refused(
            "your role does not let you ask for this namespace, or for a node",
        )));
    }
    Ok(answer(run(pool, move |c| ask(c, &w, &by)).await?))
}

async fn post_comment(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    only: Only,
    id: web::Path<i64>,
    body: web::Json<Comment>,
) -> actix_web::Result<HttpResponse> {
    let by = match writer(&req) {
        Ok(by) => by,
        Err(r) => return Ok(*r),
    };
    let text = match body.into_inner().check() {
        Ok(t) => t,
        Err(e) => return Ok(bad(e)),
    };
    let id = id.into_inner();
    let done = run(pool, move |c| comment(c, id, &only, &by, &text)).await?;
    Ok(answer(done))
}

async fn post_withdraw(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    only: Only,
    id: web::Path<i64>,
) -> actix_web::Result<HttpResponse> {
    let by = match writer(&req) {
        Ok(by) => by,
        Err(r) => return Ok(*r),
    };
    let id = id.into_inner();
    let done = run(pool, move |c| withdraw(c, id, &only, &by)).await?;
    Ok(answer(done))
}

async fn post_decision(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    only: Only,
    id: web::Path<i64>,
    body: web::Json<Decision>,
) -> actix_web::Result<HttpResponse> {
    let by = match writer(&req) {
        Ok(by) => by,
        Err(r) => return Ok(*r),
    };
    let d = match body.into_inner().check() {
        Ok(d) => d,
        Err(e) => return Ok(bad(e)),
    };
    let id = id.into_inner();
    let (rules, today) = (Rules::from_env(), Utc::now().date_naive());
    let done = run(pool, move |c| decide(c, id, &only, &by, &d, rules, today)).await?;
    Ok(answer(done))
}

// ---------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------

enum Done {
    Item(Box<Acceptance>),
    Missing,
    Refused(&'static str),
    Conflict(&'static str),
}

/// Those that wait first, then those in force by their last day, then the rest.
fn list(conn: &mut PgConnection, ns: Option<&str>, only: &Only) -> QueryResult<Vec<Acceptance>> {
    let today = Utc::now().date_naive();
    let all: Vec<Acceptance> = sql_query(format!(
        "SELECT {COLUMNS} FROM risk_acceptances a WHERE a.cluster_id = $1 \
             AND ($2 IS NULL OR a.pod_namespace = $2) \
             AND ($3 IS NULL OR a.pod_namespace = ANY($3)) \
         ORDER BY CASE WHEN a.state = 'requested' AND a.expires >= $4 THEN 0 \
                 WHEN a.state = 'approved' AND a.expires >= $4 THEN 1 ELSE 2 END, \
             CASE WHEN a.state = 'approved' AND a.expires >= $4 THEN a.expires END, a.id DESC \
         LIMIT $5"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Text>, _>(ns)
    .bind::<Nullable<Array<Text>>, _>(only.list())
    .bind::<Date, _>(today)
    .bind::<BigInt, _>(MAX_LIST + 1)
    .load(conn)?;
    Ok(all.into_iter().map(|a| a.on_day(today)).collect())
}

fn read(
    conn: &mut PgConnection,
    id: i64,
    only: &Only,
    lock: &str,
) -> QueryResult<Option<Acceptance>> {
    let found: Option<Acceptance> = sql_query(format!(
        "SELECT {COLUMNS} FROM risk_acceptances a WHERE a.cluster_id = $1 AND a.id = $2{lock}"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<BigInt, _>(id)
    .get_result(conn)
    .optional()?;
    // One that may not be seen is not there.
    Ok(found
        .filter(|a| only.allows(a.namespace.as_deref()))
        .map(|a| a.on_day(Utc::now().date_naive())))
}

fn one(conn: &mut PgConnection, id: i64, only: &Only) -> QueryResult<Option<Acceptance>> {
    read(conn, id, only, "")
}

fn again(conn: &mut PgConnection, id: i64) -> QueryResult<Done> {
    let item = one(conn, id, &Only::default())?;
    Ok(item.map_or(Done::Missing, |i| Done::Item(Box::new(i))))
}

/// A line in the history. `false` when it is full.
fn note(
    conn: &mut PgConnection,
    id: i64,
    by: &str,
    kind: &str,
    body: &str,
    most: i64,
) -> QueryResult<bool> {
    sql_query(
        "INSERT INTO risk_acceptance_entries (acceptance_id, author, kind, body) \
         SELECT $1, $2, $3, $4 \
         WHERE (SELECT COUNT(*) FROM risk_acceptance_entries WHERE acceptance_id = $1) < $5",
    )
    .bind::<BigInt, _>(id)
    .bind::<Text, _>(by)
    .bind::<Text, _>(kind)
    .bind::<Text, _>(body)
    .bind::<BigInt, _>(most)
    .execute(conn)
    .map(|n| n > 0)
}

#[derive(QueryableByName)]
struct N {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

/// How many are in force. Held until the end of the transaction, so that two
/// approvals at once both count.
fn in_force(conn: &mut PgConnection) -> QueryResult<i64> {
    sql_query("SELECT pg_advisory_xact_lock(hashtext('risk_acceptances'))").execute(conn)?;
    sql_query(
        "SELECT COUNT(*) AS n FROM risk_acceptances \
         WHERE cluster_id = $1 AND state = 'approved' AND expires >= CURRENT_DATE - 1",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .get_result::<N>(conn)
    .map(|n| n.n)
}

fn ask(conn: &mut PgConnection, w: &Wanted, by: &str) -> QueryResult<Done> {
    conn.transaction(|conn| {
        // Held until the end, so that two at once both count.
        sql_query("SELECT pg_advisory_xact_lock(hashtext('risk_acceptances'))").execute(conn)?;
        #[derive(QueryableByName)]
        struct Waiting {
            #[diesel(sql_type = BigInt)]
            all: i64,
            #[diesel(sql_type = BigInt)]
            there: i64,
            #[diesel(sql_type = BigInt)]
            same: i64,
            #[diesel(sql_type = BigInt)]
            today: i64,
        }
        let n: Waiting = sql_query(
            "SELECT COUNT(*) FILTER (WHERE waits) AS all, \
                 COUNT(*) FILTER (WHERE waits AND there) AS there, \
                 COUNT(*) FILTER (WHERE waits AND there AND node IS NOT DISTINCT FROM $3 \
                     AND workload_kind IS NOT DISTINCT FROM $4 \
                     AND workload_name IS NOT DISTINCT FROM $5 AND checks = $6) AS same, \
                 COUNT(*) FILTER (WHERE there AND requested_at > \
                     timezone('UTC', NOW()) - INTERVAL '1 day') AS today \
             FROM (SELECT *, state = 'requested' AND expires >= $7 AS waits, \
                       pod_namespace IS NOT DISTINCT FROM $2 AS there \
                   FROM risk_acceptances WHERE cluster_id = $1) r",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Nullable<Text>, _>(w.namespace.as_deref())
        .bind::<Nullable<Text>, _>(w.node.as_deref())
        .bind::<Nullable<Text>, _>(w.kind.as_deref())
        .bind::<Nullable<Text>, _>(w.name.as_deref())
        .bind::<Array<Text>, _>(&w.checks)
        .bind::<Date, _>(Utc::now().date_naive())
        .get_result(conn)?;
        if n.same > 0 {
            return Ok(Done::Conflict(
                "the same request already waits for a decision",
            ));
        }
        if n.all >= MAX_WAITING || n.there >= MAX_WAITING_THERE {
            return Ok(Done::Conflict(
                "too many requests wait for a decision already",
            ));
        }
        if n.today >= MAX_A_DAY {
            return Ok(Done::Conflict(
                "too many were asked for there in the last day",
            ));
        }
        #[derive(QueryableByName)]
        struct Id {
            #[diesel(sql_type = BigInt)]
            id: i64,
        }
        let new: Id = sql_query(
            "INSERT INTO risk_acceptances (cluster_id, pod_namespace, node, workload_kind, \
                 workload_name, checks, treatment, reason, mitigations, evidence_url, owner, \
                 expires, requested_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id",
        )
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Nullable<Text>, _>(w.namespace.as_deref())
        .bind::<Nullable<Text>, _>(w.node.as_deref())
        .bind::<Nullable<Text>, _>(w.kind.as_deref())
        .bind::<Nullable<Text>, _>(w.name.as_deref())
        .bind::<Array<Text>, _>(&w.checks)
        .bind::<Text, _>(w.treatment.as_str())
        .bind::<Text, _>(&w.reason)
        .bind::<Text, _>(&w.mitigations)
        .bind::<Text, _>(&w.evidence_url)
        .bind::<Text, _>(&w.owner)
        .bind::<Date, _>(w.expires)
        .bind::<Text, _>(by)
        .get_result(conn)?;
        note(conn, new.id, by, "change", "Asked for it", MAX_ENTRIES)?;
        again(conn, new.id)
    })
}

fn comment(
    conn: &mut PgConnection,
    id: i64,
    only: &Only,
    by: &str,
    text: &str,
) -> QueryResult<Done> {
    conn.transaction(|conn| {
        // Locked, so that two at once do not both see room.
        if read(conn, id, only, " FOR UPDATE")?.is_none() {
            return Ok(Done::Missing);
        }
        if !note(conn, id, by, "comment", text, MAX_ENTRIES)? {
            return Ok(Done::Conflict("there are too many comments on it"));
        }
        again(conn, id)
    })
}

fn same_person(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// End one that is not to be, with its line in the history.
fn end(conn: &mut PgConnection, id: i64, state: &str, by: &str, said: &str) -> QueryResult<Done> {
    sql_query(
        "UPDATE risk_acceptances SET state = $2, ended_at = timezone('UTC', NOW()) WHERE id = $1",
    )
    .bind::<BigInt, _>(id)
    .bind::<Text, _>(state)
    .execute(conn)?;
    // It ends all the same with a history that is full.
    note(conn, id, by, "change", said, MAX_ENTRIES + DECISION_ENTRIES)?;
    again(conn, id)
}

fn withdraw(conn: &mut PgConnection, id: i64, only: &Only, by: &str) -> QueryResult<Done> {
    conn.transaction(|conn| {
        let Some(a) = read(conn, id, only, " FOR UPDATE")? else {
            return Ok(Done::Missing);
        };
        if a.state != "requested" {
            return Ok(Done::Conflict("it does not wait for a decision any more"));
        }
        if !same_person(&a.requested_by, by) {
            return Ok(Done::Refused("only who asked for it can withdraw it"));
        }
        end(conn, id, "withdrawn", by, "Withdrew it")
    })
}

fn decide(
    conn: &mut PgConnection,
    id: i64,
    only: &Only,
    by: &str,
    d: &Decision,
    rules: Rules,
    today: NaiveDate,
) -> QueryResult<Done> {
    let said = |what: &str| match d.note.as_str() {
        "" => what.to_string(),
        n => format!("{what}: {n}"),
    };
    conn.transaction(|conn| {
        let Some(a) = read(conn, id, only, " FOR UPDATE")? else {
            return Ok(Done::Missing);
        };
        match (d.decision, a.state.as_str()) {
            (Step::Revoke, "approved") => end(conn, id, "revoked", by, &said("Revoked it")),
            (Step::Revoke, _) => Ok(Done::Conflict("it is not in force")),
            (Step::Decline, "requested") => end(conn, id, "declined", by, &said("Declined it")),
            (Step::Approve, "requested") => {
                if !rules.self_approval && same_person(&a.requested_by, by) {
                    return Ok(Done::Refused(
                        "someone else has to approve what you asked for",
                    ));
                }
                // The limit may have been lowered since.
                if a.expires > today + chrono::Duration::days(rules.max_days) {
                    return Ok(Done::Conflict(
                        "its last day is further ahead than is allowed now; ask again",
                    ));
                }
                if a.exception().problem().is_some() {
                    return Ok(Done::Conflict(
                        "it names a check this version does not have; ask again",
                    ));
                }
                if in_force(conn)? >= MAX_IN_FORCE {
                    return Ok(Done::Conflict("too many exceptions are in force already"));
                }
                sql_query(
                    "UPDATE risk_acceptances SET state = 'approved', approved_by = $2, \
                         approved_at = timezone('UTC', NOW()) WHERE id = $1",
                )
                .bind::<BigInt, _>(id)
                .bind::<Text, _>(by)
                .execute(conn)?;
                let most = MAX_ENTRIES + DECISION_ENTRIES;
                if !note(conn, id, by, "change", &said("Approved it"), most)? {
                    return Err(diesel::result::Error::RollbackTransaction);
                }
                again(conn, id)
            }
            (Step::Approve, "expired") => Ok(Done::Conflict("its last day is over; ask again")),
            _ => Ok(Done::Conflict("it does not wait for a decision any more")),
        }
    })
}

/// Those that count now, and those that ended lately, for the report.
pub(crate) fn approved(conn: &mut PgConnection, now: DateTime<Utc>) -> QueryResult<Vec<Exception>> {
    let all: Vec<Acceptance> = sql_query(format!(
        "SELECT {COLUMNS} FROM risk_acceptances a WHERE a.cluster_id = $1 \
             AND a.state = 'approved' AND a.expires >= $2 ORDER BY a.id"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Date, _>(now.date_naive() - chrono::Duration::days(SHOWN_DAYS))
    .load(conn)?;
    Ok(all.iter().map(Acceptance::exception).collect())
}

/// How many wait for a decision, and how many end in the next [`SOON_DAYS`]
/// days, in these namespaces.
pub(crate) fn outstanding(
    conn: &mut PgConnection,
    only: Option<&[String]>,
    today: NaiveDate,
) -> QueryResult<(usize, usize)> {
    #[derive(QueryableByName)]
    struct Two {
        #[diesel(sql_type = BigInt)]
        waiting: i64,
        #[diesel(sql_type = BigInt)]
        soon: i64,
    }
    let n: Two = sql_query(
        "SELECT COUNT(*) FILTER (WHERE state = 'requested' AND expires >= $3) AS waiting, \
             COUNT(*) FILTER (WHERE state = 'approved' AND expires BETWEEN $3 AND $4) AS soon \
         FROM risk_acceptances WHERE cluster_id = $1 AND ($2 IS NULL OR pod_namespace = ANY($2))",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Nullable<Array<Text>>, _>(only)
    .bind::<Date, _>(today)
    .bind::<Date, _>(today + chrono::Duration::days(SOON_DAYS))
    .get_result(conn)?;
    Ok((n.waiting as usize, n.soon as usize))
}

pub(crate) fn prune(conn: &mut PgConnection) -> QueryResult<usize> {
    sql_query(
        "DELETE FROM risk_acceptances WHERE (state IN ('declined', 'withdrawn') \
                 AND ended_at < timezone('UTC', NOW()) - make_interval(days => $1)) \
             OR (state = 'requested' AND expires < CURRENT_DATE - $1)",
    )
    .bind::<Integer, _>(KEEP_DAYS)
    .execute(conn)
}

pub fn list_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/compliance/exceptions")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT))
        .route(web::get().to(get_all))
        .route(web::post().to(post_request))
}

pub fn one_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/compliance/exceptions/{id}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(get_one))
}

pub fn comments_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/compliance/exceptions/{id}/comments")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT))
        .route(web::post().to(post_comment))
}

pub fn withdraw_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/compliance/exceptions/{id}/withdraw")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::post().to(post_withdraw))
}

pub fn decision_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/compliance/exceptions/{id}/decision")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT))
        .route(web::post().to(post_decision))
}

#[cfg(test)]
#[path = "risk_acceptance_tests.rs"]
mod tests;
