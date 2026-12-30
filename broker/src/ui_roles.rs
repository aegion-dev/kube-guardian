//! Roles made in the UI: `GET /ui-roles`, `PUT` and `DELETE /ui-roles/{name}`.
//!
//! This only keeps them, with who changed what. What a role means, and whether
//! one is well formed, is the UI server's to say (frontend/roles.ts), which is
//! also who applies them. The token for it is in the UI server's hands only, for
//! people whose role in the chart's values has `editRoles`.
//!
//! Each change is a new row. A change names the row it saw (`was`), so that two
//! people do not undo each other's without noticing.

use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::NaiveDateTime;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::info;

use crate::access_log::{reported_user, tidy};
use crate::auth::AuthConfig;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// At the same time.
const MAX_ROLES: i64 = 100;
const MAX_NAME: usize = 100;
/// 200 namespaces and as many groups and people fit.
const BODY_LIMIT: usize = 64 * 1024;
/// Changes kept, besides the roles there are.
const MAX_HISTORY: i64 = 1000;
/// Changes listed.
const LISTED: i64 = 50;

fn utc<S: serde::Serializer>(t: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    t.and_utc().serialize(s)
}

#[derive(Debug, QueryableByName, Serialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    #[diesel(sql_type = BigInt)]
    id: i64,
    #[diesel(sql_type = Text)]
    name: String,
    /// null: it was removed.
    #[diesel(sql_type = Nullable<Jsonb>)]
    role: Option<Value>,
    #[diesel(sql_type = Text)]
    changed_by: String,
    #[diesel(sql_type = Timestamp)]
    #[serde(serialize_with = "utc")]
    changed_at: NaiveDateTime,
}

/// The newest row of each name, unless that one removed it.
const NOW: &str = "SELECT id, name, role, changed_by, changed_at FROM ( \
     SELECT DISTINCT ON (name) * FROM ui_roles ORDER BY name, id DESC) l \
     WHERE role IS NOT NULL";

#[derive(Deserialize)]
struct Change {
    role: Value,
    /// The id of the role that is changed; none for a new one.
    was: Option<i64>,
}

#[derive(Deserialize)]
struct Was {
    was: i64,
}

enum Done {
    Row(Box<Row>),
    /// Somebody else was faster, or there is one of that name.
    Stale,
    TooMany,
}

fn change(
    conn: &mut PgConnection,
    name: &str,
    role: Option<&Value>,
    was: Option<i64>,
    by: &str,
) -> Result<Done, DbError> {
    conn.transaction(|c| {
        // One change at a time. Reading goes on meanwhile.
        sql_query("LOCK TABLE ui_roles IN SHARE ROW EXCLUSIVE MODE").execute(c)?;
        let now: Vec<Row> = sql_query(NOW).load(c)?;
        if now.iter().find(|r| r.name == name).map(|r| r.id) != was {
            return Ok(Done::Stale);
        }
        if was.is_none() && now.len() as i64 >= MAX_ROLES {
            return Ok(Done::TooMany);
        }
        let row = sql_query(
            "INSERT INTO ui_roles (name, role, changed_by) VALUES ($1, $2, $3) \
             RETURNING id, name, role, changed_by, changed_at",
        )
        .bind::<Text, _>(name)
        .bind::<Nullable<Jsonb>, _>(role)
        .bind::<Text, _>(by)
        .get_result::<Row>(c)?;
        sql_query(format!(
            "DELETE FROM ui_roles WHERE id NOT IN (SELECT id FROM ({NOW}) n) \
             AND id NOT IN (SELECT id FROM ui_roles ORDER BY id DESC LIMIT $1)"
        ))
        .bind::<BigInt, _>(MAX_HISTORY)
        .execute(c)?;
        Ok(Done::Row(Box::new(row)))
    })
}

fn no_store(mut r: HttpResponse) -> HttpResponse {
    let v = header::HeaderValue::from_static("no-store");
    r.headers_mut().insert(header::CACHE_CONTROL, v);
    r
}

fn problem(status: StatusCode, code: &str, message: &str) -> HttpResponse {
    crate::workload_profile::error(status, code, message)
}

fn answer(done: Done) -> HttpResponse {
    match done {
        Done::Row(r) => {
            info!(role = %r.name, by = %r.changed_by, removed = r.role.is_none(), "UI role changed");
            no_store(HttpResponse::Ok().json(json!({ "item": r })))
        }
        Done::Stale => problem(
            StatusCode::CONFLICT,
            "changed",
            "somebody else changed this role meanwhile, or there is one of that name: look at it again",
        ),
        Done::TooMany => problem(
            StatusCode::CONFLICT,
            "too_many",
            "there are 100 roles already: remove one first",
        ),
    }
}

type Auth = Option<web::Data<AuthConfig>>;

/// With auth off the middleware lets everyone through, and a role written then
/// would count once it is on.
fn auth_off(auth: &Auth) -> Option<HttpResponse> {
    (!auth.as_ref().is_some_and(|a| a.enabled())).then(|| {
        problem(
            StatusCode::FORBIDDEN,
            "auth_disabled",
            "roles need the roles or admin token, and broker auth is off",
        )
    })
}

async fn list(pool: web::Data<DbPool>, auth: Auth) -> actix_web::Result<HttpResponse> {
    if let Some(r) = auth_off(&auth) {
        return Ok(r);
    }
    let (items, history) = web::block(move || -> Result<(Vec<Row>, Vec<Row>), DbError> {
        let mut conn = pool.get()?;
        Ok((
            sql_query(format!("{NOW} ORDER BY name")).load(&mut conn)?,
            sql_query("SELECT * FROM ui_roles ORDER BY id DESC LIMIT $1")
                .bind::<BigInt, _>(LISTED)
                .load(&mut conn)?,
        ))
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(no_store(
        HttpResponse::Ok().json(json!({ "items": items, "history": history })),
    ))
}

async fn put(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    name: web::Path<String>,
    body: web::Json<Change>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    if let Some(r) = auth_off(&auth) {
        return Ok(r);
    }
    let (name, body) = (name.into_inner(), body.into_inner());
    if name.is_empty() || name != tidy(&name, MAX_NAME) || name.contains('/') {
        return Ok(problem(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "a name has up to 100 bytes, no / and nothing that cannot be seen",
        ));
    }
    if body.role.get("name").and_then(Value::as_str) != Some(name.as_str()) {
        return Ok(problem(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "role must be an object with the name that is in the path",
        ));
    }
    let by = reported_user(&req);
    let done =
        web::block(move || change(&mut *pool.get()?, &name, Some(&body.role), body.was, &by))
            .await?
            .map_err(crate::db_error_response)?;
    Ok(answer(done))
}

async fn remove(
    req: HttpRequest,
    pool: web::Data<DbPool>,
    name: web::Path<String>,
    query: web::Query<Was>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    if let Some(r) = auth_off(&auth) {
        return Ok(r);
    }
    let by = reported_user(&req);
    let was = query.was;
    let done = web::block(move || change(&mut *pool.get()?, &name, None, Some(was), &by))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(answer(done))
}

pub fn roles_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/ui-roles")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .route(web::get().to(list))
}

pub fn role_resource() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/ui-roles/{name}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::JsonConfig::default().limit(BODY_LIMIT))
        .route(web::put().to(put))
        .route(web::delete().to(remove))
}

#[cfg(test)]
#[path = "ui_roles_tests.rs"]
mod tests;
