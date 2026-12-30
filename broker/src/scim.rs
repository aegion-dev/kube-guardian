//! People and groups from the identity provider, by SCIM 2.0 (RFC 7643 and
//! 7644): `/scim/v2/Users` and `/scim/v2/Groups`.
//!
//! The UI server reads them from `GET /scim/people` and uses them for its roles
//! (frontend/people.ts): the groups of a person are those here, and somebody
//! who was deactivated or removed sees nothing from then on, session or not.
//!
//! Kept is what that needs: names, email addresses, whether somebody is active,
//! and groups. Other attributes are taken and dropped. `PATCH` understands the
//! ways Entra ID and Okta write one, which differ from each other and from the
//! RFC's examples.

use std::collections::{BTreeSet, HashMap};

use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpResponse};
use chrono::NaiveDateTime;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Jsonb, Nullable, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tracing::{info, warn};

use crate::auth::AuthConfig;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type Auth = Option<web::Data<AuthConfig>>;

/// A group of all people fits: some providers send the whole list each time.
const BODY_LIMIT: usize = 8 * 1024 * 1024;
const MAX_TEXT: usize = 320;
const MAX_EMAILS: usize = 20;
const MAX_USERS: i64 = 50_000;
const MAX_GROUPS: i64 = 5_000;
const PAGE: i64 = 200;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// What a caller is told: status, `scimType`, text.
#[derive(Debug)]
enum Fail {
    No(StatusCode, &'static str, String),
    Db(Box<dyn std::error::Error + Send + Sync>),
}
impl From<diesel::result::Error> for Fail {
    fn from(e: diesel::result::Error) -> Self {
        Fail::Db(e.into())
    }
}
impl From<diesel::r2d2::PoolError> for Fail {
    fn from(e: diesel::r2d2::PoolError) -> Self {
        Fail::Db(e.into())
    }
}
type Res<T> = Result<T, Fail>;

fn bad(kind: &'static str, text: impl Into<String>) -> Fail {
    Fail::No(StatusCode::BAD_REQUEST, kind, text.into())
}
fn taken(text: &str) -> Fail {
    Fail::No(StatusCode::CONFLICT, "uniqueness", text.into())
}
fn missing() -> Fail {
    Fail::No(
        StatusCode::NOT_FOUND,
        "",
        "there is none with this id".into(),
    )
}

fn send(status: StatusCode, body: &Value) -> HttpResponse {
    HttpResponse::build(status)
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .content_type("application/scim+json")
        .body(body.to_string())
}

fn refuse(status: StatusCode, kind: &str, detail: &str) -> HttpResponse {
    let mut b =
        json!({"schemas": [ERROR], "status": status.as_u16().to_string(), "detail": detail});
    if !kind.is_empty() {
        b["scimType"] = json!(kind);
    }
    send(status, &b)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Email {
    value: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct User {
    user_name: String,
    external_id: Option<String>,
    display_name: Option<String>,
    emails: Vec<Email>,
    active: bool,
}

#[derive(Debug, Clone, Default)]
struct Group {
    display_name: String,
    external_id: Option<String>,
    members: BTreeSet<String>,
}

// ---- reading what is sent -------------------------------------------------

fn text(v: &Value, what: &str) -> Res<String> {
    let s = v.as_str().map(str::trim).unwrap_or_default();
    if s.is_empty() || s.len() > MAX_TEXT || s.chars().any(char::is_control) {
        return Err(bad(
            "invalidValue",
            format!("{what} must be a text of 1 to {MAX_TEXT} bytes"),
        ));
    }
    Ok(s.to_string())
}

fn maybe(v: &Value, what: &str) -> Res<Option<String>> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        v => text(v, what).map(Some),
    }
}

/// Entra ID sends "True" and "False" as text.
fn boolean(v: &Value) -> Res<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(bad("invalidValue", "active must be true or false")),
    }
}

fn list(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(a) => a.iter().collect(),
        Value::Null => Vec::new(),
        one => vec![one],
    }
}

fn email(v: &Value) -> Res<Option<Email>> {
    let (value, kind) = match v {
        Value::Object(o) => (
            field(o, "value").unwrap_or(&Value::Null),
            field(o, "type").and_then(Value::as_str),
        ),
        v => (v, None),
    };
    let kind = kind.map(|k| k.to_lowercase()).filter(|k| k.len() <= 32);
    Ok(maybe(value, "an email address")?.map(|value| Email { value, kind }))
}

/// Attribute names are the same in any case.
fn field<'a>(o: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    o.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

#[derive(Debug, PartialEq)]
struct Path {
    /// In lower case, without the schema in front.
    attr: String,
    /// `[name eq "value"]`
    only: Option<(String, String)>,
}

fn path(raw: &str) -> Res<Path> {
    let no = || bad("invalidPath", "this path is not supported");
    let mut s = raw.trim();
    for schema in [USER, GROUP] {
        if s.get(..schema.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(schema))
        {
            s = s[schema.len()..].trim_start_matches(':');
        }
    }
    let Some((attr, rest)) = s.split_once('[') else {
        return Ok(Path {
            attr: s.to_lowercase(),
            only: None,
        });
    };
    let picked = rest
        .rsplit_once(']')
        .and_then(|(inner, after)| Some((equals(inner)?, after)));
    let Some(((name, value), after)) = picked else {
        // Of an attribute that is not kept, any way to write it is fine.
        let attr = attr.trim().to_lowercase();
        return match attr.as_str() {
            "emails" | "members" => Err(no()),
            _ => Ok(Path {
                attr: format!("{attr}[]"),
                only: None,
            }),
        };
    };
    Ok(Path {
        attr: format!("{}{}", attr.trim(), after.trim()).to_lowercase(),
        only: Some((name, value)),
    })
}

/// `name eq "value"`, the one comparison the identity providers use.
fn equals(s: &str) -> Option<(String, String)> {
    let (name, rest) = s.trim().split_once(char::is_whitespace)?;
    let (op, value) = rest.trim_start().split_once(char::is_whitespace)?;
    let value: String = serde_json::from_str(value.trim()).ok()?;
    (op.eq_ignore_ascii_case("eq") && !value.contains('\0')).then(|| (name.to_lowercase(), value))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Add,
    Replace,
    Remove,
}

/// The operations of a PATCH, one attribute each.
fn operations(body: &Value) -> Res<Vec<(Op, Path, Value)>> {
    let ops = body
        .as_object()
        .and_then(|o| field(o, "Operations"))
        .and_then(Value::as_array)
        .ok_or_else(|| bad("invalidSyntax", "Operations must be a list"))?;
    let mut out = Vec::new();
    for o in ops {
        let o = o
            .as_object()
            .ok_or_else(|| bad("invalidSyntax", "an operation must be an object"))?;
        let name = field(o, "op").and_then(Value::as_str).unwrap_or_default();
        let op = match name.to_lowercase().as_str() {
            "add" => Op::Add,
            "replace" => Op::Replace,
            "remove" => Op::Remove,
            _ => return Err(bad("invalidSyntax", "op must be add, replace or remove")),
        };
        let value = field(o, "value").cloned().unwrap_or(Value::Null);
        match (field(o, "path").and_then(Value::as_str), &value) {
            (Some(p), _) => out.push((op, path(p)?, value)),
            (None, Value::Object(v)) if op != Op::Remove => {
                for (k, v) in v {
                    out.push((op, path(k)?, v.clone()));
                }
            }
            (None, _) => {
                return Err(bad(
                    "noTarget",
                    "an operation needs a path, or an object to set",
                ))
            }
        }
    }
    Ok(out)
}

fn object(body: &Value) -> Res<&Map<String, Value>> {
    body.as_object()
        .ok_or_else(|| bad("invalidSyntax", "the body must be an object"))
}

impl User {
    /// `active`: what somebody is when the body does not say.
    fn from_body(body: &Value, active: bool) -> Res<User> {
        let o = object(body)?;
        let mut u = User {
            active,
            ..User::default()
        };
        let name = field(o, "userName").unwrap_or(&Value::Null);
        u.user_name = text(name, "userName")?;
        for (k, v) in o {
            // An attribute this does not know is no reason to refuse a person.
            if let Ok(p) = path(k) {
                u.set(Op::Replace, &p, v)?;
            }
        }
        Ok(u)
    }

    fn set(&mut self, op: Op, p: &Path, v: &Value) -> Res<()> {
        let gone = op == Op::Remove;
        let v = if gone { &Value::Null } else { v };
        match p.attr.as_str() {
            "username" => self.user_name = text(v, "userName")?,
            "externalid" => self.external_id = maybe(v, "externalId")?,
            "displayname" => self.display_name = maybe(v, "displayName")?,
            // Without a word on it somebody is active; taking it away is not that.
            "active" => self.active = boolean(v)?,
            "emails" | "emails.value" => {
                let kind = match &p.only {
                    None => None,
                    Some((k, value)) if k == "type" => Some(value.to_lowercase()),
                    Some((k, value)) if k == "value" => {
                        self.emails.retain(|e| !e.value.eq_ignore_ascii_case(value));
                        None
                    }
                    Some(_) => {
                        return Err(bad("invalidPath", "emails can be picked by type or value"))
                    }
                };
                let picked = p.only.is_some();
                if let Some(k) = &kind {
                    self.emails.retain(|e| e.kind.as_ref() != Some(k));
                } else if !picked && op != Op::Add {
                    self.emails.clear();
                }
                for e in list(v) {
                    let Some(mut e) = email(e)? else { continue };
                    if kind.is_some() {
                        e.kind.clone_from(&kind);
                    }
                    if !self.emails.contains(&e) {
                        self.emails.push(e);
                    }
                }
                if self.emails.len() > MAX_EMAILS {
                    return Err(bad("tooMany", "a person can have 20 email addresses"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Every name a session of this person could have.
    fn names(&self) -> BTreeSet<String> {
        std::iter::once(&self.user_name)
            .chain(self.emails.iter().map(|e| &e.value))
            .map(|n| n.to_lowercase())
            .collect()
    }
}

fn member_ids(v: &Value) -> Res<Vec<String>> {
    list(v)
        .into_iter()
        .map(|m| match m {
            Value::Object(o) => text(
                field(o, "value").unwrap_or(&Value::Null),
                "a member's value",
            ),
            m => text(m, "a member"),
        })
        .collect()
}

impl Group {
    fn from_body(body: &Value) -> Res<Group> {
        let o = object(body)?;
        let mut g = Group::default();
        let name = field(o, "displayName").unwrap_or(&Value::Null);
        g.display_name = text(name, "displayName")?;
        for (k, v) in o {
            if let Ok(p) = path(k) {
                g.set(Op::Replace, &p, v)?;
            }
        }
        Ok(g)
    }

    fn set(&mut self, op: Op, p: &Path, v: &Value) -> Res<()> {
        let gone = op == Op::Remove;
        match p.attr.as_str() {
            "displayname" if gone => return Err(bad("mutability", "a group needs a displayName")),
            "displayname" => self.display_name = text(v, "displayName")?,
            "externalid" => self.external_id = if gone { None } else { maybe(v, "externalId")? },
            "members" => match (&p.only, op) {
                (Some((k, id)), Op::Remove) if k == "value" => {
                    self.members.remove(id);
                }
                (Some(_), _) => {
                    return Err(bad(
                        "invalidPath",
                        "members can only be picked by value, to remove them",
                    ))
                }
                (None, Op::Remove) if v.is_null() => self.members.clear(),
                // As Entra ID does it: only those.
                (None, Op::Remove) => {
                    for id in member_ids(v)? {
                        self.members.remove(&id);
                    }
                }
                (None, Op::Replace) => self.members = member_ids(v)?.into_iter().collect(),
                (None, Op::Add) => self.members.extend(member_ids(v)?),
            },
            _ => {}
        }
        Ok(())
    }
}

// ---- the database ---------------------------------------------------------

#[derive(QueryableByName)]
struct UserRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    user_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    external_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    display_name: Option<String>,
    #[diesel(sql_type = Jsonb)]
    emails: Value,
    #[diesel(sql_type = Bool)]
    active: bool,
    #[diesel(sql_type = Timestamp)]
    created_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    changed_at: NaiveDateTime,
}

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    external_id: Option<String>,
    #[diesel(sql_type = Timestamp)]
    created_at: NaiveDateTime,
    #[diesel(sql_type = Timestamp)]
    changed_at: NaiveDateTime,
    #[diesel(sql_type = Array<Text>)]
    members: Vec<String>,
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

const GROUPS: &str = "SELECT g.*, ARRAY(SELECT user_id FROM scim_members m \
     WHERE m.group_id = g.id ORDER BY 1) AS members FROM scim_groups g";

fn meta(kind: &str, id: &str, created: NaiveDateTime, changed: NaiveDateTime) -> Value {
    json!({"resourceType": kind, "created": created.and_utc(), "lastModified": changed.and_utc(),
        "location": format!("/scim/v2/{kind}s/{id}")})
}

impl UserRow {
    fn model(&self) -> User {
        User {
            user_name: self.user_name.clone(),
            external_id: self.external_id.clone(),
            display_name: self.display_name.clone(),
            emails: serde_json::from_value(self.emails.clone()).unwrap_or_default(),
            active: self.active,
        }
    }
    fn json(&self) -> Value {
        let mut b = json!({"schemas": [USER], "id": self.id, "userName": self.user_name,
            "active": self.active, "emails": self.emails,
            "meta": meta("User", &self.id, self.created_at, self.changed_at)});
        if let Some(v) = &self.external_id {
            b["externalId"] = json!(v);
        }
        if let Some(v) = &self.display_name {
            b["displayName"] = json!(v);
        }
        b
    }
}

impl GroupRow {
    fn model(&self) -> Group {
        Group {
            display_name: self.display_name.clone(),
            external_id: self.external_id.clone(),
            members: self.members.iter().cloned().collect(),
        }
    }
    fn json(&self, members: bool) -> Value {
        let mut b = json!({"schemas": [GROUP], "id": self.id, "displayName": self.display_name,
            "meta": meta("Group", &self.id, self.created_at, self.changed_at)});
        if let Some(v) = &self.external_id {
            b["externalId"] = json!(v);
        }
        if members {
            b["members"] = self.members.iter().map(|m| json!({"value": m})).collect();
        }
        b
    }
}

fn user(c: &mut PgConnection, id: &str) -> Res<UserRow> {
    sql_query("SELECT * FROM scim_users WHERE id = $1")
        .bind::<Text, _>(id)
        .get_result(c)
        .optional()?
        .ok_or_else(missing)
}

fn group(c: &mut PgConnection, id: &str) -> Res<GroupRow> {
    sql_query(format!("{GROUPS} WHERE g.id = $1"))
        .bind::<Text, _>(id)
        .get_result(c)
        .optional()?
        .ok_or_else(missing)
}

fn count(c: &mut PgConnection, sql: &str, value: &str) -> Res<i64> {
    let n: Count = sql_query(sql).bind::<Text, _>(value).get_result(c)?;
    Ok(n.n)
}

/// One change at a time, and the UI servers see that there was one.
fn changing<T>(c: &mut PgConnection, f: impl FnOnce(&mut PgConnection) -> Res<T>) -> Res<T> {
    c.transaction(|c| {
        sql_query(
            "UPDATE scim_state SET version = version + 1, changed_at = timezone('UTC', now())",
        )
        .execute(c)?;
        f(c)
    })
}

/// Names somebody no longer has. They are refused until somebody has them again.
fn retire(c: &mut PgConnection, names: Vec<String>) -> Res<()> {
    sql_query(
        "INSERT INTO scim_former (name) SELECT unnest($1) \
         ON CONFLICT (name) DO UPDATE SET since = excluded.since",
    )
    .bind::<Array<Text>, _>(names)
    .execute(c)?;
    Ok(())
}

fn save_user(
    c: &mut PgConnection,
    id: Option<&str>,
    before: Option<&User>,
    u: &User,
) -> Res<UserRow> {
    let id = id.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
    let other: Count =
        sql_query("SELECT count(*) AS n FROM scim_users WHERE name_key = $1 AND id <> $2")
            .bind::<Text, _>(u.user_name.to_lowercase())
            .bind::<Text, _>(&id)
            .get_result(c)?;
    if other.n > 0 {
        return Err(taken("there is a person with this userName"));
    }
    let row = sql_query(
        "INSERT INTO scim_users (id, user_name, external_id, display_name, emails, active, name_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO UPDATE SET \
         user_name = excluded.user_name, name_key = excluded.name_key, external_id = excluded.external_id, \
         display_name = excluded.display_name, emails = excluded.emails, \
         active = excluded.active, changed_at = timezone('UTC', now()) RETURNING *",
    )
    .bind::<Text, _>(&id)
    .bind::<Text, _>(&u.user_name)
    .bind::<Nullable<Text>, _>(&u.external_id)
    .bind::<Nullable<Text>, _>(&u.display_name)
    .bind::<Jsonb, _>(json!(u.emails))
    .bind::<Bool, _>(u.active)
    .bind::<Text, _>(u.user_name.to_lowercase())
    .get_result::<UserRow>(c)?;
    if let Some(b) = before {
        retire(c, b.names().difference(&u.names()).cloned().collect())?;
    }
    info!(id = %row.id, active = row.active, "SCIM: person set");
    Ok(row)
}

fn save_group(c: &mut PgConnection, id: Option<&str>, g: &Group) -> Res<GroupRow> {
    let id = id.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
    let other: Count =
        sql_query("SELECT count(*) AS n FROM scim_groups WHERE display_name = $1 AND id <> $2")
            .bind::<Text, _>(&g.display_name)
            .bind::<Text, _>(&id)
            .get_result(c)?;
    if other.n > 0 {
        return Err(taken("there is a group with this displayName"));
    }
    // Roles name a group by either. Whoever can rename one group must not be able
    // to make it pass for another.
    let as_id = uuid::Uuid::parse_str(&g.display_name).is_ok()
        && g.external_id.as_ref() != Some(&g.display_name);
    let mixed: Count = sql_query(
        "SELECT count(*) AS n FROM scim_groups WHERE id <> $1 \
         AND (external_id = $2 OR external_id = $3 OR display_name = $3)",
    )
    .bind::<Text, _>(&id)
    .bind::<Text, _>(&g.display_name)
    .bind::<Nullable<Text>, _>(&g.external_id)
    .get_result(c)?;
    if as_id || mixed.n > 0 {
        return Err(taken(
            "this name or externalId belongs to another group, or the name looks like an id",
        ));
    }
    sql_query(
        "INSERT INTO scim_groups (id, display_name, external_id) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO UPDATE SET display_name = excluded.display_name, \
         external_id = excluded.external_id, changed_at = timezone('UTC', now())",
    )
    .bind::<Text, _>(&id)
    .bind::<Text, _>(&g.display_name)
    .bind::<Nullable<Text>, _>(&g.external_id)
    .execute(c)?;
    let members: Vec<String> = g.members.iter().cloned().collect();
    sql_query("DELETE FROM scim_members WHERE group_id = $1 AND user_id <> ALL ($2)")
        .bind::<Text, _>(&id)
        .bind::<Array<Text>, _>(&members)
        .execute(c)?;
    sql_query(
        "INSERT INTO scim_members (group_id, user_id) \
         SELECT $1, u.id FROM scim_users u WHERE u.id = ANY ($2) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(&id)
    .bind::<Array<Text>, _>(&members)
    .execute(c)?;
    let row = group(c, &id)?;
    if row.members.len() != members.len() {
        // Refusing it all would leave in the group whoever is taken out with it.
        let unknown = members.len() - row.members.len();
        warn!(id = %row.id, unknown, "SCIM: members nobody sent were left out of a group");
    }
    info!(id = %row.id, members = row.members.len(), "SCIM: group set");
    Ok(row)
}

// ---- requests -------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
    excluded_attributes: Option<String>,
}

impl Listing {
    fn members(&self) -> bool {
        !self.excluded_attributes.as_deref().is_some_and(|a| {
            a.split(',')
                .any(|a| a.trim().eq_ignore_ascii_case("members"))
        })
    }
}

/// With auth off everyone would get here, and could make themselves anyone.
fn auth_off(auth: &Auth) -> Option<HttpResponse> {
    (!auth.as_ref().is_some_and(|a| a.enabled())).then(|| {
        refuse(
            StatusCode::FORBIDDEN,
            "",
            "this needs the scim token, and broker auth is off",
        )
    })
}

/// Runs `f` with a connection and answers with what it gives.
async fn run<F>(
    pool: web::Data<DbPool>,
    auth: Auth,
    ok: StatusCode,
    f: F,
) -> actix_web::Result<HttpResponse>
where
    F: FnOnce(&mut PgConnection) -> Res<Value> + Send + 'static,
{
    if let Some(r) = auth_off(&auth) {
        return Ok(r);
    }
    match web::block(move || f(&mut *pool.get()?)).await? {
        Ok(Value::Null) => Ok(HttpResponse::NoContent().finish()),
        Ok(v) => {
            let mut r = send(ok, &v);
            if ok == StatusCode::CREATED {
                let at = v["meta"]["location"].as_str().unwrap_or_default();
                if let Ok(at) = header::HeaderValue::from_str(at) {
                    r.headers_mut().insert(header::LOCATION, at);
                }
            }
            Ok(r)
        }
        Err(Fail::No(status, kind, text)) => Ok(refuse(status, kind, &text)),
        Err(Fail::Db(e)) => Err(crate::db_error_response(e)),
    }
}

/// Any content type: the RFC's own is not one that JSON readers take.
fn parsed(body: &web::Bytes) -> Res<Value> {
    serde_json::from_slice(body).map_err(|_| bad("invalidSyntax", "the body is not JSON"))
}

/// Which rows a filter is about: a condition with `$1`, and its value.
fn condition(filter: Option<&str>, known: &[(&str, &'static str)]) -> Res<(&'static str, String)> {
    let Some(f) = filter.filter(|f| !f.trim().is_empty()) else {
        return Ok(("$1 = ''", String::new()));
    };
    let (attr, value) = path_filter(f).ok_or_else(|| {
        bad(
            "invalidFilter",
            "only `attribute eq \"value\"` is supported",
        )
    })?;
    let (_, sql) = known
        .iter()
        .find(|(k, _)| *k == attr)
        .ok_or_else(|| bad("invalidFilter", "this attribute cannot be searched for"))?;
    Ok((sql, value))
}

/// Also `emails[type eq "work"].value eq "…"`: every address counts the same here.
fn path_filter(f: &str) -> Option<(String, String)> {
    match f.split_once(']') {
        Some((a, rest)) if a.to_lowercase().starts_with("emails[") => {
            equals(rest.trim_start_matches('.')).map(|(_, v)| ("emails.value".into(), v))
        }
        _ => equals(f),
    }
}

fn page(q: &Listing, total: i64, items: Vec<Value>) -> Value {
    json!({"schemas": [LIST], "totalResults": total, "startIndex": q.start_index.unwrap_or(1).max(1),
        "itemsPerPage": items.len(), "Resources": items})
}

async fn list_users(
    pool: web::Data<DbPool>,
    q: web::Query<Listing>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let (sql, mut value) = condition(
            q.filter.as_deref(),
            &[
                ("username", "name_key = $1"),
                ("externalid", "external_id = $1"),
                ("id", "id = $1"),
                ("emails.value", "EXISTS (SELECT 1 FROM jsonb_array_elements(emails) e WHERE lower(e->>'value') = lower($1))"),
            ],
        )?;
        if sql.starts_with("name_key") {
            value = value.to_lowercase();
        }
        let total = count(c, &format!("SELECT count(*) AS n FROM scim_users WHERE {sql}"), &value)?;
        let rows: Vec<UserRow> = sql_query(format!(
            "SELECT * FROM scim_users WHERE {sql} ORDER BY created_at, id LIMIT $2 OFFSET $3"
        ))
        .bind::<Text, _>(&value)
        .bind::<BigInt, _>(q.count.unwrap_or(100).clamp(0, PAGE))
        .bind::<BigInt, _>(q.start_index.unwrap_or(1).max(1) - 1)
        .load(c)?;
        Ok(page(&q, total, rows.iter().map(UserRow::json).collect()))
    })
    .await
}

async fn make_user(
    pool: web::Data<DbPool>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::CREATED, move |c| {
        let u = User::from_body(&parsed(&body)?, true)?;
        changing(c, |c| {
            if count(c, "SELECT count(*) AS n FROM scim_users WHERE $1 = ''", "")? >= MAX_USERS {
                return Err(bad("tooMany", "there are 50,000 people already"));
            }
            Ok(save_user(c, None, None, &u)?.json())
        })
    })
    .await
}

async fn get_user(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(
        pool,
        auth,
        StatusCode::OK,
        move |c| Ok(user(c, &id)?.json()),
    )
    .await
}

async fn put_user(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let body = parsed(&body)?;
        changing(c, |c| {
            let before = user(c, &id)?.model();
            // Silence on it brings nobody back.
            let u = User::from_body(&body, before.active)?;
            Ok(save_user(c, Some(&id), Some(&before), &u)?.json())
        })
    })
    .await
}

async fn patch_user(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let ops = operations(&parsed(&body)?)?;
        changing(c, |c| {
            let before = user(c, &id)?.model();
            let mut u = before.clone();
            for (op, p, v) in &ops {
                u.set(*op, p, v)?;
            }
            Ok(save_user(c, Some(&id), Some(&before), &u)?.json())
        })
    })
    .await
}

async fn drop_user(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        changing(c, |c| {
            let u = user(c, &id)?.model();
            sql_query("DELETE FROM scim_users WHERE id = $1")
                .bind::<Text, _>(id.as_str())
                .execute(c)?;
            retire(c, u.names().into_iter().collect())?;
            info!(id = %id, "SCIM: person removed");
            Ok(Value::Null)
        })
    })
    .await
}

async fn list_groups(
    pool: web::Data<DbPool>,
    q: web::Query<Listing>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let (sql, value) = condition(
            q.filter.as_deref(),
            &[
                ("displayname", "display_name = $1"),
                ("externalid", "external_id = $1"),
                ("id", "id = $1"),
            ],
        )?;
        let total = count(
            c,
            &format!("SELECT count(*) AS n FROM scim_groups WHERE {sql}"),
            &value,
        )?;
        let rows: Vec<GroupRow> = sql_query(format!(
            "{GROUPS} WHERE {sql} ORDER BY g.created_at, g.id LIMIT $2 OFFSET $3"
        ))
        .bind::<Text, _>(&value)
        .bind::<BigInt, _>(q.count.unwrap_or(100).clamp(0, PAGE))
        .bind::<BigInt, _>(q.start_index.unwrap_or(1).max(1) - 1)
        .load(c)?;
        let members = q.members();
        Ok(page(
            &q,
            total,
            rows.iter().map(|g| g.json(members)).collect(),
        ))
    })
    .await
}

async fn make_group(
    pool: web::Data<DbPool>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::CREATED, move |c| {
        let g = Group::from_body(&parsed(&body)?)?;
        changing(c, |c| {
            if count(c, "SELECT count(*) AS n FROM scim_groups WHERE $1 = ''", "")? >= MAX_GROUPS {
                return Err(bad("tooMany", "there are 5,000 groups already"));
            }
            Ok(save_group(c, None, &g)?.json(true))
        })
    })
    .await
}

async fn get_group(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    q: web::Query<Listing>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        Ok(group(c, &id)?.json(q.members()))
    })
    .await
}

async fn put_group(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let g = Group::from_body(&parsed(&body)?)?;
        changing(c, |c| {
            group(c, &id)?;
            Ok(save_group(c, Some(&id), &g)?.json(true))
        })
    })
    .await
}

async fn patch_group(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    body: web::Bytes,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        let ops = operations(&parsed(&body)?)?;
        changing(c, |c| {
            let mut g = group(c, &id)?.model();
            for (op, p, v) in &ops {
                g.set(*op, p, v)?;
            }
            save_group(c, Some(&id), &g)?;
            // Without the group, which can be long.
            Ok(Value::Null)
        })
    })
    .await
}

async fn drop_group(
    pool: web::Data<DbPool>,
    id: web::Path<String>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        changing(c, |c| {
            group(c, &id)?;
            sql_query("DELETE FROM scim_groups WHERE id = $1")
                .bind::<Text, _>(id.as_str())
                .execute(c)?;
            info!(id = %id, "SCIM: group removed");
            Ok(Value::Null)
        })
    })
    .await
}

// ---- what this server can do ----------------------------------------------

async fn config() -> HttpResponse {
    let no = json!({"supported": false});
    send(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true}, "filter": {"supported": true, "maxResults": PAGE},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "changePassword": no, "sort": no, "etag": no,
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Token",
                "description": "The scim key of kguardian's token Secret, as a bearer token"}],
        }),
    )
}

async fn types() -> HttpResponse {
    let of = |name: &str, schema: &str| {
        json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": name, "name": name, "endpoint": format!("/{name}s"), "schema": schema})
    };
    let all = [of("User", USER), of("Group", GROUP)];
    send(
        StatusCode::OK,
        &json!({"schemas": [LIST], "totalResults": 2, "startIndex": 1,
        "itemsPerPage": 2, "Resources": all}),
    )
}

async fn schemas() -> HttpResponse {
    let a = |name: &str, kind: &str, multi: bool, required: bool| {
        json!({"name": name, "type": kind,
        "multiValued": multi, "required": required, "caseExact": false, "mutability": "readWrite",
        "returned": "default", "uniqueness": if required { "server" } else { "none" }})
    };
    let part = |mut v: Value, sub: Vec<Value>| {
        v["subAttributes"] = json!(sub);
        v
    };
    let user = [
        a("userName", "string", false, true),
        a("displayName", "string", false, false),
        a("active", "boolean", false, false),
        part(
            a("emails", "complex", true, false),
            vec![
                a("value", "string", false, false),
                a("type", "string", false, false),
            ],
        ),
    ];
    let group = [
        a("displayName", "string", false, true),
        part(
            a("members", "complex", true, false),
            vec![a("value", "string", false, false)],
        ),
    ];
    send(
        StatusCode::OK,
        &json!({"schemas": [LIST], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
        "Resources": [{"id": USER, "name": "User", "attributes": user},
            {"id": GROUP, "name": "Group", "attributes": group}]}),
    )
}

// ---- for the UI server ----------------------------------------------------

#[derive(Deserialize)]
pub struct Since {
    since: Option<i64>,
}

#[derive(QueryableByName)]
struct State {
    #[diesel(sql_type = BigInt)]
    version: i64,
    #[diesel(sql_type = Nullable<Timestamp>)]
    changed_at: Option<NaiveDateTime>,
}

#[derive(QueryableByName)]
struct Person {
    #[diesel(sql_type = Text)]
    name_key: String,
    #[diesel(sql_type = Array<Text>)]
    emails: Vec<String>,
    #[diesel(sql_type = Bool)]
    active: bool,
    #[diesel(sql_type = Array<Text>)]
    groups: Vec<String>,
}

/// The name, and the id the identity provider has for it.
#[derive(QueryableByName)]
struct GroupName {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    external_id: Option<String>,
}

#[derive(QueryableByName)]
struct Name {
    #[diesel(sql_type = Text)]
    name: String,
}

async fn people(
    pool: web::Data<DbPool>,
    q: web::Query<Since>,
    auth: Auth,
) -> actix_web::Result<HttpResponse> {
    run(pool, auth, StatusCode::OK, move |c| {
        c.build_transaction()
            .repeatable_read()
            .read_only()
            .run(|c| {
                let s: State =
                    sql_query("SELECT version, changed_at FROM scim_state").get_result(c)?;
                if q.since == Some(s.version) {
                    return Ok(json!({"version": s.version, "same": true}));
                }
                let groups: Vec<GroupName> =
                    sql_query("SELECT id, display_name, external_id FROM scim_groups ORDER BY id").load(c)?;
                let place: HashMap<&str, usize> =
                    groups.iter().enumerate().map(|(n, g)| (g.id.as_str(), n)).collect();
                let people: Vec<Person> = sql_query(
                    "SELECT u.name_key, u.active, \
                     ARRAY(SELECT e->>'value' FROM jsonb_array_elements(u.emails) e) AS emails, \
                     ARRAY(SELECT group_id FROM scim_members m WHERE m.user_id = u.id ORDER BY 1) AS groups \
                     FROM scim_users u",
                )
                .load(c)?;
                let people: Vec<Value> = people
                    .into_iter()
                    .map(|p| {
                        let emails: Vec<String> = p.emails.iter().map(|e| e.to_lowercase()).collect();
                        let of: Vec<_> = p.groups.iter().filter_map(|g| place.get(g.as_str())).collect();
                        json!({"userName": p.name_key, "emails": emails, "active": p.active, "groups": of})
                    })
                    .collect();
                let groups: Vec<Vec<&String>> = groups
                    .iter()
                    .map(|g| std::iter::once(&g.display_name).chain(&g.external_id).collect())
                    .collect();
                let former: Vec<Name> = sql_query("SELECT name FROM scim_former").load(c)?;
                let former: Vec<String> = former.into_iter().map(|n| n.name).collect();
                Ok(
                    json!({"version": s.version, "changedAt": s.changed_at.map(|t| t.and_utc()),
                "people": people, "groups": groups, "former": former}),
                )
            })
    })
    .await
}

fn users() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/Users")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(list_users))
        .route(web::post().to(make_user))
}

fn one_user() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/Users/{id}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(get_user))
        .route(web::put().to(put_user))
        .route(web::patch().to(patch_user))
        .route(web::delete().to(drop_user))
}

fn groups() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/Groups")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(list_groups))
        .route(web::post().to(make_group))
}

fn one_group() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/Groups/{id}")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(get_group))
        .route(web::put().to(put_group))
        .route(web::patch().to(patch_group))
        .route(web::delete().to(drop_group))
}

fn about_config() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/ServiceProviderConfig")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(config))
}

fn about_types() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/ResourceTypes")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(types))
}

fn about_schemas() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/v2/Schemas")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(schemas))
}

fn for_the_ui() -> impl actix_web::dev::HttpServiceFactory {
    web::resource("/scim/people")
        .wrap(::actix_web::middleware::from_fn(crate::auth::authorize))
        .app_data(web::PayloadConfig::new(BODY_LIMIT))
        .route(web::get().to(people))
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(users())
        .service(one_user())
        .service(groups())
        .service(one_group())
        .service(about_config())
        .service(about_types())
        .service(about_schemas())
        .service(for_the_ui());
}

#[cfg(test)]
#[path = "scim_tests.rs"]
mod tests;
