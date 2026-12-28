//! Secrets in ConfigMaps: ingest, storage and read.
//!
//! The evaluator searches the ConfigMaps that running pods use and POSTs, per
//! namespace, the names of the settings that hold a password, key or token to
//! `/config/secrets`. The values stay with it. The workload profile shows the
//! result as `configSecrets` and the compliance report reads it.
//!
//! What was not reported, or not recently, is `unknown`.

use actix_web::{post, web, Error, HttpRequest, HttpResponse};
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, Double, Jsonb, Text, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::{clamp, ingest_allowed, not_configured, REFRESH_SECS};

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Older reports are not trusted. The evaluator posts at least every 15 min.
const STALE_SECS: i64 = 3600;
const MAX_GROUPS: usize = 2_000;
const MAX_PODS: usize = 20_000;
/// Entries per group, and in the answer about one workload.
const MAX_FOUND: usize = 20;
/// Read-budget charge for one workload's groups.
pub const READ_COST_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub pods: Vec<String>,
    /// Required: a report that does not say what was found is not a clean one.
    pub found: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Ingest {
    pub namespace: String,
    pub groups: Vec<Group>,
}

/// The namespace and what is stored for it. Pods over the bounds are left
/// out, so they read as not reported.
fn sanitise(i: Ingest) -> Option<(String, Vec<Group>)> {
    let ns = clamp(i.namespace.trim());
    if ns.is_empty() {
        return None;
    }
    let mut left = MAX_PODS;
    let groups = i
        .groups
        .into_iter()
        .take(MAX_GROUPS)
        .map(|g| {
            let pods: Vec<String> = g.pods.iter().take(left).map(|p| clamp(p)).collect();
            left -= pods.len();
            Group {
                pods,
                found: g.found.iter().take(MAX_FOUND).map(|f| clamp(f)).collect(),
            }
        })
        .filter(|g| !g.pods.is_empty())
        .collect();
    Some((ns, groups))
}

fn upsert(conn: &mut PgConnection, ns: &str, groups: &[Group]) -> Result<usize, DbError> {
    Ok(sql_query(
        "INSERT INTO config_secrets (cluster_id, namespace, groups, updated_at) \
         VALUES ($1, $2, $3, timezone('UTC', NOW())) \
         ON CONFLICT (cluster_id, namespace) DO UPDATE SET \
             groups = EXCLUDED.groups, updated_at = EXCLUDED.updated_at \
         WHERE config_secrets.groups IS DISTINCT FROM EXCLUDED.groups \
            OR config_secrets.updated_at < EXCLUDED.updated_at - make_interval(secs => $4)",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Jsonb, _>(json!(groups))
    .bind::<Double, _>(REFRESH_SECS as f64)
    .execute(conn)?)
}

/// Takes the `rbac` token, the evaluator's own, and is refused without scoped
/// auth: on an open broker any pod could report itself clean.
#[post(
    "/config/secrets",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_config_secrets(
    req: HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<Ingest>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    if !ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let Some((ns, groups)) = sanitise(body?.into_inner()) else {
        return Ok(HttpResponse::Ok().json(json!({ "upserted": 0 })));
    };
    let written = web::block(move || {
        let mut conn = pool.get()?;
        upsert(&mut conn, &ns, &groups)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(json!({ "upserted": written })))
}

/// What was read for one workload.
#[derive(Debug, Clone)]
pub struct Read {
    pub found: BTreeSet<String>,
    /// Whether every live pod was reported on.
    pub complete: bool,
    pub updated_at: NaiveDateTime,
}

pub fn read(
    conn: &mut PgConnection,
    ns: &str,
    live_pods: &[String],
) -> Result<Option<Read>, DbError> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Jsonb)]
        groups: Value,
        #[diesel(sql_type = Timestamp)]
        updated_at: NaiveDateTime,
    }
    // Only the workload's own pods leave the database.
    let row: Option<R> = sql_query(
        "SELECT c.updated_at, COALESCE(( \
             SELECT jsonb_agg(jsonb_set(g, '{pods}', m.pods)) \
             FROM jsonb_array_elements(c.groups) g, \
                  LATERAL (SELECT jsonb_agg(p) AS pods \
                           FROM jsonb_array_elements_text(g -> 'pods') p WHERE p = ANY($3)) m \
             WHERE m.pods IS NOT NULL), '[]'::jsonb) AS groups \
         FROM config_secrets c WHERE c.cluster_id = $1 AND c.namespace = $2",
    )
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(ns)
    .bind::<Array<Text>, _>(live_pods)
    .get_result(conn)
    .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let groups: Vec<Group> = serde_json::from_value(row.groups)?;
    let reported: usize = groups.iter().map(|g| g.pods.len()).sum();
    Ok(Some(Read {
        found: groups.into_iter().flat_map(|g| g.found).collect(),
        // The caller reads at most PODS_MAX pods: at the limit there may be more.
        complete: reported == live_pods.len()
            && (live_pods.len() as i64) < crate::workload_profile::PODS_MAX,
        updated_at: row.updated_at,
    }))
}

/// `configSecrets` in the profile.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `ConfigMap app: DB_PASSWORD`.
    pub found: Vec<String>,
    /// Why an empty `found` does not mean there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<&'static str>,
    pub reported_at: DateTime<Utc>,
}

pub fn view(r: &Read, now: DateTime<Utc>) -> View {
    let at = r.updated_at.and_utc();
    let stale = (now - at).num_seconds() > STALE_SECS;
    let mut found: Vec<String> = r.found.iter().filter(|_| !stale).cloned().collect();
    if found.len() > MAX_FOUND {
        let more = found.len() - MAX_FOUND + 1;
        found.truncate(MAX_FOUND - 1);
        found.push(format!("{more} more"));
    }
    View {
        found,
        gap: if stale {
            Some("ConfigMaps were not reported on in the last hour")
        } else if !r.complete {
            Some("not all of its running pods have been reported on yet")
        } else {
            None
        },
        reported_at: at,
    }
}

/// The profile's finding, on the pod security dimension like the one about
/// secrets in the pod's own settings.
pub(crate) fn finding(v: &View) -> Option<crate::workload_profile::Finding> {
    if v.found.is_empty() {
        return None;
    }
    Some(crate::workload_profile::mk_finding(
        "podSecurity",
        "podSecurity.configMapSecrets".into(),
        "high",
        None,
        "Its ConfigMaps hold secrets in plain text".into(),
        format!(
            "{}. ConfigMaps are not protected like Secrets: far more accounts can usually read them. Replace the values, then give the new ones as a Secret.",
            v.found.join(", ")
        ),
    ))
}

pub(crate) const PRUNE_SQL: &str = "WITH expired AS (\
         SELECT cluster_id, namespace FROM config_secrets \
         WHERE updated_at < timezone('UTC', NOW()) - $1::interval \
         ORDER BY updated_at LIMIT $2 \
     ) \
     DELETE FROM config_secrets c USING expired e \
     WHERE c.cluster_id = e.cluster_id AND c.namespace = e.namespace";

#[cfg(test)]
mod tests {
    use super::*;

    fn read_of(found: &[&str], complete: bool, age: i64) -> Read {
        Read {
            found: found.iter().map(|s| s.to_string()).collect(),
            complete,
            updated_at: (Utc::now() - chrono::Duration::seconds(age)).naive_utc(),
        }
    }

    /// The evaluator's test posts this same file.
    #[test]
    fn the_evaluators_post_is_parsed_in_full() {
        let raw = include_str!("../../test/fixtures/contracts/config-secrets-post.json");
        let (ns, groups) = sanitise(serde_json::from_str(raw).unwrap()).unwrap();
        assert_eq!((ns.as_str(), groups.len()), ("shop", 2));
        assert_eq!(groups[0].found.len(), 2);
        assert_eq!(groups[1].pods, ["web-1", "web-2"]);
        // Silence about what was found is not a clean report.
        assert!(serde_json::from_str::<Ingest>(&raw.replace("found", "seen")).is_err());
    }

    #[test]
    fn a_report_is_bounded() {
        let g = |n: usize| Group {
            pods: (0..n).map(|i| format!("p{i}")).collect(),
            found: vec!["x".repeat(5_000); MAX_FOUND * 2],
        };
        let i = |groups| Ingest {
            namespace: " a ".into(),
            groups,
        };
        let (ns, got) = sanitise(i(vec![g(MAX_PODS), g(1)])).unwrap();
        assert_eq!((ns.as_str(), got.len()), ("a", 1));
        assert_eq!(got[0].found.len(), MAX_FOUND);
        assert!(got[0].found[0].len() < 400);
        assert!(sanitise(Ingest {
            namespace: " ".into(),
            groups: vec![]
        })
        .is_none());
    }

    #[test]
    fn an_empty_answer_counts_only_when_it_is_complete_and_recent() {
        let now = Utc::now();
        assert_eq!(view(&read_of(&[], true, 0), now).gap, None);
        assert!(view(&read_of(&[], false, 0), now).gap.is_some());
        let old = view(&read_of(&["ConfigMap a: X"], true, STALE_SECS + 5), now);
        assert!(old.gap.is_some() && old.found.is_empty() && finding(&old).is_none());
        let hit = view(&read_of(&["ConfigMap a: X"], false, 0), now);
        assert!(finding(&hit).unwrap().detail.contains("ConfigMap a: X"));
        let many: Vec<String> = (0..30).map(|i| format!("{i:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let v = view(&read_of(&many, true, 0), now).found;
        assert_eq!((v.len(), v[MAX_FOUND - 1].as_str()), (20, "11 more"));
    }
}
