//! RBAC over-permission inventory: ingest, storage and read (#1533, rbac
//! dimension).
//!
//! The evaluator resolves, for each ServiceAccount a workload runs as, the
//! roles bound to it — its RoleBindings and ClusterRoleBindings, and the Roles
//! and ClusterRoles they name — and POSTs them to `/rbac/spec`. The broker
//! stores one row per `(cluster, namespace, ServiceAccount)` in
//! `rbac_service_account_permissions`; the rbac dimension
//! ([`crate::workload_profile`]) reads the row for the workload's
//! ServiceAccount and runs the pure over-permission analyser
//! ([`crate::rbac_analysis`]) over it.
//!
//! Like image inventory, every stored string is sanitised at ingest: control
//! characters are neutralised (a NUL would abort the jsonb write) and the
//! lists and string lengths are bounded. Those bounds multiply, so the row as a
//! whole is also held to [`MAX_ROW_BYTES`], which is what the read budget
//! charges. A row that lost anything to a bound is marked `truncated`, and the
//! dimension never reports it as `ok`.

use crate::rbac_analysis::{BoundRole, PolicyRule};
use chrono::NaiveDateTime;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text, Timestamp};
use serde::{Deserialize, Serialize};

type DbError = Box<dyn std::error::Error + Send + Sync>;

/// Upsert refreshes a row only once its stored copy is older than this, or its
/// `bound_roles` changed — so a re-post of an unchanged binding every reconcile
/// does not churn the row. Mirrors image inventory's refresh window.
pub const REFRESH_SECS: i64 = 300;

/// At most this many bound roles per ServiceAccount are stored. A ServiceAccount
/// with more than this is pathological; the first N (as received) are kept.
pub const MAX_BOUND_ROLES: usize = 128;
/// At most this many PolicyRules per role.
pub const MAX_RULES_PER_ROLE: usize = 256;
/// At most this many entries per rule list (verbs / resources / apiGroups /
/// resourceNames / nonResourceURLs).
pub const MAX_ENTRIES_PER_LIST: usize = 128;
/// Longest stored string (a DNS-subdomain role name, or a `resource/subresource`
/// token, both well under this).
pub const MAX_STRING_LEN: usize = 316;

/// Most serialised bytes of `bound_roles` stored for one ServiceAccount. Roles
/// that do not fit are dropped whole and the row is marked truncated.
pub const MAX_ROW_BYTES: usize = 128 * 1024;

/// The ingest body the evaluator POSTs to `/rbac/spec`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RbacSpecIngest {
    pub service_account: ServiceAccountRef,
    #[serde(default)]
    pub bound_roles: Vec<BoundRole>,
    /// The sender already left grants out to fit the request.
    #[serde(default)]
    pub truncated: bool,
}

/// Whether RBAC posts are accepted: only when some token carries the `rbac`
/// scope, i.e. auth is on and scoped.
pub fn ingest_allowed(cfg: Option<&crate::auth::AuthConfig>) -> bool {
    cfg.is_some_and(|c| c.enabled() && c.configures(crate::auth::Scope::Rbac))
}

pub fn not_configured() -> actix_web::HttpResponse {
    actix_web::HttpResponse::ServiceUnavailable()
        .insert_header(("Retry-After", "60"))
        .body(
            "the RBAC inventory requires scoped broker auth: set BROKER_TOKEN_RBAC \
             (chart: broker.auth.keys.rbac) and give the evaluator that token",
        )
}

/// The ServiceAccount the bound roles belong to.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountRef {
    pub namespace: String,
    pub name: String,
}

/// A sanitised, storable row. `bound_roles` is the JSON the analyser consumes.
#[derive(Debug, Clone, PartialEq)]
pub struct RbacRow {
    pub cluster_id: String,
    pub namespace: String,
    pub service_account: String,
    pub bound_roles: serde_json::Value,
    /// The sanitiser dropped roles/rules/entries over the stored bounds, so
    /// this row is an incomplete view of the ServiceAccount's grants.
    pub truncated: bool,
}

/// A row read back for the dimension: the ServiceAccount, its bound roles and
/// when the row was last refreshed.
#[derive(Debug, Clone, QueryableByName, PartialEq)]
pub struct RbacReadRow {
    #[diesel(sql_type = Text)]
    pub service_account: String,
    #[diesel(sql_type = Jsonb)]
    pub bound_roles: serde_json::Value,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    pub truncated: bool,
    #[diesel(sql_type = Timestamp)]
    pub updated_at: NaiveDateTime,
}

fn neutralise_controls(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// Neutralise control characters and clamp to `MAX_STRING_LEN` bytes at a char
/// boundary. Never drops the value: a clamped identifier is still a (failing)
/// identifier, where dropping it could turn a dangerous grant into "absent".
pub(crate) fn clamp(s: &str) -> String {
    let s = neutralise_controls(s);
    if s.len() <= MAX_STRING_LEN {
        return s;
    }
    let mut end = MAX_STRING_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Clamp a list to `MAX_ENTRIES_PER_LIST` entries, each clamped. Sets
/// `truncated` when entries were dropped, so a dropped verb or resource can
/// never masquerade as a complete, clean rule.
fn clamp_list(mut v: Vec<String>, truncated: &mut bool) -> Vec<String> {
    if v.len() > MAX_ENTRIES_PER_LIST {
        *truncated = true;
        v.truncate(MAX_ENTRIES_PER_LIST);
    }
    v.into_iter().map(|s| clamp(&s)).collect()
}

fn sanitise_rule(r: PolicyRule, truncated: &mut bool) -> PolicyRule {
    PolicyRule {
        api_groups: clamp_list(r.api_groups, truncated),
        resources: clamp_list(r.resources, truncated),
        verbs: clamp_list(r.verbs, truncated),
        resource_names: clamp_list(r.resource_names, truncated),
        non_resource_urls: clamp_list(r.non_resource_urls, truncated),
    }
}

fn sanitise_role(mut br: BoundRole, truncated: &mut bool) -> BoundRole {
    if br.rules.len() > MAX_RULES_PER_ROLE {
        *truncated = true;
        br.rules.truncate(MAX_RULES_PER_ROLE);
    }
    BoundRole {
        kind: br.kind,
        role: clamp(&br.role),
        binding: clamp(&br.binding),
        cluster_wide: br.cluster_wide,
        rules: br
            .rules
            .into_iter()
            .map(|r| sanitise_rule(r, truncated))
            .collect(),
    }
}

/// Build a storable row from an ingest body, or `None` when the ServiceAccount
/// reference is empty (the PK would be blank — mirrors the `/pod/spec` guard on
/// an empty pod name). Pure.
///
/// `truncated` is set when any bound role, rule or list entry was dropped to
/// fit the stored bounds: the dimension treats a truncated row as an
/// incomplete view (never a clean `ok`), because a dropped verb or resource
/// could hide a dangerous grant.
pub fn row_from_post(cluster_id: &str, mut ingest: RbacSpecIngest) -> Option<RbacRow> {
    let namespace = ingest.service_account.namespace.trim().to_string();
    let service_account = ingest.service_account.name.trim().to_string();
    if namespace.is_empty() || service_account.is_empty() {
        return None;
    }
    let mut truncated = ingest.truncated;
    if ingest.bound_roles.len() > MAX_BOUND_ROLES {
        truncated = true;
        ingest.bound_roles.truncate(MAX_BOUND_ROLES);
    }
    let mut bound: Vec<serde_json::Value> = Vec::new();
    let mut bytes = "[]".len();
    for br in ingest.bound_roles {
        let role = serde_json::json!(sanitise_role(br, &mut truncated));
        let cost = role.to_string().len() + ",".len();
        if bytes + cost > MAX_ROW_BYTES {
            truncated = true;
            continue;
        }
        bytes += cost;
        bound.push(role);
    }
    let bound_roles = serde_json::Value::Array(bound);
    Some(RbacRow {
        cluster_id: clamp(cluster_id),
        namespace: clamp(&namespace),
        service_account: clamp(&service_account),
        bound_roles,
        truncated,
    })
}

const UPSERT_SQL: &str = "\
INSERT INTO rbac_service_account_permissions \
    (cluster_id, namespace, service_account, bound_roles, truncated, updated_at) \
VALUES ($1, $2, $3, $4, $5, timezone('UTC', NOW())) \
ON CONFLICT (cluster_id, namespace, service_account) \
DO UPDATE SET \
    bound_roles = EXCLUDED.bound_roles, \
    truncated = EXCLUDED.truncated, \
    updated_at = EXCLUDED.updated_at \
WHERE rbac_service_account_permissions.updated_at \
        < EXCLUDED.updated_at - make_interval(secs => $6) \
   OR rbac_service_account_permissions.bound_roles \
        IS DISTINCT FROM EXCLUDED.bound_roles \
   OR rbac_service_account_permissions.truncated \
        IS DISTINCT FROM EXCLUDED.truncated";

/// Upsert one ServiceAccount's bound roles. Refreshes in place; a re-post of an
/// unchanged binding inside the refresh window is a no-op.
pub fn upsert_rbac(conn: &mut PgConnection, row: &RbacRow) -> Result<usize, DbError> {
    let n = sql_query(UPSERT_SQL)
        .bind::<Text, _>(&row.cluster_id)
        .bind::<Text, _>(&row.namespace)
        .bind::<Text, _>(&row.service_account)
        .bind::<Jsonb, _>(&row.bound_roles)
        .bind::<diesel::sql_types::Bool, _>(row.truncated)
        .bind::<diesel::sql_types::Double, _>(REFRESH_SECS as f64)
        .execute(conn)?;
    Ok(n)
}

const READ_SQL: &str = "\
SELECT service_account, bound_roles, truncated, updated_at \
FROM rbac_service_account_permissions \
WHERE cluster_id = $1 AND namespace = $2 AND service_account = $3";

/// One ServiceAccount's stored row (a primary-key read), or `None` when RBAC
/// was never reported for it.
pub fn read_one(
    conn: &mut PgConnection,
    cluster_id: &str,
    namespace: &str,
    service_account: &str,
) -> Result<Option<RbacReadRow>, DbError> {
    let row = sql_query(READ_SQL)
        .bind::<Text, _>(cluster_id)
        .bind::<Text, _>(namespace)
        .bind::<Text, _>(service_account)
        .get_result::<RbacReadRow>(conn)
        .optional()?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac_analysis::RoleKind;

    fn rule(verbs: &[&str], resources: &[&str]) -> PolicyRule {
        PolicyRule {
            api_groups: vec!["".into()],
            resources: resources.iter().map(|s| s.to_string()).collect(),
            verbs: verbs.iter().map(|s| s.to_string()).collect(),
            resource_names: vec![],
            non_resource_urls: vec![],
        }
    }

    fn ingest(ns: &str, name: &str, roles: Vec<BoundRole>) -> RbacSpecIngest {
        RbacSpecIngest {
            service_account: ServiceAccountRef {
                namespace: ns.into(),
                name: name.into(),
            },
            bound_roles: roles,
            truncated: false,
        }
    }

    /// The evaluator's test builds this same file from RBAC objects. A field
    /// name the two disagree on would be dropped silently on parse.
    #[test]
    fn the_evaluators_post_is_parsed_in_full() {
        let raw = include_str!("../../test/fixtures/contracts/rbac-post.json");
        let row = row_from_post("primary", serde_json::from_str(raw).unwrap()).unwrap();
        assert_eq!(
            (row.namespace.as_str(), row.service_account.as_str()),
            ("shop", "checkout")
        );
        assert!(!row.truncated);
        let roles: Vec<BoundRole> = serde_json::from_value(row.bound_roles).unwrap();
        assert_eq!(roles.len(), 3);
        assert_eq!(roles[0].kind, RoleKind::ClusterRole);
        assert!(roles[0].cluster_wide);
        assert_eq!(roles[0].rules[0].non_resource_urls, ["/metrics"]);
        assert_eq!(roles[1].kind, RoleKind::Role);
        assert_eq!(roles[1].binding, "ops/config");
        let r = &roles[1].rules[0];
        assert_eq!(r.api_groups, [""]);
        assert_eq!(r.resources, ["secrets"]);
        assert_eq!(r.verbs, ["get"]);
        assert_eq!(r.resource_names, ["checkout-tls"]);
        assert!(roles[2].rules.is_empty());
    }

    #[test]
    fn empty_service_account_reference_is_rejected() {
        assert!(row_from_post("primary", ingest("", "sa", vec![])).is_none());
        assert!(row_from_post("primary", ingest("ns", "  ", vec![])).is_none());
    }

    #[test]
    fn empty_bound_roles_is_a_real_storable_row() {
        let row = row_from_post("primary", ingest("ns", "default", vec![])).unwrap();
        assert_eq!(row.namespace, "ns");
        assert_eq!(row.service_account, "default");
        assert_eq!(row.bound_roles, serde_json::json!([]));
        assert!(!row.truncated);
    }

    #[test]
    fn control_characters_are_neutralised_not_dropped() {
        let br = BoundRole {
            kind: RoleKind::Role,
            role: "ro\u{0}le".into(),
            binding: "bind".into(),
            cluster_wide: false,
            rules: vec![rule(&["get"], &["sec\u{0}rets"])],
        };
        let row = row_from_post("primary", ingest("ns", "sa", vec![br])).unwrap();
        let back: Vec<BoundRole> = serde_json::from_value(row.bound_roles).unwrap();
        assert_eq!(back[0].role, "ro\u{FFFD}le");
        assert_eq!(back[0].rules[0].resources[0], "sec\u{FFFD}rets");
    }

    fn role_with(rules: Vec<PolicyRule>) -> BoundRole {
        BoundRole {
            kind: RoleKind::ClusterRole,
            role: "r".into(),
            binding: "b".into(),
            cluster_wide: true,
            rules,
        }
    }

    /// The stored row and its roles for a post of `roles`.
    fn stored(roles: Vec<BoundRole>) -> (RbacRow, Vec<BoundRole>) {
        let row = row_from_post("primary", ingest("ns", "sa", roles)).unwrap();
        let back = serde_json::from_value(row.bound_roles.clone()).unwrap();
        (row, back)
    }

    // Each bound is exercised on its own, one element over the limit. The
    // limits multiply, so a fixture over all of them at once needs more memory
    // than a workstation has.

    #[test]
    fn roles_are_bounded() {
        let (row, back) = stored(vec![role_with(vec![]); MAX_BOUND_ROLES]);
        assert!(!row.truncated);
        assert_eq!(back.len(), MAX_BOUND_ROLES);
        let (row, back) = stored(vec![role_with(vec![]); MAX_BOUND_ROLES + 1]);
        assert!(row.truncated);
        assert_eq!(back.len(), MAX_BOUND_ROLES);
    }

    #[test]
    fn rules_per_role_are_bounded() {
        let r = rule(&["get"], &["pods"]);
        let (row, back) = stored(vec![role_with(vec![r.clone(); MAX_RULES_PER_ROLE])]);
        assert!(!row.truncated);
        assert_eq!(back[0].rules.len(), MAX_RULES_PER_ROLE);
        let (row, back) = stored(vec![role_with(vec![r; MAX_RULES_PER_ROLE + 1])]);
        assert!(row.truncated);
        assert_eq!(back[0].rules.len(), MAX_RULES_PER_ROLE);
    }

    #[test]
    fn every_rule_list_is_bounded() {
        let over: Vec<String> = (0..=MAX_ENTRIES_PER_LIST)
            .map(|i| format!("e{i}"))
            .collect();
        type Get = fn(&mut PolicyRule) -> &mut Vec<String>;
        let lists: [Get; 5] = [
            |r| &mut r.api_groups,
            |r| &mut r.resources,
            |r| &mut r.verbs,
            |r| &mut r.resource_names,
            |r| &mut r.non_resource_urls,
        ];
        for get in lists {
            let mut r = PolicyRule::default();
            *get(&mut r) = over.clone();
            let (row, mut back) = stored(vec![role_with(vec![r])]);
            assert!(row.truncated);
            assert_eq!(get(&mut back[0].rules[0]).len(), MAX_ENTRIES_PER_LIST);
        }
    }

    #[test]
    fn the_stored_row_is_bounded_in_bytes() {
        // Each role is inside every count bound; together they are over the
        // byte bound.
        let names: Vec<String> = (0..100).map(|i| format!("{i:0>100}")).collect();
        let big = role_with(vec![PolicyRule {
            resources: names,
            ..Default::default()
        }]);
        let one = serde_json::to_vec(&big).unwrap().len();
        let n = MAX_ROW_BYTES / one + 2;
        assert!(n < MAX_BOUND_ROLES);
        let mut roles = vec![big; n];
        // A small role after the oversized ones is still kept.
        roles.push(role_with(vec![rule(&["*"], &["*"])]));
        let (row, back) = stored(roles);
        assert!(row.truncated);
        assert!(back.len() < n);
        assert_eq!(back.last().unwrap().rules[0].verbs, ["*"]);
        assert!(serde_json::to_vec(&row.bound_roles).unwrap().len() <= MAX_ROW_BYTES);
    }

    #[test]
    fn the_senders_truncation_is_kept() {
        let mut post = ingest("ns", "sa", vec![]);
        post.truncated = true;
        assert!(row_from_post("primary", post).unwrap().truncated);
    }

    #[test]
    fn a_within_bounds_row_is_not_marked_truncated() {
        let br = BoundRole {
            kind: RoleKind::Role,
            role: "reader".into(),
            binding: "b".into(),
            cluster_wide: false,
            rules: vec![rule(&["get", "list"], &["pods"])],
        };
        let row = row_from_post("primary", ingest("ns", "sa", vec![br])).unwrap();
        assert!(!row.truncated);
    }

    #[test]
    fn over_long_strings_are_clamped_at_a_char_boundary() {
        let long = "é".repeat(400); // 800 bytes
        let br = BoundRole {
            kind: RoleKind::Role,
            role: long,
            binding: "b".into(),
            cluster_wide: false,
            rules: vec![],
        };
        let row = row_from_post("primary", ingest("ns", "sa", vec![br])).unwrap();
        let back: Vec<BoundRole> = serde_json::from_value(row.bound_roles).unwrap();
        assert!(back[0].role.len() <= MAX_STRING_LEN);
        // Clamped on a char boundary: still valid UTF-8, no partial 'é'.
        assert!(back[0].role.chars().all(|c| c == 'é'));
    }

    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_upsert_read_and_prune() {
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).unwrap();
        conn.begin_test_transaction().unwrap();
        let ns = "rbac-live";
        let post = |roles| row_from_post("primary", ingest(ns, "sa", roles)).unwrap();
        let empty = post(vec![]);
        assert_eq!(read_one(&mut conn, "primary", ns, "sa").unwrap(), None);
        assert_eq!(upsert_rbac(&mut conn, &empty).unwrap(), 1);
        // Unchanged inside the refresh window: not rewritten.
        assert_eq!(upsert_rbac(&mut conn, &empty).unwrap(), 0);
        // A changed binding and a changed truncation mark both are.
        let mut changed = post(vec![role_with(vec![rule(&["get"], &["sec\u{0}rets"])])]);
        assert_eq!(upsert_rbac(&mut conn, &changed).unwrap(), 1);
        changed.truncated = true;
        assert_eq!(upsert_rbac(&mut conn, &changed).unwrap(), 1);
        let got = read_one(&mut conn, "primary", ns, "sa").unwrap().unwrap();
        assert_eq!(got.bound_roles, changed.bound_roles);
        assert!(got.truncated);
        assert_eq!(read_one(&mut conn, "primary", ns, "other").unwrap(), None);

        let prune = |conn: &mut PgConnection| {
            crate::retention::prune_batch_for_tests(conn, crate::retention::RBAC_PRUNE_SQL, 30, 100)
        };
        prune(&mut conn);
        assert!(read_one(&mut conn, "primary", ns, "sa").unwrap().is_some());
        let age = |conn: &mut PgConnection, days: i32| {
            sql_query(
                "UPDATE rbac_service_account_permissions \
                 SET updated_at = updated_at - make_interval(days => $1) WHERE namespace = $2",
            )
            .bind::<diesel::sql_types::Integer, _>(days)
            .bind::<Text, _>(ns)
            .execute(conn)
            .unwrap()
        };
        // Past the refresh window, an unchanged re-post refreshes the row.
        age(&mut conn, 1);
        assert_eq!(upsert_rbac(&mut conn, &changed).unwrap(), 1);
        age(&mut conn, 31);
        assert!(prune(&mut conn) >= 1);
        assert_eq!(read_one(&mut conn, "primary", ns, "sa").unwrap(), None);
    }
}
