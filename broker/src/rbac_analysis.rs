//! RBAC over-permission analyser for the workload security profile (#1533).
//!
//! Pure: no database, no Kubernetes client. The input is the set of
//! `(Cluster)Role`s bound to a workload's ServiceAccount (through its
//! `(Cluster)RoleBinding`s), as the controller reports them; the output is a
//! list of over-permission findings and a dimension status. The analyser is a
//! *view over granted permissions* — it describes what the ServiceAccount is
//! allowed to do that a least-privilege workload would not need; it does not
//! observe use.
//!
//! # What it flags
//!
//! The detectors cover the well-known RBAC abuse paths: the cluster-admin
//! superuser grant, wildcard verbs/resources, reading Secrets cluster- or
//! namespace-wide, the privilege-escalation verbs (`escalate` / `bind`,
//! `impersonate`), writing RBAC objects, approving CertificateSigningRequests,
//! minting ServiceAccount tokens, node/pod `proxy`, `pods/exec` and
//! `pods/attach`, and creating pods or workload controllers (which can
//! schedule a privileged pod). A cluster-wide grant (a `ClusterRoleBinding`)
//! is called out as such, because it widens the blast radius beyond the
//! workload's namespace.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A Kubernetes RBAC PolicyRule, as reported for a bound role. Empty vectors
/// mean "none"; `*` in a vector is the Kubernetes wildcard (all).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyRule {
    pub api_groups: Vec<String>,
    pub resources: Vec<String>,
    pub verbs: Vec<String>,
    pub resource_names: Vec<String>,
    pub non_resource_urls: Vec<String>,
}

/// `Role` (namespaced) or `ClusterRole` (cluster-scoped definition).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RoleKind {
    Role,
    ClusterRole,
}

/// One role bound to the workload's ServiceAccount.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundRole {
    pub kind: RoleKind,
    /// The `(Cluster)Role` name.
    pub role: String,
    /// The `(Cluster)RoleBinding` that grants it to the ServiceAccount.
    pub binding: String,
    /// True when the binding is a `ClusterRoleBinding` (grant applies
    /// cluster-wide, not only in the workload's namespace).
    pub cluster_wide: bool,
    pub rules: Vec<PolicyRule>,
}

/// The analyser input: the workload's ServiceAccount and every role bound to
/// it. An empty `bound_roles` is a real, evaluable result (no dangerous
/// permissions), distinct from "RBAC not reported" which the dimension layer
/// represents as `unknown`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RbacInput {
    pub service_account: String,
    pub bound_roles: Vec<BoundRole>,
}

/// One over-permission finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RbacFinding {
    /// Stable id, e.g. `rbac.secretsAccess`.
    pub id: String,
    /// `high` | `medium` | `low`, matching the profile's finding vocabulary.
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    /// The `(Cluster)Role` the grant comes from.
    pub role: String,
    /// The `(Cluster)RoleBinding` that binds it to the ServiceAccount.
    pub binding: String,
    /// True when the grant is cluster-wide.
    pub cluster_wide: bool,
}

/// The analyser result over one workload's effective RBAC.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RbacAnalysis {
    pub service_account: String,
    /// `ok` (no dangerous permission), `warn` (only medium findings), or
    /// `risk` (a high finding). `unknown` is never produced here — the
    /// dimension layer uses it when RBAC was not reported at all.
    pub status: &'static str,
    /// Number of roles bound to the ServiceAccount.
    pub bound_role_count: usize,
    /// True when any binding is cluster-wide.
    pub cluster_wide: bool,
    pub findings: Vec<RbacFinding>,
}

const RBAC_API_GROUP: &str = "rbac.authorization.k8s.io";

/// A verb/group list holds `target` **explicitly** (not via the `*` wildcard).
/// The plain wildcard is deliberately caught by the `wildcard*` / `superuser`
/// findings instead, so e.g. `get` on `*` resources is reported once as
/// `wildcardResources`, not also as `secretsAccess`, `podExec`, ... — the
/// specific detectors fire only on precise, explicit dangerous grants.
fn covers(list: &[String], target: &str) -> bool {
    list.iter().any(|v| v == target)
}

/// A resource list grants `target`, matching Kubernetes RBAC `ResourceMatches`
/// for a `resource/subresource` target: the literal `resource/subresource`,
/// **or** the subresource wildcard `*/subresource` (which the authorizer
/// honours — a rule on `*/exec` grants exec on every resource). The bare `*`
/// (all resources) is **not** matched here on purpose — it is reported by the
/// `wildcard*` / `superuser` findings, not by each specific detector.
fn covers_resource(list: &[String], target: &str) -> bool {
    let sub_wildcard = target.split_once('/').map(|(_, sub)| format!("*/{sub}"));
    list.iter()
        .any(|v| v == target || sub_wildcard.as_deref() == Some(v.as_str()))
}

/// A rule list holds `*`.
fn has_wildcard(list: &[String]) -> bool {
    list.iter().any(|v| v == "*")
}

/// Any of `targets` is covered (explicit verb/group match).
fn covers_any(list: &[String], targets: &[&str]) -> bool {
    targets.iter().any(|t| covers(list, t))
}

/// Any of `targets` is granted (Kubernetes resource match, incl. `*/sub`).
fn covers_resource_any(list: &[String], targets: &[&str]) -> bool {
    targets.iter().any(|t| covers_resource(list, t))
}

/// The cluster-admin superuser rule: all verbs on all resources in all groups.
fn is_superuser(r: &PolicyRule) -> bool {
    has_wildcard(&r.verbs) && has_wildcard(&r.resources) && has_wildcard(&r.api_groups)
}

const WRITE_VERBS: [&str; 5] = ["create", "update", "patch", "delete", "deletecollection"];
const RBAC_RESOURCES: [&str; 4] = [
    "roles",
    "rolebindings",
    "clusterroles",
    "clusterrolebindings",
];

/// Whether this rule concerns the RBAC API group's resources.
fn in_rbac_group(r: &PolicyRule) -> bool {
    covers(&r.api_groups, RBAC_API_GROUP) || has_wildcard(&r.api_groups)
}

/// Run every detector over one rule and return the findings it triggers
/// (without role/binding context, which the caller fills in).
fn detect(r: &PolicyRule) -> Vec<(&'static str, &'static str, &'static str, String)> {
    // (id, severity, title, detail)
    let mut out: Vec<(&'static str, &'static str, &'static str, String)> = Vec::new();

    // Wildcards. The caller handles the full superuser rule (`*` verbs + `*`
    // resources + `*` apiGroups) separately, so here a verbs+resources double
    // wildcard means the apiGroups are a specific set — namespace/group admin,
    // which must still be reported (it is not caught by the single-wildcard
    // cases below, nor is it superuser).
    if has_wildcard(&r.verbs) && has_wildcard(&r.resources) {
        out.push((
            "rbac.wildcardAll",
            "high",
            "All verbs on all resources in a group",
            format!(
                "Grants every verb (`*`) on every resource (`*`) in {} — admin over that API group",
                join_groups(r)
            ),
        ));
    } else if has_wildcard(&r.verbs) {
        out.push((
            "rbac.wildcardVerbs",
            "high",
            "All verbs on a resource",
            format!(
                "Grants every verb (`*`) on {} — more than any workload needs",
                join_resources(r)
            ),
        ));
    } else if has_wildcard(&r.resources) {
        out.push((
            "rbac.wildcardResources",
            "high",
            "A verb on all resources",
            format!(
                "Grants {} on every resource (`*`) in {}",
                join(&r.verbs),
                join_groups(r)
            ),
        ));
    }

    // Reading Secrets without a resourceNames restriction = read any Secret in
    // scope (credential theft).
    if covers_resource(&r.resources, "secrets")
        && covers_any(&r.verbs, &["get", "list", "watch"])
        && r.resource_names.is_empty()
    {
        out.push((
            "rbac.secretsAccess",
            "high",
            "Read all Secrets in scope",
            "Can read Secrets without a resourceNames restriction — exposes every Secret in scope (credentials, tokens)".into(),
        ));
    }

    // Privilege escalation via RBAC verbs.
    if in_rbac_group(r) && covers_any(&r.verbs, &["escalate", "bind"]) {
        out.push((
            "rbac.privilegeEscalationVerb",
            "high",
            "Can escalate or bind roles",
            "Holds `escalate` or `bind` on RBAC roles — can grant itself permissions it does not already have".into(),
        ));
    }
    if covers(&r.verbs, "impersonate") {
        out.push((
            "rbac.impersonate",
            "high",
            "Can impersonate identities",
            "Holds `impersonate` — can act as another user, group or ServiceAccount".into(),
        ));
    }

    // Writing RBAC objects.
    if in_rbac_group(r)
        && covers_resource_any(&r.resources, &RBAC_RESOURCES)
        && covers_any(&r.verbs, &WRITE_VERBS)
    {
        out.push((
            "rbac.rbacWrite",
            "high",
            "Can modify RBAC",
            "Can create or change Roles/Bindings — can grant arbitrary permissions".into(),
        ));
    }

    // pods/exec, pods/attach.
    if covers_resource_any(&r.resources, &["pods/exec", "pods/attach"])
        && covers_any(&r.verbs, &["create", "get"])
    {
        out.push((
            "rbac.podExec",
            "high",
            "Can exec into pods",
            "Can exec or attach to pods — runs commands in other workloads' containers".into(),
        ));
    }

    // Injecting an ephemeral (debug) container — like exec, a path into a
    // running pod; granted by update/patch on the pods/ephemeralcontainers
    // subresource.
    if covers_resource(&r.resources, "pods/ephemeralcontainers")
        && covers_any(&r.verbs, &["update", "patch", "create"])
    {
        out.push((
            "rbac.ephemeralContainers",
            "high",
            "Can inject ephemeral containers",
            "Can add ephemeral (debug) containers to running pods — runs code in another workload's pod".into(),
        ));
    }

    // Approving CSRs / signing.
    if covers_resource_any(
        &r.resources,
        &["certificatesigningrequests/approval", "signers"],
    ) && covers_any(&r.verbs, &["update", "approve", "sign", "create"])
    {
        out.push((
            "rbac.csrApprove",
            "high",
            "Can approve or sign certificates",
            "Can approve CertificateSigningRequests or sign — can mint trusted client certificates"
                .into(),
        ));
    }

    // Minting ServiceAccount tokens.
    if covers_resource(&r.resources, "serviceaccounts/token") && covers(&r.verbs, "create") {
        out.push((
            "rbac.tokenCreate",
            "high",
            "Can mint ServiceAccount tokens",
            "Can create ServiceAccount tokens — can obtain another ServiceAccount's credentials"
                .into(),
        ));
    }

    // node / pod proxy subresources.
    if covers_resource_any(&r.resources, &["nodes/proxy", "pods/proxy"])
        && covers_any(&r.verbs, &["get", "create"])
    {
        out.push((
            "rbac.proxy",
            "high",
            "Can reach the node or pod proxy",
            "Holds the nodes/pods `proxy` subresource — can reach the kubelet or a pod's network directly".into(),
        ));
    }

    // Creating or rewriting pods / workload controllers (a path to scheduling
    // a privileged pod on a node). Bare pods only matter on `create`, but a
    // controller's pod template can be swapped with `update`/`patch` too, so
    // those count for controller resources.
    if (covers_resource(&r.resources, "pods") && covers(&r.verbs, "create"))
        || (covers_resource_any(&r.resources, &WORKLOAD_CONTROLLERS)
            && covers_any(&r.verbs, &["create", "update", "patch"]))
    {
        out.push((
            "rbac.workloadWrite",
            "medium",
            "Can create or rewrite pods or controllers",
            "Can create pods, or create/change controllers that own a pod template — a path to scheduling a privileged pod on a node".into(),
        ));
    }

    out
}

/// Workload controllers whose pod template an attacker can swap to run a
/// chosen pod. Bare `pods` is handled separately (create only).
const WORKLOAD_CONTROLLERS: [&str; 7] = [
    "deployments",
    "daemonsets",
    "statefulsets",
    "replicasets",
    "replicationcontrollers",
    "jobs",
    "cronjobs",
];

fn join(list: &[String]) -> String {
    if list.is_empty() {
        "(none)".into()
    } else {
        list.join(", ")
    }
}

fn join_resources(r: &PolicyRule) -> String {
    if r.resources.is_empty() {
        "(no resources)".into()
    } else {
        r.resources.join(", ")
    }
}

fn join_groups(r: &PolicyRule) -> String {
    let g: Vec<&str> = r
        .api_groups
        .iter()
        .map(|s| if s.is_empty() { "core" } else { s.as_str() })
        .collect();
    if g.is_empty() {
        "the core group".into()
    } else {
        format!("API group(s) {}", g.join(", "))
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Analyse a workload's effective RBAC. Pure.
pub fn analyse(input: &RbacInput) -> RbacAnalysis {
    let cluster_wide = input.bound_roles.iter().any(|r| r.cluster_wide);
    let mut findings: Vec<RbacFinding> = Vec::new();

    for role in &input.bound_roles {
        // One finding per id per role: a role's rules often overlap, and the
        // superuser rule subsumes every other wildcard, so it is reported
        // alone for that role.
        let mut per_role: BTreeMap<&'static str, RbacFinding> = BTreeMap::new();
        let superuser = role.rules.iter().any(is_superuser);
        if superuser {
            let detail = if role.cluster_wide {
                "Grants all verbs on all resources cluster-wide — equivalent to cluster-admin"
            } else {
                "Grants all verbs on all resources in the namespace"
            };
            per_role.insert(
                "rbac.superuser",
                RbacFinding {
                    id: "rbac.superuser".into(),
                    severity: "high",
                    title: "Superuser (all verbs on all resources)".into(),
                    detail: detail.into(),
                    role: role.role.clone(),
                    binding: role.binding.clone(),
                    cluster_wide: role.cluster_wide,
                },
            );
        } else {
            for rule in &role.rules {
                for (id, severity, title, detail) in detect(rule) {
                    per_role.entry(id).or_insert_with(|| RbacFinding {
                        id: id.into(),
                        severity,
                        title: title.into(),
                        detail,
                        role: role.role.clone(),
                        binding: role.binding.clone(),
                        cluster_wide: role.cluster_wide,
                    });
                }
            }
        }
        findings.extend(per_role.into_values());
    }

    // Stable order: worst severity first, then by id, then by role.
    findings.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.role.cmp(&b.role))
    });

    let status = match findings.iter().map(|f| severity_rank(f.severity)).max() {
        Some(3) => "risk",
        Some(2) => "warn",
        _ => "ok",
    };

    RbacAnalysis {
        service_account: input.service_account.clone(),
        status,
        bound_role_count: input.bound_roles.len(),
        cluster_wide,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(groups: &[&str], resources: &[&str], verbs: &[&str]) -> PolicyRule {
        PolicyRule {
            api_groups: groups.iter().map(|s| s.to_string()).collect(),
            resources: resources.iter().map(|s| s.to_string()).collect(),
            verbs: verbs.iter().map(|s| s.to_string()).collect(),
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }
    }

    fn bound(role: &str, cluster_wide: bool, rules: Vec<PolicyRule>) -> BoundRole {
        BoundRole {
            kind: if cluster_wide {
                RoleKind::ClusterRole
            } else {
                RoleKind::Role
            },
            role: role.into(),
            binding: format!("{role}-binding"),
            cluster_wide,
            rules,
        }
    }

    fn analyse_one(cluster_wide: bool, rules: Vec<PolicyRule>) -> RbacAnalysis {
        analyse(&RbacInput {
            service_account: "app".into(),
            bound_roles: vec![bound("r", cluster_wide, rules)],
        })
    }

    fn ids(a: &RbacAnalysis) -> Vec<String> {
        a.findings.iter().map(|f| f.id.clone()).collect()
    }

    #[test]
    fn no_bound_roles_is_ok_not_unknown() {
        let a = analyse(&RbacInput {
            service_account: "app".into(),
            bound_roles: Vec::new(),
        });
        assert_eq!(a.status, "ok");
        assert!(a.findings.is_empty());
        assert_eq!(a.bound_role_count, 0);
        assert!(!a.cluster_wide);
    }

    #[test]
    fn a_benign_read_role_is_ok() {
        // get/list on configmaps is unremarkable.
        let a = analyse_one(false, vec![rule(&[""], &["configmaps"], &["get", "list"])]);
        assert_eq!(a.status, "ok", "{:?}", a.findings);
        assert!(a.findings.is_empty());
    }

    #[test]
    fn cluster_admin_is_a_single_superuser_finding() {
        let a = analyse_one(true, vec![rule(&["*"], &["*"], &["*"])]);
        assert_eq!(ids(&a), vec!["rbac.superuser"]);
        assert_eq!(a.status, "risk");
        assert!(a.findings[0].cluster_wide);
        assert!(a.findings[0].detail.contains("cluster-admin"));
    }

    #[test]
    fn superuser_subsumes_other_wildcards_in_the_same_role() {
        // A role with the superuser rule AND a specific secrets rule reports
        // only the superuser finding for that role (not secretsAccess too).
        let a = analyse_one(
            false,
            vec![
                rule(&["*"], &["*"], &["*"]),
                rule(&[""], &["secrets"], &["get"]),
            ],
        );
        assert_eq!(ids(&a), vec!["rbac.superuser"]);
    }

    #[test]
    fn reading_secrets_cluster_wide_is_high() {
        let a = analyse_one(true, vec![rule(&[""], &["secrets"], &["get", "list"])]);
        assert_eq!(ids(&a), vec!["rbac.secretsAccess"]);
        assert_eq!(a.status, "risk");
    }

    #[test]
    fn a_resource_name_restricted_secret_read_is_not_flagged() {
        let mut r = rule(&[""], &["secrets"], &["get"]);
        r.resource_names = vec!["my-one-secret".into()];
        let a = analyse_one(false, vec![r]);
        assert!(a.findings.is_empty(), "{:?}", a.findings);
    }

    #[test]
    fn escalate_bind_impersonate_and_rbac_write_are_high() {
        let a = analyse_one(
            true,
            vec![
                rule(&[RBAC_API_GROUP], &["clusterroles"], &["escalate"]),
                rule(&[""], &["users"], &["impersonate"]),
                rule(&[RBAC_API_GROUP], &["clusterrolebindings"], &["create"]),
            ],
        );
        let got = ids(&a);
        assert!(got.contains(&"rbac.privilegeEscalationVerb".to_string()));
        assert!(got.contains(&"rbac.impersonate".to_string()));
        assert!(got.contains(&"rbac.rbacWrite".to_string()));
        assert_eq!(a.status, "risk");
    }

    #[test]
    fn exec_token_proxy_and_csr_are_high() {
        let a = analyse_one(
            false,
            vec![
                rule(&[""], &["pods/exec"], &["create"]),
                rule(&[""], &["serviceaccounts/token"], &["create"]),
                rule(&[""], &["nodes/proxy"], &["get"]),
                rule(
                    &["certificates.k8s.io"],
                    &["certificatesigningrequests/approval"],
                    &["update"],
                ),
            ],
        );
        let got = ids(&a);
        for want in [
            "rbac.podExec",
            "rbac.tokenCreate",
            "rbac.proxy",
            "rbac.csrApprove",
        ] {
            assert!(got.contains(&want.to_string()), "missing {want}: {got:?}");
        }
    }

    #[test]
    fn creating_pods_is_medium_warn() {
        let a = analyse_one(false, vec![rule(&[""], &["pods"], &["create"])]);
        assert_eq!(ids(&a), vec!["rbac.workloadWrite"]);
        assert_eq!(a.status, "warn");
    }

    #[test]
    fn patching_a_controller_template_is_flagged_not_just_create() {
        // Swapping a Deployment's pod template (update/patch) runs a chosen
        // pod just as surely as creating one.
        for verb in ["update", "patch"] {
            let a = analyse_one(false, vec![rule(&["apps"], &["deployments"], &[verb])]);
            assert_eq!(ids(&a), vec!["rbac.workloadWrite"], "verb {verb}");
        }
        // But a bare `pods` grant only matters on create, not get/patch.
        let read = analyse_one(false, vec![rule(&[""], &["pods"], &["patch"])]);
        assert!(read.findings.is_empty(), "{:?}", read.findings);
    }

    #[test]
    fn double_wildcard_in_a_specific_group_is_reported() {
        // `*`/`*` in the core group (or any single group) is not the full
        // cluster superuser, but it is group/namespace admin and must not be
        // silently missed.
        for group in ["", RBAC_API_GROUP] {
            let a = analyse_one(false, vec![rule(&[group], &["*"], &["*"])]);
            assert_eq!(ids(&a), vec!["rbac.wildcardAll"], "group {group:?}");
            assert_eq!(a.status, "risk");
        }
    }

    #[test]
    fn subresource_wildcard_matches_like_kubernetes() {
        // Kubernetes honours `*/exec`, `*/proxy`, etc. — a grant on the
        // subresource wildcard must trigger the same specific finding, not
        // slip past because it is not the literal `pods/exec`.
        let exec = analyse_one(false, vec![rule(&[""], &["*/exec"], &["create"])]);
        assert_eq!(ids(&exec), vec!["rbac.podExec"]);
        let proxy = analyse_one(false, vec![rule(&[""], &["*/proxy"], &["get"])]);
        assert_eq!(ids(&proxy), vec!["rbac.proxy"]);
        // The bare `*` (all resources) is NOT one of these — it is the
        // wildcard-resources finding, not a flood of specific ones.
        let star = analyse_one(false, vec![rule(&[""], &["*"], &["get"])]);
        assert_eq!(ids(&star), vec!["rbac.wildcardResources"]);
    }

    #[test]
    fn ephemeral_container_injection_is_high() {
        let a = analyse_one(
            false,
            vec![rule(&[""], &["pods/ephemeralcontainers"], &["update"])],
        );
        assert_eq!(ids(&a), vec!["rbac.ephemeralContainers"]);
        assert_eq!(a.status, "risk");
    }

    #[test]
    fn wildcard_verbs_and_resources_are_distinct_from_superuser() {
        // `*` verbs on a named resource (not all resources) -> wildcardVerbs.
        let a = analyse_one(false, vec![rule(&[""], &["pods"], &["*"])]);
        assert_eq!(ids(&a), vec!["rbac.wildcardVerbs"]);
        // a named verb on `*` resources -> wildcardResources.
        let b = analyse_one(false, vec![rule(&["*"], &["*"], &["get"])]);
        assert_eq!(ids(&b), vec!["rbac.wildcardResources"]);
    }

    #[test]
    fn findings_are_sorted_worst_first() {
        // One role: a medium (workloadCreate) and a high (secretsAccess).
        let a = analyse_one(
            false,
            vec![
                rule(&[""], &["pods"], &["create"]),
                rule(&[""], &["secrets"], &["list"]),
            ],
        );
        assert_eq!(a.findings.first().unwrap().severity, "high");
        assert_eq!(a.status, "risk");
    }
}
