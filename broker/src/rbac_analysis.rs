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
use std::collections::{BTreeMap, BTreeSet};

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
    /// On a wildcard over resources: ids of the narrower findings it amounts
    /// to, which are not listed on their own.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub includes: BTreeSet<&'static str>,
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
const CERTIFICATES_API_GROUP: &str = "certificates.k8s.io";

/// The rule covers `target` in `group`, as the Kubernetes authorizer decides
/// it (`ResourceMatches`, `APIGroupMatches`): `*`, the resource itself, or for
/// a subresource `*/subresource`. Another group's resource of the same name
/// (`secrets` of a CRD) is another resource. A rule without any group is not
/// valid, so it is taken for one whose group was not reported.
fn on(r: &PolicyRule, group: &str, target: &str) -> bool {
    let sub_wildcard = target.split_once('/').map(|(_, sub)| format!("*/{sub}"));
    (r.api_groups.is_empty() || holds(&r.api_groups, group))
        && (holds(&r.resources, target) || sub_wildcard.is_some_and(|w| r.resources.contains(&w)))
}

fn on_any(r: &PolicyRule, group: &str, targets: &[&str]) -> bool {
    targets.iter().any(|t| on(r, group, t))
}

/// The list holds `target` or `*`.
fn holds(list: &[String], target: &str) -> bool {
    list.iter().any(|v| v == target || v == "*")
}

/// The rule allows any of `verbs`.
fn can(r: &PolicyRule, verbs: &[&str]) -> bool {
    verbs.iter().any(|v| holds(&r.verbs, v))
}

/// A rule list holds `*`.
fn has_wildcard(list: &[String]) -> bool {
    list.iter().any(|v| v == "*")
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

/// Id, severity, title, detail.
type Hit = (&'static str, &'static str, &'static str, String);

/// Run every detector over one rule and return the findings it triggers
/// (without role/binding context, which the caller fills in), with what each
/// includes. A wildcard over resources is one finding, not one for each thing
/// it allows; it names those.
fn detect(r: &PolicyRule) -> Vec<(Hit, BTreeSet<&'static str>)> {
    let narrow = narrow(r);
    let mut out: Vec<(Hit, BTreeSet<&'static str>)> = wildcards(r)
        .into_iter()
        .map(|hit| (hit, BTreeSet::new()))
        .collect();
    if !has_wildcard(&r.resources) {
        out.extend(narrow.into_iter().map(|hit| (hit, BTreeSet::new())));
    } else if let Some((_, includes)) = out.first_mut() {
        includes.extend(narrow.iter().map(|hit| hit.0));
    }
    out
}

fn wildcards(r: &PolicyRule) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();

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

    out
}

/// What one rule allows, wildcards counted as what they stand for.
fn narrow(r: &PolicyRule) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();

    // Reading Secrets without a resourceNames restriction = read any Secret in
    // scope (credential theft).
    if on(r, "", "secrets") && can(r, &["get", "list", "watch"]) && r.resource_names.is_empty() {
        out.push((
            "rbac.secretsAccess",
            "high",
            "Read all Secrets in scope",
            "Can read Secrets without a resourceNames restriction — exposes every Secret in scope (credentials, tokens)".into(),
        ));
    }

    // Privilege escalation via RBAC verbs.
    if on_any(r, RBAC_API_GROUP, &["roles", "clusterroles"]) && can(r, &["escalate", "bind"]) {
        out.push((
            "rbac.privilegeEscalationVerb",
            "high",
            "Can escalate or bind roles",
            "Holds `escalate` or `bind` on RBAC roles — can grant itself permissions it does not already have".into(),
        ));
    }
    // Named, the verb is taken at its word; `*` means it on these only.
    if r.verbs.iter().any(|v| v == "impersonate")
        || (has_wildcard(&r.verbs) && on_any(r, "", &["users", "groups", "serviceaccounts"]))
    {
        out.push((
            "rbac.impersonate",
            "high",
            "Can impersonate identities",
            "Holds `impersonate` — can act as another user, group or ServiceAccount".into(),
        ));
    }

    // Writing RBAC objects.
    if on_any(r, RBAC_API_GROUP, &RBAC_RESOURCES) && can(r, &WRITE_VERBS) {
        out.push((
            "rbac.rbacWrite",
            "high",
            "Can modify RBAC",
            "Can create or change Roles/Bindings — can grant arbitrary permissions".into(),
        ));
    }

    // pods/exec, pods/attach.
    if on_any(r, "", &["pods/exec", "pods/attach"]) && can(r, &["create", "get"]) {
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
    if on(r, "", "pods/ephemeralcontainers") && can(r, &["update", "patch", "create"]) {
        out.push((
            "rbac.ephemeralContainers",
            "high",
            "Can inject ephemeral containers",
            "Can add ephemeral (debug) containers to running pods — runs code in another workload's pod".into(),
        ));
    }

    // Approving CSRs / signing. cert-manager has `signers` of its own, for its
    // own certificates.
    if (on(
        r,
        CERTIFICATES_API_GROUP,
        "certificatesigningrequests/approval",
    ) && can(r, &["update", "patch"]))
        || (on(r, CERTIFICATES_API_GROUP, "signers") && can(r, &["approve", "sign"]))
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
    if on(r, "", "serviceaccounts/token") && can(r, &["create"]) {
        out.push((
            "rbac.tokenCreate",
            "high",
            "Can mint ServiceAccount tokens",
            "Can create ServiceAccount tokens — can obtain another ServiceAccount's credentials"
                .into(),
        ));
    }

    // node / pod proxy subresources.
    if on_any(r, "", &["nodes/proxy", "pods/proxy"]) && can(r, &["get", "create"]) {
        out.push((
            "rbac.proxy",
            "high",
            "Can reach the node or pod proxy",
            "Holds the nodes/pods `proxy` subresource — can reach the kubelet or a pod's network directly".into(),
        ));
    }

    // Creating or rewriting pods / workload controllers (a path to scheduling
    // a privileged pod on a node). A change is enough: the image of a running
    // container can be swapped, and so can a controller's pod template.
    if (on(r, "", "pods") || WORKLOAD_CONTROLLERS.iter().any(|(g, t)| on(r, g, t)))
        && can(r, &["create", "update", "patch"])
    {
        out.push((
            "rbac.workloadWrite",
            "medium",
            "Can create or rewrite pods or controllers",
            "Can create pods or controllers, or change the image that running ones use — a way to run code of its own with their permissions, or on a node".into(),
        ));
    }

    out
}

/// Workload controllers whose pod template an attacker can swap to run a
/// chosen pod. Bare `pods` is handled separately.
const WORKLOAD_CONTROLLERS: [(&str, &str); 7] = [
    ("apps", "deployments"),
    ("apps", "daemonsets"),
    ("apps", "statefulsets"),
    ("apps", "replicasets"),
    ("", "replicationcontrollers"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
];

/// What a wildcard includes, in words.
fn in_words(id: &str) -> &'static str {
    match id {
        "rbac.secretsAccess" => "reading Secrets",
        "rbac.privilegeEscalationVerb" => "escalating or binding roles",
        "rbac.impersonate" => "impersonation",
        "rbac.rbacWrite" => "changing RBAC",
        "rbac.podExec" => "running commands in pods",
        "rbac.ephemeralContainers" => "adding ephemeral containers",
        "rbac.csrApprove" => "approving certificates",
        "rbac.tokenCreate" => "creating ServiceAccount tokens",
        "rbac.proxy" => "the node and pod proxy",
        "rbac.workloadWrite" => "creating pods",
        _ => "more",
    }
}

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
                    includes: BTreeSet::new(),
                },
            );
        } else {
            for rule in &role.rules {
                for ((id, severity, title, detail), includes) in detect(rule) {
                    per_role
                        .entry(id)
                        .or_insert_with(|| RbacFinding {
                            id: id.into(),
                            severity,
                            title: title.into(),
                            detail,
                            role: role.role.clone(),
                            binding: role.binding.clone(),
                            cluster_wide: role.cluster_wide,
                            includes: BTreeSet::new(),
                        })
                        .includes
                        .extend(includes);
                }
            }
            for f in per_role.values_mut().filter(|f| !f.includes.is_empty()) {
                let words: Vec<_> = f.includes.iter().map(|id| in_words(id)).collect();
                f.detail = format!("{}. This includes {}", f.detail, words.join(", "));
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
        // The image of a container that runs can be changed too.
        let pods = analyse_one(false, vec![rule(&[""], &["pods"], &["patch"])]);
        assert_eq!(ids(&pods), vec!["rbac.workloadWrite"]);
        for (what, verb) in [("pods", "get"), ("pods/status", "patch")] {
            let other = analyse_one(false, vec![rule(&[""], &[what], &[verb])]);
            assert!(other.findings.is_empty(), "{:?}", other.findings);
        }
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
        assert!(star.findings[0].includes.contains("rbac.secretsAccess"));
    }

    /// The same name in another API group is another resource.
    #[test]
    fn a_resource_is_one_of_its_group() {
        for (group, resource, verb, id) in [
            ("", "secrets", "get", "rbac.secretsAccess"),
            ("", "pods/exec", "create", "rbac.podExec"),
            ("", "serviceaccounts/token", "create", "rbac.tokenCreate"),
            (
                "certificates.k8s.io",
                "signers",
                "approve",
                "rbac.csrApprove",
            ),
            (
                "certificates.k8s.io",
                "certificatesigningrequests/approval",
                "patch",
                "rbac.csrApprove",
            ),
            ("apps", "deployments", "patch", "rbac.workloadWrite"),
            ("batch", "cronjobs", "create", "rbac.workloadWrite"),
        ] {
            let of = |g: &str| ids(&analyse_one(true, vec![rule(&[g], &[resource], &[verb])]));
            assert_eq!(of(group), [id], "{group}/{resource}");
            assert_eq!(of("*"), [id], "*/{resource}");
            assert!(of("cert-manager.io").is_empty(), "{resource}");
            // Not reported: assume the worst.
            let none = analyse_one(true, vec![rule(&[], &[resource], &[verb])]);
            assert_eq!(ids(&none), [id], "?/{resource}");
        }
    }

    #[test]
    fn every_verb_on_a_named_resource_is_what_it_allows() {
        let of = |g: &str, r: &str| ids(&analyse_one(true, vec![rule(&[g], &[r], &["*"])]));
        assert_eq!(of("", "configmaps"), ["rbac.wildcardVerbs"]);
        assert_eq!(
            of("", "secrets"),
            ["rbac.secretsAccess", "rbac.wildcardVerbs"]
        );
        assert_eq!(
            of("", "serviceaccounts"),
            ["rbac.impersonate", "rbac.wildcardVerbs"]
        );
        assert_eq!(
            of(RBAC_API_GROUP, "clusterroles"),
            [
                "rbac.privilegeEscalationVerb",
                "rbac.rbacWrite",
                "rbac.wildcardVerbs"
            ]
        );
        // In every group, but still only pods.
        assert_eq!(
            of("*", "pods"),
            ["rbac.wildcardVerbs", "rbac.workloadWrite"]
        );
    }

    #[test]
    fn a_wildcard_says_what_it_includes() {
        let a = analyse_one(
            true,
            vec![
                rule(&["apps"], &["*"], &["get"]),
                rule(&["", "metrics.k8s.io"], &["*"], &["get", "list"]),
            ],
        );
        assert_eq!(ids(&a), ["rbac.wildcardResources"]);
        // Of both rules, though the first allows nothing of note.
        let got: Vec<_> = a.findings[0].includes.iter().copied().collect();
        assert_eq!(got, ["rbac.podExec", "rbac.proxy", "rbac.secretsAccess"]);
        assert!(
            a.findings[0].detail.ends_with(
                "This includes running commands in pods, the node and pod proxy, reading Secrets"
            ),
            "{}",
            a.findings[0].detail
        );
        let harmless = analyse_one(true, vec![rule(&["apps"], &["*"], &["get"])]);
        assert!(harmless.findings[0].includes.is_empty());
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
        let a = analyse_one(false, vec![rule(&[""], &["configmaps"], &["*"])]);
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
