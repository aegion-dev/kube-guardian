//! Compliance report: what the workload profiles are evidence for, per
//! framework control ([`crate::compliance_frameworks`]).
//!
//! Every check is evaluated once, when a workload's profile is stored, and
//! kept in `workload_profile_latest.compliance`. The report only counts. A
//! check is `pass` only on complete evidence; what was not reported, was cut
//! short, or is older than [`STALE_HOURS`] is `unknown`, never `pass`.
//!
//! Controls about the nodes and the control plane count nodes instead, from
//! [`crate::compliance_nodes`]. One that no node reported on is not assessed.
//!
//! The report is evidence for an assessment, not its result: it has no score
//! and never calls anything compliant.

use crate::compliance_exceptions::{Exception, Exceptions};
use crate::compliance_frameworks::{framework, Framework, FRAMEWORKS};
use crate::compliance_nodes::{self, Nodes};
use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::namespace_limit::Only;
use crate::read_budget::{cost_kib, ReadBudget};
use crate::workload_profile::{alive_sql, error, utc, Profile, SupplyChainView};
use actix_web::http::StatusCode;
use actix_web::{get, web, HttpResponse, Responder};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Double, Integer, Jsonb, Nullable, Text, Timestamp};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

type DbPool = Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const STALE_HOURS: i64 = 24;
/// Workloads one report reads; more sets `truncated`.
const MAX_WORKLOADS: usize = 20_000;
const PAGE: i64 = 200;
/// Worst-case bytes of one row: every check failing with full evidence.
const ROW_COST_BYTES: u64 = 16 * 1024;
const EVIDENCE_CHARS: usize = 160;
const RESULTS_DEFAULT_LIMIT: i64 = 100;
const RESULTS_MAX_LIMIT: i64 = 200;

/// `(id, what passing means)`: the 18 Pod Security Standards checks
/// (pod_security.rs), then the rest.
pub const CHECKS: [(&str, &str); 48] = [
    ("hostProcess", "No Windows HostProcess container"),
    (
        "hostNamespaces",
        "No node network, process or IPC namespace is shared",
    ),
    ("privileged", "No privileged container"),
    (
        "capabilitiesBaseline",
        "No capability beyond the baseline set is added",
    ),
    ("hostPathVolumes", "No hostPath volume"),
    ("hostPorts", "No host port"),
    (
        "hostProbesLifecycle",
        "No probe or lifecycle hook names a host",
    ),
    ("appArmor", "AppArmor is not turned off"),
    ("seLinux", "No custom SELinux type, user or role"),
    ("procMount", "/proc keeps its default masking"),
    ("seccompBaseline", "seccomp is not turned off"),
    ("sysctls", "Only safe sysctls are set"),
    (
        "volumeTypes",
        "Only the volume types the restricted level allows",
    ),
    (
        "privilegeEscalation",
        "Every container sets allowPrivilegeEscalation: false",
    ),
    ("runAsNonRoot", "Every container must run as non-root"),
    ("runAsUser", "No container sets user 0"),
    ("seccompRestricted", "Every container has a seccomp profile"),
    (
        "capabilitiesRestricted",
        "Every container drops all capabilities",
    ),
    ("hostNetwork", "The node's network is not shared"),
    ("hostPID", "The node's process namespace is not shared"),
    ("hostIPC", "The node's IPC namespace is not shared"),
    ("netRaw", "Every container drops NET_RAW"),
    (
        "networkIngress",
        "A network policy limits who can connect to it",
    ),
    (
        "networkEgress",
        "A network policy limits what it can connect to",
    ),
    (
        "readOnlyRootFilesystem",
        "Every container's root file system is read-only",
    ),
    (
        "plainTextSecrets",
        "No password, key or token is written in the workload's settings",
    ),
    (
        "configMapSecrets",
        "No password, key or token is in a ConfigMap it uses",
    ),
    (
        "imageSecrets",
        "No password, key or token is in the files of its images",
    ),
    (
        "secretsInEnv",
        "Secrets are given as files, not as environment variables",
    ),
    (
        "tokenAutomount",
        "The ServiceAccount token is not mounted automatically",
    ),
    (
        "defaultServiceAccount",
        "The default ServiceAccount is not used",
    ),
    (
        "defaultNamespace",
        "The workload is not in the default namespace",
    ),
    ("memoryLimit", "Every running container has a memory limit"),
    (
        "rbacClusterAdmin",
        "The ServiceAccount is not cluster-admin",
    ),
    (
        "rbacWildcards",
        "The ServiceAccount has no wildcard permissions",
    ),
    (
        "rbacSecrets",
        "The ServiceAccount cannot read every Secret in scope",
    ),
    (
        "rbacCreatePods",
        "The ServiceAccount cannot create or change workloads",
    ),
    (
        "rbacEscalate",
        "The ServiceAccount cannot give itself more access",
    ),
    ("rbacExec", "The ServiceAccount cannot run commands in pods"),
    (
        "rbacNodeProxy",
        "The ServiceAccount cannot use the node or pod proxy",
    ),
    (
        "rbacCertificates",
        "The ServiceAccount cannot approve certificates",
    ),
    ("rbacTokens", "The ServiceAccount cannot create tokens"),
    (
        "urgentVulnerabilities",
        "No running image has a P0 or P1 vulnerability, or one known to be exploited",
    ),
    (
        "imageSignatures",
        "Every running image has a verified signature",
    ),
    (
        "imageProvenance",
        "Every running image has signed proof of how it was built",
    ),
    ("runtimeThreats", "No known malware or attack tool has run"),
    (
        "malwareFiles",
        "No file of its running containers matches known malware",
    ),
    (
        "unshippedPrograms",
        "No program ran that was not in the image",
    ),
];

/// Findings of rbac_analysis.rs behind each `rbac*` check.
const RBAC: [(&str, &[&str]); 9] = [
    ("rbacClusterAdmin", &["rbac.superuser"]),
    (
        "rbacWildcards",
        &[
            "rbac.superuser",
            "rbac.wildcardAll",
            "rbac.wildcardVerbs",
            "rbac.wildcardResources",
        ],
    ),
    ("rbacSecrets", &["rbac.superuser", "rbac.secretsAccess"]),
    ("rbacCreatePods", &["rbac.superuser", "rbac.workloadWrite"]),
    (
        "rbacEscalate",
        &[
            "rbac.superuser",
            "rbac.privilegeEscalationVerb",
            "rbac.impersonate",
            "rbac.rbacWrite",
        ],
    ),
    (
        "rbacExec",
        &["rbac.superuser", "rbac.podExec", "rbac.ephemeralContainers"],
    ),
    ("rbacNodeProxy", &["rbac.superuser", "rbac.proxy"]),
    ("rbacCertificates", &["rbac.superuser", "rbac.csrApprove"]),
    ("rbacTokens", &["rbac.superuser", "rbac.tokenCreate"]),
];

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Pass,
    Fail(String),
    Unknown(String),
}
use Outcome::{Fail, Pass, Unknown};

impl Outcome {
    fn status(&self) -> &'static str {
        match self {
            Pass => "pass",
            Fail(_) => "fail",
            Unknown(_) => "unknown",
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            Pass => None,
            Fail(s) | Unknown(s) => Some(s),
        }
    }
}

fn clip(s: String) -> String {
    if s.chars().count() <= EVIDENCE_CHARS {
        return s;
    }
    s.chars().take(EVIDENCE_CHARS - 1).chain(['…']).collect()
}

/// `fails` non-empty = fail; else pass, unless `gap` says what is missing.
fn decide(fails: Vec<String>, gap: Option<&str>) -> Outcome {
    if !fails.is_empty() {
        return Fail(clip(fails.join(", ")));
    }
    gap.map_or(Pass, |g| Unknown(clip(g.to_string())))
}

/// Every check of [`CHECKS`] for one workload.
pub fn evaluate(p: &Profile) -> BTreeMap<&'static str, Outcome> {
    let mut out = BTreeMap::new();
    let sec = &p.dimensions.pod_security;
    pod_checks(p, &sec.analysis, &mut out);
    for older in &sec.also_running {
        let mut of_older = BTreeMap::new();
        pod_checks(p, older, &mut of_older);
        for (check, o) in of_older {
            // Its other failures are the same ones again.
            match (&out[check], o) {
                (Fail(_), _) | (_, Pass) | (Unknown(_), Unknown(_)) => {}
                (_, Fail(e)) => {
                    out.insert(
                        check,
                        Fail(clip(format!("{e} (in an older image that still runs)"))),
                    );
                }
                (_, o) => {
                    out.insert(check, o);
                }
            }
        }
    }
    if !sec.all_compared && !sec.also_running.is_empty() {
        for o in out.values_mut().filter(|o| **o == Pass) {
            *o = Unknown("more older images run than are compared".into());
        }
    }
    rbac_checks(p, &mut out);
    network_checks(p, &mut out);
    image_and_runtime_checks(p, &mut out);
    out
}

fn pod_checks(
    p: &Profile,
    a: &crate::pod_security::Analysis,
    out: &mut BTreeMap<&'static str, Outcome>,
) {
    // What keeps "no container fails" from meaning "every container passes".
    let gap = if a.containers.is_empty() {
        Some("no container of this workload was reported")
    } else {
        match a.unreported_containers {
            Some(0) => None,
            Some(_) => Some("some containers of the pod were not reported"),
            None => Some("the number of containers in the pod is not known"),
        }
    };
    let pod_gap = if a.containers.is_empty() || !a.pod.known {
        Some("the pod's settings were not reported")
    } else {
        None
    };
    for (check, _) in crate::pod_security::ALL_CHECKS {
        let mut fails: Vec<String> = Vec::new();
        if a.pod.failing.iter().any(|f| f.check == check) {
            fails.push("pod spec".into());
        }
        fails.extend(
            a.containers
                .iter()
                .filter(|c| c.failing.iter().any(|f| f.check == check))
                .map(|c| format!("container {}", c.name)),
        );
        let gap = if a.unevaluated_checks.contains(&check) {
            Some("the controller did not report this setting")
        } else {
            gap
        };
        out.insert(check, decide(fails, gap));
    }
    for (check, v) in [
        ("hostNetwork", a.pod.host_network),
        ("hostPID", a.pod.host_pid),
        ("hostIPC", a.pod.host_ipc),
    ] {
        let fails = if v == Some(true) {
            vec![format!("{check}: true")]
        } else {
            vec![]
        };
        out.insert(check, decide(fails, pod_gap));
    }
    let has = |l: &Option<Vec<String>>, caps: &[&str]| {
        l.iter()
            .flatten()
            .any(|x| caps.contains(&crate::pod_security::capability(x).as_str()))
    };
    let named = |f: &dyn Fn(&crate::pod_security::SecurityContextView) -> bool| -> Vec<String> {
        a.containers
            .iter()
            .filter(|c| f(&c.security_context))
            .map(|c| format!("container {}", c.name))
            .collect()
    };
    out.insert(
        "netRaw",
        decide(
            named(&|s| {
                s.privileged == Some(true)
                    || has(&s.capabilities_add, &["ALL", "NET_RAW"])
                    || !has(&s.capabilities_drop, &["ALL", "NET_RAW"])
            }),
            gap,
        ),
    );
    out.insert(
        "readOnlyRootFilesystem",
        decide(named(&|s| s.read_only_root_filesystem != Some(true)), gap),
    );
    // `None` is an older controller: what it did not say is not "none".
    let said = |f: &dyn Fn(&crate::pod_security::SecurityContextView) -> bool| {
        if a.containers.iter().all(|c| f(&c.security_context)) {
            gap
        } else {
            Some("the controller did not report this setting")
        }
    };
    let plain: Vec<String> = a
        .containers
        .iter()
        .filter_map(|c| {
            let l = c.security_context.plain_secrets.as_ref()?;
            (!l.is_empty()).then(|| format!("container {}: {}", c.name, l.join(", ")))
        })
        .collect();
    out.insert(
        "plainTextSecrets",
        decide(plain, said(&|s| s.plain_secrets.is_some())),
    );
    out.insert(
        "configMapSecrets",
        match &p.config_secrets {
            Some(v) => decide(v.found.clone(), v.gap),
            None => Unknown("its ConfigMaps were not reported on".into()),
        },
    );
    out.insert(
        "imageSecrets",
        match &p.image_secrets {
            Some(v) => decide(v.found.clone(), v.gap),
            None => Unknown("its images were not searched".into()),
        },
    );
    out.insert(
        "malwareFiles",
        match &p.malware {
            Some(v) => {
                let mut bad: Vec<String> = v
                    .found
                    .iter()
                    .map(|f| format!("{}: {} ({})", f.container, f.path, f.name))
                    .collect();
                if v.more > 0 {
                    bad.push(format!("{} more", v.more));
                }
                decide(bad, v.gap.as_deref())
            }
            None => Unknown("its files were not compared with known malware".into()),
        },
    );
    out.insert(
        "secretsInEnv",
        decide(
            named(&|s| s.secret_in_env == Some(true)),
            said(&|s| s.secret_in_env.is_some()),
        ),
    );
    out.insert(
        "tokenAutomount",
        match (pod_gap, a.pod.automount_service_account_token) {
            (Some(g), _) => Unknown(g.into()),
            (None, Some(false)) => Pass,
            (None, Some(true)) => Fail("automountServiceAccountToken: true".into()),
            (None, None) => match a.pod.service_account_token_mounted {
                Some(true) => Fail(
                    "a token is mounted, and automountServiceAccountToken is not set on the pod"
                        .into(),
                ),
                Some(false) => Pass,
                None => Unknown(
                    "not set on the pod, and not reported whether a token is mounted".into(),
                ),
            },
        },
    );
    out.insert(
        "defaultServiceAccount",
        match a.pod.service_account_name.as_deref().map(str::trim) {
            Some("default") => Fail("serviceAccountName: default".into()),
            Some(s) if !s.is_empty() => Pass,
            _ => Unknown("the pod's ServiceAccount is not known".into()),
        },
    );
    out.insert(
        "defaultNamespace",
        if p.workload.namespace == "default" {
            Fail("namespace: default".into())
        } else {
            Pass
        },
    );
    // Compute samples cover running containers only, and may miss some.
    let compute = &p.dimensions.compute;
    let sampled = |n: &str| compute.containers.iter().any(|c| c.container == n);
    // A sidecar is an init container that runs beside the others.
    let runs = |n: &str| {
        p.dimensions.images.containers.iter().any(|c| {
            c.name == n
                && c.running
                    .iter()
                    .any(|d| d.state.as_deref() == Some("running"))
        })
    };
    let missing = a
        .containers
        .iter()
        .any(|c| (c.kind == "regular" || c.kind == "init" && runs(&c.name)) && !sampled(&c.name));
    let mut unlimited: Vec<String> = compute
        .containers
        .iter()
        .filter(|c| c.mem_limit_bytes.is_none())
        .map(|c| format!("container {}", c.container))
        .collect();
    unlimited.sort();
    unlimited.dedup();
    out.insert(
        "memoryLimit",
        decide(
            unlimited,
            if compute.containers.is_empty() {
                Some("no compute samples")
            } else if missing || compute.truncated {
                Some("not every container has compute samples")
            } else {
                gap
            },
        ),
    );
}

fn rbac_checks(p: &Profile, out: &mut BTreeMap<&'static str, Outcome>) {
    let d = &p.dimensions.rbac;
    let Some(a) = &d.analysis else {
        for (check, _) in RBAC {
            out.insert(
                check,
                Unknown("permissions of the ServiceAccount were not reported".into()),
            );
        }
        return;
    };
    // Truncated or stale: a missing grant is not proof of no grant.
    let incomplete = (d.env.coverage.level != "full")
        .then_some("the ServiceAccount's permissions were cut short or not reported recently");
    for (check, ids) in RBAC {
        let mut fails: Vec<String> = a
            .findings
            .iter()
            // `get` on `*` is one finding, which names what it includes.
            .filter(|f| ids.contains(&f.id.as_str()) || f.includes.iter().any(|i| ids.contains(i)))
            // A namespace's own admin is a wildcard, not cluster-admin.
            .filter(|f| check != "rbacClusterAdmin" || f.cluster_wide)
            .map(|f| format!("{} via {}", f.role, f.binding))
            .collect();
        fails.sort();
        fails.dedup();
        out.insert(check, decide(fails, incomplete));
    }
}

fn network_checks(p: &Profile, out: &mut BTreeMap<&'static str, Outcome>) {
    use crate::netpolicy_inventory::State;
    let v = p.dimensions.network.policy.enforced.as_ref();
    for (check, side) in [
        ("networkIngress", v.map(|v| &v.ingress)),
        ("networkEgress", v.map(|v| &v.egress)),
    ] {
        let cni = v.map(|v| v.cni_enforcement.as_str());
        out.insert(
            check,
            match side.map(|s| (s.state, s)) {
                None => Unknown("applied network policies were not reported".into()),
                Some((State::Open, s)) => Fail(clip(s.reason.clone())),
                Some((State::Unknown, s)) => Unknown(clip(s.reason.clone())),
                // A policy nothing enforces restricts nothing.
                Some((State::Restricted, _)) => match cni {
                    Some("enforced") => Pass,
                    Some("unenforced") => {
                        Fail("a policy selects it, but the CNI does not enforce policies".into())
                    }
                    _ => Unknown(
                        "a policy selects it, but the CNI is not known to enforce policies on every node it runs on"
                            .into(),
                    ),
                },
            },
        );
    }
}

fn provenance(sc: Option<&SupplyChainView>) -> Outcome {
    let Some(sc) = sc.filter(|s| s.status == "configured") else {
        return Unknown("images were not looked up in their registries".into());
    };
    let mut fails = vec![];
    let mut open = 0;
    for d in &sc.digests {
        match d.provenance.as_str() {
            "verified" => {}
            "none" => fails.push(format!(
                "container {}: no signed build record in the registry",
                d.container
            )),
            "invalid" => fails.push(format!(
                "container {}: the build record does not verify",
                d.container
            )),
            _ => open += 1,
        }
    }
    let gap = if open > 0 {
        Some("the build records of some images could not be read or found")
    } else if sc.truncated || sc.digests.is_empty() {
        Some("not every running image was checked")
    } else {
        None
    };
    decide(fails, gap)
}

fn image_and_runtime_checks(p: &Profile, out: &mut BTreeMap<&'static str, Outcome>) {
    let images = &p.dimensions.images;
    let vulns = images.vulnerabilities.as_ref();
    let counts = vulns.and_then(|v| v.counts.as_ref());
    let mut urgent = vec![];
    if let Some(c) = counts {
        if c.p0 + c.p1 > 0 {
            urgent.push(format!("{} P0, {} P1", c.p0, c.p1));
        }
        // Not urgent for us, since the software was not seen running. A rule that
        // asks for these to be fixed makes no such exception.
        if c.exploited_not_in_use > 0 {
            urgent.push(format!(
                "{} known to be exploited, in software not seen running",
                c.exploited_not_in_use
            ));
        }
    }
    out.insert(
        "urgentVulnerabilities",
        decide(
            urgent,
            (images.truncated || counts.is_none() || vulns.is_none_or(|v| v.status != "complete"))
                .then_some("not every running image has a current scan"),
        ),
    );
    let signed = p.readiness.iter().find(|r| r.id == "imageSigned");
    let signed_all = images.supply_chain.as_ref().is_some_and(|s| !s.truncated);
    out.insert(
        "imageSignatures",
        match signed.map(|r| (r.ok, r.message.clone())) {
            Some((Some(false), m)) => Fail(clip(m)),
            Some((Some(true), _)) if signed_all => Pass,
            Some((None, m)) => Unknown(clip(m)),
            _ => Unknown("not every running image was checked".into()),
        },
    );
    out.insert("imageProvenance", provenance(images.supply_chain.as_ref()));
    let mut threats: Vec<String> = p
        .findings
        .iter()
        .filter(|f| f.id.starts_with("runtime.malware") || f.id.starts_with("runtime.attackTool"))
        .map(|f| f.title.clone())
        .collect();
    threats.dedup();
    // The unshipped-files check also needs the libraries; these are about programs.
    let blind = p.drift.programs_not_evaluated.first().map(|n| {
        format!(
            "program starts were not recorded without gaps: {}",
            match n.reason.as_str() {
                "no_inventory" | "no_runtime_data" => "nothing was reported",
                "no_running_containers" => "no container is running",
                "probes_missing" => "the probe is not loaded",
                "events_dropped" => "events were lost in the last 24 hours",
                "events_pending" => "some are still on their way",
                "incomplete_paths" => "some paths are incomplete",
                "capture_gap" => "recording was interrupted or began in the last 24 hours",
                "truncated" => "too many images to read",
                _ => "coverage is not known",
            }
        )
    });
    out.insert("runtimeThreats", decide(threats, blind.as_deref()));
    const UNSHIPPED: &str = "unshippedExecutable";
    out.insert(
        "unshippedPrograms",
        decide(
            p.drift
                .items
                .iter()
                .filter(|i| i.kind == UNSHIPPED)
                .map(|i| {
                    let name = i.finding_id.rsplit('/').next().unwrap_or_default();
                    format!("container {name}")
                })
                .collect(),
            blind.as_deref(),
        ),
    );
}

/// The stored form: passes by name, the others with their evidence.
pub fn stored(p: &Profile) -> Value {
    let (mut pass, mut fail, mut unknown) = (Vec::new(), Map::new(), Map::new());
    for (id, o) in evaluate(p) {
        match o {
            Pass => pass.push(id),
            Fail(e) => {
                fail.insert(id.into(), e.into());
            }
            Unknown(e) => {
                unknown.insert(id.into(), e.into());
            }
        }
    }
    json!({ "pass": pass, "fail": fail, "unknown": unknown })
}

/// One check of a stored row. Anything the row does not say is unknown.
fn read_check(r: &Row, id: &str, now: DateTime<Utc>) -> Outcome {
    if let Some(node) = &r.quiet_node {
        return Unknown(format!("node {node}, where it ran, stopped reporting"));
    }
    let Some(v) = &r.compliance else {
        return Unknown("not evaluated yet".into());
    };
    if r.computed_at
        .is_none_or(|t| now - utc(t) > Duration::hours(STALE_HOURS))
    {
        return Unknown(format!("not evaluated in the last {STALE_HOURS} hours"));
    }
    if let Some(e) = v["fail"].get(id) {
        return Fail(e.as_str().unwrap_or_default().into());
    }
    if v["pass"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == id))
    {
        return Pass;
    }
    Unknown(
        v["unknown"][id]
            .as_str()
            .unwrap_or("not evaluated yet")
            .into(),
    )
}

/// A check's status in the report, and the exception that accepted it.
fn settle<'e>(
    r: &Row,
    id: &str,
    o: &Outcome,
    ex: &'e Exceptions,
    now: DateTime<Utc>,
) -> (&'static str, Option<(usize, &'e Exception)>) {
    if let Fail(_) = o {
        if let Some(hit) = ex.find((&r.ns, &r.kind, &r.name), id, now) {
            return ("accepted", Some(hit));
        }
    }
    (o.status(), None)
}

/// An exception as a result carries it.
fn said((_, e): (usize, &Exception)) -> Value {
    json!({
        "reason": e.reason, "owner": e.owner, "expires": e.expires,
        "treatment": e.treatment, "mitigations": e.mitigations,
        "id": e.record.as_ref().map(|r| r.id),
        "approvedBy": e.record.as_ref().map(|r| r.approved_by.as_str()),
    })
}

#[derive(Debug, Clone, QueryableByName)]
struct Row {
    #[diesel(sql_type = Text)]
    ns: String,
    #[diesel(sql_type = Text)]
    kind: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    compliance: Option<Value>,
    #[diesel(sql_type = Nullable<Timestamp>)]
    computed_at: Option<NaiveDateTime>,
    /// The node its pods were last seen on, if that went quiet and no other has any.
    #[diesel(sql_type = Nullable<Text>)]
    quiet_node: Option<String>,
}

/// Workloads with a live pod, whether or not a profile was ever stored: one
/// that is missing from the report would read as fine. For the same reason, one
/// whose pods were given up only because their node went quiet stays for a day:
/// those pods have the time of the node's last report, not that of a deletion.
const ROWS_SQL: &str = concat!(
    "WITH quiet AS MATERIALIZED ( \
        SELECT node_name, MAX(time_stamp) AS last FROM pod_details GROUP BY node_name \
        HAVING MAX(time_stamp) < timezone('UTC', NOW()) - make_interval(secs => $7) \
           AND MAX(time_stamp) > timezone('UTC', NOW()) - make_interval(hours => $8) \
    ), gone AS MATERIALIZED ( \
        SELECT pd.pod_namespace AS ns, COALESCE(pd.workload_kind, 'Pod') AS kind, \
               COALESCE(pd.workload_name, pd.pod_name) AS name, MIN(pd.node_name) AS node \
          FROM pod_details pd JOIN quiet q ON q.node_name = pd.node_name \
         WHERE pd.is_dead AND pd.pod_namespace IS NOT NULL \
           AND pd.time_stamp >= q.last - INTERVAL '2 minutes' \
         GROUP BY 1, 2, 3 \
    ), k AS ( \
        SELECT ns, kind, name FROM gone UNION \
        SELECT pod_namespace AS ns, workload_kind AS kind, workload_name AS name \
          FROM workload_profile_latest WHERE cluster_id = $1 \
        UNION SELECT pod_namespace, workload_kind, workload_name \
          FROM workload_profile_failures WHERE cluster_id = $1 \
        UNION SELECT pod_namespace, workload_kind, workload_name FROM pod_details \
          WHERE NOT is_dead AND pod_namespace IS NOT NULL AND workload_kind IS NOT NULL \
            AND workload_name IS NOT NULL \
    ) \
    SELECT k.ns, k.kind, k.name, l.compliance, l.computed_at, \
           CASE WHEN ",
    alive_sql!("k.ns", "k.kind", "k.name"),
    " THEN NULL ELSE g.node END AS quiet_node FROM k \
    LEFT JOIN gone g ON g.ns = k.ns AND g.kind = k.kind AND g.name = k.name \
    LEFT JOIN workload_profile_latest l ON l.cluster_id = $1 AND l.pod_namespace = k.ns \
         AND l.workload_kind = k.kind AND l.workload_name = k.name \
    WHERE ($2::text IS NULL OR k.ns = $2) \
      AND ($3::text IS NULL OR (k.ns, k.kind, k.name) > ($3, $4, $5)) \
      AND (g.node IS NOT NULL OR ",
    alive_sql!("k.ns", "k.kind", "k.name"),
    ") ORDER BY k.ns, k.kind, k.name LIMIT $6"
);

type RowKey = (String, String, String);

fn page(
    conn: &mut PgConnection,
    ns: Option<&str>,
    after: Option<&RowKey>,
) -> QueryResult<Vec<Row>> {
    // Without the sweep no pod is given up.
    let quiet_secs = match crate::peer::stale_alive_window().as_secs_f64() {
        0.0 => 1e9,
        s => s,
    };
    sql_query(ROWS_SQL)
        .bind::<Text, _>(DEFAULT_CLUSTER_ID)
        .bind::<Nullable<Text>, _>(ns)
        .bind::<Nullable<Text>, _>(after.map(|a| a.0.as_str()))
        .bind::<Nullable<Text>, _>(after.map(|a| a.1.as_str()))
        .bind::<Nullable<Text>, _>(after.map(|a| a.2.as_str()))
        .bind::<BigInt, _>(PAGE)
        .bind::<Double, _>(quiet_secs)
        .bind::<Integer, _>(crate::node_status::GONE_HOURS as i32)
        .load(conn)
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Tally {
    pub pass: usize,
    pub fail: usize,
    pub accepted: usize,
    pub unknown: usize,
}

impl Tally {
    fn add(&mut self, status: &str) {
        match status {
            "pass" => self.pass += 1,
            "fail" => self.fail += 1,
            "accepted" => self.accepted += 1,
            _ => self.unknown += 1,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.pass + self.fail + self.accepted + self.unknown == 0
    }
    /// `passing` only when every workload passed, and there is one;
    /// `accepted` when all that failed was.
    pub fn status(&self, truncated: bool) -> &'static str {
        if self.fail > 0 {
            "failing"
        } else if self.unknown > 0 || self.pass + self.accepted == 0 || truncated {
            "unknown"
        } else if self.accepted > 0 {
            "accepted"
        } else {
            "passing"
        }
    }
}

/// Worst of a control's checks for one workload.
fn worst<'a>(statuses: impl Iterator<Item = &'a str>) -> &'static str {
    let mut out = "pass";
    for s in statuses {
        match s {
            "fail" => return "fail",
            "pass" => {}
            "accepted" if out == "pass" => out = "accepted",
            "accepted" => {}
            _ => out = "unknown",
        }
    }
    out
}

pub fn report(
    conn: &mut PgConnection,
    ns: Option<&str>,
    only: Option<&'static Framework>,
    ex: &Exceptions,
    now: DateTime<Utc>,
) -> Result<Value, DbError> {
    report_within(conn, ns, only, ex, now, MAX_WORKLOADS)
}

/// Every running workload, in order, up to `max`. True when there were more.
fn walk(
    conn: &mut PgConnection,
    ns: Option<&str>,
    max: usize,
    mut each: impl FnMut(&Row),
) -> Result<bool, DbError> {
    let mut seen = 0;
    let mut after: Option<RowKey> = None;
    loop {
        let rows = page(conn, ns, after.as_ref())?;
        for r in &rows {
            if seen == max {
                return Ok(true);
            }
            seen += 1;
            each(r);
        }
        match rows.last() {
            Some(l) if rows.len() as i64 == PAGE => {
                after = Some((l.ns.clone(), l.kind.clone(), l.name.clone()))
            }
            _ => return Ok(false),
        }
    }
}

/// Status per check. `used[i]` counts what the i-th exception accepted.
fn statuses(
    r: &Row,
    ex: &Exceptions,
    now: DateTime<Utc>,
    used: &mut [usize],
) -> BTreeMap<&'static str, &'static str> {
    CHECKS
        .iter()
        .map(|c| {
            let (status, hit) = settle(r, c.0, &read_check(r, c.0, now), ex, now);
            if let Some((i, _)) = hit {
                used[i] += 1;
            }
            (c.0, status)
        })
        .collect()
}

/// The namespace check alone always has an answer.
fn has_evidence(got: &BTreeMap<&str, &str>) -> bool {
    got.iter()
        .any(|(k, s)| *s != "unknown" && *k != "defaultNamespace")
}

fn count(chosen: &[&'static Framework], controls: &mut [Vec<Tally>], got: &BTreeMap<&str, &str>) {
    for (f, tallies) in chosen.iter().zip(controls) {
        for (control, t) in f.controls.iter().zip(tallies) {
            if control.nodes() {
                continue;
            }
            t.add(worst(control.checks.iter().map(|c| got[c])));
        }
    }
}

/// The row for a component that no node was seen running.
const NOT_SEEN: &str = "(not seen)";

/// A check on a node, its status, why, and the exception that accepted it.
type NodeCheck<'e> = (
    &'static str,
    &'static str,
    String,
    Option<(usize, &'e Exception)>,
);

/// The results of node checks, by node. A component that was not seen, such as
/// a managed control plane, is a row of its own once anything else was: the
/// kubelets alone must not pass for it.
fn node_results<'e>(
    checks: &[&'static str],
    nodes: &Nodes,
    ex: &'e Exceptions,
    now: DateTime<Utc>,
) -> BTreeMap<String, Vec<NodeCheck<'e>>> {
    let mut out: BTreeMap<String, Vec<_>> = BTreeMap::new();
    let mut unseen = vec![];
    for c in checks.iter().filter_map(|c| compliance_nodes::find(c)) {
        let found = nodes.per_node(c, now);
        if found.is_empty() {
            unseen.extend(nodes.why_unseen(c).map(|why| (c.id, "unknown", why, None)));
        }
        for n in found {
            let failed = n.status.as_str() == "fail";
            let hit = failed.then(|| ex.find_node(&n.node, c.id, now)).flatten();
            let status = hit.map_or(n.status.as_str(), |_| "accepted");
            out.entry(n.node)
                .or_default()
                .push((c.id, status, n.detail, hit));
        }
    }
    if !out.is_empty() && !unseen.is_empty() {
        out.insert(NOT_SEEN.to_string(), unseen);
    }
    out
}

fn count_nodes(
    chosen: &[&'static Framework],
    controls: &mut [Vec<Tally>],
    nodes: &Nodes,
    ex: &Exceptions,
    now: DateTime<Utc>,
) {
    for (f, tallies) in chosen.iter().zip(controls) {
        for (control, t) in f.controls.iter().zip(tallies) {
            if control.nodes() {
                for r in node_results(control.checks, nodes, ex, now).values() {
                    t.add(worst(r.iter().map(|x| x.1)));
                }
            }
        }
    }
}

/// Workloads per control of every framework, in the order of [`FRAMEWORKS`].
/// Nodes for the controls about them, in the whole cluster's only.
pub(crate) struct Counts {
    pub total: usize,
    pub evaluated: usize,
    pub truncated: bool,
    pub controls: Vec<Vec<Tally>>,
}

/// The counts of the whole cluster and of each namespace, in one read.
pub(crate) fn count_all(
    conn: &mut PgConnection,
    ex: &Exceptions,
    now: DateTime<Utc>,
) -> Result<(Counts, BTreeMap<String, Counts>), DbError> {
    let all: Vec<&'static Framework> = FRAMEWORKS.iter().collect();
    let empty = || Counts {
        total: 0,
        evaluated: 0,
        truncated: false,
        controls: all
            .iter()
            .map(|f| vec![Tally::default(); f.controls.len()])
            .collect(),
    };
    let mut cluster = empty();
    let mut by_ns: BTreeMap<String, Counts> = BTreeMap::new();
    let mut last = String::new();
    let mut used = vec![0; ex.len()];
    let truncated = walk(conn, None, MAX_WORKLOADS, |r| {
        let got = statuses(r, ex, now, &mut used);
        let one = by_ns.entry(r.ns.clone()).or_insert_with(empty);
        for c in [&mut cluster, one] {
            c.total += 1;
            c.evaluated += usize::from(has_evidence(&got));
            count(&all, &mut c.controls, &got);
        }
        if last != r.ns {
            last.clone_from(&r.ns);
        }
    })?;
    if truncated {
        // Rows come by namespace, so only the last one can be cut short.
        cluster.truncated = true;
        if let Some(c) = by_ns.get_mut(&last) {
            c.truncated = true;
        }
    }
    let nodes = compliance_nodes::read(conn, now)?;
    count_nodes(&all, &mut cluster.controls, &nodes, ex, now);
    Ok((cluster, by_ns))
}

/// What [`failures_of`] needs from the read budget.
pub(crate) fn page_cost() -> u32 {
    cost_kib(PAGE, ROW_COST_BYTES)
}

/// The failures an exception covers now, or would once it is in force.
pub(crate) fn failures_of(
    conn: &mut PgConnection,
    e: &Exception,
    now: DateTime<Utc>,
) -> Result<Value, DbError> {
    let ex = Exceptions::only(e.clone());
    let (mut failures, mut on) = (0, 0);
    let mut truncated = false;
    if e.node.is_some() {
        let nodes = compliance_nodes::read(conn, now)?;
        let checks: Vec<&'static str> = compliance_nodes::all().map(|c| c.id).collect();
        for r in node_results(&checks, &nodes, &ex, now).values() {
            let hits = r.iter().filter(|x| x.3.is_some()).count();
            failures += hits;
            on += usize::from(hits > 0);
        }
    } else {
        truncated = walk(conn, e.namespace.as_deref(), MAX_WORKLOADS, |r| {
            let mut used = [0];
            statuses(r, &ex, now, &mut used);
            failures += used[0];
            on += usize::from(used[0] > 0);
        })?;
    }
    Ok(json!({ "failures": failures, "on": on, "truncated": truncated }))
}

fn report_within(
    conn: &mut PgConnection,
    ns: Option<&str>,
    only: Option<&'static Framework>,
    ex: &Exceptions,
    now: DateTime<Utc>,
    max: usize,
) -> Result<Value, DbError> {
    let chosen: Vec<&'static Framework> = match only {
        Some(f) => vec![f],
        None => FRAMEWORKS.iter().collect(),
    };
    let mut checks: BTreeMap<&str, Tally> =
        CHECKS.iter().map(|c| (c.0, Tally::default())).collect();
    let mut controls: Vec<Vec<Tally>> = chosen
        .iter()
        .map(|f| vec![Tally::default(); f.controls.len()])
        .collect();
    let mut used = vec![0; ex.len()];
    let (mut total, mut evaluated) = (0, 0);
    let mut oldest: Option<NaiveDateTime> = None;
    let truncated = walk(conn, ns, max, |r| {
        total += 1;
        let got = statuses(r, ex, now, &mut used);
        if has_evidence(&got) {
            evaluated += 1;
            oldest = match (oldest, r.computed_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        for (id, s) in &got {
            checks.get_mut(id).expect("known check").add(s);
        }
        count(&chosen, &mut controls, &got);
    })?;
    // The nodes are not evidence for one namespace.
    let nodes = match ns {
        Some(_) => Nodes::default(),
        None => compliance_nodes::read(conn, now)?,
    };
    count_nodes(&chosen, &mut controls, &nodes, ex, now);
    // Once per check: a control's count would have it once per control.
    let on_nodes: Vec<&'static str> = compliance_nodes::all().map(|c| c.id).collect();
    let mut node_tallies: BTreeMap<&str, Tally> =
        on_nodes.iter().map(|c| (*c, Tally::default())).collect();
    for (id, status, _, hit) in node_results(&on_nodes, &nodes, ex, now)
        .iter()
        .filter(|(node, _)| *node != NOT_SEEN)
        .flat_map(|(_, all)| all)
    {
        node_tallies.get_mut(id).expect("known check").add(status);
        if let Some((i, _)) = hit {
            used[*i] += 1;
        }
    }
    let not_seen = |checks: &[&str]| match ns {
        Some(_) => "About the nodes, not a namespace. See the report for all namespaces.",
        None => nodes.not_seen(checks),
    };
    let frameworks: Vec<Value> = chosen
        .iter()
        .zip(&controls)
        .map(|(f, tallies)| {
            let mut summary = BTreeMap::from([
                ("passing", 0),
                ("failing", 0),
                ("accepted", 0),
                ("unknown", 0),
            ]);
            let mut gaps: Vec<Value> = vec![];
            let list: Vec<Value> = f
                .controls
                .iter()
                .zip(tallies)
                .filter(|(c, t)| {
                    let seen = !c.nodes() || !t.is_empty();
                    if !seen {
                        gaps.push(
                            json!({ "id": c.id, "title": c.title, "reason": not_seen(c.checks) }),
                        );
                    }
                    seen
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|(c, t)| {
                    let status = t.status(truncated && !c.nodes());
                    *summary.entry(status).or_insert(0) += 1;
                    json!({
                        "id": c.id, "title": c.title, "note": c.note, "checks": c.checks,
                        "counts": if c.nodes() { "nodes" } else { "workloads" },
                        "status": status, "pass": t.pass, "fail": t.fail,
                        "accepted": t.accepted, "unknown": t.unknown,
                    })
                })
                .collect();
            gaps.extend(
                f.gaps
                    .iter()
                    .map(|g| json!({ "id": g.id, "title": g.title, "reason": g.reason })),
            );
            json!({
                "id": f.id, "name": f.name, "reference": f.reference,
                "summary": {
                    "passing": summary["passing"], "failing": summary["failing"],
                    "accepted": summary["accepted"],
                    "unknown": summary["unknown"], "notAssessed": gaps.len(),
                },
                "controls": list,
                "notAssessed": gaps,
            })
        })
        .collect();
    Ok(json!({
        "generatedAt": now,
        "clusterId": DEFAULT_CLUSTER_ID,
        "namespace": ns,
        "disclaimer": DISCLAIMER,
        "workloads": { "total": total, "evaluated": evaluated, "truncated": truncated },
        "oldestEvidenceAt": oldest.map(utc),
        "checks": CHECKS.iter().map(|(id, title)| {
            let t = checks[id];
            json!({ "id": id, "title": title, "pass": t.pass, "fail": t.fail, "accepted": t.accepted, "unknown": t.unknown })
        }).chain(compliance_nodes::all().map(|c| {
            let t = node_tallies[c.id];
            json!({ "id": c.id, "title": c.title, "pass": t.pass, "fail": t.fail, "accepted": t.accepted, "unknown": t.unknown })
        })).collect::<Vec<_>>(),
        "exceptions": ex.listed(ns, &used, now),
        "exceptionsError": ex.error,
        "frameworks": frameworks,
    }))
}

pub const DISCLAIMER: &str =
    "Evidence kguardian collected for these controls, in kguardian's own wording. \
It is not an assessment, a certification or a statement of compliance with any framework.";

/// Results per workload for `checks`, only those with `status` (any when
/// `None`). `as_one`: the checks are one control, so `status` is the
/// workload's for the control and the list matches the report's count.
#[allow(clippy::too_many_arguments)]
fn results(
    conn: &mut PgConnection,
    ns: Option<&str>,
    checks: &[&str],
    status: Option<&str>,
    as_one: bool,
    mut after: Option<RowKey>,
    limit: usize,
    ex: &Exceptions,
    now: DateTime<Utc>,
) -> Result<Value, DbError> {
    let mut items = Vec::new();
    let mut next = None;
    'read: loop {
        let rows = page(conn, ns, after.as_ref())?;
        let full = rows.len() as i64 == PAGE;
        for r in rows {
            let all: Vec<_> = checks
                .iter()
                .map(|c| {
                    let o = read_check(&r, c, now);
                    let (status, hit) = settle(&r, c, &o, ex, now);
                    (c, status, o, hit)
                })
                .collect();
            let whole = worst(all.iter().map(|x| x.1));
            let counted = !as_one || status.is_none_or(|s| s == whole);
            let found: Vec<Value> = all
                .into_iter()
                .filter(|_| counted)
                .filter(|x| status.is_none_or(|s| s == x.1))
                .map(|(c, st, o, hit)| {
                    json!({
                        "check": c, "status": st, "evidence": o.text(),
                        "exception": hit.map(said),
                    })
                })
                .collect();
            if !found.is_empty() {
                if items.len() == limit {
                    next = after.take();
                    break 'read;
                }
                items.push(json!({
                    "namespace": r.ns, "kind": r.kind, "name": r.name,
                    "computedAt": r.computed_at.map(utc), "results": found,
                }));
            }
            after = Some((r.ns, r.kind, r.name));
        }
        if !full {
            break;
        }
    }
    Ok(json!({ "items": items, "nextAfter": next.map(|(a, b, c)| format!("{a}/{b}/{c}")) }))
}

#[derive(Debug, Deserialize)]
pub struct ReportQuery {
    namespace: Option<String>,
    framework: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResultsQuery {
    namespace: Option<String>,
    framework: Option<String>,
    /// A control of `framework`.
    control: Option<String>,
    check: Option<String>,
    status: Option<String>,
    limit: Option<i64>,
    after: Option<String>,
}

fn every_check() -> impl Iterator<Item = &'static str> {
    CHECKS
        .iter()
        .map(|c| c.0)
        .chain(compliance_nodes::all().map(|c| c.id))
}

fn some(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn bad(m: &str) -> HttpResponse {
    error(StatusCode::BAD_REQUEST, "bad_request", m)
}

pub(crate) fn find_framework(
    id: Option<String>,
) -> Result<Option<&'static Framework>, &'static str> {
    match some(id) {
        None => Ok(None),
        Some(f) => framework(&f)
            .map(Some)
            .ok_or("framework must be nsa-cisa, mitre-attack, cis, pci-dss, soc2, iso-27001, nist-800-53, nist-800-190, nist-800-171 or nist-csf"),
    }
}

#[get(
    "/compliance",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_compliance(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    query: web::Query<ReportQuery>,
    limit: Only,
) -> actix_web::Result<impl Responder> {
    let q = query.into_inner();
    let only = match find_framework(q.framework) {
        Ok(f) => f,
        Err(m) => return Ok(bad(m)),
    };
    let ns = some(q.namespace);
    let _permit = match budget.acquire(cost_kib(PAGE, ROW_COST_BYTES)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let v = web::block(move || {
        let mut conn = pool.get()?;
        let mut ex = Exceptions::all(&mut conn, Utc::now())?;
        if limit.list().is_some() {
            ex.hide_problems();
        }
        report(&mut conn, ns.as_deref(), only, &ex, Utc::now())
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(v))
}

/// Where a list of results goes on: after a workload, or after a node. The
/// nodes come last.
#[derive(Debug, PartialEq)]
enum After {
    Workload(RowKey),
    /// Empty for the first one.
    Node(String),
}

/// `node/<name>`, or a workload's key, which has three parts.
fn parse_cursor(s: &str) -> Option<After> {
    match s.strip_prefix("node/") {
        Some(n) if !n.contains('/') && n.len() <= 253 => Some(After::Node(n.to_string())),
        _ => crate::workload_profile::parse_after(s).map(After::Workload),
    }
}

/// Results of the workloads, then of the nodes, in pages.
#[allow(clippy::too_many_arguments)]
fn all_results(
    conn: &mut PgConnection,
    ns: Option<&str>,
    checks: &[&'static str],
    status: Option<&str>,
    as_one: bool,
    after: Option<After>,
    limit: usize,
    ex: &Exceptions,
    now: DateTime<Utc>,
) -> Result<Value, DbError> {
    let (on_nodes, on_workloads): (Vec<&'static str>, Vec<&'static str>) = checks
        .iter()
        .partition(|c| compliance_nodes::find(c).is_some());
    let (row, start) = match after {
        Some(After::Node(n)) => (None, Some(n)),
        Some(After::Workload(k)) => (Some(k), None),
        None => (None, None),
    };
    let mut page = json!({ "items": [], "nextAfter": null });
    if start.is_none() && !on_workloads.is_empty() {
        page = results(conn, ns, &on_workloads, status, as_one, row, limit, ex, now)?;
    }
    if !page["nextAfter"].is_null() || on_nodes.is_empty() || ns.is_some() {
        return Ok(page);
    }
    let nodes = compliance_nodes::read(conn, now)?;
    let at = nodes.reported_at();
    let start = start.unwrap_or_default();
    let items = page["items"].as_array_mut().expect("a list");
    let mut last = start.clone();
    let mut more = false;
    for (node, all) in node_results(&on_nodes, &nodes, ex, now) {
        if node <= start {
            continue;
        }
        let whole = worst(all.iter().map(|x| x.1));
        if as_one && status.is_some_and(|s| s != whole) {
            continue;
        }
        let found: Vec<Value> = all
            .into_iter()
            .filter(|x| status.is_none_or(|s| s == x.1))
            .map(|(c, st, why, hit)| {
                json!({ "check": c, "status": st, "evidence": why, "exception": hit.map(said) })
            })
            .collect();
        if found.is_empty() {
            continue;
        }
        if items.len() >= limit {
            more = true;
            break;
        }
        items.push(json!({
            "namespace": "", "kind": "Node", "name": node,
            "computedAt": at.get(node.as_str()), "results": found,
        }));
        last = node;
    }
    if more {
        page["nextAfter"] = json!(format!("node/{last}"));
    }
    Ok(page)
}

/// The checks a results query asks for: one check, a control's, a
/// framework's, or all of them.
fn wanted(
    q: &ResultsQuery,
    f: Option<&'static Framework>,
) -> Result<Vec<&'static str>, &'static str> {
    if let Some(c) = some(q.check.clone()) {
        return every_check()
            .find(|x| *x == c)
            .map(|x| vec![x])
            .ok_or("no such check");
    }
    match (f, some(q.control.clone())) {
        (None, Some(_)) => Err("control needs a framework"),
        (Some(f), Some(c)) => f
            .controls
            .iter()
            .find(|x| x.id == c)
            .map(|x| x.checks.to_vec())
            .ok_or("the framework has no such control, or kguardian does not assess it"),
        (Some(f), None) => Ok(every_check()
            .filter(|c| f.controls.iter().any(|x| x.checks.contains(c)))
            .collect()),
        (None, None) => Ok(every_check().collect()),
    }
}

#[get(
    "/compliance/results",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_compliance_results(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    query: web::Query<ResultsQuery>,
) -> actix_web::Result<impl Responder> {
    let q = query.into_inner();
    let f = match find_framework(q.framework.clone()) {
        Ok(f) => f,
        Err(m) => return Ok(bad(m)),
    };
    let checks = match wanted(&q, f) {
        Ok(c) => c,
        Err(m) => return Ok(bad(m)),
    };
    let status = some(q.status);
    if status
        .as_deref()
        .is_some_and(|s| !["pass", "fail", "accepted", "unknown"].contains(&s))
    {
        return Ok(bad("status must be pass, fail, accepted or unknown"));
    }
    let after = match some(q.after) {
        None => None,
        Some(a) => match parse_cursor(&a) {
            Some(k) => Some(k),
            None => return Ok(bad("after must be the nextAfter value of a previous page")),
        },
    };
    let as_one = q.check.is_none() && q.control.is_some();
    let ns = some(q.namespace);
    let limit = q
        .limit
        .unwrap_or(RESULTS_DEFAULT_LIMIT)
        .clamp(1, RESULTS_MAX_LIMIT) as usize;
    // One page read and one page of answers at a time.
    let _permit = match budget.acquire(cost_kib(2 * PAGE, ROW_COST_BYTES)).await {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let v = web::block(move || {
        let mut conn = pool.get()?;
        let ex = Exceptions::all(&mut conn, Utc::now())?;
        all_results(
            &mut conn,
            ns.as_deref(),
            &checks,
            status.as_deref(),
            as_one,
            after,
            limit,
            &ex,
            Utc::now(),
        )
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(v))
}

#[cfg(test)]
#[path = "compliance_tests.rs"]
pub(crate) mod tests;
