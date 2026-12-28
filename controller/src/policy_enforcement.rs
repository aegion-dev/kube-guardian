//! Whether network policies are enforced on this node, and by what, for CNIs
//! whose agent does not say so in its own arguments.
//!
//! `enforced` is a claim other features rely on to call a workload
//! protected, so it is only made on what the agent is known to run with.
//! Everything else is `unknown`.

use k8s_openapi::api::core::v1::Pod;
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::debug;

pub const ENFORCED: &str = "enforced";
pub const UNENFORCED: &str = "unenforced";
pub const UNKNOWN: &str = "unknown";

pub const AWS: &str = "aws-vpc-cni";
pub const CILIUM: &str = "cilium";
pub const CALICO: &str = "calico";

/// The agents looked for on the node, as a label selector.
pub const AGENT_SELECTOR: &str = "k8s-app in (aws-node, cilium, calico-node, canal)";

/// Where the CNIs install their agents. Anyone can label a pod.
const AGENT_NAMESPACES: [&str; 4] = ["kube-system", "calico-system", "cilium", "cilium-system"];

/// Whether a pod really is a node agent: in a system namespace, on the node's
/// network, and part of a DaemonSet.
pub fn is_agent(pod: &Pod) -> bool {
    let ns = pod.metadata.namespace.as_deref().unwrap_or_default();
    AGENT_NAMESPACES.contains(&ns)
        && pod.spec.as_ref().and_then(|s| s.host_network) == Some(true)
        && pod
            .metadata
            .owner_references
            .iter()
            .flatten()
            .any(|o| o.kind == "DaemonSet" && o.controller == Some(true))
}

fn app(pod: &Pod) -> &str {
    pod.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get("k8s-app"))
        .map_or("", |v| v)
}

fn ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|c| c.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
}

/// Calico's agent always enforces NetworkPolicies when it reads them from the
/// Kubernetes API. With etcd, its default when nothing is said, it depends on
/// another component.
fn calico(pod: &Pod) -> &'static str {
    let env = |name: &str| {
        pod.spec
            .iter()
            .flat_map(|s| &s.containers)
            .flat_map(|c| c.env.iter().flatten())
            .find(|e| e.name == name)
            .map(|e| e.value.as_deref().unwrap_or_default())
    };
    // Set at all, or possibly set from an object that is not read here. The
    // one Calico's own manifests load holds the API server's address.
    let etcd = ["FELIX_ETCDADDR", "FELIX_ETCDENDPOINTS"]
        .iter()
        .any(|k| env(k).is_some());
    let unread = pod
        .spec
        .iter()
        .flat_map(|s| &s.containers)
        .flat_map(|c| c.env_from.iter().flatten())
        .any(|f| {
            f.config_map_ref.as_ref().map(|c| c.name.as_str())
                != Some("kubernetes-services-endpoint")
        });
    let kubernetes = env("DATASTORE_TYPE") == Some("kubernetes")
        && matches!(env("FELIX_DATASTORETYPE"), None | Some("kubernetes"))
        && !etcd
        && !unread;
    if ready(pod) && kubernetes {
        ENFORCED
    } else {
        UNKNOWN
    }
}

/// `running` is what the agent wrote down when it started: the settings it
/// runs with, whether they came from its ConfigMap, a CiliumNodeConfig, its
/// arguments or its environment.
fn cilium(running: &Value) -> &'static str {
    let mode = running["EnablePolicy"].as_str();
    let audit = running["PolicyAuditMode"].as_bool();
    if mode == Some("never") || audit == Some(true) {
        return UNENFORCED;
    }
    // Older versions do not have all three, and could not switch those off.
    let kinds_on = [
        "EnableK8sNetworkPolicy",
        "EnableCiliumNetworkPolicy",
        "EnableCiliumClusterwideNetworkPolicy",
    ]
    .iter()
    .all(|k| running[*k].is_null() || running[*k] == true);
    // With its own choice of labels, a policy on any other selects nothing.
    let default_labels = running["Labels"].as_array().is_none_or(Vec::is_empty)
        && running["LabelPrefixFile"]
            .as_str()
            .is_none_or(str::is_empty);
    if matches!(mode, Some("default" | "always"))
        && audit == Some(false)
        && kinds_on
        && default_labels
    {
        ENFORCED
    } else {
        UNKNOWN
    }
}

/// When a process started, to the second.
fn started(host_proc: &Path, process: &Path) -> Option<SystemTime> {
    let stat = std::fs::read_to_string(process.join("stat")).ok()?;
    // Field 22, in ticks since boot. The name before it can hold spaces.
    let ticks: u64 = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()?;
    let boot: u64 = std::fs::read_to_string(host_proc.join("stat"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // Linux reports ticks of 10 ms whatever the kernel's own rate is.
    Some(UNIX_EPOCH + Duration::from_secs(boot + ticks / 100))
}

/// What the Cilium agent of this pod runs with, read through its process.
/// The process is matched by the pod's UID in its cgroup: a name is not proof.
fn cilium_running(host_proc: &Path, pod: &Pod) -> Option<Value> {
    let uid = pod.metadata.uid.as_deref().filter(|u| !u.is_empty())?;
    let escaped = uid.replace('-', "_"); // the systemd cgroup driver
    let found = std::fs::read_dir(host_proc).ok()?.flatten().find(|e| {
        let dir = e.path();
        std::fs::read_to_string(dir.join("comm")).is_ok_and(|c| c.trim() == "cilium-agent")
            && std::fs::read_to_string(dir.join("cgroup"))
                .is_ok_and(|c| c.contains(uid) || c.contains(&escaped))
    })?;
    // Not /var/run: that is a link to /run, and would be followed here
    // instead of in the agent's filesystem.
    let file = found
        .path()
        .join("root/run/cilium/state/agent-runtime-config.json");
    // It outlives the agent, so right after a restart it can be the last one's.
    let written = std::fs::metadata(&file).and_then(|m| m.modified()).ok()?;
    if written < started(host_proc, &found.path())? {
        return None;
    }
    let text = std::fs::read(&file)
        .inspect_err(|e| debug!(error = %e, file = %file.display(), "could not read the Cilium agent's settings"))
        .ok()?;
    serde_json::from_slice(&text).ok()
}

/// The node's answer, and what gives it. `own` is what the CNI itself said
/// (`node_facts`): a policy agent beside it, as with Cilium or Calico on top
/// of the AWS VPC CNI or flannel, can enforce what the CNI does not. `agents`
/// have passed [`is_agent`].
pub fn resolve(
    own: &str,
    own_name: &str,
    agents: &[Pod],
    host_proc: &Path,
) -> (&'static str, Option<&'static str>) {
    if own == ENFORCED {
        return (ENFORCED, (own_name == AWS).then_some(AWS));
    }
    let answers: Vec<(&str, &str)> = agents
        .iter()
        .filter_map(|p| match app(p) {
            "cilium" => {
                let running = ready(p).then(|| cilium_running(host_proc, p)).flatten();
                Some((running.as_ref().map_or(UNKNOWN, cilium), CILIUM))
            }
            "calico-node" | "canal" => Some((calico(p), CALICO)),
            _ => None,
        })
        .collect();
    match answers.as_slice() {
        [] if own == UNENFORCED => (UNENFORCED, None),
        [(ENFORCED, by)] => (ENFORCED, Some(by)),
        [(UNENFORCED, _)] => (UNENFORCED, None),
        // None, or two during a migration: a pod belongs to one of them.
        _ => (UNKNOWN, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UID: &str = "40982834-8afb-4e4c-a7f7-e0c14216d3c3";

    fn agent(app: &str, ready: &str, env: Value) -> Pod {
        serde_json::from_value(json!({
            "metadata": { "name": "a", "namespace": "kube-system", "uid": UID, "labels": { "k8s-app": app },
                "ownerReferences": [{ "apiVersion": "apps/v1", "kind": "DaemonSet", "name": app, "uid": "x", "controller": true }] },
            "spec": { "hostNetwork": true, "containers": [{ "name": "agent", "env": env }] },
            "status": { "conditions": [{ "type": "Ready", "status": ready }] }
        }))
        .unwrap()
    }

    /// Cilium v1.20's file, less what is not read.
    fn running() -> Value {
        json!({
            "EnablePolicy": "default", "PolicyAuditMode": false, "Labels": [], "LabelPrefixFile": "",
            "EnableK8sNetworkPolicy": true, "EnableCiliumNetworkPolicy": true,
            "EnableCiliumClusterwideNetworkPolicy": true
        })
    }

    #[test]
    fn cilium_is_enforced_only_when_everything_is_on() {
        assert_eq!(cilium(&running()), ENFORCED);
        for (key, value, want) in [
            ("EnablePolicy", json!("always"), ENFORCED),
            ("EnablePolicy", json!("never"), UNENFORCED),
            ("EnablePolicy", json!(""), UNKNOWN),
            ("EnablePolicy", Value::Null, UNKNOWN),
            ("PolicyAuditMode", json!(true), UNENFORCED),
            ("PolicyAuditMode", Value::Null, UNKNOWN),
            ("EnableK8sNetworkPolicy", json!(false), UNKNOWN),
            ("EnableCiliumNetworkPolicy", json!(false), UNKNOWN),
            ("EnableCiliumNetworkPolicy", Value::Null, ENFORCED), // before v1.18
            ("Labels", json!(["k8s:app"]), UNKNOWN),
            ("Labels", Value::Null, ENFORCED),
            ("LabelPrefixFile", json!("/labels.json"), UNKNOWN),
        ] {
            let mut r = running();
            r[key] = value.clone();
            assert_eq!(cilium(&r), want, "{key}={value}");
        }
    }

    #[test]
    fn the_cilium_agents_own_process_is_read() {
        let proc = std::env::temp_dir().join(format!("kg-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        let process = |pid: &str, comm: &str, cgroup: &str, file: Value| {
            let d = proc.join(pid);
            std::fs::create_dir_all(d.join("root/run/cilium/state")).unwrap();
            std::fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
            let mut after_name = vec!["0"; 19];
            after_name[0] = "S";
            let stat = format!("{pid} (a b) c) {} 6000 0\n", after_name.join(" "));
            std::fs::write(d.join("stat"), stat).unwrap();
            std::fs::write(d.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
            std::fs::write(
                d.join("root/run/cilium/state/agent-runtime-config.json"),
                file.to_string(),
            )
            .unwrap();
        };
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::write(proc.join("stat"), "cpu 1\nbtime 1000\n").unwrap();
        let pods = [agent("cilium", "True", json!([]))];
        let ask = |pods: &[Pod]| resolve(UNKNOWN, "cilium", pods, &proc);
        // Another pod's process of the same name says nothing.
        process("10", "cilium-agent", "/kubepods/pod1111/abc", running());
        assert_eq!(ask(&pods), (UNKNOWN, None));
        process(
            "20",
            "cilium-agent",
            &format!("/kubepods/burstable/pod{UID}/abc"),
            running(),
        );
        assert_eq!(ask(&pods), (ENFORCED, Some(CILIUM)));
        assert_eq!(ask(&[agent("cilium", "False", json!([]))]), (UNKNOWN, None));
        let mut audit = running();
        audit["PolicyAuditMode"] = json!(true);
        let slice = format!(
            "/kubepods.slice/kubepods-pod{}.slice/x",
            UID.replace('-', "_")
        );
        process("20", "cilium-agent", &slice, audit);
        assert_eq!(ask(&pods), (UNENFORCED, None));
        // The file of an agent that ran before this one.
        process("20", "cilium-agent", &slice, running());
        assert_eq!(ask(&pods), (ENFORCED, Some(CILIUM)));
        let soon = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        std::fs::write(proc.join("stat"), format!("cpu 1\nbtime {soon}\n")).unwrap();
        assert_eq!(ask(&pods), (UNKNOWN, None));
        let _ = std::fs::remove_dir_all(&proc);
        assert_eq!(ask(&pods), (UNKNOWN, None));
    }

    fn at() -> &'static Path {
        Path::new("/nonexistent")
    }

    #[test]
    fn calico_enforces_when_it_reads_the_kubernetes_api() {
        let env = |v: &str| json!([{ "name": "DATASTORE_TYPE", "value": v }]);
        for (app, ready, env, want) in [
            (
                "calico-node",
                "True",
                env("kubernetes"),
                (ENFORCED, Some(CALICO)),
            ),
            ("canal", "True", env("kubernetes"), (ENFORCED, Some(CALICO))),
            (
                "calico-node",
                "True",
                json!([{ "name": "ETCD_ENDPOINTS", "value": "x" }]),
                (UNKNOWN, None),
            ),
            (
                "calico-node",
                "True",
                json!([{ "name": "DATASTORE_TYPE", "value": "kubernetes" }, { "name": "FELIX_DATASTORETYPE", "value": "etcdv3" }]),
                (UNKNOWN, None),
            ),
            (
                "calico-node",
                "True",
                json!([{ "name": "DATASTORE_TYPE", "value": "kubernetes" }, { "name": "FELIX_ETCDADDR", "value": "x" }]),
                (UNKNOWN, None),
            ),
            ("calico-node", "False", env("kubernetes"), (UNKNOWN, None)),
            ("calico-node", "True", env("etcdv3"), (UNKNOWN, None)),
        ] {
            assert_eq!(
                resolve(UNKNOWN, "calico", &[agent(app, ready, env)], at()),
                want
            );
        }
    }

    #[test]
    fn calico_settings_that_are_not_read_are_unknown() {
        let base = agent(
            "calico-node",
            "True",
            json!([{ "name": "DATASTORE_TYPE", "value": "kubernetes" }]),
        );
        let ask = |container: Value| {
            let mut v = serde_json::to_value(&base).unwrap();
            for (k, x) in container.as_object().unwrap() {
                v["spec"]["containers"][0][k] = x.clone();
            }
            resolve(
                UNKNOWN,
                "calico",
                &[serde_json::from_value(v).unwrap()],
                at(),
            )
            .0
        };
        let own = json!([{ "configMapRef": { "name": "kubernetes-services-endpoint", "optional": true } }]);
        assert_eq!(ask(json!({ "envFrom": own })), ENFORCED);
        assert_eq!(
            ask(json!({ "envFrom": [{ "configMapRef": { "name": "felix" } }] })),
            UNKNOWN
        );
        assert_eq!(
            ask(json!({ "envFrom": [{ "secretRef": { "name": "felix" } }] })),
            UNKNOWN
        );
        assert_eq!(
            ask(json!({ "env": [
                { "name": "DATASTORE_TYPE", "value": "kubernetes" },
                { "name": "FELIX_ETCDENDPOINTS", "valueFrom": { "configMapKeyRef": { "name": "c", "key": "k" } } }
            ] })),
            UNKNOWN
        );
    }

    /// Cilium or Calico on top of a CNI that does not enforce.
    #[test]
    fn a_policy_agent_beside_the_cni_decides() {
        let env = json!([{ "name": "DATASTORE_TYPE", "value": "kubernetes" }]);
        let aws = agent("aws-node", "True", json!([]));
        let calico = agent("calico-node", "True", env.clone());
        let broken = agent("calico-node", "False", env);
        let cilium = agent("cilium", "True", json!([]));
        let ask = |own: &str, pods: &[Pod]| resolve(own, AWS, pods, at());
        assert_eq!(
            ask(UNENFORCED, std::slice::from_ref(&aws)),
            (UNENFORCED, None)
        );
        assert_eq!(
            ask(UNENFORCED, &[aws.clone(), calico.clone()]),
            (ENFORCED, Some(CALICO))
        );
        assert_eq!(
            ask(UNENFORCED, &[aws.clone(), broken.clone()]),
            (UNKNOWN, None)
        );
        assert_eq!(ask(ENFORCED, &[aws, broken]), (ENFORCED, Some(AWS)));
        // Two of them, as during a migration.
        assert_eq!(ask(UNKNOWN, &[calico, cilium]), (UNKNOWN, None));
        assert_eq!(ask(UNKNOWN, &[]), (UNKNOWN, None));
    }

    /// Any pod can carry the label.
    #[test]
    fn a_label_does_not_make_an_agent() {
        let real = agent("calico-node", "True", json!([]));
        assert!(is_agent(&real));
        let mut p = real.clone();
        p.metadata.namespace = Some("team-a".into());
        assert!(!is_agent(&p));
        let mut p = real.clone();
        p.metadata.owner_references = None;
        assert!(!is_agent(&p));
        let mut p = real;
        p.spec.as_mut().unwrap().host_network = None;
        assert!(!is_agent(&p));
    }
}
