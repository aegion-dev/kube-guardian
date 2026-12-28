//! Whether NetworkPolicies are enforced on this node, for CNIs whose agent
//! does not say so in its own arguments.
//!
//! `enforced` is a claim other features rely on to call a workload
//! protected, so it is only made when the agent is ready and its settings
//! are known to be the ones it runs with. Everything else is `unknown`.

use k8s_openapi::api::core::v1::{ConfigMap, Pod};
use kube::{
    api::{ApiResource, DynamicObject, ListParams},
    Api, Client,
};
use std::collections::BTreeMap;
use tracing::debug;

pub const ENFORCED: &str = "enforced";
pub const UNENFORCED: &str = "unenforced";
pub const UNKNOWN: &str = "unknown";

/// The agents looked for on the node, as a label selector.
pub const AGENT_SELECTOR: &str = "k8s-app in (aws-node, cilium, calico-node, canal)";
/// Where every Cilium install, GKE's and AKS's too, keeps its settings.
const CILIUM_CONFIG: &str = "cilium-config";
/// The settings that decide whether policies are enforced.
const CILIUM_KEYS: [&str; 5] = [
    "enable-policy",
    "policy-audit-mode",
    "enable-k8s-networkpolicy",
    "enable-cilium-network-policy",
    "enable-cilium-clusterwide-network-policy",
];

fn is_app(pod: &Pod, apps: &[&str]) -> bool {
    pod.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get("k8s-app"))
        .is_some_and(|v| apps.contains(&v.as_str()))
}

fn ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|c| c.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
}

/// Calico's agent always enforces NetworkPolicies when it reads them from
/// the Kubernetes API. With its own etcd it depends on another component.
fn calico(pod: &Pod) -> &'static str {
    let kubernetes = pod.spec.as_ref().is_some_and(|s| {
        s.containers
            .iter()
            .flat_map(|c| c.env.iter().flatten())
            .filter(|e| e.name == "DATASTORE_TYPE")
            .all(|e| e.value.as_deref() == Some("kubernetes"))
    });
    if ready(pod) && kubernetes {
        ENFORCED
    } else {
        UNKNOWN
    }
}

fn cilium(pod: &Pod, config: &ConfigMap) -> &'static str {
    // The agent reads its settings when its pod starts, so a later change is
    // not in effect yet, and which one it was cannot be told.
    let changed = config
        .metadata
        .managed_fields
        .iter()
        .flatten()
        .filter_map(|f| f.time.as_ref())
        .max();
    let started = pod.status.as_ref().and_then(|s| s.start_time.as_ref());
    if !ready(pod) || !matches!((changed, started), (Some(c), Some(s)) if c < s) {
        return UNKNOWN;
    }
    let none = BTreeMap::new();
    let data = config.data.as_ref().unwrap_or(&none);
    let get = |k: &str| data.get(k).map(|v| v.trim().to_lowercase());
    if get("enable-policy").as_deref() == Some("never")
        || get("policy-audit-mode").as_deref() == Some("true")
    {
        return UNENFORCED;
    }
    // One kind of policy switched off is neither answer for the node.
    let kinds_on = CILIUM_KEYS[2..]
        .iter()
        .all(|k| matches!(get(k).as_deref(), None | Some("true")));
    match get("enable-policy").as_deref() {
        None | Some("default" | "always") if kinds_on => ENFORCED,
        _ => UNKNOWN,
    }
}

/// The node's answer. `own` is what the CNI itself said (`node_facts`): a
/// policy agent beside it, as with Cilium or Calico on top of the AWS VPC CNI
/// or flannel, can enforce what the CNI does not.
pub fn resolve(own: &str, agents: &[Pod], cilium_config: Option<&ConfigMap>) -> &'static str {
    let answers: Vec<&str> = agents
        .iter()
        .filter_map(|p| {
            if is_app(p, &["cilium"]) {
                Some(cilium_config.map_or(UNKNOWN, |c| cilium(p, c)))
            } else if is_app(p, &["calico-node", "canal"]) {
                Some(calico(p))
            } else {
                None
            }
        })
        .collect();
    if own == ENFORCED || answers.contains(&ENFORCED) {
        ENFORCED
    } else if answers.is_empty() && own == UNENFORCED
        || !answers.is_empty() && answers.iter().all(|a| *a == UNENFORCED)
    {
        UNENFORCED
    } else {
        UNKNOWN
    }
}

/// The settings of the Cilium agent among `agents`. `None` when there is no
/// agent, they cannot be read, or a CiliumNodeConfig may override them.
pub async fn cilium_config(client: &Client, agents: &[Pod]) -> Option<ConfigMap> {
    let ns = agents
        .iter()
        .find(|p| is_app(p, &["cilium"]))?
        .metadata
        .namespace
        .as_deref()?;
    let config = Api::<ConfigMap>::namespaced(client.clone(), ns)
        .get(CILIUM_CONFIG)
        .await
        .inspect_err(|e| debug!(error = %e, "could not read cilium-config"))
        .ok()?;
    for version in ["v2", "v2alpha1"] {
        let kind = ApiResource {
            group: "cilium.io".into(),
            version: version.into(),
            api_version: format!("cilium.io/{version}"),
            kind: "CiliumNodeConfig".into(),
            plural: "ciliumnodeconfigs".into(),
        };
        let api: Api<DynamicObject> = Api::all_with(client.clone(), &kind);
        match api.list(&ListParams::default()).await {
            Ok(l) if l.items.iter().any(|o| overrides(&o.data)) => return None,
            Ok(_) => return Some(config),
            Err(kube::Error::Api(e)) if e.code == 404 => {}
            Err(e) => {
                debug!(error = %e, "could not list CiliumNodeConfigs");
                return None;
            }
        }
    }
    Some(config)
}

/// Whether a CiliumNodeConfig sets anything about policies. Which nodes it is
/// for does not matter: the answer is then not known.
fn overrides(object: &serde_json::Value) -> bool {
    object["spec"]["defaults"]
        .as_object()
        .is_some_and(|d| CILIUM_KEYS.iter().any(|k| d.contains_key(*k)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn agent(app: &str, ready: &str, env: serde_json::Value) -> Pod {
        serde_json::from_value(json!({
            "metadata": { "name": "a", "namespace": "kube-system", "labels": { "k8s-app": app } },
            "spec": { "containers": [{ "name": "agent", "env": env }] },
            "status": { "startTime": "2026-12-21T05:00:00Z",
                        "conditions": [{ "type": "Ready", "status": ready }] }
        }))
        .unwrap()
    }

    fn config(changed: serde_json::Value, data: serde_json::Value) -> ConfigMap {
        serde_json::from_value(json!({
            "metadata": { "name": "cilium-config", "managedFields": [
                { "manager": "old", "time": "2025-01-01T00:00:00Z" },
                { "manager": "helm", "time": changed },
                { "manager": "kubectl" }
            ]},
            "data": data
        }))
        .unwrap()
    }

    const BEFORE: &str = "2026-09-15T00:00:00Z";
    const AFTER: &str = "2026-12-22T00:00:00Z";

    #[test]
    fn cilium_is_enforced_only_on_settings_the_agent_runs_with() {
        for (ready, changed, data, want) in [
            ("True", json!(BEFORE), json!({}), ENFORCED),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-policy": "default", "enable-k8s-networkpolicy": "true" }),
                ENFORCED,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-policy": "always" }),
                ENFORCED,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-policy": "never" }),
                UNENFORCED,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "policy-audit-mode": "true" }),
                UNENFORCED,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-policy": "sometimes" }),
                UNKNOWN,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-k8s-networkpolicy": "false" }),
                UNKNOWN,
            ),
            (
                "True",
                json!(BEFORE),
                json!({ "enable-cilium-network-policy": "false" }),
                UNKNOWN,
            ),
            ("True", json!(AFTER), json!({}), UNKNOWN),
            ("False", json!(BEFORE), json!({}), UNKNOWN),
        ] {
            let pods = [agent("cilium", ready, json!([]))];
            let c = config(changed.clone(), data.clone());
            assert_eq!(
                resolve(UNKNOWN, &pods, Some(&c)),
                want,
                "{ready} {changed} {data}"
            );
        }
        let pods = [agent("cilium", "True", json!([]))];
        assert_eq!(resolve(UNKNOWN, &pods, None), UNKNOWN);
        let mut undated = config(json!(BEFORE), json!({}));
        undated.metadata.managed_fields = None;
        assert_eq!(resolve(UNKNOWN, &pods, Some(&undated)), UNKNOWN);
    }

    #[test]
    fn calico_enforces_when_it_reads_the_kubernetes_api() {
        let env = |v: &str| json!([{ "name": "DATASTORE_TYPE", "value": v }]);
        for (app, ready, env, want) in [
            ("calico-node", "True", env("kubernetes"), ENFORCED),
            ("calico-node", "True", json!([]), ENFORCED),
            ("canal", "True", env("kubernetes"), ENFORCED),
            ("calico-node", "False", env("kubernetes"), UNKNOWN),
            ("calico-node", "True", env("etcdv3"), UNKNOWN),
        ] {
            assert_eq!(resolve(UNKNOWN, &[agent(app, ready, env)], None), want);
        }
    }

    /// Cilium or Calico on top of a CNI that does not enforce.
    #[test]
    fn a_policy_agent_beside_the_cni_decides() {
        let aws = agent("aws-node", "True", json!([]));
        let calico = agent("calico-node", "True", json!([]));
        let broken = agent("calico-node", "False", json!([]));
        assert_eq!(
            resolve(UNENFORCED, std::slice::from_ref(&aws), None),
            UNENFORCED
        );
        assert_eq!(resolve(UNENFORCED, &[aws.clone(), calico], None), ENFORCED);
        assert_eq!(
            resolve(UNENFORCED, &[aws.clone(), broken.clone()], None),
            UNKNOWN
        );
        assert_eq!(resolve(ENFORCED, &[aws, broken], None), ENFORCED);
        assert_eq!(resolve(UNKNOWN, &[], None), UNKNOWN);
    }

    #[test]
    fn node_configs_that_touch_policies_are_noticed() {
        let o = |d: serde_json::Value| json!({ "spec": { "defaults": d } });
        assert!(overrides(&o(json!({ "enable-policy": "never" }))));
        assert!(!overrides(&o(json!({ "mtu": "1400" }))));
        assert!(!overrides(&json!({})));
    }
}
