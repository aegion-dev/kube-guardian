//! How much of a pod's traffic is recorded: `kguardian.dev/traffic` on the pod,
//! else on its namespace, else `TRAFFIC_MODE`. What the modes mean is in the
//! Broker's `traffic_mode.rs`, which does the work for all but `off`: only it
//! knows which addresses are the cluster's own.
//!
//! Whoever may edit a pod can keep its traffic from being seen with this.
//! `TRAFFIC_ANNOTATIONS` says whose word counts.

use crate::pod_watcher::is_host_network;
use futures::StreamExt;
use k8s_openapi::api::core::v1::{Namespace, Pod};
use kube::core::PartialObjectMeta;
use kube::runtime::{watcher, WatchStreamExt};
use kube::{Api, Client, ResourceExt};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;
use tracing::{info, warn};

pub const ANNOTATION: &str = "kguardian.dev/traffic";

/// From the most that is recorded to the least.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrafficMode {
    #[default]
    Full,
    Summary,
    InCluster,
    Off,
}

impl TrafficMode {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "full" => TrafficMode::Full,
            "summary" => TrafficMode::Summary,
            "in-cluster" => TrafficMode::InCluster,
            "off" => TrafficMode::Off,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TrafficMode::Full => "full",
            TrafficMode::Summary => "summary",
            TrafficMode::InCluster => "in-cluster",
            TrafficMode::Off => "off",
        }
    }
}

/// Whose annotations count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Annotations {
    PodAndNamespace,
    Namespace,
    Nobody,
}

struct Settings {
    default: TrafficMode,
    annotations: Annotations,
    /// The namespaces with a mode.
    namespaces: RwLock<HashMap<String, TrafficMode>>,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

fn settings() -> &'static Settings {
    SETTINGS.get_or_init(|| {
        let env = |name| std::env::var(name).unwrap_or_default();
        Settings::from(&env("TRAFFIC_MODE"), &env("TRAFFIC_ANNOTATIONS"))
    })
}

fn annotated(of: Option<&BTreeMap<String, String>>, whose: &str) -> Option<TrafficMode> {
    let value = of?.get(ANNOTATION)?;
    let mode = TrafficMode::parse(value);
    if mode.is_none() {
        warn!(
            "{ANNOTATION} on {whose} is not one of full, summary, in-cluster and off, and is ignored"
        );
    }
    mode
}

impl Settings {
    fn from(mode: &str, annotations: &str) -> Self {
        let default = TrafficMode::parse(mode).unwrap_or_else(|| {
            if !mode.trim().is_empty() {
                warn!(mode, "TRAFFIC_MODE is not known; all traffic is recorded");
            }
            TrafficMode::Full
        });
        let annotations = match annotations.trim() {
            "" | "pod" => Annotations::PodAndNamespace,
            "namespace" => Annotations::Namespace,
            "none" => Annotations::Nobody,
            other => {
                warn!(other, "TRAFFIC_ANNOTATIONS is not known; none count");
                Annotations::Nobody
            }
        };
        Settings {
            default,
            annotations,
            namespaces: RwLock::default(),
        }
    }

    fn of(&self, pod: &Pod) -> TrafficMode {
        // Its address is the node's, and so is the traffic: one pod does not
        // decide for the others.
        if self.annotations == Annotations::Nobody || is_host_network(pod) {
            return self.default;
        }
        let ns = pod.metadata.namespace.as_deref().unwrap_or_default();
        let own = (self.annotations == Annotations::PodAndNamespace)
            .then(|| {
                let whose = format!("pod {ns}/{}", pod.name_any());
                annotated(pod.metadata.annotations.as_ref(), &whose)
            })
            .flatten();
        own.or_else(|| {
            let namespaces = self.namespaces.read().expect("not poisoned");
            namespaces.get(ns).copied()
        })
        .unwrap_or(self.default)
    }

    fn note(&self, ns: &impl ResourceExt) {
        let name = ns.name_any();
        let mode = annotated(Some(ns.annotations()), &format!("namespace {name}"));
        let mut all = self.namespaces.write().expect("not poisoned");
        match mode {
            Some(mode) => all.insert(name, mode),
            None => all.remove(&name),
        };
    }
}

pub fn of(pod: &Pod) -> TrafficMode {
    settings().of(pod)
}

/// Follows the annotations of the namespaces. Returns once they are known, so
/// that the first pods get the right mode, or after ten seconds: those pods are
/// corrected within a minute.
pub async fn follow_namespaces(client: Client) {
    let of = settings();
    info!(default = of.default.as_str(), annotations = ?of.annotations, "traffic recording");
    if of.annotations == Annotations::Nobody {
        return;
    }
    let read = Arc::new(tokio::sync::Notify::new());
    let done = Arc::clone(&read);
    tokio::spawn(async move {
        let api: Api<PartialObjectMeta<Namespace>> = Api::all(client);
        let mut events = std::pin::pin!(watcher(api, watcher::Config::default()).default_backoff());
        let mut listed = std::collections::HashSet::new();
        while let Some(event) = events.next().await {
            match event {
                Ok(watcher::Event::Init) => listed.clear(),
                Ok(watcher::Event::InitApply(ns)) => {
                    listed.insert(ns.name_any());
                    of.note(&ns);
                }
                Ok(watcher::Event::InitDone) => {
                    let mut all = of.namespaces.write().expect("not poisoned");
                    all.retain(|ns, _| listed.contains(ns));
                    done.notify_one();
                }
                Ok(watcher::Event::Apply(ns)) => of.note(&ns),
                Ok(watcher::Event::Delete(ns)) => {
                    let mut all = of.namespaces.write().expect("not poisoned");
                    all.remove(&ns.name_any());
                }
                Err(e) => warn!("namespaces could not be read, will try again: {e}"),
            }
        }
    });
    if tokio::time::timeout(Duration::from_secs(10), read.notified())
        .await
        .is_err()
    {
        warn!("the namespaces are not known yet; {ANNOTATION} on them counts once they are");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(mode: Option<&str>, host: bool) -> Pod {
        let annotations = mode.map(|m| json!({ ANNOTATION: m }));
        serde_json::from_value(json!({
            "metadata": {"name": "p", "namespace": "shop", "annotations": annotations},
            "spec": {"hostNetwork": host, "containers": []},
        }))
        .unwrap()
    }

    fn namespace(name: &str, mode: Option<&str>) -> Namespace {
        let annotations = mode.map(|m| json!({ ANNOTATION: m }));
        serde_json::from_value(json!({"metadata": {"name": name, "annotations": annotations}}))
            .unwrap()
    }

    #[test]
    fn the_pod_goes_before_its_namespace_and_that_before_the_chart() {
        let s = Settings::from("summary", "");
        assert_eq!(s.of(&pod(None, false)), TrafficMode::Summary);
        s.note(&namespace("shop", Some("off")));
        s.note(&namespace("other", Some("in-cluster")));
        assert_eq!(s.of(&pod(None, false)), TrafficMode::Off);
        assert_eq!(s.of(&pod(Some("full"), false)), TrafficMode::Full);
        assert_eq!(
            s.of(&pod(Some(" In-Cluster "), false)),
            TrafficMode::InCluster
        );
        // Not a mode: as if it were not there.
        assert_eq!(s.of(&pod(Some("none"), false)), TrafficMode::Off);
        s.note(&namespace("shop", None));
        assert_eq!(s.of(&pod(None, false)), TrafficMode::Summary);
    }

    #[test]
    fn annotations_count_only_where_they_may() {
        let of = |who, pod: &Pod| {
            let s = Settings::from("", who);
            s.note(&namespace("shop", Some("summary")));
            s.of(pod)
        };
        let p = pod(Some("off"), false);
        assert_eq!(of("pod", &p), TrafficMode::Off);
        assert_eq!(of("namespace", &p), TrafficMode::Summary);
        assert_eq!(of("none", &p), TrafficMode::Full);
        assert_eq!(of("nmespace", &p), TrafficMode::Full);
        assert_eq!(of("pod", &pod(Some("off"), true)), TrafficMode::Full);
    }
}
