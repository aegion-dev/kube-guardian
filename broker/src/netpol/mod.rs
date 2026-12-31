//! NetworkPolicy / CiliumNetworkPolicy generation: the only one there is. The
//! UI, the kubectl plugin and the assistant get their policies from here
//! (`GET /pod/policy/{name}`), and so does the workload export.
//!
//! What it makes of each scenario is pinned by the goldens in
//! `test/fixtures/generators/networkpolicy` (see the README there).
//!
//! The generator is pure: every broker read goes through [`BrokerData`], so the
//! caller decides whether that is Postgres, an HTTP client or a test stub.
//!
//! ## Peer attribution
//!
//! Pod IPs are recycled, so a row's peer IP is never simply looked up against
//! today's pod table:
//!
//! - a row with a stored `peer_kind` (resolved by the broker at ingest) is used
//!   verbatim — `pod`/`node` by namespace + name (+ uid), `service` only while
//!   the ClusterIP is still that Service. An identity that no longer exists is
//!   *unattributed*; the IP is never re-resolved.
//! - a row without one is resolved by IP: Service first, then every pod record
//!   holding the IP under the start-time guard ([`excluded_by_guard`]).
//!
//! Rules are keyed by `(peer IP, identity)`, so one IP held by two different
//! peers over the retention window yields two rules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::traffic_mode::{Mode, INTERNET_V4, NOT_INTERNET_V4, OTHER_PORTS, PEER_KIND_INTERNET};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

#[cfg(test)]
mod tests;

/// Which resource to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyKind {
    /// `networking.k8s.io/v1` NetworkPolicy.
    Standard,
    /// `cilium.io/v2` CiliumNetworkPolicy.
    Cilium,
}

/// `null` on the wire deserialises to the type's default, like a missing key.
/// The broker serialises unset `Option`s as `null`, and every field here uses
/// `""` / empty / `false` as "unknown".
fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// One observed flow of the target pod.
///
/// Field names are the broker's `pod_traffic` wire names: `pod_*` describe the
/// TARGET pod, `traffic_in_out_*` the PEER.
///
/// Timestamps are strings, compared after parsing and quoted **verbatim** in
/// the unattributed-peer comment. Format a `NaiveDateTime` the way chrono's serde does:
/// `ts.format("%Y-%m-%dT%H:%M:%S%.f")`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PodTraffic {
    /// The observed pod's own IP: what it sends itself is left out.
    #[serde(deserialize_with = "null_default")]
    pub pod_ip: String,
    /// Port on the target pod — the port an INGRESS rule allows (`SrcPodPort`).
    #[serde(deserialize_with = "null_default")]
    pub pod_port: String,
    /// `INGRESS` | `EGRESS`, case-insensitive; anything else is skipped.
    #[serde(deserialize_with = "null_default")]
    pub traffic_type: String,
    /// The peer's IP (`DstIP`).
    #[serde(deserialize_with = "null_default")]
    pub traffic_in_out_ip: String,
    /// Port on the peer — the port an EGRESS rule allows (`DstPort`).
    #[serde(deserialize_with = "null_default")]
    pub traffic_in_out_port: String,
    /// `TCP` | `UDP` | `SCTP`; anything else (including lowercase) is TCP.
    #[serde(deserialize_with = "null_default")]
    pub ip_protocol: String,
    /// When the flow was first observed; "" = unknown (the guard then keeps
    /// every candidate — pre-v4 behaviour).
    #[serde(deserialize_with = "null_default")]
    pub time_stamp: String,
    /// Ingest-time peer identity: `pod` | `node` | `service` | "" (unresolved).
    #[serde(deserialize_with = "null_default")]
    pub peer_kind: String,
    #[serde(deserialize_with = "null_default")]
    pub peer_namespace: String,
    #[serde(deserialize_with = "null_default")]
    pub peer_name: String,
    #[serde(deserialize_with = "null_default")]
    pub peer_uid: String,
    /// Carried for completeness; not rendered.
    #[serde(deserialize_with = "null_default")]
    pub peer_workload_kind: String,
    /// Carried for completeness; not rendered.
    #[serde(deserialize_with = "null_default")]
    pub peer_workload_name: String,
    /// It was tried and never answered.
    pub failed: bool,
}

/// A pod record — the subset of (a `pod_details` row
/// plus `pod_obj`) the generator reads.
///
/// `labels`, `uid` and `spec_node_name` live inside `pod_obj` on the wire;
/// [`PodDetail::apply_pod_obj`] fills them from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PodDetail {
    #[serde(deserialize_with = "null_default")]
    pub pod_name: String,
    #[serde(deserialize_with = "null_default")]
    pub pod_namespace: String,
    /// Primary IP. Also the target's own IP for the self-traffic skip.
    #[serde(deserialize_with = "null_default")]
    pub pod_ip: String,
    /// Every address the pod holds (dual-stack); a peer lookup matches either.
    #[serde(deserialize_with = "null_default")]
    pub pod_ips: Vec<String>,
    /// `pod_obj.metadata.labels`.
    #[serde(deserialize_with = "null_default")]
    pub labels: BTreeMap<String, String>,
    /// `pod_obj.metadata.uid`; "" = unknown (never fails a uid match).
    #[serde(deserialize_with = "null_default")]
    pub uid: String,
    /// `pod_obj.spec.nodeName` — fallback for `node_name` in comments.
    #[serde(deserialize_with = "null_default")]
    pub spec_node_name: String,
    #[serde(deserialize_with = "null_default")]
    pub node_name: String,
    /// Owning workload; names a host-network peer in comments.
    #[serde(deserialize_with = "null_default")]
    pub workload_name: String,
    #[serde(deserialize_with = "null_default")]
    pub workload_kind: String,
    /// The workload's own selector as stored; see [`PodDetail::selector`].
    pub workload_selector_labels: Value,
    /// `Some(true)` only when the broker positively knows; `None`/`false` =
    /// an ordinary pod-network pod.
    pub host_network: Option<bool>,
    #[serde(deserialize_with = "null_default")]
    pub is_dead: bool,
    /// `status.startTime`, naive UTC; "" = unknown (excluded by the guard).
    #[serde(deserialize_with = "null_default")]
    pub started_at: String,
    /// When the broker last wrote the record (last seen alive / marked dead).
    #[serde(deserialize_with = "null_default")]
    pub time_stamp: String,
    /// `pod_obj.spec.containers[].ports[]`: resolves a Service's named
    /// targetPort to a number for host-network backends.
    #[serde(deserialize_with = "null_default")]
    pub container_ports: Vec<ContainerPort>,
    #[serde(skip)]
    pub traffic_mode: Mode,
}

/// One `containers[].ports[]` entry of a pod manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerPort {
    #[serde(deserialize_with = "null_default")]
    pub name: String,
    /// `containerPort`; 0 = missing.
    pub container_port: i64,
    /// `protocol`; "" = TCP.
    #[serde(deserialize_with = "null_default")]
    pub protocol: String,
}

impl PodDetail {
    /// The labels a selector for this pod is made of, and whether they are its
    /// workload's. The stored selector counts only whole, and only if the pod
    /// carries it and no key of it names a single revision: a part of it, or
    /// one the pod does not have, would select other pods.
    pub fn selector(&self) -> (BTreeMap<String, String>, bool) {
        let stored = self.workload_selector_labels.as_object().filter(|m| {
            !m.is_empty()
                && m.iter().all(|(k, v)| {
                    !REVISION_LABEL_KEYS.contains(&k.as_str())
                        && v.as_str().is_some()
                        && v.as_str() == self.labels.get(k).map(String::as_str)
                })
        });
        match stored {
            Some(_) => (
                string_map(&self.workload_selector_labels).unwrap_or_default(),
                true,
            ),
            None => (self.labels.clone(), false),
        }
    }

    /// Fill `labels`, `uid` and `spec_node_name` from a stored `pod_obj`
    /// manifest. Missing or ill-typed fields leave the current value.
    pub fn apply_pod_obj(&mut self, pod_obj: &Value) {
        if let Some(labels) = pod_obj.pointer("/metadata/labels").and_then(string_map) {
            self.labels = labels;
        }
        if let Some(uid) = pod_obj.pointer("/metadata/uid").and_then(Value::as_str) {
            self.uid = uid.to_string();
        }
        if let Some(node) = pod_obj.pointer("/spec/nodeName").and_then(Value::as_str) {
            self.spec_node_name = node.to_string();
        }
        if let Some(containers) = pod_obj
            .pointer("/spec/containers")
            .and_then(Value::as_array)
        {
            self.container_ports = containers
                .iter()
                .filter_map(|c| c.get("ports").and_then(Value::as_array))
                .flatten()
                .map(|p| ContainerPort {
                    name: p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    container_port: p.get("containerPort").and_then(Value::as_i64).unwrap_or(0),
                    protocol: p
                        .get("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
                .collect();
        }
    }
}

/// A Service record — what the generator reads of it. `selector` is `service_spec.spec.selector` on the wire; see
/// [`SvcDetail::selector_from_service_spec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SvcDetail {
    #[serde(deserialize_with = "null_default")]
    pub svc_ip: String,
    #[serde(deserialize_with = "null_default")]
    pub svc_name: String,
    #[serde(deserialize_with = "null_default")]
    pub svc_namespace: String,
    /// Empty = the Service has none, or [`SvcDetail::spec_unknown`].
    #[serde(deserialize_with = "null_default")]
    pub selector: BTreeMap<String, String>,
    /// `service_spec.spec.ports`; see [`SvcDetail::ports_from_service_spec`].
    /// Empty = unknown: an observed port cannot be mapped to a targetPort.
    #[serde(deserialize_with = "null_default")]
    pub ports: Vec<ServicePort>,
    /// Its spec was never stored, so an empty selector says nothing.
    pub spec_unknown: bool,
}

/// One `spec.ports[]` entry of a Service, as far as targetPort mapping needs
/// it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServicePort {
    /// `port`; 0 = missing (never matches).
    pub port: i64,
    /// `protocol`; "" = TCP, the API default.
    #[serde(deserialize_with = "null_default")]
    pub protocol: String,
    /// `targetPort`; `None` when omitted (or unusable), which Kubernetes
    /// defaults to `port`.
    pub target_port: Option<PortValue>,
}

/// A policy port: a number, or a named container port (a named targetPort).
/// Ordered numbers first, then names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortValue {
    Number(u16),
    Name(String),
}

impl std::fmt::Display for PortValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortValue::Number(n) => write!(f, "{n}"),
            PortValue::Name(s) => f.write_str(s),
        }
    }
}

impl PortValue {
    fn to_json(&self) -> Value {
        match self {
            PortValue::Number(n) => Value::from(*n),
            PortValue::Name(s) => Value::from(s.as_str()),
        }
    }
}

impl SvcDetail {
    /// `spec.selector` of a stored `service_spec` (empty when absent).
    pub fn selector_from_service_spec(service_spec: &Value) -> BTreeMap<String, String> {
        service_spec
            .pointer("/spec/selector")
            .and_then(string_map)
            .unwrap_or_default()
    }

    /// `spec.ports` of a stored `service_spec` (empty when absent). A
    /// numeric `targetPort` outside 1-65535 or an empty name is treated as
    /// omitted.
    pub fn ports_from_service_spec(service_spec: &Value) -> Vec<ServicePort> {
        let Some(ports) = service_spec
            .pointer("/spec/ports")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        ports
            .iter()
            .map(|p| ServicePort {
                port: p.get("port").and_then(Value::as_i64).unwrap_or(0),
                protocol: p
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                target_port: match p.get("targetPort") {
                    Some(Value::Number(n)) => n
                        .as_i64()
                        .filter(|n| (1..=65535).contains(n))
                        .map(|n| PortValue::Number(n as u16)),
                    Some(Value::String(s)) if !s.is_empty() => Some(PortValue::Name(s.clone())),
                    _ => None,
                },
            })
            .collect()
    }
}

fn string_map(v: &Value) -> Option<BTreeMap<String, String>> {
    v.as_object().map(|m| {
        m.iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect()
    })
}

/// The broker reads peer attribution needs . The caller passes the
/// traffic in.
///
/// Infallible on purpose: a read error is logged and generation carries on as
/// if the record did not exist (a failed listing is an empty listing), so an
/// implementation maps its errors to `None` / empty and logs them.
///
/// Only the first three methods are required. The others are narrowed views of
/// [`BrokerData::pods`] that the resolver actually calls; override them with
/// indexed queries (the full listing is large) but keep the documented
/// semantics, which the defaults have.
pub trait BrokerData {
    /// The broker's by-IP pod record (`GET /pod/ip`):
    /// the current holder of the IP, if any.
    fn pod_by_ip(&self, ip: &str) -> Option<PodDetail>;

    /// Whether the reader may be told what is in this namespace.
    fn shows(&self, _namespace: &str) -> bool {
        true
    }

    /// The Service whose ClusterIP is `ip`.
    fn service_by_ip(&self, ip: &str) -> Option<SvcDetail>;

    /// Every known pod record, dead ones included (as
    /// `GET /pod/info`).
    fn pods(&self) -> Vec<PodDetail>;

    /// Every pod record whose `pod_ip` or `pod_ips` contains `ip`, alive or
    /// dead, in listing order.
    fn pods_holding_ip(&self, ip: &str) -> Vec<PodDetail> {
        self.pods()
            .into_iter()
            .filter(|p| pod_holds_ip(p, ip))
            .collect()
    }

    /// Every pod record named `namespace/name`, alive or dead, in listing
    /// order (the resolver applies the uid check and takes the first match).
    fn pods_named(&self, namespace: &str, name: &str) -> Vec<PodDetail> {
        self.pods()
            .into_iter()
            .filter(|p| p.pod_name == name && p.pod_namespace == namespace)
            .collect()
    }

    /// The host-network pods backing a Service: ALIVE pods in `namespace`
    /// with `host_network == Some(true)` whose labels contain every
    /// `selector` pair. Order does not matter (the resolver sorts by name).
    fn host_network_pods_matching(
        &self,
        namespace: &str,
        selector: &BTreeMap<String, String>,
    ) -> Vec<PodDetail> {
        self.pods()
            .into_iter()
            .filter(|p| {
                !p.is_dead
                    && p.pod_namespace == namespace
                    && is_host_network(p)
                    && labels_contain(&p.labels, selector)
            })
            .collect()
    }
}

/// Labels that name one pod, run or revision and never the workload. They are
/// never taken out of a selector: what is left could select other workloads.
pub const REVISION_LABEL_KEYS: [&str; 11] = [
    "apps.kubernetes.io/pod-index",
    "batch.kubernetes.io/controller-uid",
    "batch.kubernetes.io/job-completion-index",
    "batch.kubernetes.io/job-name",
    "controller-revision-hash",
    "controller-uid",
    "job-name",
    "pod-template-generation",
    "pod-template-hash",
    "rollouts-pod-template-hash",
    "statefulset.kubernetes.io/pod-name",
];

/// "" or the revision labels among `labels`, sorted.
fn revision_keys(labels: &BTreeMap<String, String>) -> String {
    let keys: Vec<&str> = labels
        .keys()
        .map(String::as_str)
        .filter(|k| REVISION_LABEL_KEYS.contains(k))
        .collect();
    keys.join(", ")
}

/// How many pods a note names before it counts the rest.
const NAMED_PODS: usize = 3;

fn observed_pods(pods: &[String]) -> String {
    let more = match pods.len().saturating_sub(NAMED_PODS) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    format!(
        "{} pods: {}{more}",
        pods.len(),
        pods[..pods.len().min(NAMED_PODS)].join(", ")
    )
}

/// What the policy selects and where its rules come from, for the top.
fn target_notes(
    target: &PodDetail,
    (labels, of_workload): &(BTreeMap<String, String>, bool),
    pods: &[String],
) -> Vec<String> {
    let who = format!("{}/{}", target.pod_namespace, target.pod_name);
    let merged = pods.len() > 1;
    if *of_workload {
        let workload = match (target.workload_kind.as_str(), target.workload_name.as_str()) {
            (_, "") => String::new(),
            ("", name) => format!(" {name}"),
            (kind, name) => format!(" {kind}/{name}"),
        };
        let mut out = vec![format!(
            "{who} is selected by the selector of its workload{workload}, so this policy applies to every pod carrying those labels."
        )];
        if merged {
            out.push(format!(
                "Its rules come from the traffic observed on {}.",
                observed_pods(pods)
            ));
            out.push(
                "A pod that carries those labels and was not observed is restricted to the same rules."
                    .into(),
            );
        } else {
            out.push("Its rules come from the traffic observed on this one pod. Generate and apply the other pods' policies with it:".into());
            out.push("traffic that only another of those pods makes is denied until that pod's policy allows it.".into());
        }
        return out;
    }
    let mut out = if labels.is_empty() {
        vec![
            format!("WARNING: {who} has no labels and no usable workload selector, so the selector below is empty."),
            "An empty selector selects every pod in the namespace: applied as it is, this policy restricts all of them.".into(),
            "Label the pod template and generate again.".into(),
        ]
    } else {
        let keys = revision_keys(labels);
        vec![
            format!("WARNING: {who} has no usable workload selector, so this policy selects it by all of its own labels"),
            if keys.is_empty() {
                "and stops matching when any of them changes (a version, chart or role label, for example).".into()
            } else {
                format!("and stops matching when any of them changes. These change with every rollout, run or pod: {keys}.")
            },
            "Edit the selector down to labels that are stable and select only this workload before applying.".into(),
        ]
    };
    if merged {
        out.push(format!(
            "Its rules come from the traffic observed on {}, not on this pod alone.",
            observed_pods(pods)
        ));
    }
    out
}

/// The line above a rule for a pod that is selected by its own labels.
fn peer_note(pod: &PodDetail) -> Option<String> {
    let (labels, of_workload) = pod.selector();
    if of_workload || labels.is_empty() {
        return None;
    }
    let who = format!("peer {}/{}", pod.pod_namespace, pod.pod_name);
    let keys = revision_keys(&labels);
    Some(if keys.is_empty() {
        format!("{who} has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes")
    } else {
        format!("WARNING: {who} has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: {keys}; the rule then stops matching and this traffic is denied")
    })
}

/// A generated policy.
#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedPolicy {
    /// The policy object (keys sorted).
    pub policy: Value,
    /// The YAML document with the comments spliced in: header lines before the document, rule comments
    /// directly above their rule.
    pub yaml: String,
    /// The comment lines in document order, without the leading `# `.
    pub comments: Vec<String>,
    /// The structured comments behind `yaml`, for [`render_yaml`] when the
    /// caller edits `policy` (metadata, kind) before rendering it again.
    pub comment_set: PolicyComments,
}

/// The port a rule for this row allows, as recorded.
fn allowed_port(r: &PodTraffic) -> &str {
    if r.traffic_type.eq_ignore_ascii_case("EGRESS") {
        &r.traffic_in_out_port
    } else {
        &r.pod_port
    }
}

/// Generate a policy for `target` from its observed `traffic`.
///
/// `pod_name` is used for logging only; names and
/// selectors come from `target`. No traffic, or no usable rule, yields the
/// default-deny policy. `pods` are the pods the traffic is of; with them the
/// comments say what each selector is made of. The goldens are without.
pub fn generate(
    kind: PolicyKind,
    pod_name: &str,
    traffic: &[PodTraffic],
    target: &PodDetail,
    data: &dyn BrokerData,
    pods: Option<&[String]>,
) -> Result<GeneratedPolicy, String> {
    let selector = target.selector();
    let notes = pods.map(|pods| target_notes(target, &selector, pods));
    let target = &PodDetail {
        labels: selector.0,
        ..target.clone()
    };
    let all = traffic;
    let in_cluster = target.traffic_mode == Mode::InCluster;
    // The row that senders share once there are too many of them. Anybody can
    // cause it, so it must not open the port to everybody by itself.
    let crowd = |r: &PodTraffic| {
        target.traffic_mode == Mode::Full
            && r.peer_kind == PEER_KIND_INTERNET
            && r.traffic_type.eq_ignore_ascii_case("INGRESS")
    };
    let crowded: std::collections::BTreeSet<&str> =
        all.iter().filter(|r| crowd(r)).map(allowed_port).collect();
    let (left_out, kept): (Vec<PodTraffic>, Vec<PodTraffic>) =
        traffic.iter().cloned().partition(|r| {
            in_cluster && crate::traffic_mode::with_internet(&r.peer_kind, &r.traffic_in_out_ip)
        });
    let kept: Vec<PodTraffic> = kept.into_iter().filter(|r| !crowd(r)).collect();
    let traffic = &kept[..];
    let data = &Noted {
        data,
        notes: notes.is_some(),
        both_ways: in_cluster,
    };
    let (policy, mut comments) = match kind {
        PolicyKind::Standard => standard_policy(pod_name, traffic, target, data),
        PolicyKind::Cilium => cilium_policy(pod_name, traffic, target, data),
    };
    let summary = target.traffic_mode != Mode::InCluster;
    let others = [("EGRESS", "traffic to"), ("INGRESS", "traffic from")].map(|(way, said)| {
        let other = |r: &PodTraffic| {
            summary
                && r.peer_kind == PEER_KIND_INTERNET
                && r.traffic_type.eq_ignore_ascii_case(way)
                && allowed_port(r) == OTHER_PORTS
        };
        all.iter().any(other).then_some(said)
    });
    let others: Vec<&str> = others.into_iter().flatten().collect();
    // By port, so that 443 comes before what a peer chose at random.
    let left_out: std::collections::BTreeSet<(u32, String)> = left_out
        .iter()
        .map(|r| {
            let egress = r.traffic_type.eq_ignore_ascii_case("EGRESS");
            let way = if egress { "to" } else { "from it to" };
            match allowed_port(r) {
                OTHER_PORTS => (u32::MAX, format!("{way} other ports/{}", r.ip_protocol)),
                port => (
                    port.parse().unwrap_or(u32::MAX),
                    format!("{way} port {port}/{}", r.ip_protocol),
                ),
            }
        })
        .collect();
    comments
        .header
        .extend(crate::traffic_mode::notes(&left_out, &others));
    comments
        .header
        .extend(crate::traffic_mode::crowd_note(&crowded));
    comments
        .header
        .extend(size_note(&policy, target.traffic_mode));
    comments.header.extend(notes.unwrap_or_default());
    comments.keep_to_their_lines();
    let yaml = render_yaml(&policy, &comments)
        .map_err(|e| format!("{kind:?} policy for pod {pod_name}: {e}"))?;
    let comment_lines = yaml
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix('#'))
        .map(|l| l.strip_prefix(' ').unwrap_or(l).to_string())
        .collect();
    Ok(GeneratedPolicy {
        policy,
        yaml,
        comments: comment_lines,
        comment_set: comments,
    })
}

/// What `kubectl apply` can take: it keeps a copy of the object in an
/// annotation, and Kubernetes limits those to this many bytes.
const APPLY_MAX_BYTES: usize = 256 * 1024;
/// Room for the names and annotations an export adds.
const APPLY_SPARE_BYTES: usize = 8 * 1024;

fn size_note(policy: &Value, mode: Mode) -> Option<String> {
    let size = policy.to_string().len();
    if size + APPLY_SPARE_BYTES <= APPLY_MAX_BYTES {
        return None;
    }
    let shorter = if mode == Mode::Full {
        "For one that can be read, annotate the workload with kguardian.dev/traffic=summary, which records the internet by port."
    } else {
        "It gets shorter as the addresses recorded before the current kguardian.dev/traffic setting are cleaned up."
    };
    Some(format!(
        "WARNING: this policy has {} KiB, more than kubectl apply takes. It needs kubectl apply --server-side. {shorter}",
        size / 1024
    ))
}

/// Render a policy as YAML with `comments` spliced in. Rule comments are keyed by rule index, so the caller
/// may change anything except the order/number of `spec.ingress` /
/// `spec.egress` rules, and `spec` must stay a top-level key.
pub fn render_yaml(policy: &Value, comments: &PolicyComments) -> Result<String, String> {
    let body = serde_norway::to_string(policy).map_err(|e| format!("marshal policy: {e}"))?;
    Ok(insert_comments(&quote_yaml11_words(&body), comments))
}

/// Words a YAML 1.1 decoder reads as a boolean that serde_norway (YAML 1.2)
/// still emits plain. kubectl converts YAML to JSON through a 1.1 parser, so
/// a port name (or label value) `on` emitted bare becomes `true` and the
/// policy is rejected. The other
/// 1.1 words (`true`, `False`, `null`, `~`, ...) are 1.2 booleans/nulls too, so
/// serde_norway already quotes them as strings, and a bare `true` / `null` in
/// its output is a real boolean / null that must stay as is.
const YAML11_ONLY_WORDS: [&str; 6] = ["y", "yes", "n", "no", "on", "off"];

/// Double-quote every plain scalar VALUE (after `key: ` or `- `) that is one
/// of [`YAML11_ONLY_WORDS`], any case. Keys are left alone.
fn quote_yaml11_words(doc: &str) -> String {
    let mut out = String::with_capacity(doc.len());
    for line in doc.split_inclusive('\n') {
        let (text, nl) = match line.strip_suffix('\n') {
            Some(t) => (t, "\n"),
            None => (line, ""),
        };
        let split = text.find(": ").map(|i| i + 2).or_else(|| {
            text.trim_start()
                .starts_with("- ")
                .then(|| text.find("- ").unwrap() + 2)
        });
        match split {
            Some(i)
                if YAML11_ONLY_WORDS
                    .iter()
                    .any(|w| text[i..].eq_ignore_ascii_case(w)) =>
            {
                out.push_str(&text[..i]);
                out.push('"');
                out.push_str(&text[i..]);
                out.push('"');
            }
            _ => out.push_str(text),
        }
        out.push_str(nl);
    }
    out
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Build a JSON object with keys inserted in sorted order, so the output is
/// key-sorted whether or not serde_json's `preserve_order` is enabled.
fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    let sorted: BTreeMap<&str, Value> = pairs.into_iter().collect();
    Value::Object(
        sorted
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn str_map(m: &BTreeMap<String, String>) -> Value {
    Value::Object(
        m.iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<Map<_, _>>(),
    )
}

fn standard_labels(pod_name: &str, component: &str) -> Value {
    obj([
        ("app.kubernetes.io/name", Value::from(pod_name)),
        ("app.kubernetes.io/component", Value::from(component)),
        ("app.kubernetes.io/part-of", Value::from("kguardian")),
    ])
}

fn object_meta(target: &PodDetail, suffix: &str) -> Value {
    obj([
        (
            "name",
            Value::from(format!("{}-{}", target.pod_name, suffix)),
        ),
        ("namespace", Value::from(target.pod_namespace.as_str())),
        ("labels", standard_labels(&target.pod_name, suffix)),
    ])
}

/// `common.HostCIDR`: the single-host CIDR of an IP — /32 for IPv4 (including
/// an IPv4-mapped IPv6 address, emitted in dotted form), /128 for IPv6, the
/// address in canonical text. `None` for anything unparseable.
fn host_cidr(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => Some(format!("{a}/32")),
        IpAddr::V6(a) => Some(match a.to_ipv4_mapped() {
            Some(v4) => format!("{v4}/32"),
            None => format!("{a}/128"),
        }),
    }
}

/// `parsePort`: decimal digits only (no sign, space or other base), 1-65535.
fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = s.parse().ok()?;
    if (1..=65535).contains(&n) {
        Some(n as u16)
    } else {
        None
    }
}

/// `protocolPtr`: TCP/UDP/SCTP verbatim, anything else TCP.
fn protocol_of(s: &str) -> &'static str {
    match s {
        "UDP" => "UDP",
        "SCTP" => "SCTP",
        "TCP" => "TCP",
        other => {
            tracing::warn!("Unknown protocol '{other}', defaulting to TCP.");
            "TCP"
        }
    }
}

type Port = (PortValue, &'static str);

/// `deduplicatePorts`: unique (port, protocol), port ASC then protocol ASC.
fn dedup_ports(ports: &[Port]) -> Vec<Port> {
    let mut out: Vec<Port> = ports.to_vec();
    out.sort();
    out.dedup();
    out
}

fn is_host_network(p: &PodDetail) -> bool {
    p.host_network == Some(true)
}

fn pod_holds_ip(p: &PodDetail, ip: &str) -> bool {
    p.pod_ip == ip || p.pod_ips.iter().any(|o| o == ip)
}

fn labels_contain(labels: &BTreeMap<String, String>, selector: &BTreeMap<String, String>) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

fn host_workload_name(p: &PodDetail) -> &str {
    if p.workload_name.is_empty() {
        &p.pod_name
    } else {
        &p.workload_name
    }
}

fn host_node_name<'a>(p: &'a PodDetail, peer_ip: &'a str) -> &'a str {
    if !p.node_name.is_empty() {
        &p.node_name
    } else if !p.spec_node_name.is_empty() {
        &p.spec_node_name
    } else {
        peer_ip
    }
}

fn host_network_peer_comment(p: &PodDetail, peer_ip: &str, selector: &str) -> String {
    if p.pod_namespace.is_empty() {
        return format!(
            "node {}, or something on its network — {selector} cannot match host traffic",
            p.pod_name
        );
    }
    format!(
        "host-network peer {}/{} on node {} — {} cannot match host traffic",
        p.pod_namespace,
        host_workload_name(p),
        host_node_name(p, peer_ip),
        selector
    )
}

fn host_network_target_warning(p: &PodDetail, kind: &str, selector: &str) -> Vec<String> {
    vec![
        format!(
            "WARNING: {}/{} runs with hostNetwork: true. A {} {} cannot select",
            p.pod_namespace,
            host_workload_name(p),
            kind,
            selector
        ),
        "host-network pods; this policy will have no effect. Use a CiliumClusterwideNetworkPolicy"
            .to_string(),
        "with a nodeSelector (host firewall) instead.".to_string(),
    ]
}

fn host_network_service_comment(
    svc: &SvcDetail,
    backends: &[PodDetail],
    peer_ip: &str,
    selector: &str,
) -> String {
    let nodes: Vec<&str> = backends
        .iter()
        .map(|b| host_node_name(b, ""))
        .filter(|n| !n.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let node = if nodes.is_empty() {
        peer_ip.to_string()
    } else {
        nodes.join(",")
    };
    format!(
        "host-network peer {}/svc/{} on node {} — {} cannot match host traffic",
        svc.svc_namespace, svc.svc_name, node, selector
    )
}

/// `hostNetworkServiceCIDRs`: one host CIDR per distinct raw backend IP,
/// sorted bytewise on the raw IP; unparseable IPs skipped.
fn host_network_service_cidrs(backends: &[PodDetail]) -> Vec<String> {
    let ips: std::collections::BTreeSet<&str> = backends
        .iter()
        .map(|b| b.pod_ip.as_str())
        .filter(|ip| !ip.is_empty())
        .collect();
    ips.into_iter().filter_map(host_cidr).collect()
}

const HOST_ENTITIES: [&str; 2] = ["host", "remote-node"];

fn unattributed_peer_comment(ip: &str, at: &str) -> String {
    if at.is_empty() {
        format!("unattributed peer {ip}")
    } else {
        format!("unattributed peer {ip} at {at}")
    }
}

// ---------------------------------------------------------------------------
// Time handling
// ---------------------------------------------------------------------------

/// A broker timestamp: RFC 3339 (with zone), or naive UTC with a `T` or space
/// separator and optional fractional seconds. `None` = unknown.
fn parse_broker_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // Go's RFC3339 layout needs the literal 'T'; chrono also accepts ' '.
    if s.as_bytes().get(10) == Some(&b'T') {
        if let Ok(t) = DateTime::parse_from_rfc3339(s) {
            return Some(t.with_timezone(&Utc));
        }
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
        .map(|t| t.and_utc())
}

/// The start-time guard for a by-IP candidate given the row time `at`:
/// excluded when its start is unknown or after the flow, or — for a dead
/// record — when it was last seen before the flow (or never). A row with no
/// parseable time excludes nothing.
fn excluded_by_guard(c: &PodDetail, at: &str) -> bool {
    let Some(flow) = parse_broker_time(at) else {
        return false;
    };
    match parse_broker_time(&c.started_at) {
        Some(start) if start <= flow => {}
        _ => return true,
    }
    if c.is_dead {
        return match parse_broker_time(&c.time_stamp) {
            Some(seen) => seen < flow,
            None => true,
        };
    }
    false
}

/// The newest parseable stamp, verbatim; ties keep the first; "" if none.
fn newest_time_stamp(stamps: &[String]) -> String {
    let mut best: Option<(DateTime<Utc>, &str)> = None;
    for s in stamps {
        if let Some(t) = parse_broker_time(s) {
            if best.is_none_or(|(bt, _)| t > bt) {
                best = Some((t, s));
            }
        }
    }
    best.map(|(_, s)| s.to_string()).unwrap_or_default()
}

/// Newest-first on known times, unknown last.
fn cmp_times_desc(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_broker_time(a), parse_broker_time(b)) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

/// `choosePeerCandidate`: guard, then alive first, newest start, newest
/// record, then namespace/name.
fn choose_peer_candidate(candidates: &[PodDetail], at: &str) -> Option<PodDetail> {
    let mut kept: Vec<&PodDetail> = candidates
        .iter()
        .filter(|c| !excluded_by_guard(c, at))
        .collect();
    kept.sort_by(|a, b| {
        a.is_dead
            .cmp(&b.is_dead)
            .then_with(|| cmp_times_desc(&a.started_at, &b.started_at))
            .then_with(|| cmp_times_desc(&a.time_stamp, &b.time_stamp))
            .then_with(|| {
                format!("{}/{}", a.pod_namespace, a.pod_name)
                    .cmp(&format!("{}/{}", b.pod_namespace, b.pod_name))
            })
    });
    kept.first().map(|p| (*p).clone())
}

// ---------------------------------------------------------------------------
// Peer resolution
// ---------------------------------------------------------------------------

/// The attributed identity of one observed peer. At most one of `pod`/`svc`;
/// neither = render the IP as a CIDR (with a comment when `unattributed`).
#[derive(Debug, Clone, Default)]
struct ResolvedPeer {
    ip: String,
    pod: Option<PodDetail>,
    svc: Option<SvcDetail>,
    /// Host-network pods backing `svc` (empty for an ordinary Service).
    backends: Vec<PodDetail>,
    unattributed: bool,
    /// Everything outside, as one ([`crate::traffic_mode`]); `ip` is its CIDR.
    internet: bool,
    /// It is, or may be, in a namespace the reader may not see.
    elsewhere: bool,
    /// Say what a selector is made of.
    notes: bool,
}

fn canonical_labels(labels: &BTreeMap<String, String>) -> String {
    let mut parts: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    parts.sort();
    parts.join(",")
}

impl ResolvedPeer {
    fn cidr(ip: &str) -> Self {
        ResolvedPeer {
            ip: ip.to_string(),
            ..Default::default()
        }
    }

    fn unattributed(ip: &str) -> Self {
        ResolvedPeer {
            ip: ip.to_string(),
            unattributed: true,
            ..Default::default()
        }
    }

    fn unattributed_comment(&self, at: &str) -> String {
        let mut c = unattributed_peer_comment(&self.ip, at);
        if self.elsewhere {
            c += " (may be in a namespace your role does not have)";
        }
        c
    }

    /// `identityKey`: groups rows and orders sibling rules for one IP.
    fn identity_key(&self) -> String {
        if self.unattributed {
            return "unattributed".into();
        }
        if let Some(svc) = &self.svc {
            if svc.selector.is_empty() {
                return format!("svc:{}/{}", svc.svc_namespace, svc.svc_name);
            }
            if !self.backends.is_empty() {
                return format!("host:{}/svc/{}", svc.svc_namespace, svc.svc_name);
            }
            return format!(
                "sel:{}:{}",
                svc.svc_namespace,
                canonical_labels(&svc.selector)
            );
        }
        if let Some(pod) = &self.pod {
            if is_host_network(pod) {
                return format!("host:{}/{}", pod.pod_namespace, host_workload_name(pod));
            }
            let (labels, _) = pod.selector();
            if !labels.is_empty() {
                return format!("sel:{}:{}", pod.pod_namespace, canonical_labels(&labels));
            }
        }
        "cidr".into()
    }
}

/// The data of one generation, and whether its comments explain selectors.
struct Noted<'a> {
    data: &'a dyn BrokerData,
    notes: bool,
    /// The policy covers ingress and egress, also without rules for one: a
    /// direction it does not cover is open, to the internet as well.
    both_ways: bool,
}

/// Resolves rows to identities for one generation, memoising every broker
/// read (N rows to one peer cost one lookup).
struct PeerResolver<'a> {
    data: &'a dyn BrokerData,
    notes: bool,
    cache: HashMap<(String, String, String), ResolvedPeer>,
    svc_by_ip: HashMap<String, Option<SvcDetail>>,
    pod_by_ip: HashMap<String, Option<PodDetail>>,
    holding_ip: HashMap<String, Vec<PodDetail>>,
    named: HashMap<(String, String), Vec<PodDetail>>,
    backends: HashMap<(String, String), Vec<PodDetail>>,
}

impl<'a> PeerResolver<'a> {
    fn new(from: &Noted<'a>) -> Self {
        PeerResolver {
            data: from.data,
            notes: from.notes,
            cache: HashMap::new(),
            svc_by_ip: HashMap::new(),
            pod_by_ip: HashMap::new(),
            holding_ip: HashMap::new(),
            named: HashMap::new(),
            backends: HashMap::new(),
        }
    }

    fn service_by_ip(&mut self, ip: &str) -> Option<SvcDetail> {
        let data = self.data;
        self.svc_by_ip
            .entry(ip.to_string())
            .or_insert_with(|| data.service_by_ip(ip))
            .clone()
    }

    /// `hostNetworkServiceBackends`: sorted by pod name.
    fn service_backends(&mut self, svc: &SvcDetail) -> Vec<PodDetail> {
        if svc.selector.is_empty() {
            return Vec::new();
        }
        let data = self.data;
        let key = (svc.svc_namespace.clone(), canonical_labels(&svc.selector));
        self.backends
            .entry(key)
            .or_insert_with(|| {
                let mut out = data.host_network_pods_matching(&svc.svc_namespace, &svc.selector);
                out.sort_by(|a, b| a.pod_name.cmp(&b.pod_name));
                out
            })
            .clone()
    }

    fn svc_peer(&mut self, ip: &str, svc: SvcDetail) -> ResolvedPeer {
        let backends = self.service_backends(&svc);
        ResolvedPeer {
            ip: ip.to_string(),
            svc: Some(svc),
            backends,
            ..Default::default()
        }
    }

    fn resolve_row(&mut self, peer_ip: &str, row: &PodTraffic) -> ResolvedPeer {
        let stored_key = if row.peer_kind.is_empty() {
            String::new()
        } else {
            format!(
                "{}:{}/{}/{}",
                row.peer_kind, row.peer_namespace, row.peer_name, row.peer_uid
            )
        };
        let key = (peer_ip.to_string(), stored_key, row.time_stamp.clone());
        if let Some(p) = self.cache.get(&key) {
            return p.clone();
        }
        let p = if row.peer_kind.is_empty() {
            self.resolve_by_ip(peer_ip, &row.time_stamp)
        } else {
            self.resolve_stored(peer_ip, row)
        };
        // Resolved first, so that a pod that is shown never stands in for the
        // one that is not.
        let ns = match (&p.pod, &p.svc) {
            (Some(pod), _) => Some(pod.pod_namespace.as_str()),
            (_, Some(svc)) => Some(svc.svc_namespace.as_str()),
            _ => (!row.peer_name.is_empty()).then_some(row.peer_namespace.as_str()),
        };
        // A node is in no namespace.
        let ns = ns.filter(|ns| !ns.is_empty());
        let p = if ns.is_some_and(|ns| !self.data.shows(ns)) {
            ResolvedPeer {
                elsewhere: true,
                ..ResolvedPeer::unattributed(peer_ip)
            }
        } else {
            ResolvedPeer {
                notes: self.notes,
                ..p
            }
        };
        self.cache.insert(key, p.clone());
        p
    }

    /// `resolveStored`: an ingest-time identity, used verbatim or pinned.
    fn resolve_stored(&mut self, peer_ip: &str, row: &PodTraffic) -> ResolvedPeer {
        match row.peer_kind.as_str() {
            "pod" | "node" => {
                if row.peer_name.is_empty() {
                    // A bare node IP with no host-network pod: nothing to select.
                    return ResolvedPeer::cidr(peer_ip);
                }
                if row.peer_kind == "node" && row.peer_namespace.is_empty() {
                    return ResolvedPeer {
                        ip: peer_ip.to_string(),
                        pod: Some(PodDetail {
                            pod_name: row.peer_name.clone(),
                            node_name: row.peer_name.clone(),
                            pod_ip: peer_ip.to_string(),
                            host_network: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    };
                }
                let data = self.data;
                let named = self
                    .named
                    .entry((row.peer_namespace.clone(), row.peer_name.clone()))
                    .or_insert_with(|| data.pods_named(&row.peer_namespace, &row.peer_name));
                let found = named.iter().find(|p| {
                    p.pod_name == row.peer_name
                        && p.pod_namespace == row.peer_namespace
                        && (p.uid.is_empty() || row.peer_uid.is_empty() || p.uid == row.peer_uid)
                });
                match found {
                    Some(p) => ResolvedPeer {
                        ip: peer_ip.to_string(),
                        pod: Some(p.clone()),
                        ..Default::default()
                    },
                    None => {
                        tracing::warn!(
                            "Stored peer {}/{} ({}) for IP {peer_ip} is no longer known; pinning the IP",
                            row.peer_namespace,
                            row.peer_name,
                            row.peer_kind
                        );
                        ResolvedPeer::unattributed(peer_ip)
                    }
                }
            }
            "service" => match self.service_by_ip(peer_ip) {
                Some(svc)
                    if svc.svc_name == row.peer_name
                        && svc.svc_namespace == row.peer_namespace
                        && (!svc.spec_unknown || !svc.selector.is_empty()) =>
                {
                    self.svc_peer(peer_ip, svc)
                }
                _ => {
                    tracing::warn!(
                        "Stored peer service {}/{} for IP {peer_ip} no longer matches; pinning the IP",
                        row.peer_namespace,
                        row.peer_name
                    );
                    ResolvedPeer::unattributed(peer_ip)
                }
            },
            PEER_KIND_INTERNET => ResolvedPeer {
                internet: true,
                ..ResolvedPeer::cidr(peer_ip)
            },
            other => {
                // An unknown kind resolves by IP WITHOUT
                // the row time (no start-time guard).
                tracing::warn!(
                    "Unknown stored peer kind {other:?} for IP {peer_ip}; resolving by IP"
                );
                self.resolve_by_ip(peer_ip, "")
            }
        }
    }

    /// `resolveByIP`: Service by ClusterIP, then the guarded pod candidates.
    fn resolve_by_ip(&mut self, peer_ip: &str, at: &str) -> ResolvedPeer {
        if let Some(svc) = self.service_by_ip(peer_ip) {
            if !svc.spec_unknown || !svc.selector.is_empty() {
                return self.svc_peer(peer_ip, svc);
            }
        }
        let candidates = self.candidates_by_ip(peer_ip);
        if candidates.is_empty() {
            return ResolvedPeer::cidr(peer_ip);
        }
        match choose_peer_candidate(&candidates, at) {
            Some(pod) => ResolvedPeer {
                ip: peer_ip.to_string(),
                pod: Some(pod),
                ..Default::default()
            },
            None => {
                tracing::warn!(
                    "No pod that held IP {peer_ip} can have been the peer at {at}; leaving the peer unattributed"
                );
                ResolvedPeer::unattributed(peer_ip)
            }
        }
    }

    /// `candidatesByIP`: listing holders plus the by-IP record, deduplicated
    /// by namespace/name (first wins).
    fn candidates_by_ip(&mut self, peer_ip: &str) -> Vec<PodDetail> {
        let data = self.data;
        let mut all = self
            .holding_ip
            .entry(peer_ip.to_string())
            .or_insert_with(|| data.pods_holding_ip(peer_ip))
            .clone();
        if let Some(p) = self
            .pod_by_ip
            .entry(peer_ip.to_string())
            .or_insert_with(|| data.pod_by_ip(peer_ip))
            .clone()
        {
            all.push(p);
        }
        let mut seen = HashSet::new();
        all.into_iter()
            .filter(|p| seen.insert(format!("{}/{}", p.pod_namespace, p.pod_name)))
            .collect()
    }
}

/// One rule's worth of input: a resolved peer and every port it was seen on.
struct PeerRule {
    peer: ResolvedPeer,
    key: String,
    ports: Vec<Port>,
    stamps: Vec<String>,
    /// Observed Service ports that `spec.ports` could not map to a targetPort.
    unmapped: Vec<Port>,
    /// Ports of it something answered on.
    answered: Vec<Port>,
}

/// `mergeOrAppendResolvedRule` (+ `noteUnmappedPort`), keyed on (peer IP,
/// identity). `unmapped` is the observed Service port when it could not be
/// mapped to a targetPort.
fn merge_rule(
    rules: &mut Vec<PeerRule>,
    peer: ResolvedPeer,
    port: Port,
    time_stamp: &str,
    unmapped: Option<Port>,
    failed: bool,
) {
    let answered = (!failed).then(|| port.clone());
    let key = peer.identity_key();
    let idx = match rules
        .iter()
        .position(|r| r.peer.ip == peer.ip && r.key == key)
    {
        Some(i) => {
            let r = &mut rules[i];
            if !time_stamp.is_empty() {
                r.stamps.push(time_stamp.to_string());
            }
            if !r.ports.contains(&port) {
                r.ports.push(port);
            }
            i
        }
        None => {
            rules.push(PeerRule {
                peer,
                key,
                ports: vec![port],
                stamps: if time_stamp.is_empty() {
                    Vec::new()
                } else {
                    vec![time_stamp.to_string()]
                },
                unmapped: Vec::new(),
                answered: Vec::new(),
            });
            rules.len() - 1
        }
    };
    rules[idx].answered.extend(answered);
    if let Some(u) = unmapped {
        rules[idx].unmapped.push(u);
    }
}

/// `servicePortFor`: the port a rule must allow for an egress flow to `peer`
/// observed on `port`/`proto`, and whether it could be mapped.
///
/// The controller records egress from the socket, which under kube-proxy
/// still holds the ClusterIP and the Service port (the DNAT happens later, in
/// conntrack). NetworkPolicy and Cilium match the backend pod after
/// translation, so a Service peer's port is mapped through `spec.ports`
/// (port + protocol) to its targetPort: a number as is, a name as the named
/// port, omitted = the port. No match (or no ports) keeps the observed port
/// and returns `false`, and the rule gets a comment. A non-Service peer is
/// returned unchanged.
///
/// A named targetPort on a Service backed by host-network pods is resolved
/// here through the backends' container ports (name and protocol) to every
/// distinct number: the rule's peer is an ipBlock / host entities, which have
/// no endpoints to resolve a name against. An unresolvable name is unmapped.
fn service_port_for(peer: &ResolvedPeer, port: u16, proto: &str) -> (Vec<PortValue>, bool) {
    let observed = vec![PortValue::Number(port)];
    let Some(svc) = &peer.svc else {
        return (observed, true);
    };
    let found = svc
        .ports
        .iter()
        .find(|sp| sp.port == i64::from(port) && protocol_or_tcp(&sp.protocol) == proto);
    match found.map(|sp| &sp.target_port) {
        None => (observed, false),
        Some(Some(PortValue::Name(name))) if !peer.backends.is_empty() => {
            let nums: std::collections::BTreeSet<u16> = peer
                .backends
                .iter()
                .flat_map(|b| &b.container_ports)
                .filter(|cp| &cp.name == name && protocol_or_tcp(&cp.protocol) == proto)
                .filter_map(|cp| u16::try_from(cp.container_port).ok().filter(|n| *n >= 1))
                .collect();
            if nums.is_empty() {
                (observed, false)
            } else {
                (nums.into_iter().map(PortValue::Number).collect(), true)
            }
        }
        Some(Some(target)) => (vec![target.clone()], true),
        Some(None) => (observed, true),
    }
}

fn protocol_or_tcp(p: &str) -> &str {
    if p.is_empty() {
        "TCP"
    } else {
        p
    }
}

/// `unmappedServicePortComments`: one line per unmapped Service port, in port
/// order, deduplicated.
fn unmapped_port_comments(peer: &ResolvedPeer, unmapped: &[Port]) -> Vec<String> {
    let Some(svc) = &peer.svc else {
        return Vec::new();
    };
    dedup_ports(unmapped)
        .into_iter()
        .map(|(p, proto)| {
            format!(
                "service {}/svc/{}: port {p}/{proto} could not be mapped to a targetPort; allowing the Service port as observed",
                svc.svc_namespace, svc.svc_name
            )
        })
        .collect()
}

/// The comment lines above a rule: the peer's own comment, then one per
/// unmapped Service port.
fn rule_comment_lines(rule: &PeerRule, peer_comment: Option<String>) -> Vec<String> {
    peer_comment
        .into_iter()
        .filter(|c| !c.is_empty())
        .chain(unmapped_port_comments(&rule.peer, &rule.unmapped))
        .chain(unanswered_comment(rule))
        .collect()
}

/// A rule for what never worked is one to think about.
fn unanswered_comment(rule: &PeerRule) -> Option<String> {
    let ports: Vec<String> = dedup_ports(&rule.ports)
        .into_iter()
        .filter(|p| !rule.answered.contains(p))
        .map(|(p, proto)| format!("{p}/{proto}"))
        .collect();
    (!ports.is_empty()).then(|| {
        format!(
            "never answered on {}: leave out what nothing needs",
            ports.join(", ")
        )
    })
}

/// `groupPeerRules`: rules are already unique per (IP, identity); order them
/// by the raw peer IP bytewise, then identity key.
fn sort_rules(rules: &mut [PeerRule]) {
    rules.sort_by(|a, b| {
        format!("{}\x00{}", a.peer.ip, a.key).cmp(&format!("{}\x00{}", b.peer.ip, b.key))
    });
}

/// `processTrafficRules`: split rows into ingress and egress rules.
///
/// INGRESS: peer = `traffic_in_out_ip`, port = the target's `pod_port`.
/// EGRESS: peer = `traffic_in_out_ip`, port = the peer's `traffic_in_out_port`.
/// Rows with no peer, of a pod with itself, or with a bad port are skipped.
fn process_traffic(
    traffic: &[PodTraffic],
    target: &PodDetail,
    data: &Noted,
) -> (Vec<PeerRule>, Vec<PeerRule>) {
    let mut resolver = PeerResolver::new(data);
    let (mut ingress, mut egress) = (Vec::new(), Vec::new());
    for row in traffic {
        let (rules, port_str, is_egress) = if row.traffic_type.eq_ignore_ascii_case("INGRESS") {
            (&mut ingress, &row.pod_port, false)
        } else if row.traffic_type.eq_ignore_ascii_case("EGRESS") {
            (&mut egress, &row.traffic_in_out_port, true)
        } else {
            tracing::debug!(
                "Skipping traffic record with unknown type: {}",
                row.traffic_type
            );
            continue;
        };
        let peer = row.traffic_in_out_ip.as_str();
        // Only the pod that made the row: another replica is a peer like any other.
        let own = if row.pod_ip.is_empty() {
            &target.pod_ip
        } else {
            &row.pod_ip
        };
        if peer.is_empty() || peer == own {
            continue;
        }
        if row.peer_kind == PEER_KIND_INTERNET && port_str == OTHER_PORTS {
            // No rule for all ports: see `traffic_mode::notes`.
            continue;
        }
        let Some(port) = parse_port(port_str) else {
            tracing::warn!("Skipping traffic record with invalid port: {port_str}");
            continue;
        };
        let resolved = resolver.resolve_row(peer, row);
        let proto = protocol_of(&row.ip_protocol);
        // Egress to a Service was observed pre-DNAT on the Service port; the
        // rule must allow the backend targetPort. Ingress ports are the
        // target's own, already post-DNAT.
        let (allowed, unmapped) = if is_egress {
            match service_port_for(&resolved, port, proto) {
                (p, true) => (p, None),
                (p, false) => (p, Some((PortValue::Number(port), proto))),
            }
        } else {
            (vec![PortValue::Number(port)], None)
        };
        for p in allowed {
            merge_rule(
                rules,
                resolved.clone(),
                (p, proto),
                &row.time_stamp,
                unmapped.clone(),
                row.failed,
            );
        }
    }
    sort_rules(&mut ingress);
    sort_rules(&mut egress);
    (ingress, egress)
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

/// The YAML comments a generated policy carries:
/// `header` lines precede the document; `ingress` / `egress` map a rule index
/// (position in `spec.ingress` / `spec.egress`) to the lines rendered directly
/// above that rule. Lines are stored without the leading `# `.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PolicyComments {
    pub header: Vec<String>,
    pub ingress: BTreeMap<usize, Vec<String>>,
    pub egress: BTreeMap<usize, Vec<String>>,
}

impl PolicyComments {
    /// The names in them come from outside. A line break in one would end the
    /// comment and make the rest of it part of the policy.
    fn keep_to_their_lines(&mut self) {
        let rules = self.ingress.values_mut().chain(self.egress.values_mut());
        for line in self.header.iter_mut().chain(rules.flatten()) {
            if line.contains(breaks_line) {
                *line = line.replace(breaks_line, " ");
            }
        }
    }

    fn add(section: &mut BTreeMap<usize, Vec<String>>, idx: usize, line: Option<String>) {
        if let Some(line) = line.filter(|l| !l.is_empty()) {
            section.entry(idx).or_default().push(line);
        }
    }

    fn is_empty(&self) -> bool {
        self.header.is_empty() && self.ingress.is_empty() && self.egress.is_empty()
    }
}

/// What YAML 1.1 or 1.2 ends a line at, and every other control character.
fn breaks_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// `insertComments`: header lines before the document; each rule comment
/// directly above its rule under top-level `spec.ingress` / `spec.egress`.
/// Relies on the emitter placing block sequence items at their parent key's
/// column (`  egress:` then `  - `), which serde_norway (libyaml) does, as
/// sigs.k8s.io/yaml does.
fn insert_comments(doc: &str, c: &PolicyComments) -> String {
    if c.is_empty() {
        return doc.to_string();
    }
    let mut out: Vec<String> = c.header.iter().map(|h| format!("# {h}")).collect();
    let (mut top, mut section) = ("", "");
    let mut idx: isize = -1;
    for line in doc.trim_end_matches('\n').split('\n') {
        if !line.is_empty() && !line.starts_with(' ') {
            top = line.strip_suffix(':').unwrap_or(line);
            section = "";
        } else if top == "spec" && (line == "  ingress:" || line == "  egress:") {
            section = line.trim().trim_end_matches(':');
            idx = -1;
        } else if !section.is_empty() {
            if line.starts_with("  - ") {
                idx += 1;
                let map = if section == "ingress" {
                    &c.ingress
                } else {
                    &c.egress
                };
                if let Some(lines) = map.get(&(idx as usize)) {
                    out.extend(lines.iter().map(|cm| format!("  # {cm}")));
                }
            } else if !line.starts_with("    ") {
                section = "";
            }
        }
        out.push(line.to_string());
    }
    out.join("\n") + "\n"
}

// ---------------------------------------------------------------------------
// Standard NetworkPolicy
// ---------------------------------------------------------------------------

fn label_selector(labels: &BTreeMap<String, String>) -> Value {
    if labels.is_empty() {
        Value::Object(Map::new())
    } else {
        obj([("matchLabels", str_map(labels))])
    }
}

fn standard_default_deny(target: &PodDetail) -> Value {
    obj([
        ("apiVersion", Value::from("networking.k8s.io/v1")),
        ("kind", Value::from("NetworkPolicy")),
        ("metadata", object_meta(target, "standard-policy-deny-all")),
        (
            "spec",
            obj([
                ("podSelector", label_selector(&target.labels)),
                ("policyTypes", Value::from(vec!["Ingress", "Egress"])),
            ]),
        ),
    ])
}

fn ip_block(cidr: String) -> Value {
    obj([("ipBlock", obj([("cidr", Value::from(cidr))]))])
}

fn namespaced_peer(labels: &BTreeMap<String, String>, namespace: &str) -> Value {
    let mut ns = BTreeMap::new();
    ns.insert(
        "kubernetes.io/metadata.name".to_string(),
        namespace.to_string(),
    );
    obj([
        ("podSelector", obj([("matchLabels", str_map(labels))])),
        ("namespaceSelector", obj([("matchLabels", str_map(&ns))])),
    ])
}

/// A Service without a selector has no pods to name, and its ClusterIP is gone
/// by the time a policy looks at the packet.
fn no_selector_comment(svc: &SvcDetail, what: &str) -> String {
    let lead = format!(
        "Service {}/{} has no selector",
        svc.svc_namespace, svc.svc_name
    );
    if what == KUBE_APISERVER {
        format!("{lead} — kube-apiserver entity covers its endpoints")
    } else {
        format!(
            "{lead} — {what} {} is its ClusterIP and will not match after DNAT",
            svc.svc_ip
        )
    }
}

/// Cilium's entity for the API server, whose Service has no selector.
const KUBE_APISERVER: &str = "kube-apiserver";

/// `peersForResolved`: the NetworkPolicyPeer list for one attributed peer and
/// the comment above its rule. Empty = drop the rule.
fn standard_peers(peer: &ResolvedPeer, at: &str) -> (Vec<Value>, Option<String>) {
    let ip = peer.ip.as_str();
    let ip_block_peer = |comment: Option<String>| match host_cidr(ip) {
        Some(cidr) => (vec![ip_block(cidr)], comment),
        None => {
            tracing::warn!("Skipping peer {ip}: cannot express it as a host CIDR");
            (Vec::new(), None)
        }
    };
    if peer.internet {
        return (
            vec![obj([("ipBlock", internet_block(ip))])],
            Some(INTERNET_NOTE.into()),
        );
    }
    if peer.unattributed {
        return ip_block_peer(Some(peer.unattributed_comment(at)));
    }
    if let Some(svc) = &peer.svc {
        if svc.selector.is_empty() {
            return ip_block_peer(Some(no_selector_comment(svc, "ipBlock")));
        }
        if !peer.backends.is_empty() {
            let cidrs = host_network_service_cidrs(&peer.backends);
            if cidrs.is_empty() {
                return (Vec::new(), None);
            }
            return (
                cidrs.into_iter().map(ip_block).collect(),
                Some(host_network_service_comment(
                    svc,
                    &peer.backends,
                    ip,
                    "podSelector",
                )),
            );
        }
        return (
            vec![namespaced_peer(&svc.selector, &svc.svc_namespace)],
            None,
        );
    }
    if let Some(pod) = &peer.pod {
        if is_host_network(pod) {
            return ip_block_peer(Some(host_network_peer_comment(pod, ip, "podSelector")));
        }
        let (labels, _) = pod.selector();
        if !labels.is_empty() {
            return (
                vec![namespaced_peer(&labels, &pod.pod_namespace)],
                peer.notes.then(|| peer_note(pod)).flatten(),
            );
        }
    }
    ip_block_peer(None)
}

const INTERNET_NOTE: &str =
    "addresses on the internet, which kguardian records together for this pod";

/// The same for both kinds of policy: `cidr` without what is not the internet.
fn internet_block(cidr: &str) -> Value {
    let mut block = Map::new();
    block.insert("cidr".into(), Value::from(cidr));
    if cidr == INTERNET_V4 {
        block.insert("except".into(), Value::from(NOT_INTERNET_V4.to_vec()));
    }
    Value::Object(block)
}

fn standard_ports(ports: &[Port]) -> Value {
    Value::Array(
        dedup_ports(ports)
            .into_iter()
            .map(|(p, proto)| obj([("port", p.to_json()), ("protocol", Value::from(proto))]))
            .collect(),
    )
}

/// The replicas of one workload are peers of their own but give the same rule.
/// It is written once, with what was noted about any of them.
fn once_each(rules: Vec<Value>, comments: &mut BTreeMap<usize, Vec<String>>) -> Vec<Value> {
    let mut noted = std::mem::take(comments);
    let mut place: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::new();
    for (i, rule) in rules.into_iter().enumerate() {
        let at = *place.entry(rule.to_string()).or_insert(out.len());
        if at == out.len() {
            out.push(rule);
        }
        for line in noted.remove(&i).unwrap_or_default() {
            let lines = comments.entry(at).or_default();
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    out
}

fn standard_rules(
    rules: &[PeerRule],
    peer_field: &str,
    comments: &mut BTreeMap<usize, Vec<String>>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for rule in rules {
        let (peers, comment) = standard_peers(&rule.peer, &newest_time_stamp(&rule.stamps));
        if peers.is_empty() {
            continue;
        }
        for line in rule_comment_lines(rule, comment) {
            PolicyComments::add(comments, out.len(), Some(line));
        }
        let mut m = Map::new();
        m.insert(peer_field.to_string(), Value::Array(peers));
        m.insert("ports".to_string(), standard_ports(&rule.ports));
        out.push(Value::Object(m));
    }
    once_each(out, comments)
}

fn standard_policy(
    pod_name: &str,
    traffic: &[PodTraffic],
    target: &PodDetail,
    data: &Noted,
) -> (Value, PolicyComments) {
    let mut comments = PolicyComments::default();
    if is_host_network(target) {
        comments.header = host_network_target_warning(target, "NetworkPolicy", "podSelector");
    }
    if traffic.is_empty() {
        tracing::debug!("No traffic for pod {pod_name}; default-deny NetworkPolicy");
        return (standard_default_deny(target), comments);
    }
    let (ingress, egress) = process_traffic(traffic, target, data);

    // policyTypes follows the INTERNAL rule lists: a
    // direction whose every rule was dropped keeps its policyType with no
    // rules, i.e. denies that direction.
    let mut policy_types = Vec::new();
    let mut spec = Map::new();
    spec.insert("podSelector".into(), label_selector(&target.labels));
    if data.both_ways || !ingress.is_empty() {
        policy_types.push("Ingress");
        let rules = standard_rules(&ingress, "from", &mut comments.ingress);
        if !rules.is_empty() {
            spec.insert("ingress".into(), Value::Array(rules));
        }
    }
    if data.both_ways || !egress.is_empty() {
        policy_types.push("Egress");
        let rules = standard_rules(&egress, "to", &mut comments.egress);
        if !rules.is_empty() {
            spec.insert("egress".into(), Value::Array(rules));
        }
    }
    if policy_types.is_empty() {
        tracing::debug!("No usable rules for pod {pod_name}; default-deny NetworkPolicy");
        return (standard_default_deny(target), comments);
    }
    spec.insert("policyTypes".into(), Value::from(policy_types));
    let policy = obj([
        ("apiVersion", Value::from("networking.k8s.io/v1")),
        ("kind", Value::from("NetworkPolicy")),
        ("metadata", object_meta(target, "standard-policy")),
        ("spec", sorted(spec)),
    ]);
    (policy, comments)
}

fn sorted(m: Map<String, Value>) -> Value {
    let b: BTreeMap<String, Value> = m.into_iter().collect();
    Value::Object(b.into_iter().collect())
}

// ---------------------------------------------------------------------------
// CiliumNetworkPolicy
// ---------------------------------------------------------------------------

const CILIUM_NAMESPACE_LABEL: &str = "k8s:io.kubernetes.pod.namespace";

/// `newCiliumEndpointSelector`: `k8s:`-prefixed matchLabels, `{}` if none.
fn cilium_selector(labels: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    labels
        .iter()
        .map(|(k, v)| (format!("k8s:{k}"), v.clone()))
        .collect()
}

fn cilium_selector_value(m: &BTreeMap<String, String>) -> Value {
    if m.is_empty() {
        Value::Object(Map::new())
    } else {
        obj([("matchLabels", str_map(m))])
    }
}

/// `createPeerEndpointSelector`: adds the namespace label when the peer is
/// in another namespace than the policy (an endpoint selector without it is
/// scoped to the policy's namespace). An unknown peer namespace is left as is.
fn cilium_peer_selector(
    labels: &BTreeMap<String, String>,
    peer_ns: &str,
    policy_ns: &str,
) -> Value {
    let mut m = cilium_selector(labels);
    if peer_ns.is_empty() {
        tracing::warn!(
            "Peer namespace unknown; endpoint selector is scoped to namespace {policy_ns:?}"
        );
    } else if peer_ns != policy_ns {
        m.insert(CILIUM_NAMESPACE_LABEL.to_string(), peer_ns.to_string());
    }
    cilium_selector_value(&m)
}

enum CiliumPeer {
    Endpoints(Value),
    /// The nodes.
    Entities,
    ApiServer,
    Internet(Value),
    Cidr(String),
    None,
}

/// `ciliumPeerFor`.
fn cilium_peer(peer: &ResolvedPeer, at: &str, policy_ns: &str) -> (CiliumPeer, Option<String>) {
    let ip = peer.ip.as_str();
    let cidr = |comment: Option<String>| match host_cidr(ip) {
        Some(c) => (CiliumPeer::Cidr(c), comment),
        None => {
            tracing::warn!("Skipping peer {ip}: cannot express it as a host CIDR");
            (CiliumPeer::None, None)
        }
    };
    if peer.internet {
        return (
            CiliumPeer::Internet(internet_block(ip)),
            Some(INTERNET_NOTE.into()),
        );
    }
    if peer.unattributed {
        return cidr(Some(peer.unattributed_comment(at)));
    }
    if let Some(svc) = &peer.svc {
        if svc.selector.is_empty() {
            if svc.svc_namespace == "default" && svc.svc_name == "kubernetes" {
                let comment = no_selector_comment(svc, KUBE_APISERVER);
                return (CiliumPeer::ApiServer, Some(comment));
            }
            return cidr(Some(no_selector_comment(svc, "cidr")));
        }
        if !peer.backends.is_empty() {
            return (
                CiliumPeer::Entities,
                Some(host_network_service_comment(
                    svc,
                    &peer.backends,
                    ip,
                    "endpointSelector",
                )),
            );
        }
        return (
            CiliumPeer::Endpoints(cilium_peer_selector(
                &svc.selector,
                &svc.svc_namespace,
                policy_ns,
            )),
            None,
        );
    }
    if let Some(pod) = &peer.pod {
        if is_host_network(pod) {
            return (
                CiliumPeer::Entities,
                Some(host_network_peer_comment(pod, ip, "endpointSelector")),
            );
        }
        let (labels, _) = pod.selector();
        if !labels.is_empty() {
            return (
                CiliumPeer::Endpoints(cilium_peer_selector(&labels, &pod.pod_namespace, policy_ns)),
                peer.notes.then(|| peer_note(pod)).flatten(),
            );
        }
    }
    cidr(None)
}

fn cilium_to_ports(ports: &[Port]) -> (Value, String) {
    let deduped = dedup_ports(ports);
    let key = deduped
        .iter()
        .map(|(p, proto)| format!("{p}/{proto}"))
        .collect::<Vec<_>>()
        .join(",");
    let v = Value::Array(
        deduped
            .into_iter()
            .map(|(p, proto)| {
                obj([(
                    "ports",
                    Value::Array(vec![obj([
                        ("port", Value::from(p.to_string())),
                        ("protocol", Value::from(proto)),
                    ])]),
                )])
            })
            .collect(),
    );
    (v, key)
}

/// `transformToCilium{Ingress,Egress}Rules`. Host-network peers collapse into
/// one entities rule per distinct port list, positioned where the first such
/// peer fell; later peers only add their comment line.
fn cilium_rules(
    rules: &[PeerRule],
    ingress: bool,
    policy_ns: &str,
    comments: &mut BTreeMap<usize, Vec<String>>,
) -> Vec<Value> {
    let (endpoints_f, cidr_f, entities_f) = if ingress {
        ("fromEndpoints", "fromCIDR", "fromEntities")
    } else {
        ("toEndpoints", "toCIDR", "toEntities")
    };
    let mut out: Vec<Value> = Vec::new();
    let mut entity_rule_by_ports: HashMap<String, usize> = HashMap::new();
    for rule in rules {
        let (peer, comment) = cilium_peer(&rule.peer, &newest_time_stamp(&rule.stamps), policy_ns);
        let (to_ports, ports_key) = cilium_to_ports(&rule.ports);
        let mut m = Map::new();
        match peer {
            CiliumPeer::None => continue,
            CiliumPeer::Endpoints(sel) => {
                m.insert(endpoints_f.into(), Value::Array(vec![sel]));
            }
            CiliumPeer::Cidr(c) => {
                m.insert(cidr_f.into(), Value::Array(vec![Value::from(c)]));
            }
            CiliumPeer::ApiServer => {
                m.insert(entities_f.into(), Value::from(vec![KUBE_APISERVER]));
            }
            CiliumPeer::Internet(block) => {
                m.insert(format!("{cidr_f}Set"), Value::Array(vec![block]));
            }
            CiliumPeer::Entities => {
                if let Some(&idx) = entity_rule_by_ports.get(&ports_key) {
                    for line in rule_comment_lines(rule, comment) {
                        PolicyComments::add(comments, idx, Some(line));
                    }
                    continue;
                }
                entity_rule_by_ports.insert(ports_key, out.len());
                m.insert(entities_f.into(), Value::from(HOST_ENTITIES.to_vec()));
            }
        }
        if to_ports.as_array().is_some_and(|a| !a.is_empty()) {
            m.insert("toPorts".into(), to_ports);
        }
        for line in rule_comment_lines(rule, comment) {
            PolicyComments::add(comments, out.len(), Some(line));
        }
        out.push(sorted(m));
    }
    once_each(out, comments)
}

fn cilium_default_deny(target: &PodDetail) -> Value {
    // The CRD requires an ingress or egress section (spec anyOf); one empty
    // rule per direction is Cilium's "deny everything" form.
    let deny_all = || Value::Array(vec![Value::Object(Map::new())]);
    obj([
        ("apiVersion", Value::from("cilium.io/v2")),
        ("kind", Value::from("CiliumNetworkPolicy")),
        ("metadata", object_meta(target, "cilium-policy-deny-all")),
        (
            "spec",
            obj([
                (
                    "endpointSelector",
                    cilium_selector_value(&cilium_selector(&target.labels)),
                ),
                (
                    "description",
                    Value::from(format!(
                        "Default-deny Cilium network policy for pod {}",
                        target.pod_name
                    )),
                ),
                (
                    "enableDefaultDeny",
                    obj([
                        ("ingress", Value::Bool(true)),
                        ("egress", Value::Bool(true)),
                    ]),
                ),
                ("ingress", deny_all()),
                ("egress", deny_all()),
            ]),
        ),
        ("status", Value::Object(Map::new())),
    ])
}

fn cilium_policy(
    pod_name: &str,
    traffic: &[PodTraffic],
    target: &PodDetail,
    data: &Noted,
) -> (Value, PolicyComments) {
    let mut comments = PolicyComments::default();
    if is_host_network(target) {
        comments.header =
            host_network_target_warning(target, "CiliumNetworkPolicy", "endpointSelector");
    }
    if traffic.is_empty() {
        tracing::debug!("No traffic for pod {pod_name}; default-deny CiliumNetworkPolicy");
        return (cilium_default_deny(target), comments);
    }
    let (ingress, egress) = process_traffic(traffic, target, data);
    let ns = target.pod_namespace.as_str();
    let ingress_rules = cilium_rules(&ingress, true, ns, &mut comments.ingress);
    let egress_rules = cilium_rules(&egress, false, ns, &mut comments.egress);
    // Unlike the standard generator, Cilium falls back on the EMITTED rules.
    if ingress_rules.is_empty() && egress_rules.is_empty() {
        tracing::debug!("No usable rules for pod {pod_name}; default-deny CiliumNetworkPolicy");
        return (cilium_default_deny(target), comments);
    }
    let mut spec = Map::new();
    spec.insert(
        "endpointSelector".into(),
        cilium_selector_value(&cilium_selector(&target.labels)),
    );
    spec.insert(
        "description".into(),
        Value::from(format!(
            "Cilium network policy for pod {} generated by kguardian",
            target.pod_name
        )),
    );
    for (direction, rules) in [("ingress", ingress_rules), ("egress", egress_rules)] {
        if !rules.is_empty() {
            spec.insert(direction.into(), Value::Array(rules));
        } else if data.both_ways {
            // One empty rule denies.
            spec.insert(
                direction.into(),
                Value::Array(vec![Value::Object(Map::new())]),
            );
        }
    }
    let policy = obj([
        ("apiVersion", Value::from("cilium.io/v2")),
        ("kind", Value::from("CiliumNetworkPolicy")),
        ("metadata", object_meta(target, "cilium-policy")),
        ("spec", sorted(spec)),
        ("status", Value::Object(Map::new())),
    ]);
    (policy, comments)
}
