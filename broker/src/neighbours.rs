//! Who slows a pod down, for a reader who may see some namespaces only: that
//! it is a pod of another namespace, not which one.

use crate::compute_api::FindingsScope;
use crate::compute_types::{Finding, FindingKind, PodContentionRow};
use crate::namespace_limit::Only;
use serde_json::Value;

const NAMESPACE: &str = "another-namespace";
const POD: &str = "a-pod";
const REFERENCE: &str = "another-namespace/a-pod";

/// `namespace/pod/container`, or `pod:<start of the uid>` for one the
/// Controller does not follow. That one can be anywhere.
fn hidden(kind: &str, reference: &str, only: &Only) -> bool {
    kind == "pod" && !only.allows(reference.split_once('/').map(|(ns, _)| ns))
}

pub fn hide_in_blame(blame: &mut Value, only: &Only) {
    for b in blame.as_array_mut().into_iter().flatten() {
        let text = |k: &str| b[k].as_str().unwrap_or_default().to_string();
        if hidden(&text("kind"), &text("ref"), only) {
            b["ref"] = REFERENCE.into();
            b["container_uid"] = Value::Null;
            b["cgroup_id"] = 0.into();
        }
    }
}

pub fn hide_in_pairs(pairs: &mut [PodContentionRow], only: &Only) {
    for p in pairs {
        if hidden(&p.culprit_kind, &p.culprit_ref, only) {
            p.culprit_ref = REFERENCE.into();
            p.culprit_container_uid = None;
            p.culprit_cgroup_id = 0;
        }
    }
}

/// Before the rules run, as their messages have the names in them. The uids
/// stay, which is how a row finds its pod; [`hide_uids`] takes them off.
pub fn hide_in_scope(s: &mut FindingsScope, only: &Only) {
    for r in &mut s.history {
        if !only.allows(Some(&r.namespace)) {
            r.namespace = NAMESPACE.into();
            r.pod_name = POD.into();
        }
    }
    for p in &mut s.pairs {
        if hidden(&p.culprit_kind, &p.culprit_ref, only) {
            p.culprit_ref = REFERENCE.into();
        }
    }
}

pub fn hide_uids(findings: &mut [Finding], only: &Only) {
    if only.list().is_none() {
        return;
    }
    for f in findings.iter_mut() {
        if f.message.contains(REFERENCE) {
            f.message = without_figures(f);
        }
    }
    for c in findings.iter_mut().filter_map(|f| f.culprit.as_mut()) {
        if hidden(&c.kind, &c.reference, only) {
            c.reference = REFERENCE.into();
            c.pod_uid = None;
            c.container_uid = None;
            c.cpu_usage_millis = None;
            c.cpu_request_millis = None;
        }
    }
}

/// The first clause of a message is about the victim. What follows can have
/// what the neighbour uses and asks for.
fn without_figures(f: &Finding) -> String {
    let first = f.message.split("; ").next().unwrap_or_default();
    if first.contains(REFERENCE) {
        return format!("{}.", first.trim_end_matches('.'));
    }
    let most = match f.kind {
        FindingKind::MemoryPressure => "is furthest over its memory request",
        _ => "tops its wait",
    };
    format!("{first}; {REFERENCE} {most}.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_neighbour_elsewhere_has_no_name_and_no_id() {
        let only = Only::these(&["mine"]);
        let mut blame = json!([
            { "kind": "pod", "ref": "theirs/x/c", "container_uid": "u/c", "cgroup_id": 7, "wait_ns": 3 },
            { "kind": "pod", "ref": "mine/y/c", "container_uid": "v/c", "cgroup_id": 8, "wait_ns": 2 },
            { "kind": "pod", "ref": "pod:abcd1234", "container_uid": null, "cgroup_id": 9, "wait_ns": 1 },
            { "kind": "system", "ref": "kubelet.service", "container_uid": null, "wait_ns": 1 },
        ]);
        let all = blame.clone();
        hide_in_blame(&mut blame, &Only::default());
        assert_eq!(blame, all);
        hide_in_blame(&mut blame, &only);
        assert_eq!(
            blame,
            json!([
                { "kind": "pod", "ref": REFERENCE, "container_uid": null, "cgroup_id": 0, "wait_ns": 3 },
                { "kind": "pod", "ref": "mine/y/c", "container_uid": "v/c", "cgroup_id": 8, "wait_ns": 2 },
                { "kind": "pod", "ref": REFERENCE, "container_uid": null, "cgroup_id": 0, "wait_ns": 1 },
                { "kind": "system", "ref": "kubelet.service", "container_uid": null, "wait_ns": 1 },
            ])
        );
    }
}
