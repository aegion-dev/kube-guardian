//! The first connections of a pod.
//!
//! A pod's network is registered once the pod is Ready. What its init containers
//! connect to, and the app until then, was never recorded: a policy made from the
//! rest kept the pod from starting again. The kernel tells of a container that has
//! just started by its cgroup (`bpf/flow_owner.h`), and the watcher knows a pod
//! long before it is Ready. Here the two come together; until they do, the
//! connection waits.

use crate::early_capture::parse_kubepods_cgroup_path;
use crate::models::{ContainerMap, PodInspect};
use crate::network_owner::pod_of;
use crate::traffic_mode::TrafficMode;
use chrono::{NaiveDateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::time::Instant;
use tracing::warn;

/// `KG_EARLY` in `bpf/flow_owner.h`.
pub(crate) const EARLY: u64 = 1 << 62;

/// A pod has an address before its first container runs, so the wait is for the
/// watcher: seconds, unless the API server is away.
const WAIT: Duration = Duration::from_secs(600);
/// Connections that wait, and those of one container among them: one that
/// connects to a lot must not take the place of the others.
const MAX_WAITING: usize = 4096;
const MAX_OF_ONE: usize = 512;
/// As many as the kernel marks (`pending_cgroups`), and for longer than it does.
const MAX_CGROUPS: usize = 8192;
const CGROUP_KEPT: Duration = Duration::from_secs(2 * 3600);

type Noted<K, V> = Mutex<HashMap<K, (V, Instant)>>;

lazy_static::lazy_static! {
    /// The pod UID of each new container's cgroup. Its directory may be gone by
    /// the time its connections are read.
    static ref CGROUPS: Noted<u64, String> = Mutex::default();
    /// The pods on this node that have an address, by UID.
    static ref PODS: Noted<String, Arc<PodInspect>> = Mutex::default();
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn note_cgroup(id: u64, path: &str) {
    let Some(of) = parse_kubepods_cgroup_path(path).filter(|c| c.container_id.is_some()) else {
        return;
    };
    let mut all = lock(&CGROUPS);
    if all.len() >= MAX_CGROUPS {
        all.retain(|_, (_, at)| at.elapsed() < CGROUP_KEPT);
    }
    if all.len() < 2 * MAX_CGROUPS {
        all.insert(id, (of.pod_uid, Instant::now()));
    }
}

pub(crate) fn note_pod(pod: PodInspect) {
    let uid = pod.info.config.metadata.uid.clone();
    if !uid.is_empty() {
        lock(&PODS).insert(uid, (Arc::new(pod), Instant::now()));
    }
}

/// Forget pods that are not in `live`, the list of `listed_at`.
pub(crate) fn retain_pods(live: &HashSet<String>, listed_at: std::time::Instant) {
    let listed_at = Instant::from_std(listed_at);
    lock(&PODS).retain(|uid, (_, noted)| live.contains(uid) || *noted >= listed_at);
}

fn pod_of_new(cgroup: u64) -> Option<Arc<PodInspect>> {
    let uid = lock(&CGROUPS).get(&cgroup)?.0.clone();
    lock(&PODS).get(&uid).map(|(pod, _)| Arc::clone(pod))
}

/// Something that happened, whose it was and when.
pub(crate) struct Flow<E> {
    pub(crate) event: E,
    pub(crate) pod: Arc<PodInspect>,
    pub(crate) at: NaiveDateTime,
}

struct Waiting<E> {
    event: E,
    cgroup: u64,
    since: Instant,
    at: NaiveDateTime,
}

/// Pass on every event of a pod whose traffic is recorded, with the pod.
/// `whose` reads the network and the cgroup from an event.
pub(crate) async fn with_pods<E>(
    mut events: Receiver<E>,
    to: Sender<Flow<E>>,
    pods: ContainerMap,
    whose: impl Fn(&E) -> (u64, u64),
) {
    let mut waiting: Vec<Waiting<E>> = Vec::new();
    let mut again = tokio::time::interval(Duration::from_secs(1));
    let mut full = false;
    let send = |event, pod: Arc<PodInspect>, at| {
        let to = to.clone();
        async move {
            if pod.traffic != TrafficMode::Off {
                let _ = to.send(Flow { event, pod, at }).await;
            }
        }
    };
    loop {
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else { break };
                let ((inum, cgroup), at) = (whose(&event), Utc::now().naive_utc());
                if cgroup & EARLY == 0 {
                    if let Some(pod) = pod_of(&pods, inum, cgroup).await {
                        send(event, pod, at).await;
                    }
                    continue;
                }
                let cgroup = cgroup & !EARLY;
                if let Some(pod) = pod_of_new(cgroup) {
                    send(event, pod, at).await;
                } else if waiting.len() < MAX_WAITING
                    && waiting.iter().filter(|w| w.cgroup == cgroup).count() < MAX_OF_ONE
                {
                    waiting.push(Waiting { event, cgroup, since: Instant::now(), at });
                } else if !std::mem::replace(&mut full, true) {
                    warn!(
                        waiting = waiting.len(),
                        "Too many connections of new containers wait for their pod to be known: \
                         some are not recorded"
                    );
                }
            }
            _ = again.tick(), if !waiting.is_empty() => {
                for w in std::mem::take(&mut waiting) {
                    match pod_of_new(w.cgroup) {
                        Some(pod) => send(w.event, pod, w.at).await,
                        None if w.since.elapsed() < WAIT => waiting.push(w),
                        None => {}
                    }
                }
                full &= !waiting.is_empty();
            }
        }
    }
}

#[cfg(test)]
#[path = "early_flows_tests.rs"]
mod tests;
