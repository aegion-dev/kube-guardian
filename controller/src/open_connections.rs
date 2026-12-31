//! Connections that are open already.
//!
//! The eBPF programs see a connection when it is made. One that was made before
//! the Controller started, or before it knew the pod, was therefore missing for
//! as long as it lasted, and those that last longest matter most: a database's
//! clients, the members of a storage cluster, an operator that watches the API.
//! The kernel lists them for each network under `/proc/<pid>/net`. They are read
//! when a pod is new here and again every [`EVERY`], so that whatever was lost
//! on the way is found as well.

use crate::error::Error;
use crate::models::{ContainerMap, PodInspect};
use crate::network::{ip_to_wire_addr, NetworkEventData, KIND_EGRESS_TCP, KIND_INGRESS_TCP};
use crate::pod_watcher::is_ignored_address;
use procfs::net::{TcpNetEntry, TcpState};
use procfs::process::Process;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;
use tracing::debug;

/// How often the same pod is read. The kernel walks its whole table for it.
const EVERY: Duration = Duration::from_secs(600);
const LOOK_FOR_NEW: Duration = Duration::from_secs(15);
/// Between two pods, so that a node full of them is not read in one go.
const PAUSE: Duration = Duration::from_millis(50);
/// Ports the kernel picks from unless told otherwise.
const EPHEMERAL: u16 = 32768;

/// A pod as it was registered: another one in the same network is new.
type Seen = HashMap<(u64, String), Instant>;

pub async fn run(pods: ContainerMap, out: Sender<NetworkEventData>) -> Result<(), Error> {
    let mut seen = Seen::new();
    loop {
        let now = Instant::now();
        let mut found = 0;
        for (inum, pod) in due(&pods, &mut seen, now) {
            let Some(pid) = pod.pid else { continue };
            let events = tokio::task::spawn_blocking(move || read(pid, inum))
                .await
                .unwrap_or_default();
            found += events.len();
            for event in events {
                if out.send(event).await.is_err() {
                    return Ok(());
                }
            }
            tokio::time::sleep(PAUSE).await;
        }
        if found > 0 {
            debug!(found, "open connections read");
        }
        tokio::time::sleep(LOOK_FOR_NEW).await;
    }
}

/// The pods to read now. Those that are gone are forgotten.
fn due(pods: &ContainerMap, seen: &mut Seen, now: Instant) -> Vec<(u64, Arc<PodInspect>)> {
    // Copied out: no guard of the map may be held while waiting.
    let all: Vec<(u64, Arc<PodInspect>)> = pods
        .iter()
        .map(|e| (*e.key(), Arc::clone(e.value())))
        .collect();
    // The pods on the node's network take turns under its one key.
    let id = |inum: u64, pod: &PodInspect| {
        let uid = if pod.host_network {
            String::new()
        } else {
            pod.info.config.metadata.uid.clone()
        };
        (inum, uid)
    };
    let live: HashSet<_> = all.iter().map(|(inum, pod)| id(*inum, pod)).collect();
    seen.retain(|key, _| live.contains(key));
    all.into_iter()
        .filter(|(inum, pod)| {
            let key = id(*inum, pod);
            let again = seen
                .get(&key)
                .is_none_or(|at| now.saturating_duration_since(*at) >= EVERY);
            if again {
                seen.insert(key, now);
            }
            again
        })
        .collect()
}

/// The open connections of the network `inum`, in which `pid` runs.
fn read(pid: u32, inum: u64) -> Vec<NetworkEventData> {
    let of = |p: &Process| {
        let all = p.namespaces().ok()?;
        Some(all.0.get(&OsString::from("net"))?.identifier)
    };
    let Ok(process) = Process::new(pid as i32) else {
        return Vec::new();
    };
    let mut all = process.tcp().unwrap_or_default();
    all.extend(process.tcp6().unwrap_or_default());
    // After reading: a process that was in this network until now is not one
    // that took over the number of another.
    if of(&process) != Some(inum) || !process.is_alive() {
        return Vec::new();
    }
    events(&all, inum)
}

fn events(all: &[TcpNetEntry], inum: u64) -> Vec<NetworkEventData> {
    let listening: HashSet<u16> = all
        .iter()
        .filter(|e| e.state == TcpState::Listen)
        .map(|e| e.local_address.port())
        .collect();
    let mut told = HashSet::new();
    all.iter()
        .filter(|e| matches!(e.state, TcpState::Established | TcpState::CloseWait))
        .flat_map(|e| {
            let kinds = direction(&listening, e.local_address, e.remote_address);
            kinds.iter().map(move |kind| (e, *kind))
        })
        .filter_map(|(e, kind)| {
            let (local, peer) = (e.local_address.ip(), e.remote_address.ip());
            if is_local(local)
                || is_local(peer)
                || is_ignored_address(peer)
                || is_ignored_address(local)
            {
                return None;
            }
            // One for each peer and service, whatever port the client has.
            let service = if kind == KIND_INGRESS_TCP {
                e.local_address.port()
            } else {
                e.remote_address.port()
            };
            told.insert((kind, peer, service))
                .then(|| NetworkEventData {
                    inum,
                    saddr: ip_to_wire_addr(local),
                    daddr: ip_to_wire_addr(peer),
                    sport: e.local_address.port(),
                    dport: e.remote_address.port(),
                    kind,
                    _pad: 0,
                })
        })
        .collect()
}

/// Who opened it. The socket does not say; that something listens on its port
/// does. Nobody when a server has stopped listening and still has clients: it
/// would look like one that calls them. Both when the two use one port: members
/// of a group that also call from the port they listen on, each the others.
fn direction(listening: &HashSet<u16>, local: SocketAddr, peer: SocketAddr) -> &'static [u16] {
    if listening.contains(&local.port()) {
        if local.port() == peer.port() {
            return &[KIND_INGRESS_TCP, KIND_EGRESS_TCP];
        }
        return &[KIND_INGRESS_TCP];
    }
    if local.port() < EPHEMERAL && peer.port() >= EPHEMERAL {
        return &[];
    }
    &[KIND_EGRESS_TCP]
}

fn is_local(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified()
}

#[cfg(test)]
#[path = "open_connections_tests.rs"]
mod tests;
