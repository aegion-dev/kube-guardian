//! Whose traffic it is on the node's own network.
//!
//! hostNetwork pods have no network of their own: they share the node's with
//! each other, and with the kubelet, etcd and everything else that runs there.
//! Its inode therefore names nobody, and all of it used to be credited to the
//! pod that was registered last: a storage plugin seemed to serve the
//! Kubernetes API. The kernel notes for each socket the cgroup of the program
//! that made it (`bpf/flow_owner.h`), and the path of a pod's cgroup has the
//! pod's UID in it. What belongs to no pod is the node's own, and is nobody's
//! here: where it reaches a pod, that pod has it with the node as its peer.

use crate::early_capture::{host_network_pod, parse_kubepods_cgroup_path};
use crate::models::{lookup_pod, pod_flags, ContainerMap, PodInspect};
use std::collections::HashMap;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// In place of a cgroup's id: the generation of the pod itself, by a reader that
/// knows it. Ids count up from 1 and do not get here.
pub(crate) const IS_GENERATION: u64 = 1 << 63;

/// Deeper than any runtime nests its own.
const MAX_DEPTH: usize = 12;

/// The pod a flow belongs to: the one with this network, or on the node's own
/// network the one whose program made the socket.
pub(crate) async fn pod_of(pods: &ContainerMap, inum: u64, cgroup: u64) -> Option<Arc<PodInspect>> {
    let pod = lookup_pod(pods, inum)?;
    if !pod.host_network {
        return Some(pod);
    }
    if cgroup & IS_GENERATION != 0 {
        return host_network_pod(cgroup as u32);
    }
    host_network_pod(CGROUPS.lock().await.generation(cgroup).await?)
}

lazy_static::lazy_static! {
    static ref CGROUPS: Mutex<Cgroups> = Mutex::new(Cgroups::new(
        std::env::var_os("COMPUTE_CGROUP_ROOT")
            .map_or_else(|| crate::compute_config::DEFAULT_CGROUP_ROOT.into(), PathBuf::from),
    ));
}

/// The node's cgroups and the pods they are of. An id is never used again.
struct Cgroups {
    root: PathBuf,
    /// The pod's generation; `None` for what belongs to no pod, and for what was
    /// gone before it could be looked up.
    known: HashMap<u64, Option<u32>>,
    warned: bool,
}

impl Cgroups {
    fn new(root: PathBuf) -> Self {
        Cgroups {
            root,
            known: HashMap::new(),
            warned: false,
        }
    }

    async fn generation(&mut self, cgroup: u64) -> Option<u32> {
        if cgroup == 0 {
            return None;
        }
        if let Some(known) = self.known.get(&cgroup) {
            return *known;
        }
        // New since the last time: read them all again. The flow is reported
        // after its cgroup was made, so one that is not there now is gone.
        let root = self.root.clone();
        let now = tokio::task::spawn_blocking(move || read(&root))
            .await
            .unwrap_or_default();
        if now.is_empty() {
            if !self.warned {
                warn!(
                    root = %self.root.display(),
                    "No cgroup v2 here: the traffic of hostNetwork pods cannot be told apart \
                     from the node's own and is not recorded"
                );
                self.warned = true;
            }
            return None;
        }
        debug!(cgroups = now.len(), "cgroups read");
        self.known = now;
        *self.known.entry(cgroup).or_insert(None)
    }
}

/// All cgroups below `root`, by id, which is the inode of the directory.
fn read(root: &Path) -> HashMap<u64, Option<u32>> {
    let mut all = HashMap::new();
    // Not v2: the ids are those of another hierarchy.
    if !root.join("cgroup.controllers").is_file() {
        return all;
    }
    if let Ok(m) = std::fs::metadata(root) {
        all.insert(m.ino(), None);
    }
    let mut to_do = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = to_do.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let path = entry.path();
            let below = path.strip_prefix(root).unwrap_or(&path);
            all.insert(entry.ino(), generation_of_path(&below.to_string_lossy()));
            if depth < MAX_DEPTH {
                to_do.push((path, depth + 1));
            }
        }
    }
    all
}

/// The generation of the pod whose cgroup this is or is in. A static pod's path
/// has the hash of its file instead of the UID; it is known by both.
pub(crate) fn generation_of_path(path: &str) -> Option<u32> {
    let uid = parse_kubepods_cgroup_path(path)?.pod_uid;
    Some(pod_flags::generation_for_uid(Some(&uid)))
}

#[cfg(test)]
#[path = "network_owner_tests.rs"]
mod tests;
