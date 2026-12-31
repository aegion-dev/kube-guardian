use super::*;
use crate::early_capture::note_host_network_pod;
use crate::models::pod_flags::{generation_for_uid, pack};
use std::fs;

const ONE: &str = "0b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a01";
const TWO: &str = "0b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a02";
/// Of a static pod: its cgroup has the hash of its file.
const STATIC: &str = "0b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a03";
const HASH: &str = "8d5b2c7f1a3e4b6c9d0e1f2a3b4c5d6e";

fn pod(uid: &str, name: &str, host_network: bool) -> Arc<PodInspect> {
    let mut p = PodInspect {
        host_network,
        capture_flags: pack(
            crate::capture_tiers::CaptureLevel::Full,
            generation_for_uid(Some(uid)),
        ),
        ..Default::default()
    };
    p.info.config.metadata.uid = uid.into();
    p.status.pod_name = name.into();
    Arc::new(p)
}

#[tokio::test]
async fn a_socket_on_the_nodes_network_belongs_to_the_pod_whose_program_made_it() {
    let dir = std::env::temp_dir().join(format!("kg-owner-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let make = |path: &str| {
        let at = dir.join(path);
        fs::create_dir_all(&at).unwrap();
        fs::metadata(at).unwrap().ino()
    };
    let slice = |uid: &str| {
        let uid = uid.replace('-', "_");
        format!("kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{uid}.slice/cri-containerd-abc.scope")
    };
    let one = make(&slice(ONE));
    let nested = make(&format!("{}/init.scope", slice(ONE)));
    let fixed = make(&format!("kubepods/burstable/pod{HASH}/abc"));
    let kubelet = make("podruntime/kubelet");

    let mut cgroups = Cgroups::new(dir.clone());
    // Not cgroup v2.
    assert_eq!(cgroups.generation(one).await, None);
    assert!(cgroups.known.is_empty(), "to be tried again");
    fs::write(dir.join("cgroup.controllers"), "").unwrap();

    let g = |uid| Some(generation_for_uid(Some(uid)));
    assert_eq!(cgroups.generation(one).await, g(ONE));
    assert_eq!(cgroups.generation(nested).await, g(ONE));
    assert_eq!(cgroups.generation(fixed).await, g(HASH));
    assert_eq!(cgroups.generation(kubelet).await, None);
    assert_eq!(cgroups.generation(0).await, None);
    // One that came later is found.
    let two = make(&slice(TWO));
    assert_eq!(cgroups.generation(two).await, g(TWO));
    // One that is gone is asked for once.
    assert_eq!(cgroups.generation(u64::MAX >> 2).await, None);
    assert!(cgroups.known.contains_key(&(u64::MAX >> 2)));

    // From the flow to the pod.
    let pods = ContainerMap::default();
    pods.insert(1, pod("own", "own-network", false));
    pods.insert(9, pod(TWO, "last-registered", true));
    let alias = generation_for_uid(Some(HASH));
    assert!(note_host_network_pod(pod(ONE, "agent", true), 0));
    assert!(!note_host_network_pod(pod(ONE, "agent", true), 0), "known");
    assert!(note_host_network_pod(pod(STATIC, "apiserver", true), alias));
    let name = |p: Option<Arc<PodInspect>>| p.map(|p| p.status.pod_name.clone());
    let as_gen = |uid| IS_GENERATION | u64::from(generation_for_uid(Some(uid)));
    let named = |s: &str| Some(s.to_string());
    assert_eq!(name(pod_of(&pods, 1, 0).await), named("own-network"));
    assert_eq!(name(pod_of(&pods, 9, as_gen(ONE)).await), named("agent"));
    assert_eq!(
        name(pod_of(&pods, 9, as_gen(HASH)).await),
        named("apiserver")
    );
    assert_eq!(
        name(pod_of(&pods, 9, as_gen(STATIC)).await),
        named("apiserver")
    );
    // The node's own, and a pod that is not on the node's network.
    assert_eq!(name(pod_of(&pods, 9, 0).await), None);
    assert_eq!(name(pod_of(&pods, 9, as_gen("own")).await), None);
    assert_eq!(name(pod_of(&pods, 7, as_gen(ONE)).await), None);
    fs::remove_dir_all(dir).unwrap();
}
