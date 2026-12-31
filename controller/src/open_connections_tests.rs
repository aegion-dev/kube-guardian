use super::*;
use crate::network::wire_addr_to_ip;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn what_listens_is_called_and_the_rest_calls() {
    let listening = HashSet::from([5432, 50413]);
    let of = |local, peer| direction(&listening, addr(local), addr(peer));
    let (called, calls) = (Some(KIND_INGRESS_TCP), Some(KIND_EGRESS_TCP));
    assert_eq!(of("10.0.0.1:5432", "10.0.0.2:41000"), called);
    // A server on a port from where clients have theirs.
    assert_eq!(of("10.0.0.1:50413", "203.0.113.7:50414"), called);
    // Members of a group that call from the port they listen on.
    assert_eq!(of("10.0.0.1:5432", "10.0.0.2:5432"), called);
    assert_eq!(of("10.0.0.1:41000", "10.0.0.2:5432"), calls);
    assert_eq!(of("[fd00::1]:41000", "[fd00::2]:443"), calls);
    // Both ports are chosen: a member of a storage cluster calls another.
    assert_eq!(of("10.0.0.1:41000", "10.0.0.2:50000"), calls);
    // A server that no longer listens and still has a client.
    assert_eq!(of("10.0.0.1:8080", "10.0.0.2:41000"), None);
}

#[test]
fn a_pod_is_read_when_it_is_new_and_once_in_a_while() {
    let pods = ContainerMap::default();
    let put = |inum: u64, uid: &str, host_network: bool| {
        let mut p = PodInspect {
            host_network,
            ..Default::default()
        };
        p.info.config.metadata.uid = uid.into();
        pods.insert(inum, Arc::new(p));
    };
    let mut seen = Seen::new();
    let t = Instant::now();
    let mut now = |at: Duration| {
        let mut all: Vec<u64> = due(&pods, &mut seen, t + at).iter().map(|d| d.0).collect();
        all.sort();
        all
    };
    put(1, "a", false);
    put(2, "b", false);
    put(9, "node-one", true);
    assert_eq!(now(Duration::ZERO), [1, 2, 9]);
    // Registered again, as with every change of the pod; and the node's network
    // under another pod's name.
    put(1, "a", false);
    put(9, "node-two", true);
    assert!(now(LOOK_FOR_NEW).is_empty());
    // Another pod in the network of one that is gone.
    put(2, "c", false);
    assert_eq!(now(LOOK_FOR_NEW * 2), [2]);
    assert_eq!(now(EVERY), [1, 9]);
}

/// The kernel's own list, of connections made here.
#[test]
fn open_connections_are_read_from_the_kernel() {
    let inum = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    let me = std::process::id();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let _client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _accepted = server.accept().unwrap();
    // Not to be told of: both ends are this machine's own.
    let about = |all: Vec<NetworkEventData>| {
        all.into_iter()
            .filter(|e| e.sport == port || e.dport == port)
            .count()
    };
    assert_eq!(about(read(me, inum, false)), 0);

    // The same with the addresses of two pods in their place.
    let mut all = Process::myself().unwrap().tcp().unwrap();
    all.retain(|e| e.local_address.port() == port || e.remote_address.port() == port);
    assert_eq!(all.len(), 3, "one listens, and two ends: {all:?}");
    for e in &mut all {
        let ip = |a: SocketAddr| {
            if a.port() == port {
                "10.0.0.1"
            } else {
                "10.0.0.2"
            }
        };
        let (l, r) = (ip(e.local_address), ip(e.remote_address));
        e.local_address.set_ip(l.parse().unwrap());
        e.remote_address.set_ip(r.parse().unwrap());
    }
    let ends = events(&all, 7, None);
    let mut said: Vec<_> = ends
        .iter()
        .map(|e| {
            let service = if e.kind == KIND_INGRESS_TCP {
                e.sport
            } else {
                e.dport
            };
            (
                e.kind,
                wire_addr_to_ip(e.daddr).to_string(),
                service,
                e.inum,
            )
        })
        .collect();
    said.sort();
    // Here one network has both ends, so the client's port is what tells them
    // apart: the server's is listened on.
    assert_eq!(
        said,
        [
            (KIND_EGRESS_TCP, "10.0.0.1".to_string(), port, 7),
            (KIND_INGRESS_TCP, "10.0.0.2".to_string(), port, 7)
        ]
    );
    // Of several connections of a peer to one port, one is said.
    let twice: Vec<_> = all.iter().chain(&all).cloned().collect();
    assert_eq!(events(&twice, 7, None).len(), 2);

    // On the node's network: the server's socket is one pod's, the client's is
    // of nobody known.
    let accepted = all
        .iter()
        .find(|e| e.state == TcpState::Established && e.local_address.port() == port)
        .unwrap();
    let owners = HashMap::from([(accepted.inode, 77)]);
    let of_pods: Vec<_> = events(&all, 7, Some(&owners))
        .iter()
        .map(|e| (e.kind, e.cgroup))
        .collect();
    assert_eq!(of_pods, [(KIND_INGRESS_TCP, IS_GENERATION | 77)]);
    // This test runs in no pod.
    assert_eq!(about(read(me, inum, true)), 0);

    // The number is another process's by now, or of nobody.
    assert!(read(me, inum + 1, false).is_empty());
    assert!(read(u32::MAX >> 1, inum, false).is_empty());
}
