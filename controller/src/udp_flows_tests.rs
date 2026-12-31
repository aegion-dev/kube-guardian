//! UDP in both directions, on the running kernel: the ebpf-kernels CI job.

use super::*;
use crate::connection_guard::tests::{device_up, own_network};
use crate::network::network_probe::NetworkProbeSkelBuilder;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, RingBufferBuilder};
use std::mem::MaybeUninit;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn socket(at: &str) -> UdpSocket {
    let s = UdpSocket::bind(at).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// A connection from an address of our choice, which the standard library has
/// no way to ask for.
fn connect(from: [u8; 4], (to, port): ([u8; 4], u16)) -> TcpStream {
    let at = |ip: [u8; 4], port: u16| libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        },
        sin_zero: [0; 8],
    };
    let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let (from, to) = (at(from, 0), at(to, port));
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        let fd = OwnedFd::from_raw_fd(fd);
        for (call, addr) in [
            (
                libc::bind as unsafe extern "C" fn(_, *const libc::sockaddr, _) -> _,
                &from,
            ),
            (libc::connect, &to),
        ] {
            let done: libc::c_int = call(fd.as_raw_fd(), std::ptr::from_ref(addr).cast(), len);
            assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
        }
        TcpStream::from(fd)
    }
}

/// `from` sends to `to`, which takes it.
fn send(from: &UdpSocket, to: &UdpSocket) {
    from.send_to(b"x", to.local_addr().unwrap()).unwrap();
    to.recv_from(&mut [0; 8]).unwrap();
}

#[test]
#[ignore = "needs root and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn who_speaks_first_decides_the_direction_of_udp() {
    // Both ends are in the same network here, so that both are recorded.
    own_network([10, 99, 0, 1]);
    device_up("lo:2", [10, 99, 0, 2]);
    device_up("lo:3", [10, 99, 0, 3]);
    let mut storage = MaybeUninit::uninit();
    let mut skel = NetworkProbeSkelBuilder::default()
        .open(&mut storage)
        .unwrap()
        .load()
        .unwrap();
    skel.attach().unwrap();
    let register = |generation: u32| {
        let inum = std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
        let flags =
            crate::models::pod_flags::pack(crate::capture_tiers::CaptureLevel::Full, generation);
        let (k, v) = (inum.to_ne_bytes(), flags.to_ne_bytes());
        skel.maps.inode_num.update(&k, &v, MapFlags::ANY).unwrap();
    };
    register(1);
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let mut rb = RingBufferBuilder::new();
    rb.add(&skel.maps.network_events, move |d: &[u8]| {
        let e: NetworkEventData = unsafe { std::ptr::read_unaligned(d.as_ptr().cast()) };
        sink.lock().unwrap().push(e);
        0
    })
    .unwrap();
    let rb = rb.build().unwrap();
    // "out 10.99.0.1:53" or "in 10.99.0.2 on 53", sorted.
    let seen = || {
        rb.consume().unwrap();
        let mut all: Vec<String> = std::mem::take(&mut *got.lock().unwrap())
            .into_iter()
            .map(|e| {
                let peer = wire_addr_to_ip(e.daddr);
                match e.kind {
                    KIND_EGRESS_UDP => format!("out {peer}:{}", e.dport),
                    KIND_INGRESS_UDP => format!("in {peer} on {}", e.sport),
                    other => format!("kind {other}"),
                }
            })
            .collect();
        all.sort();
        all
    };

    let now = || {
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
        t.tv_sec as u64
    };

    // Flows that were going on before anything was watched: the first packet
    // seen is an answer, in one and in the other.
    let tunnel = socket("10.99.0.2:41000");
    let edge = socket("10.99.0.1:7844");
    send(&edge, &tunnel);
    assert_eq!(seen(), ["in 10.99.0.2 on 7844"]);
    send(&tunnel, &edge);
    assert_eq!(seen(), ["out 10.99.0.1:7844"], "the edge has it already");
    let started = skel.maps.bss_data.as_deref_mut().unwrap();
    assert_ne!(started.udp_started, 0);
    // From here on, they have been watched for long enough.
    started.udp_started = (now() * 1_000_000_000).wrapping_sub(130_000_000_000);

    // A question and its answer: each end has one flow, and the answer is none.
    let server = socket("10.99.0.1:53");
    let client = socket("10.99.0.2:0");
    send(&client, &server);
    assert_eq!(seen(), ["in 10.99.0.2 on 53", "out 10.99.0.1:53"]);
    send(&server, &client);
    assert!(seen().is_empty());
    // From another port of the same client: known.
    let again = socket("10.99.0.2:0");
    send(&again, &server);
    send(&server, &again);
    assert!(seen().is_empty());

    // A server that is bound to all addresses, through an IPv6 socket.
    let any = socket("[::]:5353");
    client.send_to(b"x", "10.99.0.1:5353").unwrap();
    let (_, from) = any.recv_from(&mut [0; 8]).unwrap();
    any.send_to(b"y", from).unwrap();
    client.recv_from(&mut [0; 8]).unwrap();
    assert_eq!(seen(), ["in 10.99.0.2 on 5353", "out 10.99.0.1:5353"]);

    // Members of a group, each on the port all of them use.
    let (a, b) = (socket("10.99.0.1:7946"), socket("10.99.0.2:7946"));
    send(&a, &b);
    send(&b, &a);
    assert_eq!(seen(), ["in 10.99.0.1 on 7946", "out 10.99.0.2:7946"]);

    // A client that chose its port, and a Service's address that something
    // below replaces: the answer comes from an address it never sent to.
    let chosen = socket("10.99.0.2:4000");
    chosen.send_to(b"x", "10.99.0.9:53").unwrap();
    assert_eq!(seen(), ["out 10.99.0.9:53"]);
    send(&server, &chosen);
    let after = seen();
    assert!(
        !after.iter().any(|f| f.starts_with("in ")),
        "an answer: {after:?}"
    );

    // One answer for each question: who calls from the same port is a peer.
    let stranger = socket("10.99.0.3:53");
    chosen.send_to(b"x", "10.99.0.9:53").unwrap();
    send(&server, &chosen);
    send(&stranger, &chosen);
    assert_eq!(
        seen(),
        ["in 10.99.0.3 on 4000", "out 10.99.0.2:4000"],
        "the stranger has its own end here as well"
    );

    // Another pod in this network later: nothing of the first one's counts.
    register(2);
    send(&client, &server);
    assert_eq!(seen(), ["in 10.99.0.2 on 53", "out 10.99.0.1:53"]);

    // Made-up senders: a pod's new flows are limited, and a real one is
    // reported when it sends again.
    let flows = &skel.maps.udp_new;
    let inum = std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
    let mut spent = [0u8; 16];
    spent[8..].copy_from_slice(&u64::MAX.to_ne_bytes());
    let late = socket("10.99.0.1:6000");
    let start = now();
    spent[..8].copy_from_slice(&start.to_ne_bytes());
    flows
        .update(&inum.to_ne_bytes(), &spent, MapFlags::ANY)
        .unwrap();
    send(&client, &late);
    let limited = seen();
    if now() == start {
        assert_eq!(limited, ["out 10.99.0.1:6000"]);
        // What it sends back is an answer all the same, and by then there is
        // room to tell of the call.
        send(&late, &client);
        assert!(now() != start || seen().is_empty());
        std::thread::sleep(Duration::from_millis(1_100));
        send(&late, &client);
        assert_eq!(seen(), ["in 10.99.0.2 on 6000"]);
        return;
    }
    std::thread::sleep(Duration::from_millis(1_100));
    send(&client, &late);
    let mut both = limited;
    both.extend(seen());
    both.sort();
    assert_eq!(both, ["in 10.99.0.2 on 6000", "out 10.99.0.1:6000"]);
}

#[test]
#[ignore = "needs root, cgroup v2 and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn a_socket_on_the_nodes_network_says_who_made_it() {
    // From an address to itself nothing is recorded, so the clients have another.
    own_network([10, 98, 0, 1]);
    device_up("lo:2", [10, 98, 0, 2]);
    let mut storage = MaybeUninit::uninit();
    let mut skel = NetworkProbeSkelBuilder::default()
        .open(&mut storage)
        .unwrap()
        .load()
        .unwrap();
    skel.attach().unwrap();
    let inum = std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
    let register = |skel: &crate::network::network_probe::NetworkProbeSkel| {
        let flags = crate::models::pod_flags::pack(crate::capture_tiers::CaptureLevel::Full, 1);
        let (k, v) = (inum.to_ne_bytes(), flags.to_ne_bytes());
        skel.maps.inode_num.update(&k, &v, MapFlags::ANY).unwrap();
    };
    skel.maps.bss_data.as_deref_mut().unwrap().node_netns = inum;
    register(&skel);
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let mut rb = RingBufferBuilder::new();
    rb.add(&skel.maps.network_events, move |d: &[u8]| {
        let e: NetworkEventData = unsafe { std::ptr::read_unaligned(d.as_ptr().cast()) };
        sink.lock().unwrap().push((e.kind, e.cgroup));
        0
    })
    .unwrap();
    let rb = rb.build().unwrap();
    let seen = || {
        rb.consume().unwrap();
        let mut all = std::mem::take(&mut *got.lock().unwrap());
        all.sort();
        all
    };
    // This process, in the cgroup of one container and then of another.
    let enter = |path: &str| {
        let dir = format!("/sys/fs/cgroup/{path}");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            format!("{dir}/cgroup.procs"),
            std::process::id().to_string(),
        )
        .unwrap();
        std::fs::metadata(dir).unwrap().ino()
    };
    let server_pod = "kubepods/pod1b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a01/a";
    let client_pod = "kubepods/pod1b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a02/b";
    let server = enter(server_pod);
    let tcp = TcpListener::bind("10.98.0.1:7000").unwrap();
    let udp = socket("10.98.0.1:53");
    let client = enter(client_pod);
    assert_ne!(server, client);
    let _open = connect([10, 98, 0, 2], ([10, 98, 0, 1], 7000));
    // Who takes the call does not matter, but whose port it is.
    let _taken = tcp.accept().unwrap();
    assert_eq!(
        seen(),
        [(KIND_EGRESS_TCP, client), (KIND_INGRESS_TCP, server)]
    );
    send(&socket("10.98.0.2:0"), &udp);
    assert_eq!(
        seen(),
        [(KIND_EGRESS_UDP, client), (KIND_INGRESS_UDP, server)]
    );

    // An hour later it is told of once more, and then not again.
    let hour = 3_600_000_000_000u64;
    let keys: Vec<_> = skel.maps.connections.keys().collect();
    for key in keys {
        let value = skel.maps.connections.lookup(&key, MapFlags::ANY);
        let mut value = value.unwrap().unwrap();
        // `published` is the first field. The machine may be up for less.
        let at = u64::from_ne_bytes(value[..8].try_into().unwrap());
        value[..8].copy_from_slice(&at.wrapping_sub(hour).to_ne_bytes());
        skel.maps
            .connections
            .update(&key, &value, MapFlags::ANY)
            .unwrap();
    }
    for told in [2, 0] {
        let _open = connect([10, 98, 0, 2], ([10, 98, 0, 1], 7000));
        let _taken = tcp.accept().unwrap();
        assert_eq!(seen().len(), told);
    }

    // The same from another program: told of again, as it is another's.
    let other = enter("node/kubelet");
    let _open = connect([10, 98, 0, 2], ([10, 98, 0, 1], 7000));
    let _taken = tcp.accept().unwrap();
    assert_eq!(seen(), [(KIND_EGRESS_TCP, other)]);

    // One that has just started is told of by its cgroup, registered or not, and
    // also when its network has the number of another pod.
    use crate::early_flows::EARLY;
    let new = enter("kubepods/pod1b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a03/c");
    let mark = |created: u64, retired: u64| {
        for (k, v) in [(0u32, created), (1, retired)] {
            let gate = &skel.maps.pending_gate;
            gate.update(&k.to_ne_bytes(), &v.to_ne_bytes(), MapFlags::ANY)
                .unwrap();
        }
    };
    let pending = &skel.maps.pending_cgroups;
    pending
        .update(&new.to_ne_bytes(), &[0; 8], MapFlags::ANY)
        .unwrap();
    mark(1, 0);
    let call = || {
        let _open = connect([10, 98, 0, 2], ([10, 98, 0, 1], 7000));
        let _taken = tcp.accept().unwrap();
        seen()
    };
    assert_eq!(call(), [(KIND_EGRESS_TCP, new | EARLY)]);
    assert_eq!(call(), []);
    skel.maps.inode_num.delete(&inum.to_ne_bytes()).unwrap();
    send(&socket("10.98.0.2:0"), &udp);
    assert_eq!(seen(), [(KIND_EGRESS_UDP, new | EARLY)]);
    // The gate is shut, and then the mark is gone.
    mark(1, 1);
    enter("kubepods/pod1b5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a03/d");
    assert_eq!(call(), []);
    mark(1, 0);
    assert_eq!(call(), []);
    register(&skel);

    // A pod with a network of its own: the network says it all.
    skel.maps.bss_data.as_deref_mut().unwrap().node_netns = 0;
    let _open = connect([10, 98, 0, 2], ([10, 98, 0, 1], 7000));
    let _taken = tcp.accept().unwrap();
    assert_eq!(seen(), [(KIND_EGRESS_TCP, 0), (KIND_INGRESS_TCP, 0)]);
}
