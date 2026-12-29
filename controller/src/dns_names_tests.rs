use super::*;
use crate::connection_guard::tests::{device_up, link_networks, own_network};
use crate::exec_guard::tests::{pod, Cgroup, CID};
use crate::watched_pods::{note, Sighting};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

const HERE: &str = "cluster.local";
const UID: &str = "4b0c4a52-6f0e-4b0c-9a51-0123456789ab";

fn written(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        b.push(label.len() as u8);
        b.extend(label.as_bytes());
    }
    b.push(0);
    b
}

/// An answer about `name` with these records: (type, data).
fn message(name: &str, records: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
    b.extend((records.len() as u16).to_be_bytes());
    b.extend([0; 4]);
    b.extend(written(name));
    b.extend([0, 1, 0, 1]);
    for (kind, data) in records {
        b.extend([0xc0, 12]);
        b.extend(kind.to_be_bytes());
        b.extend([0, 1, 0, 0, 0, 60]);
        b.extend((data.len() as u16).to_be_bytes());
        b.extend(*data);
    }
    b
}

fn ips(all: &[&str]) -> Vec<IpAddr> {
    all.iter().map(|a| a.parse().unwrap()).collect()
}

#[test]
fn an_answer_is_read() {
    let v6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
    let alias = written("edge.example.net");
    let m = message(
        "API.Example.com",
        &[
            (5, &alias),
            (1, &[203, 0, 113, 9]),
            (1, &[203, 0, 113, 7]),
            (1, &[203, 0, 113, 9]),
            (28, &v6),
            (16, b"\x05hello"),
        ],
    );
    let p = parse(&m, HERE).unwrap();
    assert_eq!(p.name, "api.example.com");
    assert_eq!(
        p.addresses,
        ips(&["203.0.113.7", "203.0.113.9", "2001:db8::7"])
    );
    assert!(p.whole);

    // Cut anywhere, it is never taken for whole, and nothing is made up.
    for end in 0..m.len() {
        if let Some(cut) = parse(&m[..end], HERE) {
            assert!(!cut.whole, "{end}");
            assert!(cut.addresses.iter().all(|a| p.addresses.contains(a)));
        }
    }
    // The server said so itself.
    let mut short = m.clone();
    short[2] |= 0x02;
    assert!(!parse(&short, HERE).unwrap().whole);
}

#[test]
fn what_is_no_address_out_there_is_left_out() {
    let p = parse(
        &message("ads.example.com", &[(1, &[0; 4]), (28, &[0; 16])]),
        HERE,
    )
    .unwrap();
    assert_eq!((p.addresses, p.whole), (vec![], true));
    let p = parse(&message("me.example.com", &[(1, &[127, 0, 0, 1])]), HERE).unwrap();
    assert!(p.addresses.is_empty());
    // An address of the wrong length is none.
    let p = parse(&message("x.example.com", &[(1, &[1, 2, 3])]), HERE).unwrap();
    assert!(p.addresses.is_empty());
    for name in ["db.shop.svc.cluster.local", "db.shop.svc"] {
        assert!(of_the_cluster(name, HERE));
    }
    for name in ["svc.example.com", "mycluster.local", "db.shop.svc.k8s.corp"] {
        assert!(!of_the_cluster(name, HERE), "{name}");
    }
    assert!(of_the_cluster("db.shop.svc.k8s.corp", "k8s.corp"));
    assert_eq!(domain(Some(" K8s.Corp. ".into())), "k8s.corp");
    assert_eq!(domain(Some("".into())), HERE);
}

#[test]
fn a_service_that_stands_for_a_name_outside_shows_that_one() {
    let (outside, edge) = (written("api.example.com"), written("edge.example.net"));
    let a: (u16, &[u8]) = (1, &[203, 0, 113, 7]);
    let m = message(
        "pay.shop.svc.cluster.local",
        &[(5, &outside), (5, &edge), a],
    );
    let p = parse(&m, HERE).unwrap();
    assert_eq!((p.name.as_str(), p.addresses.len()), ("api.example.com", 1));
    // One that leads nowhere outside keeps its name, and is left out.
    let p = parse(&message("db.shop.svc.cluster.local", &[a]), HERE).unwrap();
    assert!(of_the_cluster(&p.name, HERE));
}

#[test]
fn more_addresses_than_are_kept_is_said() {
    let data: Vec<[u8; 4]> = (1..=70).map(|i| [203, 0, 113, i]).collect();
    let records: Vec<(u16, &[u8])> = data.iter().map(|d| (1, &d[..])).collect();
    let p = parse(&message("many.example.com", &records), HERE).unwrap();
    assert_eq!((p.addresses.len(), p.whole), (MAX_ADDRESSES, false));
}

#[test]
fn odd_messages_do_no_harm() {
    let a: (u16, &[u8]) = (1, &[203, 0, 113, 7]);
    for name in [
        "a b.example.com",
        "x\n.example.com",
        "<b>.example.com",
        "",
        "*.example.com",
    ] {
        assert_eq!(parse(&message(name, &[a]), HERE), None, "{name:?}");
    }
    let long = ["a".repeat(63).as_str(); 4].join(".");
    assert_eq!(parse(&message(&long, &[a]), HERE), None);
    // A name that refers to itself, where one is written out.
    let mut m = message("x.example.com", &[a]);
    m[12] = 0xc0;
    m[13] = 12;
    assert_eq!(parse(&m, HERE), None);
    // Two questions, or none.
    for n in [0, 2] {
        let mut m = message("x.example.com", &[a]);
        m[5] = n;
        assert_eq!(parse(&m, HERE), None);
    }
    // Noise of every length.
    let mut seed = 7u32;
    for len in 0..600 {
        let noise: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (seed >> 16) as u8
            })
            .collect();
        parse(&noise, HERE);
    }
}

#[test]
fn the_same_is_sent_once_in_a_while() {
    let mut said = Said::default();
    let t = Instant::now();
    let mut send = |pod, addresses: &[&str], now| {
        let mut a = Answer {
            container: Some("c".into()),
            name: "x.example.com".into(),
            addresses: ips(addresses),
            count: 1,
        };
        said.only_news(pod, &mut a, now);
        said.sent(pod, &a, now);
        a.addresses
    };
    let (one, two) = ("203.0.113.7", "203.0.113.8");
    assert_eq!(send(1, &[one], t), ips(&[one]));
    assert_eq!(send(1, &[one, two], t), ips(&[two]), "only what is new");
    assert!(send(1, &[two, one], t + SAID_FOR / 2).is_empty());
    assert_eq!(send(2, &[one], t), ips(&[one]), "another pod");
    assert_eq!(send(1, &[one], t + SAID_FOR), ips(&[one]));

    // A pod with more than is remembered does not take from another.
    for i in 0..MAX_SAID + 500 {
        send(3, &[&format!("10.0.{}.{}", i / 256, i % 256)], t + SAID_FOR);
    }
    assert!(send(1, &[one], t + SAID_FOR).is_empty());
    assert_eq!(said.pods[&3].count, MAX_SAID);
}

#[test]
fn addresses_of_a_name_wait_together() {
    let mut a = Answer {
        container: None,
        name: "x.example.com".into(),
        addresses: ips(&["203.0.113.7"]),
        count: 1,
    };
    let more = |n: u8| Answer {
        addresses: vec![IpAddr::from([198, 51, 100, n])],
        ..a.clone()
    };
    let all: Vec<Answer> = (0..MAX_ADDRESSES as u8).map(more).collect();
    let (last, fit) = all.split_last().unwrap();
    assert!(fit.iter().all(|m| a.merge(m)));
    assert!(a.merge(&fit[0]), "known already");
    assert!(!a.merge(last), "no room");
    assert_eq!(a.addresses.len(), MAX_ADDRESSES);
}

#[test]
fn off_unless_asked_for() {
    assert_eq!(config(None, None).mode, Mode::Off);
    assert_eq!(config(Some("on"), None).mode, Mode::On);
    assert_eq!(config(Some("block"), None).mode, Mode::Off);
}

// ---- On the running kernel, in the ebpf-kernels CI job -------------------

/// How a program may receive.
#[derive(Clone, Copy)]
enum How {
    Read,
    Msg,
    Pieces,
    /// Into a buffer just as long as the answer.
    Exact,
    /// The same, with another behind it.
    ExactPieces,
    /// The question has another number than the answer.
    Other,
    /// Or another name.
    OtherName,
}

/// A process of the container asks `to` and receives an answer as `how` says.
fn ask(cg: &Cgroup, to: &str, how: How) {
    let sock = UdpSocket::bind(if to.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .unwrap();
    sock.connect(to).unwrap();
    // As the server writes them, but for the case of the name.
    let name = match how {
        How::OtherName => "other.example.com",
        _ if to.contains(".0.3:") => "large.example.com",
        _ => "API.example.com",
    };
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q[1] += u8::from(matches!(how, How::Other));
    q.extend(written(name));
    q.extend([0, 1, 0, 1]);
    let procs = cg.0.join("cgroup.procs");
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            if std::fs::write(&procs, std::process::id().to_string()).is_err() {
                libc::_exit(1);
            }
            let fd = sock.as_raw_fd();
            libc::alarm(20);
            libc::send(fd, q.as_ptr().cast(), q.len(), 0);
            let mut b = [0u8; 2048];
            let exact = 49;
            let mut iov = [libc::iovec {
                iov_base: b.as_mut_ptr().cast(),
                iov_len: 2048,
            }; 2];
            iov[1].iov_len = 0;
            if matches!(how, How::ExactPieces) {
                iov[0].iov_len = exact;
                iov[1].iov_base = b.as_mut_ptr().add(1024).cast();
                iov[1].iov_len = 512;
            }
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = iov.as_mut_ptr();
            let n = match how {
                How::Read | How::Other | How::OtherName => {
                    libc::recv(fd, b.as_mut_ptr().cast(), 2048, 0)
                }
                How::Exact => libc::recv(fd, b.as_mut_ptr().cast(), exact, 0),
                How::Msg | How::Pieces | How::ExactPieces => {
                    msg.msg_iovlen = if matches!(how, How::Msg) { 1 } else { 2 };
                    libc::recvmsg(fd, &mut msg, 0)
                }
            };
            libc::_exit(if n > 0 { 0 } else { 2 });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert_eq!(status, 0, "no answer from {to}");
    }
}

#[test]
#[ignore = "needs root, cgroup v2 and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn answers_to_a_container_are_read() {
    own_network([10, 99, 0, 1]);
    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let mut rb = RingBufferBuilder::new();
    rb.add(&loaded.skel.maps.dns_events, move |d: &[u8]| {
        sink.lock().unwrap().push(AnswerEventData::read(d).unwrap());
        0
    })
    .unwrap();
    let rb = rb.build().unwrap();
    let cg = Cgroup::new(UID);
    let again = &loaded.skel.maps.dns_seen;
    let seen = || {
        rb.consume().unwrap();
        for k in again.keys() {
            again.delete(&k).unwrap();
        }
        let of = |e: AnswerEventData| {
            assert_eq!(e.container().as_deref(), Some(CID));
            let p = e.parsed(HERE).unwrap();
            (p.name, p.addresses.len(), p.whole)
        };
        std::mem::take(&mut *got.lock().unwrap())
            .into_iter()
            .map(of)
            .collect::<Vec<_>>()
    };

    // The server is in another network, as it is for a pod.
    let (send, there) = std::sync::mpsc::channel();
    let (go, linked) = std::sync::mpsc::channel::<()>();
    let (up, ready) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        send.send(std::fs::File::open("/proc/thread-self/ns/net").unwrap())
            .unwrap();
        linked.recv().unwrap();
        device_up("far", [172, 20, 0, 2]);
        let small = message("api.example.com", &[(1, &[203, 0, 113, 7])]);
        let data: Vec<[u8; 4]> = (1..=30).map(|i| [198, 51, 100, i]).collect();
        let records: Vec<(u16, &[u8])> = data.iter().map(|d| (1, &d[..])).collect();
        let large = message("large.example.com", &records);
        let mut failed = small.clone();
        failed[3] |= 3;
        let serve = |at: &str, first: &[u8], rest: &[u8]| {
            let s = UdpSocket::bind(at).unwrap();
            let (first, rest) = (first.to_vec(), rest.to_vec());
            std::thread::spawn(move || {
                let mut b = [0; 8];
                while let Ok((_, from)) = s.recv_from(&mut b) {
                    s.connect(from).unwrap();
                    // The second part is not where the first one is.
                    let more = if rest.is_empty() { 0 } else { libc::MSG_MORE };
                    unsafe {
                        let fd = s.as_raw_fd();
                        libc::send(fd, first.as_ptr().cast(), first.len(), more);
                        if more != 0 {
                            libc::send(fd, rest.as_ptr().cast(), rest.len(), 0);
                        }
                        // Take questions from anyone again.
                        let none: libc::sockaddr_storage = std::mem::zeroed();
                        libc::connect(fd, (&raw const none).cast(), 16);
                    }
                }
            });
        };
        device_up("far:1", [172, 20, 0, 3]);
        device_up("far:2", [172, 20, 0, 4]);
        serve("172.20.0.2:53", &small, &[]);
        serve("172.20.0.3:53", &large[..4], &large[4..]);
        serve("172.20.0.4:53", &failed, &[]);
        serve("172.20.0.2:5354", &small, &[]);
        serve("172.20.0.2:1053", &small, &[]);
        up.send(()).unwrap();
        loop {
            std::thread::park();
        }
    });
    let there = there.recv().unwrap();
    link_networks("near", "far", there.as_raw_fd());
    device_up("near", [172, 20, 0, 1]);
    go.send(()).unwrap();
    ready.recv().unwrap();

    // Nobody asked to watch this pod.
    ask(&cg, "172.20.0.2:53", How::Read);
    assert_eq!(seen(), []);

    let mut reg = crate::watched_pods::Registry::default();
    let settings = config(Some("on"), None);
    note(&mut reg, &settings, &pod("shop", UID, None), true);
    reg.attach(MapHandle::try_from(&loaded.skel.maps.dns_pods).unwrap());
    let small = || vec![("api.example.com".to_string(), 1, true)];
    for how in [
        How::Read,
        How::Msg,
        How::Pieces,
        How::Exact,
        How::ExactPieces,
    ] {
        ask(&cg, "172.20.0.2:53", how);
        assert_eq!(seen(), small());
    }
    // On an IPv6 socket.
    ask(&cg, "[::ffff:172.20.0.2]:53", How::Read);
    assert_eq!(seen(), small());
    // In fragments.
    ask(&cg, "172.20.0.3:53", How::Read);
    assert_eq!(seen(), [("large.example.com".to_string(), 30, true)]);
    // Where a server in the cluster can listen.
    ask(&cg, "172.20.0.2:1053", How::Read);
    assert_eq!(seen(), small());
    // What was not asked for is no answer: anyone can send it.
    for how in [How::Other, How::OtherName] {
        ask(&cg, "172.20.0.2:53", how);
        assert_eq!(seen(), []);
    }
    // The same again within a few seconds is reported once.
    ask(&cg, "172.20.0.2:53", How::Read);
    ask(&cg, "172.20.0.2:53", How::Read);
    assert_eq!(seen(), small());
    // Neither is an error, or what comes from another port.
    ask(&cg, "172.20.0.4:53", How::Read);
    ask(&cg, "172.20.0.2:5354", How::Read);
    assert_eq!(seen(), []);
    assert_eq!(counters::<2>(&loaded.skel.maps.dns_stats), [0, 0]);
    assert!(lost(&loaded.skel.maps.dns_lost).is_empty());
}
