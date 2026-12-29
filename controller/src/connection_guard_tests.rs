use super::*;
use crate::exec_guard::tests::{pod, running, Cgroup, CID};
use crate::models::pod_flags;
use crate::watched_pods::note;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};

type Allowed<'a> = (&'a str, &'a [(u8, u16, u16)]);

fn set(key: &str, entries: &[Allowed]) -> RuleSet {
    let entries = entries.iter().map(|(cidr, ports)| Entry {
        cidr: cidr.to_string(),
        ports: ports.to_vec(),
    });
    RuleSet {
        key: key.into(),
        entries: entries.collect(),
        revision: String::new(),
        same: false,
    }
}

#[test]
fn rules_as_the_kernel_takes_them() {
    let v4 = prefix("10.1.0.0/16").unwrap();
    assert_eq!(v4.0, 112);
    assert_eq!(v4.1[10..], [0xff, 0xff, 10, 1, 0, 0]);
    assert_eq!(prefix("2001:db8::/32").unwrap().0, 32);
    for bad in ["10.0.0.0", "10.0.0.0/33", "::/129", "x/8", "10.0.0.0/-1"] {
        assert_eq!(prefix(bad), None, "{bad}");
        assert_eq!(entries_of(&set("a", &[(bad, &[])])), None);
    }
    assert_eq!(entries_of(&set("a", &[("::/0", &[(6, 1, 1); 17])])), None);
    assert_eq!(allowed_key(7, &v4).len(), 24);
    assert_eq!(allowed_value(&[(6, 80, 80)]).len(), 132);
    assert_eq!(pod_value(1, false, &[]).len(), 136);
    assert_eq!(pod_value(1, true, &["::1".parse().unwrap()])[4..8], {
        let mut v = 1u16.to_ne_bytes().to_vec();
        v.extend(1u16.to_ne_bytes());
        v
    });
}

/// As evaluator/pkg/connectionrules/compile_test.go says it is written.
#[test]
fn what_the_evaluator_writes_is_read() {
    let r: Rules = serde_json::from_str(
        r#"{"revision":"","pods":[{"uid":"shop-web","set":"shop: shop/web","own":["10.0.0.1","fd00::1","192.168.0.1"]}],"sets":[{"key":"shop: shop/web","entries":[{"cidr":"0.0.0.0/0","ports":[[0,0,65535]]},{"cidr":"::/0","ports":[[0,0,65535]]}]}]}"#,
    )
    .unwrap();
    assert_eq!((r.pods.len(), r.pods[0].own.len()), (1, 3));
    assert_eq!(r.pods[0].set, r.sets[0].key);
    assert_eq!(entries_of(&r.sets[0]).unwrap().len(), 2);
    let r: Rules = serde_json::from_str(r#"{"revision":"a","unchanged":true}"#).unwrap();
    assert!(r.unchanged && r.pods.is_empty());
}

/// The Broker's test reads this same file.
#[test]
fn what_the_broker_is_told() {
    let c = config(Some("audit"), None);
    let mut reg = Registry::default();
    let mut w = watched_pods::Waiting::default();
    let at = |s: &str| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap();
    let (t0, t1) = (at("2026-12-28T10:00:00"), at("2026-12-28T10:00:05"));
    let g = pod_flags::generation_for_uid(Some("u1"));
    note(&mut reg, &c, &running("u1", CID), true);
    let of = Some(("Deployment", "web"));
    watched_pods::name(&mut reg, &running("u1", CID), of);
    let s = |count| Sighting {
        container: Some(CID.into()),
        address: Some("203.0.113.7".parse().unwrap()),
        port: 443,
        protocol: "TCP".into(),
        blocked: false,
        process: "curl".into(),
        count,
    };
    w.add(&reg, g, s(1), t0);
    w.add(&reg, g, s(4), t1);
    let told =
        |reg: &Registry| watched_pods::watched(reg, true, &Default::default(), GUARD.mode_name);
    let post = serde_json::json!({
        "node": "node-1", GUARD.workloads: told(&reg), "events": w.take(&reg, t1),
    });
    let want: serde_json::Value = serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-connections-post.json"
    ))
    .unwrap();
    assert_eq!(post, want, "{post}");

    // On, but no policy to hold it to, or none that could be applied. A pod
    // that is new lacks one for a moment, which says nothing either way.
    let long_ago = Instant::now().checked_sub(Duration::from_secs(90)).unwrap();
    for (how, since, mode) in [
        (Some(Mode::NoPolicy), Instant::now(), None),
        (Some(Mode::NoPolicy), long_ago, Some("noPolicy")),
        (None, long_ago, Some("unavailable")),
    ] {
        reg.set_lacking(HashMap::new(), since);
        reg.set_lacking(HashMap::from([(g, how)]), since);
        // Known since then, not since now.
        reg.set_lacking(HashMap::from([(g, how)]), Instant::now());
        assert_eq!(told(&reg).first().map(|t| t.mode), mode);
    }
    // The least of its pods counts.
    note(&mut reg, &c, &running("u2", CID), true);
    watched_pods::name(&mut reg, &running("u2", CID), of);
    reg.set_lacking(HashMap::from([(g, Some(Mode::NoPolicy))]), long_ago);
    assert_eq!(told(&reg)[0].mode, "noPolicy");
    // One that has finished has no rules any more, and needs none.
    let mut done = running("u1", CID);
    done.status.as_mut().unwrap().phase = Some("Failed".into());
    watched_pods::ended(&mut reg, &done);
    assert_eq!(told(&reg)[0].mode, "audit");
}

/// What was missed of a workload is not said while its only pod here is too
/// new for a mode, and is not forgotten either.
#[test]
fn what_was_missed_is_said_once_the_mode_is_known() {
    let c = config(Some("audit"), None);
    let mut reg = Registry::default();
    let g = pod_flags::generation_for_uid(Some("u1"));
    note(&mut reg, &c, &running("u1", CID), true);
    watched_pods::name(&mut reg, &running("u1", CID), Some(("Deployment", "web")));
    let web = (
        reg.pods[&g].pod.namespace.clone(),
        "Deployment".to_string(),
        "web".to_string(),
    );
    let short = watched_pods::Short::from([(web.clone(), Mode::Audit)]);
    let told = |reg: &Registry| watched_pods::watched(reg, true, &short, GUARD.mode_name);
    let left = |all: &[_], taken| watched_pods::unsaid(short.clone(), all, taken);

    reg.set_lacking(HashMap::from([(g, None)]), Instant::now());
    let all = told(&reg);
    assert!(all.is_empty());
    assert!(left(&all, true).contains_key(&web));

    // A Job's pod stays when it is done, and holds nothing back.
    let mut done = running("u1", CID);
    done.status.as_mut().unwrap().phase = Some("Succeeded".into());
    let mut ended = Registry::default();
    note(&mut ended, &c, &running("u1", CID), true);
    watched_pods::name(&mut ended, &running("u1", CID), Some(("Deployment", "web")));
    watched_pods::ended(&mut ended, &done);
    ended.set_lacking(HashMap::from([(g, None)]), Instant::now());
    assert!(told(&ended)[0].more);

    reg.set_lacking(HashMap::new(), Instant::now());
    let all = told(&reg);
    assert!(all[0].more && all[0].mode == "audit");
    assert!(left(&all, true).is_empty());
    assert!(left(&all, false).contains_key(&web), "not taken");
}

#[test]
fn a_long_time_without_rules_is_noticed_when_it_ends() {
    let t = Instant::now();
    let at = |s| t + Duration::from_secs(s);
    let mut w = Without::default();
    // From the start, with the Broker away for minutes.
    assert!(!w.over(false, at(0)));
    assert!(!w.over(false, at(100)));
    assert!(w.over(true, at(240)));
    assert!(!w.over(true, at(241)), "once");
    // A start as usual.
    assert!(!w.over(false, at(300)));
    assert!(!w.over(true, at(305)));
}

#[test]
fn sets_that_did_not_change_are_not_sent_again() {
    let answer = |sets: &str| -> Rules {
        serde_json::from_str(&format!(r#"{{"revision":"r","sets":[{sets}]}}"#)).unwrap()
    };
    let entry = r#""entries":[{"cidr":"10.0.0.0/8","ports":[]}]"#;
    let first = answer(&format!(r#"{{"key":"a","revision":"a1",{entry}}}"#));
    let mut held = None;
    let t = Instant::now();
    store(&mut held, first, t);
    assert_eq!(have(&held.as_ref().unwrap().0), "a1");
    let next =
        r#"{"key":"a","revision":"a1","same":true},{"key":"b","revision":"b1","entries":[]}"#;
    store(&mut held, answer(next), t);
    let sets = &held.as_ref().unwrap().0.sets;
    assert_eq!((sets[0].entries.len(), sets[1].entries.len()), (1, 0));
    // The larger one first: the list may be cut.
    assert_eq!(have(&held.as_ref().unwrap().0), "a1,b1");
    // Not what is held: no rules rather than wrong ones, and all are asked for.
    store(
        &mut held,
        answer(r#"{"key":"a","revision":"a2","same":true}"#),
        t,
    );
    assert_eq!(held, None);
    store(&mut held, answer(next), t);
    assert_eq!(held, None);
    store(&mut held, answer(r#"],"unchanged":true,"pods":["#), t);
    assert_eq!(held, None);
}

#[test]
fn only_a_set_without_exceptions_is_open() {
    let open = |e: &[Allowed]| is_open(&entries_of(&set("a", e)).unwrap());
    let any: &[(u8, u16, u16)] = &[(0, 0, 65535)];
    assert!(open(&[("0.0.0.0/0", any), ("::/0", any)]));
    assert!(!open(&[("0.0.0.0/0", any)]));
    assert!(!open(&[("::/0", any)]));
    assert!(!open(&[
        ("0.0.0.0/0", any),
        ("::/0", any),
        ("169.254.169.254/32", &[])
    ]));
    assert!(!open(&[("0.0.0.0/0", &[(6, 0, 65535)]), ("::/0", any)]));
}

// ---- On the running kernel, in the ebpf-kernels CI job -------------------

const UID: &str = "4b0c4a52-6f0e-4b0c-9a51-0123456789ab";
const EPERM: i32 = libc::EPERM;

/// Runs `f` in a process of the container and returns what it does: an errno,
/// or 0. Nothing in it may allocate much or panic.
fn in_pod(cg: &Cgroup, f: impl FnOnce() -> i32) -> i32 {
    let procs = cg.0.join("cgroup.procs");
    unsafe {
        match libc::fork() {
            0 => {
                if std::fs::write(&procs, std::process::id().to_string()).is_err() {
                    libc::_exit(250);
                }
                libc::_exit(f())
            }
            pid => {
                let mut status = 0;
                assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
                assert!(libc::WIFEXITED(status), "{status}");
                libc::WEXITSTATUS(status)
            }
        }
    }
}

fn errno(rc: isize) -> i32 {
    if rc >= 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap()
    }
}

fn socket(domain: i32, kind: i32, proto: i32) -> RawFd {
    unsafe { libc::socket(domain, kind | libc::SOCK_NONBLOCK, proto) }
}

fn sockaddr(to: &str, family: Option<u16>) -> (libc::sockaddr_storage, u32) {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match to.parse::<SocketAddr>().unwrap() {
        SocketAddr::V4(a) => {
            let sin = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as u16;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let sin = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in6) };
            sin.sin6_family = libc::AF_INET6 as u16;
            sin.sin6_port = a.port().to_be();
            sin.sin6_addr.s6_addr = a.ip().octets();
            size_of::<libc::sockaddr_in6>()
        }
    };
    if let Some(f) = family {
        ss.ss_family = f;
    }
    (ss, len as u32)
}

fn domain(to: &str) -> i32 {
    if to.starts_with('[') {
        libc::AF_INET6
    } else {
        libc::AF_INET
    }
}

fn connect_on(fd: RawFd, to: &str) -> i32 {
    let (ss, len) = sockaddr(to, None);
    errno(unsafe { libc::connect(fd, &ss as *const _ as *const _, len) } as isize)
}

fn send_on(fd: RawFd, to: &str, flags: i32, family: Option<u16>) -> i32 {
    let (ss, len) = sockaddr(to, family);
    let b = b"x".as_ptr().cast();
    errno(unsafe { libc::sendto(fd, b, 1, flags, &ss as *const _ as *const _, len) })
}

fn tcp(to: &str) -> i32 {
    connect_on(socket(domain(to), libc::SOCK_STREAM, 0), to)
}

fn udp(to: &str) -> i32 {
    send_on(socket(domain(to), libc::SOCK_DGRAM, 0), to, 0, None)
}

/// Gives a device an address and switches it on.
pub(crate) fn device_up(name: &str, addr: [u8; 4]) {
    #[repr(C)]
    struct Req {
        name: [u8; 16],
        data: [u8; 24],
    }
    let req = || {
        let mut r = Req {
            name: [0; 16],
            data: [0; 24],
        };
        r.name[..name.len()].copy_from_slice(name.as_bytes());
        r
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        let mut r = req();
        r.data[0] = libc::AF_INET as u8;
        r.data[4..8].copy_from_slice(&addr);
        assert_eq!(libc::ioctl(fd, libc::SIOCSIFADDR as _, &mut r), 0, "{name}");
        let mut r = req();
        r.data[..2].copy_from_slice(&((libc::IFF_UP | libc::IFF_RUNNING) as u16).to_ne_bytes());
        assert_eq!(libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut r), 0);
        libc::close(fd);
    }
}

/// A network of this thread's own, whose loopback also has `ip`.
pub(crate) fn own_network(ip: [u8; 4]) {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    device_up("lo", [127, 0, 0, 1]);
    device_up("lo:1", ip);
}

/// A pair of linked devices: `near` here, `far` in the network `there`.
pub(crate) fn link_networks(near: &str, far: &str, there: RawFd) {
    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut a = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        a.extend(kind.to_ne_bytes());
        a.extend(data);
        a.resize(a.len().next_multiple_of(4), 0);
        a
    }
    let named = |n: &str| attr(libc::IFLA_IFNAME, format!("{n}\0").as_bytes());
    // ifinfomsg of the other end, then what it is to be.
    let mut peer = vec![0u8; 16];
    peer.extend(named(far));
    peer.extend(attr(libc::IFLA_NET_NS_FD, &there.to_ne_bytes()));
    let mut info = attr(libc::IFLA_INFO_KIND, b"veth");
    info.extend(attr(libc::IFLA_INFO_DATA, &attr(1, &peer)));
    let mut body = vec![0u8; 16];
    body.extend(named(near));
    body.extend(attr(libc::IFLA_LINKINFO, &info));
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
    let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
    m.extend(libc::RTM_NEWLINK.to_ne_bytes());
    m.extend((flags as u16).to_ne_bytes());
    m.extend([0; 8]);
    m.extend(body);
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE);
        assert_eq!(
            libc::send(fd, m.as_ptr().cast(), m.len(), 0),
            m.len() as isize
        );
        let mut answer = [0u8; 1024];
        assert!(libc::recv(fd, answer.as_mut_ptr().cast(), answer.len(), 0) >= 20);
        let errno = i32::from_ne_bytes(answer[16..20].try_into().unwrap());
        assert_eq!(errno, 0, "no veth pair");
        libc::close(fd);
    }
}

fn raw_with_headers(domain: i32, proto: i32) -> RawFd {
    let fd = socket(domain, libc::SOCK_RAW, proto);
    let (level, name) = if domain == libc::AF_INET {
        (libc::IPPROTO_IP, libc::IP_HDRINCL)
    } else {
        (libc::IPPROTO_IPV6, 36) // IPV6_HDRINCL
    };
    let on = 1i32;
    let rc = unsafe { libc::setsockopt(fd, level, name, &on as *const _ as *const _, 4) };
    // Refused before anything can be sent with it.
    if rc != 0 {
        unsafe { libc::_exit(errno(-1)) };
    }
    fd
}

struct Kernel<'a> {
    rb: libbpf_rs::RingBuffer<'a>,
    got: std::sync::Arc<Mutex<Vec<GuardEventData>>>,
    modes: MapHandle,
    applied: Applied,
    reg: Registry,
}

impl<'a> Kernel<'a> {
    fn new(loaded: &Loaded<'a>) -> Self {
        let maps = &loaded.skel.maps;
        let got = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&got);
        let mut rb = RingBufferBuilder::new();
        rb.add(&maps.guard_events, move |d: &[u8]| {
            sink.lock().unwrap().push(GuardEventData::read(d).unwrap());
            0
        })
        .unwrap();
        let mut reg = Registry::default();
        let web = pod("shop", UID, None);
        note(&mut reg, &config(Some("block"), None), &web, true);
        Kernel {
            rb: rb.build().unwrap(),
            got,
            modes: MapHandle::try_from(&maps.guard_modes).unwrap(),
            applied: Applied::new(
                MapHandle::try_from(&maps.guard_allowed).unwrap(),
                MapHandle::try_from(&maps.guard_pods).unwrap(),
            ),
            reg,
        }
    }

    fn mode(&self, m: Mode) {
        let g = pod_flags::generation_for_uid(Some(UID));
        self.modes
            .update(
                &g.to_ne_bytes(),
                &m.in_kernel().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
    }

    fn rules(&mut self, own: &[&str], sets: Vec<RuleSet>) {
        let pods = sets.first().map(|s| PodRules {
            uid: UID.into(),
            set: s.key.clone(),
            own: own.iter().map(|a| a.parse().unwrap()).collect(),
        });
        let r = Rules {
            pods: pods.into_iter().collect(),
            sets,
            ..Default::default()
        };
        self.applied.apply(&r, &self.reg);
    }

    fn entries(&self) -> usize {
        self.applied.allowed.keys().count()
    }

    fn seen(&self) -> Vec<Sighting> {
        for _ in 0..3 {
            self.rb.poll(Duration::from_millis(50)).unwrap();
        }
        let all = std::mem::take(&mut *self.got.lock().unwrap());
        assert!(all
            .iter()
            .all(|e| e.generation == pod_flags::generation_for_uid(Some(UID))));
        all.iter().map(GuardEventData::sighting).collect()
    }
}

#[test]
#[ignore = "needs root, cgroup v2 and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn a_connection_no_rule_allows_is_refused() {
    own_network([10, 99, 0, 1]);
    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).unwrap();
    let mut k = Kernel::new(&loaded);
    let cg = Cgroup::new(UID);
    let run = |f: &dyn Fn() -> i32| in_pod(&cg, f);

    // Nothing is refused without rules, whatever the mode.
    k.mode(Mode::Block);
    assert_ne!(run(&|| tcp("192.0.2.1:80")), EPERM);
    k.rules(
        &["198.51.100.7", "2001:db8:f::7"],
        vec![set(
            "shop/a",
            &[
                ("192.0.2.0/24", &[(6, 80, 80), (17, 1000, 2000)]),
                ("192.0.2.128/25", &[]),
                ("192.0.2.200/32", &[(0, 0, 65535)]),
                ("2001:db8:a::/48", &[(6, 443, 443)]),
            ],
        )],
    );

    let allowed: &[(&str, &dyn Fn() -> i32)] = &[
        ("tcp", &|| tcp("192.0.2.1:80")),
        ("range", &|| udp("192.0.2.1:1000")),
        ("range end", &|| udp("192.0.2.1:2000")),
        ("any", &|| tcp("192.0.2.200:9")),
        ("v6", &|| tcp("[2001:db8:a::1]:443")),
        ("v4 as v6", &|| tcp("[::ffff:192.0.2.1]:80")),
        ("own", &|| tcp("198.51.100.7:1")),
        ("own v6", &|| tcp("[2001:db8:f::7]:1")),
        ("loopback", &|| tcp("127.0.0.53:1")),
        ("loopback v6", &|| tcp("[::1]:1")),
        ("this host", &|| tcp("0.0.0.0:1")),
        ("ping", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
            send_on(fd, "203.0.113.1:0", 0, None)
        }),
        ("raw to all ports", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP);
            send_on(fd, "192.0.2.200:0", 0, None)
        }),
    ];
    for (what, f) in allowed {
        assert_ne!(run(f), EPERM, "{what}");
    }
    assert_eq!(k.seen(), []);

    let refused: &[(&str, &dyn Fn() -> i32)] = &[
        ("address", &|| tcp("203.0.113.1:80")),
        ("port", &|| tcp("192.0.2.1:81")),
        ("protocol", &|| udp("192.0.2.1:80")),
        ("narrower", &|| tcp("192.0.2.130:80")),
        ("v6", &|| tcp("[2001:db8:b::1]:443")),
        ("v4 as v6", &|| tcp("[::ffff:203.0.113.1]:80")),
        ("udp connect", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            connect_on(fd, "203.0.113.1:53")
        }),
        // Taken for IPv4 by the kernel.
        ("no family", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            send_on(fd, "203.0.113.1:53", 0, Some(0))
        }),
        ("v4 on a v6 socket", &|| {
            let fd = socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
            send_on(fd, "203.0.113.1:53", 0, None)
        }),
        ("connect and send at once", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            send_on(fd, "203.0.113.1:80", libc::MSG_FASTOPEN, None)
        }),
        ("raw", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP);
            send_on(fd, "192.0.2.1:0", 0, None)
        }),
        ("raw v6 without a family", &|| {
            let fd = socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_TCP);
            send_on(fd, "[2001:db8:b::1]:0", 0, Some(0))
        }),
        ("whole frames", &|| {
            let fd = socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
            errno(unsafe { libc::send(fd, b"0123456789abcdef".as_ptr().cast(), 16, 0) })
        }),
        // The header can name anyone, so the address alone is not enough, nor
        // is that it says ping.
        ("ping with a header of its own", &|| {
            let fd = raw_with_headers(libc::AF_INET, libc::IPPROTO_ICMP);
            send_on(fd, "192.0.2.200:0", 0, None)
        }),
        ("a header of its own to its node", &|| {
            let fd = raw_with_headers(libc::AF_INET, libc::IPPROTO_UDP);
            send_on(fd, "198.51.100.7:0", 0, None)
        }),
        ("a header of its own, connected first", &|| {
            let fd = socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW);
            if connect_on(fd, "127.0.0.1:0") != EPERM {
                return 0;
            }
            errno(unsafe { libc::send(fd, [0u8; 20].as_ptr().cast(), 20, 0) })
        }),
        ("a v6 header of its own", &|| {
            let fd = raw_with_headers(libc::AF_INET6, libc::IPPROTO_ICMPV6);
            send_on(fd, "[2001:db8:f::7]:0", 0, None)
        }),
    ];
    for (what, f) in refused {
        assert_eq!(run(f), EPERM, "{what}");
        let seen = k.seen();
        assert!(
            seen.len() <= 1 && seen.iter().all(|s| s.blocked),
            "{what}: {seen:?}"
        );
        if *what == "address" {
            assert_eq!(seen[0].address, Some("203.0.113.1".parse().unwrap()));
            assert_eq!((seen[0].port, seen[0].protocol.as_str()), (80, "TCP"));
            assert_eq!(seen[0].container.as_deref(), Some(CID));
        }
        if *what == "whole frames" {
            assert_eq!((seen[0].address, seen[0].protocol.as_str()), (None, "raw"));
        }
    }
    // Other options are none of its business, nor is the level it is set at.
    let option = |level, name| {
        run(&|| {
            let fd = socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6);
            let on = 1i32;
            let on = &on as *const _ as *const _;
            errno(unsafe { libc::setsockopt(fd, level, name, on, 4) } as isize)
        })
    };
    assert_eq!(option(libc::SOL_SOCKET, libc::SO_MARK), 0);
    assert_eq!(option(libc::SOL_RAW, 36), EPERM);
    k.seen();
    // The other sockets a program can get TCP with, where the kernel has them.
    let mptcp = run(&|| {
        let fd = socket(libc::AF_INET, libc::SOCK_STREAM, 262);
        if fd < 0 {
            return EPERM;
        }
        connect_on(fd, "203.0.113.1:80")
    });
    assert_eq!(mptcp, EPERM);
    // Of a stream that is not to connect, the address says nothing.
    let ignored = run(&|| {
        let fd = socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        send_on(fd, "203.0.113.1:80", libc::MSG_NOSIGNAL, None)
    });
    assert_ne!(ignored, EPERM);
    k.seen();

    // A server answers who asked it, from where it was asked, and nobody else.
    // Both are in another network, as another pod is.
    let (send, sockets) = std::sync::mpsc::channel();
    let (go, linked) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let there = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
        send.send((Some(there), None)).unwrap();
        linked.recv().unwrap();
        device_up("far", [172, 20, 0, 2]);
        let at = |port| UdpSocket::bind(("172.20.0.2", port)).unwrap();
        send.send((None, Some([at(5000), at(5001)]))).unwrap();
    });
    let there = sockets.recv().unwrap().0.unwrap();
    link_networks("near", "far", there.as_raw_fd());
    device_up("near", [172, 20, 0, 1]);
    go.send(()).unwrap();
    let [client, _other] = sockets.recv().unwrap().1.unwrap();
    let bound = |to: &str| {
        let fd = socket(domain(to), libc::SOCK_DGRAM, 0);
        let (at, len) = sockaddr(to, None);
        unsafe { libc::bind(fd, &at as *const _ as *const _, len) };
        fd
    };
    let receive = |fd: RawFd, flags: i32| {
        let mut b = [0u8; 8];
        let (mut from, mut len) = sockaddr("172.20.0.2:5001", None);
        let from = &mut from as *mut _ as *mut _;
        errno(unsafe { libc::recvfrom(fd, b.as_mut_ptr().cast(), 8, flags, from, &mut len) })
    };
    let server = |flags: i32| {
        // Nothing comes here: whatever address the kernel has then is no one's.
        let deaf = bound("172.20.0.1:5301");
        if receive(deaf, 0) != libc::EAGAIN || send_on(deaf, "172.20.0.2:5001", 0, None) != EPERM {
            return 101;
        }
        let fd = bound("172.20.0.1:5300");
        let mut tries = 0;
        while receive(fd, flags) != 0 {
            tries += 1;
            if tries > 500 {
                return 102;
            }
            unsafe { libc::usleep(10_000) };
        }
        if send_on(deaf, "172.20.0.2:5000", 0, None) != EPERM {
            return 103;
        }
        if send_on(fd, "172.20.0.2:5001", 0, None) != EPERM {
            return 104;
        }
        send_on(fd, "172.20.0.2:5000", 0, None)
    };
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                let _ = client.send_to(b"?", "172.20.0.1:5300");
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let got = [0, libc::MSG_PEEK].map(|flags| run(&|| server(flags)));
        done.store(true, Ordering::Relaxed);
        assert_eq!(got, [0, 0]);
    });
    // What the pod sent itself can have any sender on it, and proves nothing.
    let forged = run(&|| {
        let fd = bound("127.0.0.1:5401");
        if send_on(bound("10.99.0.1:5400"), "127.0.0.1:5401", 0, None) != 0 {
            return 101;
        }
        while receive(fd, 0) != 0 {
            unsafe { libc::usleep(10_000) };
        }
        send_on(fd, "10.99.0.1:5400", 0, None)
    });
    assert_eq!(forged, EPERM);
    // Nor what a multicast group hands back, which comes in on the pod's own
    // interface. IPv6 lets anyone send as an address that is not theirs.
    let port = &[(17, 5500, 5500)];
    k.rules(&[], vec![set("shop/mc", &[("ff02::4242/128", port)])]);
    let forged = run(&|| {
        const FREEBIND: i32 = 78;
        let option = |fd, name, value: &[u8]| unsafe {
            let (v, n) = (value.as_ptr().cast(), value.len() as u32);
            libc::setsockopt(fd, libc::IPPROTO_IPV6, name, v, n) == 0
        };
        let device = unsafe { libc::if_nametoindex(c"near".as_ptr()) };
        let mut group = "ff02::4242".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        group.extend(device.to_ne_bytes());
        let fd = bound("[::]:5500");
        let from = socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
        let ready = option(fd, libc::IPV6_ADD_MEMBERSHIP, &group)
            && option(from, FREEBIND, &1i32.to_ne_bytes())
            && option(from, libc::IPV6_MULTICAST_IF, &device.to_ne_bytes());
        if !ready {
            return 101;
        }
        let (ss, len) = sockaddr("[2001:db8:e::1]:53", None);
        if unsafe { libc::bind(from, &ss as *const _ as *const _, len) } != 0 {
            return 102;
        }
        if send_on(from, "[ff02::4242]:5500", 0, None) != 0 {
            return 103;
        }
        let mut tries = 0;
        while receive(fd, 0) != 0 {
            tries += 1;
            if tries > 500 {
                return 104;
            }
            unsafe { libc::usleep(10_000) };
        }
        send_on(fd, "[2001:db8:e::1]:53", 0, None)
    });
    assert_eq!(forged, EPERM);
    k.seen();

    // Audit says so and lets it through; off and other pods are left alone.
    k.mode(Mode::Audit);
    assert_ne!(run(&|| tcp("203.0.113.9:80")), EPERM);
    let seen = k.seen();
    assert!(seen.len() == 1 && !seen[0].blocked, "{seen:?}");
    k.mode(Mode::Block);
    let other = Cgroup::new("5b0c4a52-6f0e-4b0c-9a51-0123456789ab");
    assert_ne!(in_pod(&other, || tcp("203.0.113.1:80")), EPERM);

    // Other rules of the same policies, then of others, then none.
    let port = |n: u16| [(6, n, n)];
    k.rules(&[], vec![set("shop/a", &[("192.0.2.0/24", &port(81))])]);
    assert_eq!(k.entries(), 1);
    assert_eq!(run(&|| tcp("192.0.2.1:80")), EPERM);
    assert_ne!(run(&|| tcp("192.0.2.1:81")), EPERM);
    assert_eq!(run(&|| tcp("198.51.100.7:1")), EPERM, "no longer its own");
    k.rules(&[], vec![set("shop/b", &[("192.0.2.0/24", &port(82))])]);
    assert_eq!(k.entries(), 1);
    assert_eq!(run(&|| tcp("192.0.2.1:81")), EPERM);
    assert_ne!(run(&|| tcp("192.0.2.1:82")), EPERM);
    // Rules nobody can read are no rules.
    k.rules(&[], vec![set("shop/b", &[("nonsense", &[])])]);
    assert_ne!(run(&|| tcp("192.0.2.1:81")), EPERM);
    k.rules(&[], vec![]);
    assert_eq!(k.entries(), 0);
    assert_ne!(run(&|| tcp("192.0.2.1:81")), EPERM);

    drop(loaded);
}
