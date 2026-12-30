use super::*;
use crate::models::pod_flags;
use crate::watched_pods::{
    ended, name, note, retain, EventPost, Registry, Waiting, WatchedPost, IN_USERNS, MAX_WAITING,
    MAX_WAITING_PER_CONTAINER,
};
use chrono::NaiveDateTime;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use libbpf_rs::{MapCore, MapFlags};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) fn pod(ns: &str, uid: &str, asked: Option<&str>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some("web".into()),
            namespace: Some(ns.into()),
            uid: Some(uid.into()),
            annotations: asked.map(|a| [(ANNOTATION.to_string(), a.to_string())].into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn the_mode_of_a_pod() {
    let config = |mode, ns| super::config(Some(mode), Some(ns));
    let of = |c: &Config, ns: &str, asked, tracked| c.mode_of(&pod(ns, "u", asked), tracked);

    let c = config("block", "");
    assert_eq!(of(&c, "a", None, true), Mode::Block);
    assert_eq!(of(&c, "a", Some("audit"), true), Mode::Audit);
    assert_eq!(of(&c, "a", Some("off"), true), Mode::Off);
    assert_eq!(of(&c, "a", Some("nonsense"), true), Mode::Block);
    assert_eq!(of(&c, "a", Some("block"), false), Mode::Off, "excluded");

    let c = config("audit", " a, b ,");
    assert_eq!(c.namespaces, ["a", "b"]);
    assert_eq!(of(&c, "b", None, true), Mode::Audit);
    assert_eq!(of(&c, "c", None, true), Mode::Off);
    assert_eq!(of(&c, "c", Some("block"), true), Mode::Block);

    // Off loads nothing, so an annotation cannot turn it on.
    assert_eq!(of(&config("off", ""), "a", Some("block"), true), Mode::Off);
    for mode in [None, Some(""), Some("enforce"), Some("true"), Some("on")] {
        assert_eq!(super::config(mode, None).mode, Mode::Off, "{mode:?}");
    }
    assert_eq!(config(" Block ", "").mode, Mode::Block);
}

#[test]
fn a_pod_is_listed_changed_and_forgotten() {
    let (mut reg, c) = (Registry::default(), config(Some("audit"), None));
    let g = pod_flags::generation_for_uid(Some("u1"));
    note(&mut reg, &c, &pod("a", "u1", None), true);
    assert_eq!(reg.pods[&g].mode, Mode::Audit);
    note(&mut reg, &c, &pod("a", "u1", Some("block")), true);
    assert_eq!(reg.pods[&g].mode, Mode::Block);
    note(&mut reg, &c, &pod("a", "u1", Some("off")), true);
    assert_eq!(reg.pods[&g].mode, Mode::Off);
    retain(&mut reg, &HashSet::new(), Instant::now());
    assert!(reg.pods.is_empty());
}

/// The annotation of a static pod is anyone's to write, and any 28-bit
/// generation is easy to reach with it.
#[test]
fn a_pod_cannot_touch_another_ones_guard() {
    use crate::pod_watcher::static_pod_alias_generation as alias;
    let c = config(Some("block"), None);
    const HASH: &str = "0123456789abcdef0123456789abcdef";
    let g = pod_flags::generation_for_uid(Some(HASH));
    // As the kubelet's own pods look.
    let claims = |hash: &str, asked| {
        let mut p = pod("evil", "u2", asked);
        let a = p.metadata.annotations.get_or_insert_default();
        a.insert("kubernetes.io/config.mirror".into(), hash.into());
        p.metadata.owner_references = serde_json::from_value(serde_json::json!([{
            "apiVersion": "v1", "kind": "Node", "name": "n", "uid": "n", "controller": true,
        }]))
        .unwrap();
        p.status = serde_json::from_value(serde_json::json!({"containerStatuses": [{
            "name": "c", "containerID": "containerd://1", "image": "", "imageID": "",
            "ready": true, "restartCount": 0,
        }]}))
        .unwrap();
        p
    };
    assert_eq!(alias(&claims(HASH, None)), g);
    let uid = "1b0c4a52-6f0e-4b0c-9a51-0123456789ab";
    assert_eq!(alias(&claims(uid, None)), 0, "no config hash");
    let mut never_ran = claims(HASH, None);
    never_ran.status = None;
    assert_eq!(alias(&never_ran), 0);
    let mut no_node = claims(HASH, None);
    no_node.metadata.owner_references = None;
    assert_eq!(alias(&no_node), 0);

    // Even then the pod whose UID it is decides, first or last, also "off".
    for own in ["off", "audit", "block"] {
        for other in ["off", "audit", "block"] {
            for own_first in [true, false] {
                let mut reg = Registry::default();
                let mut pods = [pod("shop", HASH, Some(own)), claims(HASH, Some(other))];
                if !own_first {
                    pods.reverse();
                }
                for p in &pods {
                    note(&mut reg, &c, p, true);
                }
                let held = &reg.pods[&g];
                assert_eq!(
                    (held.mode.as_str(), held.pod.namespace.as_str()),
                    (own, "shop")
                );
            }
        }
    }
}

#[test]
fn a_pod_newer_than_the_list_stays_guarded() {
    let (mut reg, c) = (Registry::default(), config(Some("block"), None));
    note(&mut reg, &c, &pod("a", "old", None), true);
    note(&mut reg, &c, &pod("a", "live", None), true);
    let listed_at = Instant::now();
    note(&mut reg, &c, &pod("a", "new", None), true);
    retain(&mut reg, &["live".to_string()].into(), listed_at);
    let mut left: Vec<&str> = reg.pods.values().map(|p| p.pod.uid.as_str()).collect();
    left.sort();
    assert_eq!(left, ["live", "new"]);
}

fn guarded(reg: &Registry, available: bool, short: &watched_pods::Short) -> Vec<WatchedPost> {
    watched_pods::watched(reg, available, short, Mode::as_str)
}

fn seen(id: &str, path: &str, blocked: bool, count: u64) -> Sighting {
    Sighting {
        container: Some(id.into()),
        path: path.into(),
        origin: "writableLayer",
        blocked,
        by_loader: false,
        process: "sh".into(),
        count,
    }
}

pub(crate) fn running(uid: &str, id: &str) -> Pod {
    let mut p = pod("shop", uid, None);
    p.status = serde_json::from_value(serde_json::json!({"containerStatuses": [{
        "name": "web", "containerID": format!("containerd://{id}"), "image": "web:1",
        "imageID": format!("ghcr.io/x/web@sha256:{}", "a".repeat(64)), "ready": true, "restartCount": 0,
        "state": {"running": {"startedAt": "2026-12-28T10:00:00Z"}},
    }]}))
    .unwrap();
    p
}

/// The Broker's test reads this same file.
#[test]
fn what_the_broker_is_told() {
    let (mut reg, c) = (Registry::default(), config(Some("block"), None));
    let mut w = Waiting::default();
    let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap();
    let (t0, t1) = (at("2026-12-28T10:00:00"), at("2026-12-28T10:00:05"));
    let g = pod_flags::generation_for_uid(Some("u1"));
    note(&mut reg, &c, &pod("shop", "u1", None), true);
    w.add(&reg, g, seen(CID, "/tmp/x", true, 1), t0);
    w.add(&reg, g, seen(CID, "/tmp/x", true, 4), t1);
    assert_eq!(
        w.take(&reg, t1),
        Vec::<EventPost<Sighting>>::new(),
        "its workload is not known yet"
    );
    assert_eq!(guarded(&reg, true, &w.short), []);
    name(
        &mut reg,
        &pod("shop", "u1", None),
        Some(("Deployment", "web")),
    );
    assert_eq!(
        w.take(&reg, t1),
        Vec::<EventPost<Sighting>>::new(),
        "nor its container"
    );
    // A later event of the pod does not unlearn the workload.
    note(&mut reg, &c, &running("u1", CID), true);
    let events = w.take(&reg, t1);
    let post = serde_json::json!({
        "node": "node-1", "guarded": guarded(&reg, true, &w.short), "events": events,
    });
    let want: serde_json::Value = serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-guard-post.json"
    ))
    .unwrap();
    assert_eq!(post, want, "{post}");
    assert_eq!(
        w.take(&reg, t1),
        Vec::<EventPost<Sighting>>::new(),
        "sent once"
    );

    // The weakest pod decides.
    note(&mut reg, &c, &pod("shop", "u2", Some("audit")), true);
    name(
        &mut reg,
        &pod("shop", "u2", None),
        Some(("Deployment", "web")),
    );
    let modes = |a| {
        guarded(&reg, a, &Default::default())
            .iter()
            .map(|g| g.mode)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (modes(true), modes(false)),
        (vec!["audit"], vec!["unavailable"])
    );

    // One container cannot take all the room, and a pod that is gone none.
    for i in 0..100 {
        w.add(&reg, g, seen(CID, &format!("/tmp/{i}"), true, 1), t0);
    }
    assert_eq!((w.events.len(), w.dropped), (MAX_WAITING_PER_CONTAINER, 50));
    w.take(&reg, t0);
    assert!(guarded(&reg, true, &w.short)[0].more);
    for i in 0..MAX_WAITING_PER_CONTAINER {
        w.add(&reg, g, seen(CID, &format!("/tmp/{i}"), true, 1), t0);
    }
    // Nor one namespace the room of the others.
    for pod_no in 0..30 {
        let uid = format!("flood{pod_no}");
        note(&mut reg, &c, &pod("evil", &uid, None), true);
        for i in 0..MAX_WAITING_PER_CONTAINER {
            let g = pod_flags::generation_for_uid(Some(&uid));
            w.add(&reg, g, seen(CID, &format!("/tmp/{i}"), true, 1), t0);
        }
    }
    assert_eq!(w.events.len(), MAX_WAITING);
    note(&mut reg, &c, &pod("quiet", "q", None), true);
    let q = pod_flags::generation_for_uid(Some("q"));
    w.add(&reg, q, seen(CID, "/tmp/x", true, 1), t0);
    let of = |g: u32| w.events.keys().filter(|k| k.0 == g).count();
    assert_eq!(
        (w.events.len(), of(q), of(g)),
        (MAX_WAITING, 1, MAX_WAITING_PER_CONTAINER)
    );

    reg.remove(g, "u1");
    for i in 0..30 {
        let uid = format!("flood{i}");
        reg.remove(pod_flags::generation_for_uid(Some(&uid)), &uid);
    }
    reg.remove(q, "q");
    // What a pod did last is still told when it is gone, by what is known.
    let last = w.take(&reg, t1);
    assert_eq!(last.len(), MAX_WAITING);
    let of_web = last.iter().find(|e| e.pod_namespace == "shop").unwrap();
    assert_eq!(
        (
            of_web.workload_kind.as_str(),
            of_web.container_name.as_str()
        ),
        ("Deployment", "web")
    );
    assert!(w.events.is_empty());
    // A pod nobody knew has no one to tell about.
    w.add(&reg, 1, seen(CID, "/tmp/x", true, 1), t0);
    assert_eq!(w.take(&reg, t1), Vec::<EventPost<Sighting>>::new());
    assert!(w.events.is_empty());
}

#[test]
fn a_pod_the_kernel_does_not_have_is_not_guarded() {
    let (mut reg, c) = (Registry::default(), config(Some("block"), None));
    for uid in ["u1", "u2"] {
        note(&mut reg, &c, &pod("shop", uid, None), true);
        name(
            &mut reg,
            &pod("shop", uid, None),
            Some(("Deployment", "web")),
        );
    }
    let modes = |reg: &Registry| {
        guarded(reg, true, &Default::default())
            .iter()
            .map(|g| g.mode)
            .collect::<Vec<_>>()
    };
    assert_eq!(modes(&reg), ["block"]);
    let g = pod_flags::generation_for_uid(Some("u1"));
    reg.pods.get_mut(&g).unwrap().listed = false;
    assert_eq!(modes(&reg), ["unavailable"]);
    // The next event of the pod tries again.
    note(&mut reg, &c, &pod("shop", "u1", None), true);
    assert_eq!(modes(&reg), ["block"]);
}

#[test]
fn a_container_named_only_after_the_pod_ended() {
    let (mut reg, c) = (Registry::default(), config(Some("block"), None));
    note(&mut reg, &c, &pod("shop", "u1", None), true);
    name(&mut reg, &pod("shop", "u1", None), Some(("Job", "backup")));
    ended(&mut reg, &running("u1", CID));
    ended(&mut reg, &running("other", CID));
    let p = &reg.pods[&pod_flags::generation_for_uid(Some("u1"))].pod;
    assert_eq!(
        (p.workload_name.as_str(), p.containers[CID].name.as_str()),
        ("backup", "web")
    );
    assert_eq!(reg.pods.len(), 1);
}

// ---- On the running kernel, in the ebpf-kernels CI job -------------------

const UID_BLOCK: &str = "1b0c4a52-6f0e-4b0c-9a51-0123456789ab";
const UID_AUDIT: &str = "2b0c4a52-6f0e-4b0c-9a51-0123456789ab";
const UID_OTHER: &str = "3b0c4a52-6f0e-4b0c-9a51-0123456789ab";
pub(crate) const CID: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

pub(crate) fn mount(src: &str, dst: &Path, fs: &str, opts: &str) {
    let c = |s: &str| std::ffi::CString::new(s).unwrap();
    let rc = unsafe {
        libc::mount(
            c(src).as_ptr(),
            c(dst.to_str().unwrap()).as_ptr(),
            c(fs).as_ptr(),
            0,
            c(opts).as_ptr().cast(),
        )
    };
    let e = std::io::Error::last_os_error();
    assert_eq!(rc, 0, "mount {fs} on {}: {e}", dst.display());
}

pub(crate) fn unmount(p: &Path) {
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
}

/// A pod-shaped cgroup with one container, removed on drop.
pub(crate) struct Cgroup(pub(crate) std::path::PathBuf);

impl Cgroup {
    pub(crate) fn new(uid: &str) -> Self {
        let dir = Path::new("/sys/fs/cgroup/kubepods/besteffort")
            .join(format!("pod{uid}"))
            .join(CID);
        std::fs::create_dir_all(&dir).unwrap();
        Cgroup(dir)
    }

    /// Start `argv` in the container. The error is what execve() said.
    fn run(&self, argv: &[&str], env: &[(&str, &str)]) -> std::io::Result<bool> {
        use std::os::unix::process::CommandExt;
        let procs = self.0.join("cgroup.procs");
        let mut c = std::process::Command::new(argv[0]);
        c.args(&argv[1..])
            .envs(env.iter().copied())
            .stderr(std::process::Stdio::null());
        unsafe {
            c.pre_exec(move || std::fs::write(&procs, std::process::id().to_string()));
        }
        c.status().map(|s| s.success())
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
        let _ = std::fs::remove_dir(self.0.parent().unwrap());
    }
}

struct Watch<'a> {
    rb: libbpf_rs::RingBuffer<'a>,
    got: std::sync::Arc<Mutex<Vec<GuardEventData>>>,
}

impl<'a> Watch<'a> {
    fn new(loaded: &Loaded<'a>) -> Self {
        let got = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&got);
        let mut rb = RingBufferBuilder::new();
        rb.add(&loaded.skel.maps.guard_events, move |d: &[u8]| {
            sink.lock().unwrap().push(GuardEventData::read(d).unwrap());
            0
        })
        .unwrap();
        let rb = rb.build().unwrap();
        Watch { rb, got }
    }

    fn take(&self) -> Vec<(u32, Sighting)> {
        for _ in 0..3 {
            self.rb.poll(Duration::from_millis(50)).unwrap();
        }
        let all = std::mem::take(&mut *self.got.lock().unwrap());
        all.iter()
            .map(|e| (e.file.generation, e.sighting()))
            .collect()
    }
}

fn list(loaded: &Loaded, uid: &str, mode: Mode) {
    list_as(loaded, uid, mode.in_kernel());
}

fn list_as(loaded: &Loaded, uid: &str, value: u32) {
    let map = MapHandle::try_from(&loaded.skel.maps.guard_modes).unwrap();
    let g = pod_flags::generation_for_uid(Some(uid));
    map.update(&g.to_ne_bytes(), &value.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
}

/// A copy of /bin/true in a memfd, and the path to run it by.
fn memfd() -> (std::fs::File, String) {
    use std::os::fd::{AsRawFd, FromRawFd};
    let fd = unsafe { libc::memfd_create(c"kg-guard".as_ptr(), 0) };
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    std::io::Write::write_all(&mut f, &std::fs::read("/bin/true").unwrap()).unwrap();
    let path = format!("/proc/self/fd/{}", f.as_raw_fd());
    (f, path)
}

/// Run from a shell, as the first program of a process from outside the pod is
/// the runtime's.
fn run_memfd(cg: &Cgroup) -> std::io::Result<bool> {
    let (_f, path) = memfd();
    cg.run(&["/bin/sh", "-c", &format!("{path}; exit $?")], &[])
}

/// Not on a root that is a tmpfs: `/bin/sh` is then on one that `unshare -m`
/// mounts again.
#[test]
#[ignore = "needs root, cgroup v2, overlayfs and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn a_program_the_image_did_not_ship_is_refused() {
    let base = Path::new("/mnt/kg-guard");
    std::fs::create_dir_all(base).unwrap();
    mount("none", base, "tmpfs", "");
    for d in [
        "lower", "upper", "work", "merged", "shm", "dev", "volume", "own", "host",
    ] {
        std::fs::create_dir(base.join(d)).unwrap();
    }
    let ldd = std::process::Command::new("ldd")
        .arg("/bin/true")
        .output()
        .unwrap();
    let ldd = String::from_utf8_lossy(&ldd.stdout).into_owned();
    let lib = |part: &str| {
        let l = ldd
            .split_whitespace()
            .find(|w| w.starts_with('/') && w.contains(part));
        l.unwrap_or_else(|| panic!("no {part}: {ldd}")).to_string()
    };
    let (loader, libc) = (lib("/ld-"), lib("libc.so"));
    let loader_name = Path::new(&loader).file_name().unwrap().to_str().unwrap();
    std::fs::copy("/bin/true", base.join("lower/shipped")).unwrap();
    std::fs::copy("/bin/true", base.join("lower/chowned")).unwrap();
    std::fs::copy(&loader, base.join("lower").join(loader_name)).unwrap();
    let merged = base.join("merged");
    mount(
        "overlay",
        &merged,
        "overlay",
        "lowerdir=/mnt/kg-guard/lower,upperdir=/mnt/kg-guard/upper,workdir=/mnt/kg-guard/work",
    );
    mount("shm", &base.join("shm"), "tmpfs", "");
    mount("none", &base.join("dev"), "tmpfs", "");
    mount("none", &base.join("volume"), "tmpfs", "");

    // What a container then does.
    for d in ["merged", "shm", "dev", "volume"] {
        std::fs::copy("/bin/true", base.join(d).join("dropped")).unwrap();
    }
    for f in ["bound", "detached"] {
        std::fs::copy("/bin/true", base.join("shm").join(f)).unwrap();
    }
    // Single files mounted from the host: what every container is given, and a
    // volume's by subPath.
    for (src, at) in [
        ("containers/app/0a1b2c3d", "termination-log"),
        ("etc-hosts", "hosts"),
        ("volume/abcdefgh", "entrypoint"),
    ] {
        let (src, at) = (base.join("host").join(src), merged.join(at));
        std::fs::create_dir_all(src.parent().unwrap()).unwrap();
        std::fs::copy("/bin/true", &src).unwrap();
        std::fs::write(&at, "").unwrap();
        let ok = std::process::Command::new("mount")
            .arg("--bind")
            .args([&src, &at])
            .status();
        assert!(ok.unwrap().success(), "{at:?}");
    }
    std::fs::copy(&libc, merged.join("unpacked.so")).unwrap();
    let script = merged.join("script");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::os::unix::fs::chown(merged.join("chowned"), Some(1), None).unwrap();
    let at = |p: &str| base.join(p).to_str().unwrap().to_string();
    let its_loader = at(&format!("merged/{loader_name}"));

    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).expect("load");
    let watch = Watch::new(&loaded);
    list(&loaded, UID_BLOCK, Mode::Block);
    list(&loaded, UID_AUDIT, Mode::Audit);
    let (block, audit, other) = (
        Cgroup::new(UID_BLOCK),
        Cgroup::new(UID_AUDIT),
        Cgroup::new(UID_OTHER),
    );

    let judged = [
        (at("merged/dropped"), "writableLayer"),
        (at("merged/script"), "writableLayer"),
        (at("merged/chowned"), "writableLayer"),
        (at("shm/dropped"), "dev"),
        (at("dev/dropped"), "dev"),
        (at("merged/termination-log"), "dev"),
        (at("merged/hosts"), "dev"),
    ];
    let fine = [
        vec![at("merged/shipped")],
        vec![at("volume/dropped")],
        vec![at("merged/entrypoint")],
        vec![its_loader.clone(), at("merged/shipped")],
        vec!["/bin/sh".into(), at("merged/script")],
    ];

    for (cg, uid, blocked) in [(&block, UID_BLOCK, true), (&audit, UID_AUDIT, false)] {
        let g = pod_flags::generation_for_uid(Some(uid));
        for argv in &fine {
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert!(cg.run(&argv, &[]).unwrap(), "{argv:?}");
        }
        // A library that is unpacked and loaded by an ordinary program.
        assert!(cg
            .run(&["/bin/true"], &[("LD_PRELOAD", &at("merged/unpacked.so"))])
            .unwrap());
        assert_eq!(watch.take(), [], "nothing to report");

        let check = |ran: std::io::Result<bool>, path: &str, origin: &str, by: &str| {
            match ran {
                Ok(ok) if !by.is_empty() => assert_eq!(ok, !blocked, "{path}"),
                Ok(ok) => assert!(ok && !blocked, "{path} ran"),
                Err(e) => assert!(
                    blocked && e.raw_os_error() == Some(libc::EPERM),
                    "{path}: {e}"
                ),
            }
            let got = watch.take();
            assert_eq!(got.len(), 1, "{path}: {got:?}");
            let (generation, s) = &got[0];
            eprintln!("{s:?}");
            assert_eq!(*generation, g);
            assert_eq!(s.container.as_deref(), Some(CID));
            assert!(s.path.ends_with(path), "{path}: {s:?}");
            assert_eq!(
                (s.origin, s.blocked, s.by_loader, s.count),
                (origin, blocked, by == "loader", 1)
            );
        };
        for (path, origin) in &judged {
            check(cg.run(&[path], &[]), path, origin, "");
        }
        check(run_memfd(cg), "/memfd:kg-guard", "memfd", "sh");
        // The first of a pid namespace, whose parent is outside the pod: with a
        // parent that orphans are given to it is the container's own.
        let orphan = std::thread::scope(|t| {
            let run = || {
                unsafe {
                    assert_eq!(libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1), 0);
                    assert_eq!(libc::unshare(libc::CLONE_NEWPID), 0);
                }
                let (f, path) = memfd();
                let ran = cg.run(&[&path], &[]);
                unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0) };
                drop(f);
                ran
            };
            t.spawn(run).join().unwrap()
        });
        check(orphan, "/memfd:kg-guard", "memfd", "");
        // The runtime starts itself like this. Counted until now, had it been judged.
        let (_f, path) = memfd();
        assert!(cg.run(&[&path], &[]).unwrap());
        // On a tmpfs the container mounts in a user namespace it makes.
        let own = at("own");
        let sh = format!(
            "mount -t tmpfs none {own} && cp /bin/true {own}/x || exit 0; {own}/x; exit $?"
        );
        let ran = cg.run(&["/usr/bin/unshare", "-Urm", "/bin/sh", "-c", &sh], &[]);
        check(ran, "/own/x", "ownMount", "sh");
        // /dev/shm under another name, and under none at all.
        let shm = at("shm");
        for (file, then) in [
            ("bound", format!("{own}/bound")),
            (
                "detached",
                format!("exec 3<{own}/detached; umount -l {own}; /proc/self/fd/3"),
            ),
        ] {
            let sh = format!("mount --bind {shm} {own} || exit 0; {then}; exit $?");
            let ran = cg.run(&["/usr/bin/unshare", "-Urm", "/bin/sh", "-c", &sh], &[]);
            check(ran, &format!("/{file}"), "ownMount", "sh");
        }
        // Its second name, as the first is still being counted.
        std::fs::hard_link(at("merged/dropped"), at("merged/dropped2")).unwrap();
        let second = at("merged/dropped2");
        check(
            cg.run(&[&its_loader, &second], &[]),
            &second,
            "writableLayer",
            "loader",
        );
        std::fs::remove_file(second).unwrap();

        // Tried again at once: counted, not reported one by one.
        for _ in 0..20 {
            let _ = cg.run(&[&judged[0].0], &[]);
        }
        assert_eq!(watch.take(), [], "within ten seconds");
    }
    // A pod with hostUsers: false has its volumes in a namespace like that.
    list_as(&loaded, UID_BLOCK, Mode::Block.in_kernel() | IN_USERNS);
    let volume = at("volume/dropped");
    assert!(block
        .run(&["/usr/bin/unshare", "-Urm", &volume], &[])
        .unwrap());
    assert_eq!(watch.take(), [], "a volume");
    std::thread::sleep(Duration::from_secs(10));
    assert!(block.run(&[&judged[0].0], &[]).is_err());
    assert_eq!(watch.take()[0].1.count, 21, "the twenty before are in it");

    for (path, _) in &judged {
        assert!(
            other.run(&[path], &[]).unwrap(),
            "{path} in a pod not listed"
        );
        assert!(std::process::Command::new(path).status().unwrap().success());
    }
    assert_eq!(watch.take(), []);
    assert_eq!(stats(&loaded.skel), [0, 0]);

    // Without the Controller nothing is refused.
    drop(watch);
    drop(loaded);
    assert!(block.run(&[&judged[0].0], &[]).unwrap());

    let given = [
        "merged/termination-log",
        "merged/hosts",
        "merged/entrypoint",
    ];
    for d in given
        .into_iter()
        .chain(["merged", "shm", "dev", "volume", ""])
    {
        unmount(&base.join(d));
    }
}

/// A guarded pod still starts, and `exec` into it still works, with real
/// runtimes: they start themselves from a memfd or a sealed copy inside the
/// pod's cgroup. What was dropped into the container is refused there too.
#[test]
#[ignore = "needs root, cgroup v2, overlayfs, a BTF-enabled kernel and KG_RUNC/KG_CRUN; run by the ebpf-kernels CI job"]
fn real_runtimes_still_start_guarded_containers() {
    let mut rt = crate::bpf::tests::RealRuntimes::new();
    let ov = rt.base.join("ov");
    for d in ["upper", "work", "merged"] {
        std::fs::create_dir_all(ov.join(d)).unwrap();
    }
    let dir = |d: &str| ov.join(d).to_str().unwrap().to_string();
    let image = std::mem::replace(&mut rt.rootfs, ov.join("merged"));
    mount(
        "overlay",
        &rt.rootfs,
        "overlay",
        &format!(
            "lowerdir={},upperdir={},workdir={}",
            image.display(),
            dir("upper"),
            dir("work")
        ),
    );
    std::fs::copy(image.join("kg-workload"), rt.rootfs.join("dropped")).unwrap();

    // Together with the inventory, which is on the same kernel functions.
    let mut storage = MaybeUninit::uninit();
    let inventory = crate::bpf::load_runtime_inventory(&mut storage, true, true);
    let inventory = inventory.expect("runtime inventory");
    assert!(inventory.2.libs);
    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).expect("load");
    let watch = Watch::new(&loaded);
    list(&loaded, UID_BLOCK, Mode::Block);
    let pod = format!("/kubepods/besteffort/pod{UID_BLOCK}");
    let names: Vec<&'static str> = rt.runtimes.iter().map(|r| r.0).collect();
    for (i, name) in names.into_iter().enumerate() {
        let cid = |n: u32| format!("{i}{n}{}", &CID[2..]);
        rt.cgroup(&pod, &cid(1));
        let b = rt.bundle(&format!("{name}-work"), &pod, &cid(1), "work");
        rt.run_container(name, &format!("g-{name}-work"), &b);
        rt.cgroup(&pod, &cid(2));
        let b = rt.bundle(&format!("{name}-fg"), &pod, &cid(2), "work");
        rt.run_foreground(name, &format!("g-{name}-fg"), &b);
        eprintln!("{name}: container started and ran");
        assert_eq!(watch.take(), [], "{name}: {}", rt.log(name));

        rt.cgroup(&pod, &cid(3));
        let b = rt.bundle(&format!("{name}-held"), &pod, &cid(3), "hold");
        let id = format!("g-{name}-held");
        rt.run(name, &["create", "--bundle", b.to_str().unwrap(), &id]);
        rt.run(name, &["start", &id]);
        rt.run(name, &["exec", &id, "/kg-workload", "--list"]);
        assert_eq!(watch.take(), [], "{name} exec: {}", rt.log(name));
        let st = rt
            .command(name, &["exec", &id, "/dropped", "--list"])
            .status()
            .unwrap();
        assert!(!st.success(), "{name}: the dropped program ran");
        let got = watch.take();
        assert_eq!(got.len(), 1, "{name}: {got:?}");
        assert_eq!(
            (got[0].1.path.as_str(), got[0].1.blocked),
            ("/dropped", true)
        );
        eprintln!("{name}: {:?}", got[0].1);
        rt.run(name, &["delete", "--force", &id]);
    }
    drop(watch);
    drop(loaded);
    unmount(&rt.rootfs);
}
