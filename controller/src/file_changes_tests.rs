use super::*;
use crate::exec_guard::tests::{mount, pod, running, unmount, Cgroup, CID};
use crate::models::pod_flags;
use crate::watched_pods::{name, note, watched, EventPost, Registry, Waiting};
use chrono::NaiveDateTime;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn only_on_when_asked() {
    for mode in [None, Some(""), Some("off"), Some("true"), Some("block")] {
        assert_eq!(config(mode, None).mode, Mode::Off, "{mode:?}");
    }
    let mut p = pod("a", "u", None);
    let mut ask = |v: &str| {
        p.metadata.annotations = Some([(ANNOTATION.to_string(), v.to_string())].into());
        p.clone()
    };
    let c = config(Some("on"), Some("b"));
    assert_eq!(c.mode_of(&ask("on"), true), Mode::On);
    assert_eq!(c.mode_of(&ask("block"), true), Mode::Off);
    let c = config(Some("on"), None);
    assert_eq!(c.mode_of(&ask("off"), true), Mode::Off);
    assert_eq!(c.mode_of(&ask("block"), true), Mode::On);
    assert_eq!(c.mode_of(&ask("on"), false), Mode::Off, "excluded");
    // The exec guard's annotation is not this one's.
    assert_eq!(c.mode_of(&pod("a", "u", Some("off")), true), Mode::On);
}

/// What the probe does with the tree.
fn is_watched(tree: &[(u32, String, u32)], path: &str) -> bool {
    let mut at = ROOT;
    for name in path.split('/').skip(1) {
        let find = |n: &str| tree.iter().find(|(d, x, _)| *d == at && x == n);
        let Some((_, _, v)) = find(name).or_else(|| find("*")) else {
            return false;
        };
        if v & WATCHED != 0 {
            return true;
        }
        at = *v;
    }
    false
}

#[test]
fn the_tree_of_watched_paths() {
    let (extra, bad) = extra_paths("/app/config, /home/app/data/,/home/*/bin");
    assert_eq!((extra.len(), bad.len()), (3, 0));
    let t = tree(&extra);
    for p in [
        "/bin",
        "/usr/bin/ls",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/etc/passwd",
        "/home/anyone/.ssh/authorized_keys",
        "/home/anyone/bin/x",
        "/app/config/a/b",
        // Its own entry does not hide what holds for every home.
        "/home/app/data",
        "/home/app/.ssh/id",
        "/home/app/bin/x",
    ] {
        assert!(is_watched(&t, p), "{p}");
    }
    for p in [
        "/",
        "/etc",
        "/etc/passwd-",
        "/etc/nginx/nginx.conf",
        "/tmp/usr/bin/ls",
        "/usr/share/doc",
        "/home/app",
        "/home/anyone/data",
        "/app",
    ] {
        assert!(!is_watched(&t, p), "{p}");
    }
    let mut seen = HashSet::new();
    assert!(t.iter().all(|(_, _, v)| seen.insert(v & !WATCHED)));
    assert!(t.iter().all(|(_, n, _)| n.len() <= MAX_NAME));
    // The probe's map.
    assert!(t.len() < 1000, "{}", t.len());

    let long = format!("/x/{}", "a".repeat(32));
    let deep = "/a".repeat(17);
    let (good, bad) = extra_paths(&format!("/,etc,/a/../b,/a*,{long},{deep},/ok"));
    assert_eq!((good, bad.len()), (vec!["/ok".to_string()], 6), "{bad:?}");
    let many = vec!["/x"; MAX_EXTRA_PATHS + 1].join(",");
    assert_eq!(extra_paths(&many).1.len(), 1);
}

fn change(path: &str, change: &'static str, count: u64) -> Change {
    Change {
        container: Some(CID.into()),
        path: path.into(),
        change,
        process: "sh".into(),
        count,
    }
}

/// The Broker's test reads this same file.
#[test]
fn what_the_broker_is_told() {
    let (mut reg, c) = (Registry::default(), config(Some("on"), None));
    let mut w = Waiting::default();
    let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap();
    let (t0, t1) = (at("2026-12-28T10:00:00"), at("2026-12-28T10:00:05"));
    let g = pod_flags::generation_for_uid(Some("u1"));
    note(&mut reg, &c, &running("u1", CID), true);
    name(&mut reg, &running("u1", CID), Some(("Deployment", "web")));
    assert!(w.add(&reg, g, change("/etc/passwd", "write", 1), t0));
    assert!(w.add(&reg, g, change("/etc/passwd", "write", 4), t1));
    let post = serde_json::json!({
        "node": "node-1",
        CHANGES.workloads: watched(&reg, true, &w.more, CHANGES.mode_name),
        "events": w.take(&reg, t1),
    });
    let want: serde_json::Value = serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/runtime-files-post.json"
    ))
    .unwrap();
    assert_eq!(post, want, "{post}");
    // Different changes to one file are different events.
    w.add(&reg, g, change("/etc/passwd", "write", 1), t0);
    w.add(&reg, g, change("/etc/passwd", "delete", 1), t0);
    let sent: Vec<EventPost<Change>> = w.take(&reg, t1);
    assert_eq!(sent.len(), 2);
}

#[test]
fn a_path_not_read_to_its_root_says_so() {
    let mut e = ChangeEventData {
        cgroup_id: 0,
        count: 1,
        generation: 1,
        op: 3,
        pid: 1,
        ncomp: 2,
        complete: 1,
        path_len: 0,
        comm: [0; 16],
        container: [0; 128],
        path: [0; 1280],
    };
    e.path[..11].copy_from_slice(b"passwd\0etc\0");
    assert_eq!(e.change().unwrap().path, "/etc/passwd");
    e.complete = 0;
    assert_eq!(e.change().unwrap().path, ".../etc/passwd");
    e.op = 9;
    assert_eq!(e.change(), None);
}

// ---- On the running kernel, in the ebpf-kernels CI job -------------------

const UID: &str = "4b0c4a52-6f0e-4b0c-9a51-0123456789ab";
const UID_OTHER: &str = "5b0c4a52-6f0e-4b0c-9a51-0123456789ab";

struct Watch<'a> {
    rb: libbpf_rs::RingBuffer<'a>,
    got: Arc<Mutex<Vec<ChangeEventData>>>,
}

impl<'a> Watch<'a> {
    fn new(loaded: &Loaded<'a>) -> Self {
        let got = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        let mut rb = RingBufferBuilder::new();
        rb.add(&loaded.skel.maps.change_events, move |d: &[u8]| {
            sink.lock().unwrap().push(ChangeEventData::read(d).unwrap());
            0
        })
        .unwrap();
        let rb = rb.build().unwrap();
        Watch { rb, got }
    }

    fn take(&self) -> Vec<Change> {
        for _ in 0..2 {
            self.rb.poll(Duration::from_millis(30)).unwrap();
        }
        let all = std::mem::take(&mut *self.got.lock().unwrap());
        all.iter()
            .map(|e| {
                assert_eq!(e.generation, pod_flags::generation_for_uid(Some(UID)));
                e.change().unwrap()
            })
            .collect()
    }

    /// The changes, as "<change> <path>".
    fn said(&self) -> Vec<String> {
        let said = |c: &Change| format!("{} {}", c.change, c.path);
        self.take().iter().map(said).collect()
    }
}

fn list(loaded: &Loaded, extra: &[&str]) {
    let g = pod_flags::generation_for_uid(Some(UID));
    let pods = &loaded.skel.maps.change_pods;
    pods.update(&g.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    let extra: Vec<String> = extra.iter().map(|p| p.to_string()).collect();
    write_tree(&loaded.skel, &extra).unwrap();
}

/// Copies programs and the libraries they need into `root`.
fn install(root: &Path, programs: &[&str]) {
    let put = |f: &str| {
        let to = root.join(f.trim_start_matches('/'));
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(f, to).unwrap_or_else(|e| panic!("{f}: {e}"));
    };
    for name in programs {
        let found = ["/bin", "/usr/bin", "/sbin", "/usr/sbin", ""]
            .iter()
            .map(|d| format!("{d}/{}", name.trim_start_matches('/')))
            .find(|p| Path::new(p).is_file())
            .unwrap_or_else(|| panic!("no {name}"));
        put(&found);
        let ldd = std::process::Command::new("ldd").arg(&found).output();
        let ldd = String::from_utf8_lossy(&ldd.unwrap().stdout).into_owned();
        ldd.split_whitespace()
            .filter(|w| w.starts_with('/'))
            .for_each(put);
    }
}

/// A command in the pod, with `root` as the root of a mount namespace of its
/// own, the way a runtime leaves it.
fn inside(cg: &Cgroup, root: &Path, uid: u32, argv: &[&str], env: &[(&str, &str)]) -> bool {
    use std::os::unix::process::CommandExt;
    let procs = cg.0.join("cgroup.procs");
    let root = std::ffi::CString::new(root.to_str().unwrap()).unwrap();
    let mut c = std::process::Command::new(argv[0]);
    c.args(&argv[1..])
        .env("PATH", "/bin:/usr/bin:/sbin:/usr/sbin")
        .envs(env.iter().copied());
    unsafe {
        c.pre_exec(move || {
            std::fs::write(&procs, std::process::id().to_string())?;
            let ok = |r: libc::c_long| match r {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            };
            let none = std::ptr::null();
            ok(libc::unshare(libc::CLONE_NEWNS) as _)?;
            let private = libc::MS_REC | libc::MS_PRIVATE;
            ok(libc::mount(none, c"/".as_ptr(), none, private, none.cast()) as _)?;
            ok(libc::chdir(root.as_ptr()) as _)?;
            let here = c".".as_ptr();
            ok(libc::syscall(libc::SYS_pivot_root, here, here))?;
            ok(libc::umount2(here, libc::MNT_DETACH) as _)?;
            ok(libc::chdir(c"/".as_ptr()) as _)?;
            ok(libc::setuid(uid) as _)
        });
    }
    c.status().unwrap().success()
}

/// Not a test: truncate(2), which no shell command calls, for the one below.
#[test]
#[ignore = "run by a_containers_changes_to_its_files_are_reported"]
fn truncate_for_the_test_below() {
    if let Ok(path) = std::env::var("KG_TRUNCATE") {
        let path = std::ffi::CString::new(path).unwrap();
        assert_eq!(unsafe { libc::truncate(path.as_ptr(), 0) }, 0);
    }
}

fn root_with_volumes(base: &Path) -> PathBuf {
    std::fs::create_dir_all(base).unwrap();
    mount("none", base, "tmpfs", "");
    for d in ["lower", "upper", "work", "merged", "vol", "data"] {
        std::fs::create_dir(base.join(d)).unwrap();
    }
    let lower = base.join("lower");
    install(
        &lower,
        &[
            "sh",
            "mv",
            "rm",
            "ln",
            "chmod",
            "chown",
            "mkdir",
            "unshare",
            "mount",
            "pivot_root",
        ],
    );
    let me = std::env::current_exe().unwrap();
    std::fs::create_dir_all(lower.join("tmp")).unwrap();
    install(&lower, &[me.to_str().unwrap()]);
    std::fs::rename(
        lower.join(me.to_str().unwrap().trim_start_matches('/')),
        lower.join("kt"),
    )
    .unwrap();
    for f in [
        "etc/passwd",
        "etc/shadow",
        "etc/group",
        "etc/hosts",
        "etc/nginx/nginx.conf",
        "usr/bin/tool",
        "usr/bin/old",
        "etc/sudoers",
        "etc/ssl/none",
        "data/none",
        "mnt/none",
        "proc/none",
        "var/log/none",
        "etc/cron.d/none",
        "usr/lib/python3/none",
        "home/app/.ssh/none",
        "app/config/none",
    ] {
        let f = lower.join(f);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "x").unwrap();
    }
    let merged = base.join("merged");
    let b = base.display();
    mount(
        "overlay",
        &merged,
        "overlay",
        &format!("lowerdir={b}/lower,upperdir={b}/upper,workdir={b}/work"),
    );
    // Two volumes, and a file from the node.
    mount("none", &merged.join("etc/ssl"), "tmpfs", "");
    mount("none", &merged.join("data"), "tmpfs", "");
    mount("proc", &merged.join("proc"), "proc", "");
    std::fs::write(base.join("etc-hosts"), "x").unwrap();
    let ok = std::process::Command::new("mount")
        .arg("--bind")
        .args([base.join("etc-hosts"), merged.join("etc/hosts")])
        .status();
    assert!(ok.unwrap().success());
    merged
}

#[test]
#[ignore = "needs root, cgroup v2, overlayfs and a BTF-enabled kernel; run by the ebpf-kernels CI job"]
fn a_containers_changes_to_its_files_are_reported() {
    let base = Path::new("/mnt/kg-files");
    let root = root_with_volumes(base);
    let (cg, other) = (Cgroup::new(UID), Cgroup::new(UID_OTHER));
    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).expect("load");
    assert!(!loaded.writes_only);
    let watch = Watch::new(&loaded);
    list(&loaded, &["/app/config", "/home/app/data"]);

    // A script, and what is said of it.
    let steps: &[(&str, &[&str])] = &[
        ("echo x >> /etc/passwd", &["write /etc/passwd"]),
        ("echo x > /usr/bin/new", &["create /usr/bin/new"]),
        // Written elsewhere and moved into place, as most tools do it.
        (
            "echo x > /tmp/x; mv /tmp/x /etc/shadow",
            &["replace /etc/shadow"],
        ),
        (
            "echo x > /tmp/x; mv /tmp/x /etc/cron.d/job",
            &["create /etc/cron.d/job"],
        ),
        (
            "mv /etc/cron.d/job /usr/bin/job",
            &["create /usr/bin/job", "rename /etc/cron.d/job"],
        ),
        ("mv /usr/bin/job /tmp/job", &["rename /usr/bin/job"]),
        ("rm /usr/bin/old", &["delete /usr/bin/old"]),
        ("chmod 4755 /usr/bin/tool", &["permissions /usr/bin/tool"]),
        ("chown 1 /etc/group", &["permissions /etc/group"]),
        ("ln /usr/bin/tool /tmp/second", &["link /usr/bin/tool"]),
        (
            "ln -s /tmp/x /etc/ld.so.preload",
            &["create /etc/ld.so.preload"],
        ),
        // A directory, and one that only holds what is watched.
        (
            "mkdir /etc/pam.d; mv /etc/pam.d /etc/x",
            &["rename /etc/pam.d"],
        ),
        (
            "mkdir -p /var/x/cron; mv /var/x /var/spool",
            &["create /var/spool"],
        ),
        ("mkdir /tmp/y; mv /tmp/y /tmp/z", &[]),
        // By its place in the container's root, whatever leads there.
        (
            "mount --bind /usr/bin /mnt && echo x > /mnt/bound",
            &["create /usr/bin/bound"],
        ),
        (
            "unshare -Urm sh -c 'mount -t tmpfs none /mnt && mkdir /mnt/old && cd /mnt && pivot_root . old && echo x > /old/usr/bin/pivoted'",
            &["create /usr/bin/pivoted"],
        ),
        // Volumes, by where they are mounted.
        ("echo x > /etc/ssl/ca.crt", &["create /etc/ssl/ca.crt"]),
        ("echo x >> /etc/hosts", &["write /etc/hosts"]),
        ("mkdir -p /data/etc; echo x > /data/etc/passwd", &[]),
        // Any home, one with more to watch than the others, and the setting.
        (
            "echo x > /home/app/.ssh/authorized_keys",
            &["create /home/app/.ssh/authorized_keys"],
        ),
        ("echo x > /app/config/a", &["create /app/config/a"]),
        // What containers do all day.
        (
            "echo x > /tmp/a; echo x > /var/log/a; echo x >> /etc/nginx/nginx.conf; echo x > /home/app/a; echo x > /dev/null || true",
            &[],
        ),
        ("read x < /etc/passwd", &[]),
        (
            "mkdir /usr/lib/python3/__pycache__; echo x > /usr/lib/python3/__pycache__/a.pyc",
            &[],
        ),
    ];
    for (script, want) in steps {
        assert!(
            inside(&cg, &root, 0, &["/bin/sh", "-c", script], &[]),
            "{script}"
        );
        assert_eq!(&watch.said(), want, "{script}");
        eprintln!("ok: {script}");
    }
    let exact = [
        "/kt",
        "--ignored",
        "--exact",
        "file_changes::tests::truncate_for_the_test_below",
    ];
    assert!(inside(
        &cg,
        &root,
        0,
        &exact,
        &[("KG_TRUNCATE", "/etc/sudoers")]
    ));
    assert_eq!(watch.said(), ["write /etc/sudoers"]);

    // Refused by the kernel: nothing changed.
    for script in [
        "echo x >> /etc/passwd",
        "rm -f /usr/bin/tool",
        "chmod 777 /etc/sudoers",
        "chown 1000 /etc/sudoers",
        "mv -f /usr/bin/tool /tmp/tool",
        "ln -s /tmp/x /usr/bin/link",
    ] {
        assert!(
            !inside(&cg, &root, 1000, &["/bin/sh", "-c", script], &[]),
            "{script}"
        );
        assert_eq!(watch.said(), [""; 0], "refused: {script}");
    }

    // Who did it, and how often: at once, and then every ten seconds.
    let again = "for i in 1 2 3 4 5; do echo x >> /usr/bin/tool; done";
    assert!(inside(&cg, &root, 0, &["/bin/sh", "-c", again], &[]));
    let got = watch.take();
    assert_eq!(got, [change("/usr/bin/tool", "write", 1)]);
    std::thread::sleep(Duration::from_secs(10));
    let once = ["/bin/sh", "-c", "echo x >> /usr/bin/tool"];
    assert!(inside(&cg, &root, 0, &once, &[]));
    assert_eq!(watch.take(), [change("/usr/bin/tool", "write", 5)]);

    // Other pods, and the node.
    assert!(inside(
        &other,
        &root,
        0,
        &["/bin/sh", "-c", steps[0].0],
        &[]
    ));
    std::fs::write(root.join("etc/passwd"), "x").unwrap();
    assert_eq!(watch.said(), [""; 0]);
    assert_eq!(stats(&loaded.skel), [0, 0]);
    drop(watch);
    drop(loaded);

    // A kernel without the hooks for the rest.
    let mut storage = MaybeUninit::uninit();
    let loaded = load_as(&mut storage, true).expect("load");
    let watch = Watch::new(&loaded);
    list(&loaded, &[]);
    let script = "echo x >> /etc/passwd; chmod 600 /etc/passwd; rm /usr/bin/tool";
    assert!(inside(&cg, &root, 0, &["/bin/sh", "-c", script], &[]));
    assert_eq!(watch.said(), ["write /etc/passwd"]);
    drop(watch);
    drop(loaded);
    for d in [
        "merged/etc/hosts",
        "merged/etc/ssl",
        "merged/data",
        "merged",
        "",
    ] {
        unmount(&base.join(d));
    }
}

/// What a runtime writes while it prepares a container is not the container's:
/// it makes the files that others are mounted on.
#[test]
#[ignore = "needs root, cgroup v2, overlayfs, a BTF-enabled kernel and KG_RUNC/KG_CRUN; run by the ebpf-kernels CI job"]
fn a_starting_container_changed_nothing() {
    let mut rt = crate::bpf::tests::RealRuntimes::new();
    let ov = rt.base.join("ov");
    let image = rt.rootfs.clone();
    install(&image, &["sh"]);
    let node_file = rt.base.join("node-file");
    std::fs::write(&node_file, "x").unwrap();
    let mut storage = MaybeUninit::uninit();
    let loaded = load(&mut storage).expect("load");
    let watch = Watch::new(&loaded);
    list(&loaded, &[]);
    let kubepods = format!("/kubepods/besteffort/pod{UID}");
    let names: Vec<&'static str> = rt.runtimes.iter().map(|r| r.0).collect();
    for (i, name) in names.into_iter().enumerate() {
        // Its own layer, where nothing has been made yet.
        let dir = |d: &str| {
            let p = ov.join(format!("{name}-{d}"));
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        let (upper, work, merged) = (dir("upper"), dir("work"), dir("merged"));
        let options = format!(
            "lowerdir={},upperdir={},workdir={}",
            image.display(),
            upper.display(),
            work.display()
        );
        mount("overlay", &merged, "overlay", &options);
        rt.rootfs = merged.clone();
        let cid = format!("{i}f{}", &CID[2..]);
        rt.cgroup(&kubepods, &cid);
        let b = rt.bundle(&format!("{name}-files"), &kubepods, &cid, "hold");
        let config = b.join("config.json");
        let mut c: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
        for at in [
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/ssl/certs/ca.crt",
            "/usr/bin/given",
        ] {
            c["mounts"].as_array_mut().unwrap().push(serde_json::json!({
                "destination": at, "type": "bind", "source": node_file, "options": ["rbind"],
            }));
        }
        std::fs::write(&config, c.to_string()).unwrap();
        let id = format!("f-{name}");
        rt.run(name, &["create", "--bundle", b.to_str().unwrap(), &id]);
        rt.run(name, &["start", &id]);
        assert!(upper.join("etc/ssl/certs/ca.crt").exists(), "{name}");
        assert_eq!(watch.said(), [""; 0], "{name}: {}", rt.log(name));
        let sh = "echo x > /etc/passwd; echo x >> /etc/hosts";
        rt.run(name, &["exec", &id, "/bin/sh", "-c", sh]);
        let got = watch.take();
        let said: Vec<_> = got.iter().map(|c| (c.change, c.path.as_str())).collect();
        assert_eq!(said, [("create", "/etc/passwd"), ("write", "/etc/hosts")]);
        assert_eq!(got[0].container.as_deref(), Some(cid.as_str()));
        eprintln!("ok: {name}");
        rt.run(name, &["delete", "--force", &id]);
        unmount(&merged);
    }
}
