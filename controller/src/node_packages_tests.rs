use super::*;
use std::cell::RefCell;
use std::os::fd::FromRawFd;

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("kg-np-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(d.join("proc/1/root")).unwrap();
        fs::create_dir_all(d.join("proc/sys/kernel")).unwrap();
        fs::write(d.join("proc/sys/kernel/osrelease"), "6.1.0-28-amd64\n").unwrap();
        fs::create_dir_all(d.join("staging")).unwrap();
        Tmp(d)
    }
    fn write(&self, path: &str, body: &str) {
        let p = self.0.join("proc/1/root").join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Records the files it was given.
struct Fake {
    seen: RefCell<Vec<String>>,
    answer: fn() -> Scanned,
}
impl Fake {
    fn new(answer: fn() -> Scanned) -> Self {
        Fake {
            seen: RefCell::default(),
            answer,
        }
    }
}
fn files(dir: &Path, base: &Path, out: &mut Vec<String>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            files(&e.path(), base, out);
        } else {
            out.push(e.path().strip_prefix(base).unwrap().display().to_string());
        }
    }
    out.sort();
}
impl Cataloger for Fake {
    fn scan(&self, dir: &Path) -> Scanned {
        files(dir, dir, &mut self.seen.borrow_mut());
        (self.answer)()
    }
}

fn pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.into(),
        version: version.into(),
        purl: None,
        kind: None,
        src_name: None,
        src_version: None,
    }
}

fn run(t: &Tmp, c: &Fake) -> Result<Report, Failed> {
    let runtime = Runtime {
        kubelet: "v1.30.4-eks-1a2b3c".into(),
        container_runtime: "containerd://1.7.20".into(),
    };
    let (proc, staging) = (t.0.join("proc"), t.0.join("staging"));
    let i = Inputs {
        host_proc: &proc,
        staging: &staging,
        node_name: "n1",
        runtime: &runtime,
    };
    let (root, state) = look(&i)?;
    report(&i, &root, &state, c)
}

#[test]
fn only_the_package_database_is_handed_over() {
    let t = Tmp::new();
    t.write("usr/lib/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
    fs::create_dir_all(t.0.join("proc/1/root/etc")).unwrap();
    std::os::unix::fs::symlink(
        "/usr/lib/os-release",
        t.0.join("proc/1/root/etc/os-release"),
    )
    .unwrap();
    t.write("var/lib/dpkg/status", "Package: openssl\n");
    t.write("etc/shadow", "root:secret");
    let c = Fake::new(|| {
        Ok((
            vec![pkg("openssl", "3.0"), pkg("containerd", "1.7.1~ds1")],
            vec![],
        ))
    });
    let r = run(&t, &c).unwrap();
    assert_eq!(*c.seen.borrow(), ["etc/os-release", "var/lib/dpkg/status"]);
    assert_eq!(
        (r.source, r.status, r.kernel.as_str()),
        ("dpkg", "complete", "6.1.0-28-amd64")
    );
    assert_eq!((r.os.id.as_str(), r.os.version.as_str()), ("debian", "12"));
    // Debian's own containerd is listed, not the version the kubelet names.
    let names: Vec<_> = r.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["containerd", "kubelet", "openssl"]);
    let mut left = vec![];
    files(&t.0.join("staging"), &t.0.join("staging"), &mut left);
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_database_that_is_in_use_is_read_later() {
    let t = Tmp::new();
    t.write("etc/os-release", "ID=amzn");
    t.write("var/lib/rpm/rpmdb.sqlite", "x");
    t.write("var/lib/rpm/rpmdb.sqlite-wal", "x");
    let c = Fake::new(|| Ok((vec![pkg("a", "1")], vec![])));
    assert!(matches!(run(&t, &c), Err(Failed::Later(_))));
    t.write("var/lib/rpm/rpmdb.sqlite-wal", "");
    assert_eq!(run(&t, &c).unwrap().source, "rpm");
    let busy = Fake::new(|| Err(Failed::Later("busy".into())));
    assert!(matches!(run(&t, &busy), Err(Failed::Later(_))));
}

#[test]
fn what_could_not_be_read_makes_the_list_partial() {
    let t = Tmp::new();
    t.write("etc/os-release", "ID=bottlerocket");
    let c = Fake::new(|| panic!("nothing to scan"));
    let r = run(&t, &c).unwrap();
    assert_eq!((r.source, r.status), ("", "partial"));
    assert!(r.reason.contains("no package list"), "{}", r.reason);
    // The kubelet and containerd are known all the same.
    assert_eq!(r.packages.len(), 2);

    t.write("var/lib/dpkg/status", "x");
    let c = Fake::new(|| Ok((vec![pkg("a", "1")], vec!["file_budget".into()])));
    let r = run(&t, &c).unwrap();
    assert_eq!((r.status, r.reason.as_str()), ("partial", "file_budget"));
    let c = Fake::new(|| Err(Failed::No("the cataloger failed: oom".into())));
    assert_eq!(run(&t, &c).unwrap().status, "partial");
}

#[test]
fn something_other_than_a_file_is_not_opened() {
    let t = Tmp::new();
    fs::create_dir_all(t.0.join("proc/1/root/var/lib/dpkg/status")).unwrap();
    let c = Fake::new(|| panic!("nothing to scan"));
    assert!(matches!(run(&t, &c), Err(Failed::No(_))));
}

#[test]
fn talos_lists_its_components() {
    let t = Tmp::new();
    t.write("etc/os-release", "ID=talos\nVERSION_ID=v1.14.5\n");
    let c = Fake::new(|| panic!("the cataloger is not needed"));
    // Without a list nothing is known about the node's own software.
    assert_eq!(run(&t, &c).unwrap().status, "partial");
    t.write(
        "usr/share/spdx/talos-amd64.spdx.json",
        r#"{"packages":[
            {"name":"golang.org/x/net","versionInfo":"v0.61.0","externalRefs":[
                {"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:x"},
                {"referenceType":"purl","referenceLocator":"pkg:golang/golang.org/x/net@v0.61.0"}]},
            {"name":"runc","versionInfo":"v1.5.2"},
            {"name":"containerd","versionInfo":"v2.3.7"},
            {"name":"kernel","versionInfo":"6.18.58"}]}"#,
    );
    let r = run(&t, &c).unwrap();
    assert_eq!((r.source, r.status), ("talos", "complete"));
    let purl = |n: &str| {
        r.packages
            .iter()
            .find(|p| p.name == n)
            .unwrap()
            .purl
            .clone()
    };
    assert_eq!(
        purl("golang.org/x/net").unwrap(),
        "pkg:golang/golang.org/x/net@v0.61.0"
    );
    assert_eq!(
        purl("runc").unwrap(),
        "pkg:golang/github.com/opencontainers/runc@v1.5.2"
    );
    assert_eq!(
        purl("containerd").unwrap(),
        "pkg:golang/github.com/containerd/containerd/v2@v2.3.7"
    );
    assert_eq!(purl("kernel"), None);
    assert_eq!(
        r.packages.iter().filter(|p| p.name == "containerd").count(),
        1
    );

    t.write("usr/share/spdx/extension.spdx.json", "not json");
    assert_eq!(run(&t, &c).unwrap().status, "partial");
}

#[test]
fn vendor_builds_are_the_version_they_were_built_from() {
    assert_eq!(upstream("v1.30.4-eks-1a2b3c"), Some("1.30.4"));
    assert_eq!(upstream("v1.30.4+k3s1"), Some("1.30.4"));
    assert_eq!(upstream("1.7.20~ds1"), Some("1.7.20"));
    assert_eq!(upstream("v1.30"), None);
    assert_eq!(upstream(""), None);
    assert_eq!(
        containerd_purl("1.7.20"),
        "pkg:golang/github.com/containerd/containerd@v1.7.20"
    );
}

/// Needs CAP_SYS_ADMIN, for example `unshare -Urm`.
#[test]
#[ignore = "needs CAP_SYS_ADMIN (run with --ignored as root)"]
fn the_directory_handed_over_has_no_way_up() {
    let t = Tmp::new();
    fs::write(t.0.join("staging/in"), "x").unwrap();
    let fd = detached_dir(&t.0.join("staging")).unwrap();
    let open = |p: &std::ffi::CStr, flags: i32| {
        // SAFETY: valid fd and NUL-terminated path.
        let n = unsafe { libc::openat(fd.as_raw_fd(), p.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
        if n < 0 {
            return Err(io::Error::last_os_error().raw_os_error());
        }
        // SAFETY: a new fd from the kernel.
        Ok(unsafe { OwnedFd::from_raw_fd(n) })
    };
    assert!(open(c"in", libc::O_RDONLY).is_ok());
    assert!(
        open(c"../in", libc::O_RDONLY).is_ok(),
        "'..' stays where it is"
    );
    assert_eq!(
        open(c"../proc", libc::O_PATH).err(),
        Some(Some(libc::ENOENT))
    );
    assert_eq!(
        open(c"new", libc::O_WRONLY | libc::O_CREAT).err(),
        Some(Some(libc::EROFS))
    );
}
