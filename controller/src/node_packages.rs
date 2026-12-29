//! What is installed on the node itself, so the broker can say which nodes
//! have known vulnerabilities.
//!
//! The package database is parsed by the cataloger worker, never here and
//! never on the host: the few files it needs are copied into an empty
//! directory and only that directory is handed over, as a mount of its own that
//! has no way up. The worker sees no other file of the node.
//!
//! Talos has no package database. It ships a list of its components, which is
//! read here instead.
//!
//! Kubernetes names the versions of the kubelet and of containerd, so those
//! two are listed for every node.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Node;
use kube::{Api, Client};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::catalog::post::{self, Outcome};
use crate::catalog::root::{detached_dir, open_host_root, openat2_in_root};
use crate::catalog::worker::{self, PeerPolicy};
use crate::catalog::Config;

/// Files copied for one scan, together.
const MAX_STAGED: u64 = 400 * 1024 * 1024;
const MAX_OS_RELEASE: u64 = 64 * 1024;
const MAX_SPDX: u64 = 16 * 1024 * 1024;
const MAX_SPDX_FILES: usize = 64;
/// The broker takes no more.
const MAX_PACKAGES: usize = 20_000;
const SCAN_TIMEOUT: Duration = Duration::from_secs(300);
const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Reported this often even when nothing changed: the broker takes a node
/// that has been silent for longer to be out of date.
const REPORT_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// The worker does one scan at a time, and images come first.
const RETRY: Duration = Duration::from_secs(5 * 60);

const OS_RELEASE: [&str; 2] = ["etc/os-release", "usr/lib/os-release"];
const SPDX_DIR: &str = "usr/share/spdx";
/// The first one found is used: on some systems two of them are the same
/// database.
const DATABASES: [(&str, &str); 9] = [
    ("dpkg", "var/lib/dpkg/status"),
    ("apk", "lib/apk/db/installed"),
    ("apk", "usr/lib/apk/db/installed"),
    ("rpm", "var/lib/rpm/rpmdb.sqlite"),
    ("rpm", "usr/lib/sysimage/rpm/rpmdb.sqlite"),
    ("rpm", "usr/share/rpm/rpmdb.sqlite"),
    ("rpm", "usr/lib/sysimage/rpm/Packages.db"),
    ("rpm", "var/lib/rpm/Packages.db"),
    ("rpm", "var/lib/rpm/Packages"),
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Os {
    pub id: String,
    pub version: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub node_name: String,
    pub os: Os,
    /// The kernel that is running, not the one that is installed.
    pub kernel: String,
    /// `dpkg`, `rpm`, `apk`, `talos`, or empty.
    pub source: &'static str,
    /// `complete`, or `partial` when there may be packages that are not
    /// listed. `reason` says why.
    pub status: &'static str,
    pub reason: String,
    pub packages: Vec<Package>,
}

/// Why the packages of a node could not be read.
#[derive(Debug, PartialEq, Eq)]
enum Failed {
    /// Worth another try soon.
    Later(String),
    No(String),
}

fn io_failed(what: &str, e: io::Error) -> Failed {
    Failed::No(format!("{what} could not be read: {}", e.kind()))
}

/// A file of the node, or `None` when it does not have it. Links stay inside
/// the node's root. It is looked at before it is opened, because opening a
/// device can have effects.
fn open_file(root: &OwnedFd, path: &str) -> io::Result<Option<File>> {
    let c = CString::new(path).map_err(|_| io::ErrorKind::InvalidInput)?;
    let handle = match openat2_in_root(root.as_raw_fd(), &c, libc::O_PATH as u64) {
        Ok(fd) => File::from(fd),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    if !handle.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    File::open(format!("/proc/self/fd/{}", handle.as_raw_fd())).map(Some)
}

fn read_text(file: File, max: u64) -> io::Result<String> {
    let mut out = String::new();
    file.take(max + 1).read_to_string(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(out)
}

fn os_release(text: &str) -> Os {
    let get = |key: &str| {
        text.lines()
            .filter_map(|l| l.trim().split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.trim().trim_matches(['"', '\'']))
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect::<String>()
    };
    Os {
        id: get("ID"),
        version: get("VERSION_ID"),
        name: get("PRETTY_NAME"),
    }
}

/// Size and time of change: whether a file is the one read before.
fn stamp(f: &File) -> io::Result<(u64, i64, i64)> {
    let m = f.metadata()?;
    Ok((m.len(), m.mtime(), m.mtime_nsec()))
}

/// Copies one file into the staging directory, under the same path.
fn stage(mut from: File, dir: &Path, path: &str, left: &mut u64) -> Result<(), Failed> {
    let before = stamp(&from).map_err(|e| io_failed(path, e))?;
    if before.0 > *left {
        return Err(Failed::No(format!("{path} is too large")));
    }
    let to = dir.join(path);
    let write = |from: &mut File| -> io::Result<u64> {
        fs::create_dir_all(to.parent().unwrap_or(dir))?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&to)?;
        let n = io::copy(&mut from.take(*left), &mut out)?;
        out.flush()?;
        Ok(n)
    };
    let n = write(&mut from).map_err(|e| io_failed(path, e))?;
    if n != before.0 || stamp(&from).ok() != Some(before) {
        return Err(Failed::Later(format!("{path} changed while it was read")));
    }
    *left -= n;
    Ok(())
}

fn empty(dir: &Path) -> io::Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            fs::remove_dir_all(e.path())?;
        } else {
            fs::remove_file(e.path())?;
        }
    }
    Ok(())
}

/// The packages, and why there may be more.
type Scanned = Result<(Vec<Package>, Vec<String>), Failed>;

/// Hands a directory to the worker.
trait Cataloger {
    fn scan(&self, dir: &Path) -> Scanned;
}

struct Worker {
    config: Config,
    policy: PeerPolicy,
}

impl Cataloger for Worker {
    fn scan(&self, dir: &Path) -> Scanned {
        let root = detached_dir(dir).map_err(|e| {
            Failed::No(format!(
                "the package database could not be handed over safely, which needs Linux 5.12: {}",
                e.kind()
            ))
        })?;
        // The worker drops files changed after this moment. The copies are
        // all older than now.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            + Duration::from_secs(1);
        let id = format!("node-{}", uuid::Uuid::new_v4().simple());
        let req = worker::Request {
            protocol_version: worker::PROTOCOL_VERSION,
            op: "scan",
            scan_id: id.clone(),
            epoch: Some(0),
            container_start_unix_nanos: Some(now.as_nanos() as i64),
            submounts: vec![],
            profile: Some("full"),
            budgets: Some(worker::Budgets {
                max_files: 10_000,
                max_components: MAX_PACKAGES as u64,
                max_depth: 64,
                scan_timeout_ms: SCAN_TIMEOUT.as_millis() as u64,
                max_paths_per_package: 1,
                max_response_bytes: self.config.max_response_bytes,
            }),
            changed_only: false,
        };
        let limits = worker::Limits {
            response_bytes: self.config.max_response_bytes as usize,
            read_timeout: SCAN_TIMEOUT + worker::READ_GRACE,
        };
        let resp = worker::call(
            &self.config.socket,
            &self.policy,
            &req,
            Some(root),
            limits,
            &AtomicBool::new(false),
        )
        .map_err(|e| Failed::Later(format!("the cataloger did not answer: {e}")))?;
        match post::validate(resp, &id, 0, &[]) {
            Ok(Outcome::Sbom(s)) => {
                let packages = s
                    .components
                    .into_iter()
                    .filter(|c| c.comp_type.as_deref() != Some("operating-system"))
                    .map(|c| Package {
                        name: c.name,
                        version: c.version.unwrap_or_default(),
                        purl: c.purl,
                        kind: c.comp_type,
                        src_name: c.src_name,
                        src_version: c.src_version,
                    })
                    .collect();
                // Only one path per package was asked for.
                let mut why = s.partial_reasons;
                why.retain(|r| r != "files_truncated");
                Ok((packages, why))
            }
            Ok(Outcome::Failed { reason, .. }) if reason == "busy" => {
                Err(Failed::Later("the cataloger is busy".into()))
            }
            Ok(Outcome::Failed { reason, .. }) => {
                Err(Failed::No(format!("the cataloger failed: {reason}")))
            }
            Err(e) => Err(Failed::No(format!(
                "the cataloger's answer was refused: {}",
                e.0
            ))),
        }
    }
}

#[derive(Deserialize)]
struct Spdx {
    #[serde(default)]
    packages: Vec<SpdxPackage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxPackage {
    name: String,
    #[serde(default)]
    version_info: String,
    #[serde(default)]
    external_refs: Vec<SpdxRef>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxRef {
    #[serde(default)]
    reference_type: String,
    #[serde(default)]
    reference_locator: String,
}

/// A Go module as a package URL. It is what advisories name.
fn go_module(path: &str, version: &str) -> String {
    format!("pkg:golang/{path}@{version}")
}

/// Components of Talos that are listed without a package URL but are a Go
/// module of the same version.
fn talos_purl(name: &str, version: &str) -> Option<String> {
    let path = match name {
        "runc" => "github.com/opencontainers/runc",
        "cni" => "github.com/containernetworking/plugins",
        "containerd" => return Some(containerd_purl(version)),
        "golang" => "stdlib",
        _ => return None,
    };
    Some(go_module(path, version))
}

fn talos_packages(text: &str) -> Result<Vec<Package>, Failed> {
    let doc: Spdx = serde_json::from_str(text)
        .map_err(|_| Failed::No("the node's component list is not valid".into()))?;
    Ok(doc
        .packages
        .into_iter()
        .filter(|p| !p.name.is_empty())
        .map(|p| {
            let purl = p
                .external_refs
                .into_iter()
                .find(|r| {
                    r.reference_type == "purl" && !r.reference_locator.contains("pkg:generic")
                })
                .map(|r| r.reference_locator)
                .or_else(|| talos_purl(&p.name, &p.version_info));
            let kind = purl
                .as_deref()
                .and_then(|u| u.strip_prefix("pkg:"))
                .and_then(|u| u.split('/').next())
                .map(str::to_string);
            Package {
                name: p.name,
                version: p.version_info,
                purl,
                kind,
                src_name: None,
                src_version: None,
            }
        })
        .collect())
}

fn talos(root: &OwnedFd) -> Result<Vec<Package>, Failed> {
    let c = CString::new(SPDX_DIR).unwrap_or_default();
    let dir = openat2_in_root(
        root.as_raw_fd(),
        &c,
        (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
    )
    .map_err(|e| io_failed(SPDX_DIR, e))?;
    let mut names: Vec<String> = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|e| io_failed(SPDX_DIR, e))?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".spdx.json"))
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(Failed::No("the node has no component list".into()));
    }
    if names.len() > MAX_SPDX_FILES {
        return Err(Failed::No("the node has too many component lists".into()));
    }
    let mut out = vec![];
    for n in names {
        let path = format!("{SPDX_DIR}/{n}");
        let file = open_file(root, &path)
            .and_then(|f| f.ok_or_else(|| io::ErrorKind::NotFound.into()))
            .map_err(|e| io_failed(&path, e))?;
        let text = read_text(file, MAX_SPDX).map_err(|e| io_failed(&path, e))?;
        out.extend(talos_packages(&text)?);
    }
    Ok(out)
}

/// Where a node's packages are recorded, and whether that changed since.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    source: &'static str,
    path: &'static str,
    stamp: Option<(u64, i64, i64)>,
}

fn find(root: &OwnedFd, os: &Os) -> Result<Option<Found>, Failed> {
    if os.id == "talos" {
        return Ok(Some(Found {
            source: "talos",
            path: SPDX_DIR,
            stamp: None,
        }));
    }
    for (source, path) in DATABASES {
        if let Some(f) = open_file(root, path).map_err(|e| io_failed(path, e))? {
            let stamp = stamp(&f).map_err(|e| io_failed(path, e))?;
            if stamp.0 > 0 {
                return Ok(Some(Found {
                    source,
                    path,
                    stamp: Some(stamp),
                }));
            }
        }
    }
    Ok(None)
}

fn scan_database(root: &OwnedFd, path: &str, dir: &Path, cataloger: &impl Cataloger) -> Scanned {
    empty(dir).map_err(|e| io_failed("the staging directory", e))?;
    let run = || {
        let mut left = MAX_STAGED;
        for p in OS_RELEASE {
            if let Some(f) = open_file(root, p).map_err(|e| io_failed(p, e))? {
                stage(f, dir, "etc/os-release", &mut left)?;
                break;
            }
        }
        let f = open_file(root, path)
            .and_then(|f| f.ok_or_else(|| io::ErrorKind::NotFound.into()))
            .map_err(|e| io_failed(path, e))?;
        stage(f, dir, path, &mut left)?;
        // Changes rpm has not moved into the database yet.
        if path.ends_with(".sqlite") {
            let wal = format!("{path}-wal");
            if let Some(f) = open_file(root, &wal).map_err(|e| io_failed(&wal, e))? {
                if stamp(&f).map_err(|e| io_failed(&wal, e))?.0 > 0 {
                    return Err(Failed::Later("the package database is in use".into()));
                }
            }
        }
        cataloger.scan(dir)
    };
    let out = run();
    if let Err(e) = empty(dir) {
        warn!(error = %e, "node packages: could not empty the staging directory");
    }
    out
}

fn containerd_purl(version: &str) -> String {
    let v = version.trim_start_matches('v');
    let path = if v.starts_with("2.") {
        "github.com/containerd/containerd/v2"
    } else {
        "github.com/containerd/containerd"
    };
    go_module(path, &format!("v{v}"))
}

/// `v1.30.4-eks-1a2b3c` and `v1.30.4+k3s1` are builds of v1.30.4. As a
/// version of their own they would sort before it.
fn upstream(version: &str) -> Option<&str> {
    let v = version
        .trim_start_matches('v')
        .split(['-', '+', '~'])
        .next()?;
    (v.split('.').count() == 3 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')).then_some(v)
}

/// What Kubernetes itself says is running on the node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Runtime {
    pub kubelet: String,
    /// `containerd://2.1.4`
    pub container_runtime: String,
}

fn runtime_packages(r: &Runtime, known: &[Package]) -> Vec<Package> {
    let mut out = vec![];
    let mut add = |name: &str, version: &str, purl: String| {
        out.push(Package {
            name: name.to_string(),
            version: version.to_string(),
            purl: Some(purl),
            kind: Some("golang".into()),
            src_name: None,
            src_version: None,
        })
    };
    if let Some(v) = upstream(&r.kubelet) {
        add(
            "kubelet",
            &r.kubelet,
            go_module("k8s.io/kubernetes", &format!("v{v}")),
        );
    }
    // A distribution's own package says more: it has fixes that the version
    // alone does not show.
    let packaged = known
        .iter()
        .any(|p| matches!(p.name.as_str(), "containerd" | "containerd.io"));
    if let Some(full) = r.container_runtime.strip_prefix("containerd://") {
        if let (Some(v), false) = (upstream(full), packaged) {
            add("containerd", full, containerd_purl(v));
        }
    }
    out
}

struct Inputs<'a> {
    host_proc: &'a Path,
    staging: &'a Path,
    node_name: &'a str,
    runtime: &'a Runtime,
}

/// The state that a report depends on. The same one gives the same report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    os: Os,
    kernel: String,
    found: Option<Found>,
    runtime: Runtime,
}

fn look(i: &Inputs) -> Result<(OwnedFd, State), Failed> {
    let root = open_host_root(i.host_proc).map_err(|e| io_failed("the node's root", e))?;
    let mut os = Os::default();
    for p in OS_RELEASE {
        if let Some(f) = open_file(&root, p).map_err(|e| io_failed(p, e))? {
            os = os_release(&read_text(f, MAX_OS_RELEASE).map_err(|e| io_failed(p, e))?);
            break;
        }
    }
    let kernel = fs::read_to_string(i.host_proc.join("sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let found = find(&root, &os)?;
    let runtime = i.runtime.clone();
    Ok((
        root,
        State {
            os,
            kernel,
            found,
            runtime,
        },
    ))
}

fn report(i: &Inputs, root: &OwnedFd, s: &State, c: &impl Cataloger) -> Result<Report, Failed> {
    let (source, read) = match &s.found {
        Some(f) if f.source == "talos" => (f.source, talos(root).map(|p| (p, vec![]))),
        Some(f) => (f.source, scan_database(root, f.path, i.staging, c)),
        None => (
            "",
            Err(Failed::No(
                "this operating system has no package list that kguardian can read".into(),
            )),
        ),
    };
    let (mut packages, mut why) = match read {
        Ok(r) => r,
        Err(e @ Failed::Later(_)) => return Err(e),
        // Still worth reporting: the kubelet and containerd are known.
        Err(Failed::No(why)) => (vec![], vec![why]),
    };
    packages.extend(runtime_packages(&s.runtime, &packages));
    packages.sort();
    packages.dedup();
    if packages.len() > MAX_PACKAGES {
        packages.truncate(MAX_PACKAGES);
        why.push("there are too many packages".into());
    }
    Ok(Report {
        node_name: i.node_name.to_string(),
        os: s.os.clone(),
        kernel: s.kernel.clone(),
        source,
        status: if why.is_empty() {
            "complete"
        } else {
            "partial"
        },
        reason: why.join(", "),
        packages,
    })
}

async fn runtime_of(node_name: &str) -> Option<Runtime> {
    let client = Client::try_default().await.ok()?;
    let node = Api::<Node>::all(client).get(node_name).await.ok()?;
    let info = node.status?.node_info?;
    Some(Runtime {
        kubelet: info.kubelet_version,
        container_runtime: info.container_runtime_version,
    })
}

/// Report now, when something changed, and every six hours. Off unless both
/// the node catalog and `NODE_PACKAGES_DIR`, the staging directory, are set.
pub async fn keep_reporting(node_name: String, broker_url: String) {
    let config = Config::from_env();
    let staging = match std::env::var("NODE_PACKAGES_DIR") {
        Ok(d) if config.enabled && !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => return,
    };
    info!("node packages: on");
    let url = format!("{}/node/packages", broker_url.trim_end_matches('/'));
    let policy = PeerPolicy {
        mode: worker::probe_peer_mode(),
        allowed_uids: config.peer_uids.clone(),
        socket_owner: 0,
        host_proc: config.host_proc.clone(),
    };
    let host_proc = config.host_proc.clone();
    let cataloger = Arc::new(Worker { config, policy });
    let mut last: Option<(State, std::time::Instant)> = None;
    loop {
        let runtime = runtime_of(&node_name).await.unwrap_or_else(|| {
            last.as_ref()
                .map(|(s, _)| s.runtime.clone())
                .unwrap_or_default()
        });
        let (proc, dir, node, cat) = (
            host_proc.clone(),
            staging.clone(),
            node_name.clone(),
            Arc::clone(&cataloger),
        );
        let before = last
            .as_ref()
            .filter(|(_, at)| at.elapsed() < REPORT_INTERVAL)
            .map(|(s, _)| s.clone());
        let turn = crate::catalog::turn().lock().await;
        let made = tokio::task::spawn_blocking(move || {
            let i = Inputs {
                host_proc: &proc,
                staging: &dir,
                node_name: &node,
                runtime: &runtime,
            };
            let (root, state) = look(&i)?;
            if before.as_ref() == Some(&state) {
                return Ok(None);
            }
            report(&i, &root, &state, cat.as_ref()).map(|r| Some((state, r)))
        })
        .await;
        drop(turn);
        let wait = match made {
            Ok(Ok(None)) => CHECK_INTERVAL,
            Ok(Ok(Some((state, r)))) => {
                if post(&url, &r).await {
                    last = Some((state, std::time::Instant::now()));
                    CHECK_INTERVAL
                } else {
                    RETRY
                }
            }
            Ok(Err(Failed::Later(why))) => {
                debug!(why, "node packages: trying again shortly");
                RETRY
            }
            Ok(Err(Failed::No(why))) => {
                warn!(why, "node packages could not be read");
                CHECK_INTERVAL
            }
            Err(e) => {
                warn!(error = %e, "node packages failed");
                CHECK_INTERVAL
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn post(url: &str, report: &Report) -> bool {
    match crate::client::from_this_node(crate::client::http_client().post(url))
        .json(report)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            debug!(packages = report.packages.len(), "node packages reported");
            true
        }
        Ok(r) => {
            warn!(status = %r.status(), "broker did not take the node packages: it may be too old, or need the ingest token");
            false
        }
        Err(e) => {
            debug!(error = %e, "could not send the node packages");
            false
        }
    }
}

#[cfg(test)]
#[path = "node_packages_tests.rs"]
mod tests;
