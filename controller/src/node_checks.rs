//! Checks of the node's kubelet and, on a control plane node, of the API
//! server, controller manager, scheduler and etcd.
//!
//! Settings are read from the running processes: their arguments and the
//! config files those name. Only a result per check leaves the node, with a
//! sentence saying why and never a value. The API server's encryption file
//! holds keys and is not opened.
//!
//! `pass` and `fail` are only used for what the process is known to run with,
//! including its documented defaults. Everything else is `unknown`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Map, Value};
use tracing::{debug, warn};

use crate::catalog::root::{openat2_in_root, start_ticks, start_unix_nanos, ProcDir, ProcSource};

pub const KUBELET: &str = "kubelet";
pub const API_SERVER: &str = "kube-apiserver";
pub const CONTROLLER_MANAGER: &str = "kube-controller-manager";
pub const SCHEDULER: &str = "kube-scheduler";
pub const ETCD: &str = "etcd";
const COMPONENTS: [&str; 5] = [KUBELET, API_SERVER, CONTROLLER_MANAGER, SCHEDULER, ETCD];

/// Kubernetes config files are a few KiB.
const MAX_FILE: u64 = 64 * 1024;
/// A process's arguments or environment.
const MAX_PROC: u64 = 256 * 1024;
const MAX_DROP_INS: usize = 100;
const REPORT_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Outcome {
    pub status: &'static str,
    pub detail: String,
}

fn pass(detail: &str) -> Outcome {
    outcome("pass", detail)
}
fn fail(detail: &str) -> Outcome {
    outcome("fail", detail)
}
fn unknown(detail: &str) -> Outcome {
    outcome("unknown", detail)
}
fn outcome(status: &'static str, detail: &str) -> Outcome {
    Outcome {
        status,
        detail: detail.to_string(),
    }
}

type Results = BTreeMap<&'static str, Outcome>;

#[derive(Debug, PartialEq, Serialize)]
pub struct Report {
    pub node_name: String,
    /// The components found on this node.
    pub components: Vec<&'static str>,
    pub checks: Results,
}

/// A process's arguments. The last one of a name wins, as it does for the
/// components themselves.
struct Args(Vec<String>);

impl Args {
    /// `None` when not given. Empty when given without a value.
    fn get(&self, name: &str) -> Option<&str> {
        let mut found = None;
        for (i, a) in self.0.iter().enumerate() {
            let Some(flag) = a.strip_prefix("--").or_else(|| a.strip_prefix('-')) else {
                continue;
            };
            let (key, value) = match flag.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (flag, None),
            };
            if key.replace('_', "-") == name {
                found = Some(value.unwrap_or_else(|| {
                    // `--flag value`, or a switch followed by another flag.
                    self.0
                        .get(i + 1)
                        .filter(|n| !n.starts_with('-'))
                        .map_or("", |n| n)
                }));
            }
        }
        found
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.get(name).filter(|v| !v.is_empty())
    }

    /// `Err` for what is not a boolean. A bare switch is on; the token after
    /// it is not its value.
    fn switch(&self, name: &str) -> Result<Option<bool>, ()> {
        let given = self.0.iter().rev().find_map(|a| {
            let flag = a.strip_prefix("--").or_else(|| a.strip_prefix('-'))?;
            let (k, v) = flag.split_once('=').unwrap_or((flag, "true"));
            (k.replace('_', "-") == name).then_some(v)
        });
        match given {
            None => Ok(None),
            // What Go's strconv.ParseBool takes.
            Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(Some(true)),
            Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(Some(false)),
            Some(_) => Err(()),
        }
    }

    fn list(&self, name: &str) -> Vec<&str> {
        self.text(name)
            .map(|v| v.split(',').map(str::trim).collect())
            .unwrap_or_default()
    }
}

/// One component's running process.
struct Process {
    dir: PathBuf,
    root: std::os::fd::OwnedFd,
    args: Args,
    started: i64,
}

/// Why a setting could not be read. Says nothing about the file's content.
type Unread = &'static str;

const UNREADABLE: Unread = "its config file could not be read";
const CHANGED: Unread =
    "its config file changed after it started, so what it runs with is not known";

/// At most `max` bytes of a file. An error when there is more.
fn read_bounded(file: File, max: u64) -> io::Result<Vec<u8>> {
    let mut out = vec![];
    file.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(out)
}

/// Whether YAML text may use anchors, which can make a small file huge once
/// parsed. Kubernetes config files have no use for them.
fn has_anchors(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len()).any(|i| {
        matches!(b[i], b'&' | b'*')
            && (i == 0 || b[i - 1].is_ascii_whitespace() || b"[{,:".contains(&b[i - 1]))
            && b.get(i + 1).is_some_and(|n| !n.is_ascii_whitespace())
    })
}

/// Opens what a handle that cannot be read or written refers to.
fn reopen(handle: &File) -> io::Result<File> {
    File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}

impl Process {
    /// A handle to look at, not to read: opening a device can have effects.
    /// Links stay inside the process's root.
    fn look(&self, path: &str) -> io::Result<File> {
        let c = CString::new(path).map_err(|_| io::ErrorKind::InvalidInput)?;
        let fd = openat2_in_root(self.root.as_raw_fd(), &c, libc::O_PATH as u64)?;
        Ok(File::from(fd))
    }

    /// A YAML or JSON config file, if it is the one the process started with.
    fn config(&self, path: &str) -> Result<Value, Unread> {
        let handle = self.look(path).map_err(|_| UNREADABLE)?;
        let meta = handle.metadata().map_err(|_| UNREADABLE)?;
        if !meta.is_file() {
            return Err(UNREADABLE);
        }
        // Two seconds for the clock ticks the start time is counted in.
        let written = meta.mtime().saturating_mul(1_000_000_000);
        if written > self.started.saturating_add(2_000_000_000) {
            return Err(CHANGED);
        }
        let raw = reopen(&handle)
            .and_then(|f| read_bounded(f, MAX_FILE))
            .map_err(|_| UNREADABLE)?;
        let text = String::from_utf8(raw).map_err(|_| UNREADABLE)?;
        if has_anchors(&text) {
            return Err(UNREADABLE);
        }
        let value: Value = serde_norway::from_str(&text).map_err(|_| UNREADABLE)?;
        value.is_object().then_some(value).ok_or(UNREADABLE)
    }
}

#[derive(Debug, PartialEq)]
enum Owner {
    /// Not in a pod.
    Host,
    /// A pod the kubelet runs from its own manifests.
    StaticPod,
    Pod,
}

/// Who runs a process, by its cgroup. A static pod's UID is a hash the kubelet
/// makes; every other pod's is a UUID the API server picks, so no pod can pass
/// for a static one. `None` when it cannot be told.
fn owner(cgroup: &str) -> Option<Owner> {
    // Relative paths: seen from another cgroup namespace.
    if cgroup.trim().is_empty() || cgroup.contains("/..") {
        return None;
    }
    let Some((_, path)) = cgroup.split_once("kubepods") else {
        return Some(Owner::Host);
    };
    // `/burstable/pod<uid>/…`, or `-burstable-pod<uid>.slice/…` from systemd.
    let uid = path
        .split(['/', '-', '.'])
        .find_map(|p| p.strip_prefix("pod"))?;
    let hash = uid.len() == 32 && uid.bytes().all(|b| b.is_ascii_hexdigit());
    // A UUID is cut at its first dash here, or has underscores.
    Some(if hash { Owner::StaticPod } else { Owner::Pod })
}

/// The one process of this name that belongs to the node: on its network, and
/// not in a pod someone created through the API. That leaves out a virtual
/// cluster's API server, and a pod that only calls itself one.
fn find(host_proc: &Path, name: &str) -> Result<Option<Process>, Unread> {
    const MANY: Unread = "more than one process of this name runs on the node's network";
    let host_net = std::fs::read_link(host_proc.join("1/ns/net"))
        .map_err(|_| "the node's processes could not be read")?;
    let mut found = None;
    let entries =
        std::fs::read_dir(host_proc).map_err(|_| "the node's processes could not be read")?;
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        let dir = e.path();
        if !std::fs::read_link(dir.join("ns/net")).is_ok_and(|n| n == host_net) {
            continue;
        }
        let Ok(proc) = ProcDir::open(host_proc, pid) else {
            continue;
        };
        match proc.cgroup().ok().and_then(|c| owner(&c)) {
            Some(Owner::Host) => {}
            Some(Owner::StaticPod) if name != KUBELET => {}
            _ => continue,
        }
        let Ok(raw) = File::open(dir.join("cmdline")).and_then(|f| read_bounded(f, MAX_PROC))
        else {
            continue;
        };
        let mut argv = raw
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned());
        let program = argv.next().unwrap_or_default();
        if program.rsplit('/').next() != Some(name) {
            continue;
        }
        if found.is_some() {
            return Err(MANY);
        }
        let mut args: Vec<String> = argv.collect();
        if args.last().is_some_and(String::is_empty) {
            args.pop();
        }
        let started = proc.stat().ok().and_then(|s| start_ticks(&s));
        let (Ok(root), Some(ticks)) = (proc.open_root(), started) else {
            return Err("its process could not be read");
        };
        found = Some(Process {
            dir,
            root,
            args: Args(args),
            started: start_unix_nanos(ticks),
        });
    }
    Ok(found)
}

/// `over` on top of `base`, as the kubelet merges its drop-in files.
fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                merge(b.entry(k).or_insert(Value::Null), v);
            }
        }
        (b, o) => *b = o,
    }
}

/// The kubelet's config file and its drop-ins. `None` without a config file:
/// the defaults then differ.
fn kubelet_config(p: &Process) -> Result<Option<Value>, Unread> {
    let (file, drop_ins) = (p.args.text("config"), p.args.text("config-dir"));
    let Some(file) = file else {
        return match drop_ins {
            None => Ok(None),
            Some(_) => Err(UNREADABLE),
        };
    };
    let mut config = p.config(file)?;
    if let Some(dir) = drop_ins {
        for path in drop_in_files(p, dir)? {
            merge(&mut config, p.config(&path)?);
        }
    }
    Ok(Some(config))
}

/// The kubelet's drop-in files, in the order it applies them.
fn drop_in_files(p: &Process, dir: &str) -> Result<Vec<String>, Unread> {
    // Listed through the open handle, so it cannot lead out of the root.
    let handle = p.look(dir).map_err(|_| UNREADABLE)?;
    let listed = std::fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))
        .map_err(|_| UNREADABLE)?;
    let mut names = vec![];
    for e in listed {
        let e = e.map_err(|_| UNREADABLE)?;
        // The kubelet also reads those in folders below it.
        if e.file_type().map_or(true, |t| t.is_dir()) || names.len() >= MAX_DROP_INS {
            return Err("its drop-in config files are laid out in a way that is not read");
        }
        let name = e.file_name().into_string().map_err(|_| UNREADABLE)?;
        if name.ends_with(".conf") {
            names.push(name);
        }
    }
    names.sort();
    let dir = dir.trim_end_matches('/');
    Ok(names.iter().map(|n| format!("{dir}/{n}")).collect())
}

fn kubelet(p: &Process) -> Results {
    let config = kubelet_config(p);
    let empty = Value::Object(Map::new());
    // A flag wins over the file. Without either, the defaults: strict ones
    // when there is a config file, the old open ones when there is not.
    let (file, why, strict) = match &config {
        Ok(Some(c)) => (c, None, true),
        Ok(None) => (&empty, None, false),
        Err(e) => (&empty, Some(*e), true),
    };
    let decide = |flag: Option<Outcome>, from_file: &dyn Fn() -> Outcome| {
        flag.unwrap_or_else(|| why.map_or_else(from_file, unknown))
    };
    let odd = || unknown("the setting has a value that is not understood");
    let default_or = |v: &Value, strict_default: Outcome, open_default: Outcome| {
        v.is_null()
            .then_some(if strict { strict_default } else { open_default })
    };

    let anonymous = |on: bool| {
        if on {
            fail("requests without credentials are accepted")
        } else {
            pass("requests without credentials are refused")
        }
    };
    let anonymous_flag = match p.args.switch("anonymous-auth") {
        Ok(v) => v.map(anonymous),
        Err(()) => Some(odd()),
    };

    let mode = |m: &str| match m {
        "Webhook" => pass("the API server is asked whether a request is allowed"),
        "AlwaysAllow" => fail("every authenticated request is allowed"),
        _ => odd(),
    };

    let port = |n: i64| {
        if n == 0 {
            pass("the read-only port is off")
        } else {
            fail("the unauthenticated read-only port is on")
        }
    };
    let port_flag = p
        .args
        .text("read-only-port")
        .map(|v| v.parse().map_or_else(|_| odd(), port));

    let ca = |set: bool| {
        if set {
            pass("client certificates are checked against a CA")
        } else {
            fail("no CA is set to check client certificates")
        }
    };

    Results::from([
        (
            "kubeletAnonymousAuth",
            decide(anonymous_flag, &|| {
                let v = &file["authentication"]["anonymous"]["enabled"];
                default_or(v, anonymous(false), anonymous(true))
                    .unwrap_or_else(|| v.as_bool().map_or_else(odd, anonymous))
            }),
        ),
        (
            "kubeletAuthorization",
            decide(p.args.text("authorization-mode").map(mode), &|| {
                let v = &file["authorization"]["mode"];
                default_or(v, mode("Webhook"), mode("AlwaysAllow"))
                    .unwrap_or_else(|| v.as_str().map_or_else(odd, mode))
            }),
        ),
        (
            "kubeletReadOnlyPort",
            decide(port_flag, &|| {
                let v = &file["readOnlyPort"];
                default_or(v, port(0), port(10255))
                    .unwrap_or_else(|| v.as_i64().map_or_else(odd, port))
            }),
        ),
        (
            "kubeletClientCA",
            decide(p.args.text("client-ca-file").map(|_| ca(true)), &|| {
                let v = &file["authentication"]["x509"]["clientCAFile"];
                ca(v.as_str().is_some_and(|s| !s.is_empty()))
            }),
        ),
        ("kubeletFiles", kubelet_files(p)),
    ])
}

#[cfg(not(test))]
fn root_uid() -> u32 {
    0
}
/// Tests make the files, and may not run as root.
#[cfg(test)]
fn root_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

/// Whether anyone but root can read the kubeconfig or change its config,
/// drop-in files and their folder included.
fn kubelet_files(p: &Process) -> Outcome {
    let mut files = vec![];
    if let Some(f) = p.args.text("kubeconfig") {
        files.push((f.to_string(), 0o077));
    }
    if let Some(f) = p.args.text("config") {
        files.push((f.to_string(), 0o022));
    }
    let mut unread = None;
    if let Some(dir) = p.args.text("config-dir") {
        files.push((dir.to_string(), 0o022));
        match drop_in_files(p, dir) {
            Ok(l) => files.extend(l.into_iter().map(|f| (f, 0o022))),
            Err(e) => unread = Some(e),
        }
    }
    if files.is_empty() {
        return unknown("its arguments name no config file or kubeconfig");
    }
    for (path, denied) in files {
        match p.look(&path).and_then(|f| f.metadata()) {
            Ok(m) if m.uid() == root_uid() && m.mode() & denied == 0 => {}
            Ok(_) if denied == 0o022 => {
                return fail("users other than root can change its config files")
            }
            Ok(_) => return fail("users other than root can read or change its kubeconfig"),
            Err(_) => unread = Some("one of its files could not be read"),
        }
    }
    unread.map_or_else(
        || pass("only root can change its files or read its kubeconfig"),
        unknown,
    )
}

fn api_server(p: &Process) -> Results {
    let a = &p.args;
    let odd = || unknown("the setting has a value that is not understood");
    let set = |flag: &str| a.text(flag).is_some();

    let anonymous = match a.switch("anonymous-auth") {
        Ok(Some(false)) => pass("requests without credentials are refused"),
        Ok(Some(true)) => fail("requests without credentials are accepted"),
        Ok(None) if set("authentication-config") => {
            unknown("set in the authentication config file, which is not read")
        }
        Ok(None) => fail("requests without credentials are accepted, which is the default"),
        Err(()) => odd(),
    };

    let judge = |modes: &[&str]| {
        if modes.contains(&"AlwaysAllow") {
            fail("every request is allowed")
        } else if !modes.contains(&"RBAC") {
            fail("RBAC is not used")
        } else if !modes.contains(&"Node") {
            fail("kubelets are not limited to what their node needs")
        } else {
            pass("RBAC and Node authorization are used")
        }
    };
    let authorization = match a.text("authorization-config") {
        Some(path) => match p.config(path) {
            Ok(c) => match c["authorizers"].as_array() {
                Some(l) => judge(
                    &l.iter()
                        .filter_map(|x| x["type"].as_str())
                        .collect::<Vec<_>>(),
                ),
                None => odd(),
            },
            Err(e) => unknown(e),
        },
        None if set("authorization-mode") => judge(&a.list("authorization-mode")),
        None => fail("every request is allowed, which is the default"),
    };

    let sink = set("audit-log-path") || set("audit-webhook-config-file");
    let audit = match (sink, set("audit-policy-file")) {
        (true, true) => {
            pass("requests are recorded by an audit policy, whose rules are not judged")
        }
        (true, false) => fail("no audit policy is set, so nothing is recorded"),
        (false, _) => fail("requests are not recorded"),
    };

    let encryption = if set("encryption-provider-config") {
        unknown("an encryption config is set, but it holds keys and is not read")
    } else {
        fail("Secrets are not encrypted by the API server before they are stored")
    };

    let restriction = if a
        .list("disable-admission-plugins")
        .contains(&"NodeRestriction")
        || !a
            .list("enable-admission-plugins")
            .contains(&"NodeRestriction")
    {
        fail("a kubelet can change other nodes and their pods")
    } else {
        pass("a kubelet can change only its own node and pods")
    };

    let kubelet_ca = if set("kubelet-certificate-authority") {
        pass("kubelet certificates are checked")
    } else {
        fail("kubelet certificates are not checked, so one could be impersonated")
    };

    Results::from([
        ("apiServerAnonymousAuth", anonymous),
        ("apiServerAuthorization", authorization),
        ("apiServerAuditLog", audit),
        ("apiServerEncryption", encryption),
        ("apiServerNodeRestriction", restriction),
        ("apiServerKubeletCA", kubelet_ca),
    ])
}

/// Whether a component listens on the node itself only.
fn local_only(a: &Args) -> Outcome {
    match a.text("bind-address") {
        Some("127.0.0.1" | "::1" | "localhost") => pass("it listens on the node itself only"),
        Some(_) => fail("it listens on the network"),
        None => fail("it listens on every address, which is the default"),
    }
}

fn controller_manager(p: &Process) -> Results {
    let own = match p.args.switch("use-service-account-credentials") {
        Ok(Some(true)) => pass("each controller uses its own ServiceAccount"),
        Ok(_) => fail("all controllers share one identity"),
        Err(()) => unknown("the setting has a value that is not understood"),
    };
    Results::from([
        ("controllerManagerServiceAccounts", own),
        ("controllerManagerBindAddress", local_only(&p.args)),
    ])
}

fn etcd(p: &Process) -> Results {
    // With a config file, etcd ignores its flags. Each flag can also be set
    // in the environment, of which only the names are looked at.
    let elsewhere = p.args.get("config-file").is_some();
    let environment = File::open(p.dir.join("environ")).and_then(|f| read_bounded(f, MAX_PROC));
    let check = |flag: &str, yes: &str, no: &str| {
        if elsewhere {
            return unknown("it is set up by a config file, which is not read");
        }
        match p.args.switch(flag) {
            Ok(Some(true)) => pass(yes),
            Ok(Some(false)) => fail(no),
            Err(()) => unknown("the setting has a value that is not understood"),
            Ok(None) => {
                let name = format!("ETCD_{}=", flag.replace('-', "_").to_uppercase());
                match &environment {
                    Ok(e) if !e.split(|b| *b == 0).any(|v| v.starts_with(name.as_bytes())) => {
                        fail(no)
                    }
                    Ok(_) => unknown("set in its environment, which is not read"),
                    Err(_) => unknown("its environment could not be read"),
                }
            }
        }
    };
    Results::from([
        (
            "etcdClientAuth",
            check(
                "client-cert-auth",
                "clients need a certificate",
                "clients do not need a certificate",
            ),
        ),
        (
            "etcdPeerAuth",
            check(
                "peer-client-cert-auth",
                "other etcd members need a certificate",
                "other etcd members do not need a certificate",
            ),
        ),
    ])
}

/// The checks of one component, for when it runs but could not be read.
fn ids(component: &str) -> &'static [&'static str] {
    match component {
        KUBELET => &[
            "kubeletAnonymousAuth",
            "kubeletAuthorization",
            "kubeletReadOnlyPort",
            "kubeletClientCA",
            "kubeletFiles",
        ],
        API_SERVER => &[
            "apiServerAnonymousAuth",
            "apiServerAuthorization",
            "apiServerAuditLog",
            "apiServerEncryption",
            "apiServerNodeRestriction",
            "apiServerKubeletCA",
        ],
        CONTROLLER_MANAGER => &[
            "controllerManagerServiceAccounts",
            "controllerManagerBindAddress",
        ],
        SCHEDULER => &["schedulerBindAddress"],
        ETCD => &["etcdClientAuth", "etcdPeerAuth"],
        _ => &[],
    }
}

pub fn inspect(host_proc: &Path, node_name: &str) -> Report {
    let mut report = Report {
        node_name: node_name.to_string(),
        components: vec![],
        checks: Results::new(),
    };
    for name in COMPONENTS {
        let results = match find(host_proc, name) {
            Ok(Some(p)) => match name {
                KUBELET => kubelet(&p),
                API_SERVER => api_server(&p),
                CONTROLLER_MANAGER => controller_manager(&p),
                SCHEDULER => Results::from([("schedulerBindAddress", local_only(&p.args))]),
                _ => etcd(&p),
            },
            Err(e) => ids(name).iter().map(|i| (*i, unknown(e))).collect(),
            // Every node has a kubelet. k3s and MicroK8s run it, and the
            // control plane, inside a program of their own.
            Ok(None) if name == KUBELET => {
                let why = unknown("no kubelet process was found on the node");
                ids(name).iter().map(|i| (*i, why.clone())).collect()
            }
            Ok(None) => continue,
        };
        if results.values().any(|o| o.status != "unknown") {
            report.components.push(name);
        }
        report.checks.extend(results);
    }
    report
}

/// Report now and every half hour. Off unless `NODE_CHECKS_ENABLED`.
pub async fn keep_reporting(node_name: String, broker_url: String) {
    let on = std::env::var("NODE_CHECKS_ENABLED").unwrap_or_default();
    if !matches!(on.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on") {
        return;
    }
    let host_proc = crate::compute_config::ComputeConfig::from_env().host_proc;
    let url = format!("{}/node/checks", broker_url.trim_end_matches('/'));
    loop {
        let (proc, node) = (host_proc.clone(), node_name.clone());
        match tokio::task::spawn_blocking(move || inspect(&proc, &node)).await {
            Ok(report) => post(&url, &report).await,
            Err(e) => warn!(error = %e, "node checks failed"),
        }
        tokio::time::sleep(REPORT_INTERVAL).await;
    }
}

async fn post(url: &str, report: &Report) {
    // The broker may still be starting.
    for wait in [5, 30, 120, 0] {
        match crate::client::from_this_node(crate::client::http_client().post(url))
            .json(report)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                debug!(checks = report.checks.len(), "node checks reported");
                return;
            }
            Ok(r) if r.status().is_client_error() => {
                warn!(status = %r.status(), "broker refused the node checks: it may be too old, or need the ingest token");
                return;
            }
            Ok(r) => debug!(status = %r.status(), "broker did not take the node checks"),
            Err(e) => debug!(error = %e, "could not send the node checks"),
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    warn!("node checks were not delivered; trying again in half an hour");
}

#[cfg(test)]
#[path = "node_checks_tests.rs"]
mod tests;
