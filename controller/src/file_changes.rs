//! File changes (`FILE_CHANGES`: off | on, default off): reports a container
//! that writes, replaces, removes or links one of the files under [`PATHS`],
//! or changes who may use it. Nothing is refused. How a file is recognised, and
//! what is not seen, is in `src/bpf/file_changes.bpf.c`.
//!
//! The probe looks at the pods in its list ([`crate::watched_pods`]).

use crate::bpf::kernel_can_fentry;
use crate::early_capture::container_id_from_segment;
use crate::runtime_inventory::{c_str, decode_path};
use crate::watched_pods::{self, counters, Config, Feature, Mode};
use chrono::Utc;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, MapHandle, OpenObject, RingBufferBuilder};
use serde::Serialize;
use std::collections::BTreeMap;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;
use tracing::{error, info, warn};

pub mod file_changes_skel {
    include!(concat!(env!("OUT_DIR"), "/file_changes.skel.rs"));
}
use file_changes_skel::{FileChangesSkel, FileChangesSkelBuilder};

pub const MODE_ENV: &str = "FILE_CHANGES";
/// Comma-separated; empty means every namespace that is not excluded.
pub const NAMESPACES_ENV: &str = "FILE_CHANGES_NAMESPACES";
/// Comma-separated: watched besides [`PATHS`].
pub const PATHS_ENV: &str = "FILE_CHANGES_PATHS";
/// `off` or `on` on a pod: instead of the node's setting, also in a namespace
/// [`NAMESPACES_ENV`] leaves out. Does nothing with the feature off.
pub const ANNOTATION: &str = "kguardian.dev/file-changes";

/// Watched, each with everything below it. `*` is any one name. By kind, which
/// is what the Broker is told too.
pub const PATHS: &[(&str, &[&str])] = &[
    // Programs and libraries.
    (
        "programs",
        &[
            "/bin",
            "/sbin",
            "/lib",
            "/lib32",
            "/lib64",
            "/libx32",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/usr/lib32",
            "/usr/lib64",
            "/usr/libx32",
            "/usr/libexec",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/lib",
            "/usr/local/lib32",
            "/usr/local/lib64",
            "/etc/alternatives",
            "/etc/ld.so.preload",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/ld.so.cache",
        ],
    ),
    // Who may log in, and as whom.
    (
        "logins",
        &[
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/pam.conf",
            "/etc/pam.d",
            "/etc/security",
            "/etc/ssh",
            "/root/.ssh",
            "/home/*/.ssh",
        ],
    ),
    // Whom to trust, and where names lead.
    (
        "trust",
        &[
            "/etc/ssl",
            "/etc/pki",
            "/etc/ca-certificates",
            "/etc/ca-certificates.conf",
            "/usr/share/ca-certificates",
            "/usr/local/share/ca-certificates",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
        ],
    ),
    // What runs by itself.
    (
        "startup",
        &[
            "/etc/crontab",
            "/etc/anacrontab",
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/etc/crontabs",
            "/var/spool/cron",
            "/etc/init.d",
            "/etc/rc.local",
            "/etc/inittab",
            "/etc/systemd",
            "/etc/profile",
            "/etc/profile.d",
            "/etc/environment",
            "/etc/bash.bashrc",
            "/etc/bashrc",
            "/root/.bashrc",
            "/root/.bash_profile",
            "/root/.profile",
            "/home/*/.bashrc",
            "/home/*/.bash_profile",
            "/home/*/.profile",
        ],
    ),
];
/// A path of the setting, or a directory above watched ones. In the probe a
/// kind is its place in [`PATHS`] and one, and this is 0.
const OTHER: &str = "other";

fn kind_name(kind: u32) -> &'static str {
    let at = (kind as usize).checked_sub(1);
    at.and_then(|i| PATHS.get(i))
        .map_or(OTHER, |(name, _)| name)
}

/// Names in a watched path are compared up to here (`KG_NAME` in the probe,
/// with its NUL).
const MAX_NAME: usize = 31;
const MAX_EXTRA_PATHS: usize = 100;
const MAX_EXTRA_DEPTH: usize = 16;

pub(crate) static CHANGES: LazyLock<Feature<Change>> = LazyLock::new(|| {
    let env = |name| std::env::var(name).ok();
    Feature::new(
        "file changes",
        "runtime/files",
        "watched",
        mode_name,
        config(env(MODE_ENV).as_deref(), env(NAMESPACES_ENV).as_deref()),
    )
});

fn config(mode: Option<&str>, namespaces: Option<&str>) -> Config {
    Config::from_values(ANNOTATION, &[Mode::On], mode, namespaces)
}

/// This kernel only shows files being opened for writing.
static WRITES_ONLY: AtomicBool = AtomicBool::new(false);

fn mode_name(_: Mode) -> &'static str {
    if WRITES_ONLY.load(Ordering::Relaxed) {
        "writesOnly"
    } else {
        "on"
    }
}

// ---- The watched paths ---------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Node {
    /// The kind of file it and everything below it is.
    watched: Option<u32>,
    below: BTreeMap<String, Node>,
}

impl Node {
    fn add(&mut self, path: &str, kind: u32) {
        let mut at = self;
        for name in path.split('/').filter(|n| !n.is_empty()) {
            at = at.below.entry(name.to_string()).or_default();
        }
        at.watched = at.watched.or(Some(kind));
    }

    fn merge(&mut self, other: &Node) {
        self.watched = self.watched.or(other.watched);
        for (name, node) in &other.below {
            self.below.entry(name.clone()).or_default().merge(node);
        }
    }

    /// The probe takes a listed name before `*`: what is below `*` must be
    /// below each of the others too.
    fn spread(&mut self) {
        if let Some(any) = self.below.get("*").cloned() {
            for (_, node) in self.below.iter_mut().filter(|(n, _)| *n != "*") {
                node.merge(&any);
            }
        }
        self.below.values_mut().for_each(Node::spread);
    }

    fn number(&self, own: u32, next: &mut u32, out: &mut Vec<(u32, String, u32)>) {
        for (name, node) in &self.below {
            *next += 1;
            let n = *next;
            let watched = node.watched.map_or(0, |k| WATCHED | k << KIND_SHIFT);
            out.push((own, name.clone(), n | watched));
            node.number(n, next, out);
        }
    }
}

/// Keep in sync with `KG_ROOT` and `KG_WATCHED` in the probe.
const ROOT: u32 = 1;
const WATCHED: u32 = 1 << 31;
const KIND_SHIFT: u32 = 24;
/// `change_tree` in the probe has room for more.
const MAX_TREE: usize = 4_000;

/// The setting's paths; those the probe cannot compare are left out, with why.
fn extra_paths(value: &str) -> (Vec<String>, Vec<String>) {
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for p in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let names: Vec<&str> = p.split('/').filter(|n| !n.is_empty()).collect();
        let why = if !p.starts_with('/') || names.is_empty() {
            "is not an absolute path below /"
        } else if names.iter().any(|n| *n == "." || *n == "..") {
            "has . or .. in it"
        } else if names.iter().any(|n| n.len() > MAX_NAME) {
            "has a name longer than 31 bytes"
        } else if names.iter().any(|n| n.contains('*') && *n != "*") {
            "has a * that is not a whole name"
        } else if names.len() > MAX_EXTRA_DEPTH {
            "is more than 16 directories deep"
        } else if good.len() >= MAX_EXTRA_PATHS {
            "is one too many"
        } else {
            good.push(p.to_string());
            continue;
        };
        bad.push(format!("{p:?} {why}"));
    }
    (good, bad)
}

/// (directory, name, what is there) for the probe's `change_tree`.
fn tree(extra: &[String]) -> Vec<(u32, String, u32)> {
    let mut root = Node::default();
    for ((_, paths), kind) in PATHS.iter().zip(1..) {
        paths.iter().for_each(|p| root.add(p, kind));
    }
    extra.iter().for_each(|p| root.add(p, 0));
    root.spread();
    let mut out = Vec::new();
    root.number(ROOT, &mut ROOT.clone(), &mut out);
    out
}

fn write_tree(skel: &FileChangesSkel, extra: &[String]) -> Result<(), libbpf_rs::Error> {
    let mut all = tree(extra);
    if all.len() > MAX_TREE {
        error!("file changes: the paths of the setting are not watched: with every name in place of their * they are too many");
        all = tree(&[]);
    }
    for (node, name, value) in all {
        let mut key = [0u8; 36];
        key[..4].copy_from_slice(&node.to_ne_bytes());
        key[4..4 + name.len()].copy_from_slice(name.as_bytes());
        let map = &skel.maps.change_tree;
        map.update(&key, &value.to_ne_bytes(), MapFlags::ANY)?;
    }
    Ok(())
}

// ---- Events --------------------------------------------------------------

/// Keep in sync with `struct change_event` in the probe.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChangeEventData {
    pub cgroup_id: u64,
    pub count: u64,
    pub generation: u32,
    pub op: u32,
    pub pid: u32,
    pub ncomp: u32,
    pub complete: u32,
    pub path_len: u32,
    pub kind: u32,
    pub more: u32,
    pub comm: [u8; 16],
    pub container: [u8; 128],
    pub path: [u8; 1280],
}

/// A change to a file, as `POST /runtime/files` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    #[serde(skip)]
    pub container: Option<String>,
    pub path: String,
    /// What the file is for: a kind of [`PATHS`], or `other`.
    pub kind: &'static str,
    /// `write` (opened for writing), `create` (or moved to this name),
    /// `delete`, `rename` (moved away), `replace` (by moving another there),
    /// `permissions` (mode or owner) or `link` (given a second name).
    pub change: &'static str,
    /// Name of the process that did it.
    pub process: String,
    /// Times since the last report of the same.
    pub count: u64,
}

impl watched_pods::Sighting for Change {
    type Key = (String, &'static str);
    fn key(&self) -> Self::Key {
        (self.path.clone(), self.change)
    }
    fn group(&self) -> &'static str {
        self.kind
    }
    fn container(&self) -> &str {
        self.container.as_deref().unwrap_or_default()
    }
    fn count(&mut self) -> &mut u64 {
        &mut self.count
    }
}

impl ChangeEventData {
    pub fn read(data: &[u8]) -> Option<Self> {
        (data.len() >= std::mem::size_of::<Self>())
            .then(|| unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) })
    }

    pub fn change(&self) -> Option<Change> {
        let change = match self.op {
            1 => "write",
            2 => "create",
            3 => "delete",
            4 => "rename",
            5 => "replace",
            6 => "permissions",
            7 => "link",
            _ => return None,
        };
        let (mut path, whole) = decode_path(&self.path, self.ncomp, self.complete != 0);
        let kind = kind_name(self.kind);
        if !whole {
            // Its end is what is known.
            path.insert_str(0, "...");
        }
        Some(Change {
            container: container_id_from_segment(&c_str(&self.container)),
            kind,
            path,
            change,
            process: c_str(&self.comm),
            count: self.count,
        })
    }
}

// ---- The probe -----------------------------------------------------------

/// The loaded probe. Dropping the links ends all watching.
pub(crate) struct Loaded<'a> {
    pub skel: FileChangesSkel<'a>,
    /// Only opens for writing: the kernel lacks the hooks for the others.
    pub writes_only: bool,
    _links: Vec<libbpf_rs::Link>,
}

const OPEN: &[&str] = &["security_file_open", "vfs_truncate"];
/// `security_path_*` needs `CONFIG_SECURITY_PATH`, which AppArmor and Landlock
/// turn on.
const OTHERS: &[&str] = &[
    "security_path_unlink",
    "security_path_rename",
    "security_path_link",
    "security_path_symlink",
    "security_path_chmod",
    "chown_common",
    "vfs_unlink",
    "vfs_rename",
    "vfs_link",
    "vfs_symlink",
    "notify_change",
];

pub(crate) fn load(storage: &mut MaybeUninit<OpenObject>) -> Result<Loaded<'_>, String> {
    let lacks = |of: &[&'static str]| of.iter().copied().find(|s| !kernel_can_fentry(s));
    if let Some(symbol) = lacks(OPEN) {
        return Err(format!("this kernel has no {symbol} to attach to"));
    }
    if let Some(symbol) = lacks(OTHERS) {
        warn!("file changes: this kernel has no {symbol} to attach to");
        return load_as(storage, true);
    }
    let mut first = MaybeUninit::uninit();
    match load_as(&mut first, false).map(drop) {
        Ok(()) => load_as(storage, false),
        Err(e) => {
            warn!(error = %e, "file changes: not all of the probe can be loaded");
            load_as(storage, true)
        }
    }
}

pub(crate) fn load_as(
    storage: &mut MaybeUninit<OpenObject>,
    writes_only: bool,
) -> Result<Loaded<'_>, String> {
    let mut open = FileChangesSkelBuilder::default()
        .open(storage)
        .map_err(|e| format!("open: {e}"))?;
    if writes_only {
        for mut prog in open.open_object_mut().progs_mut() {
            let name = prog.name().to_string_lossy().into_owned();
            prog.set_autoload(name == "change_open" || name == "change_truncate");
        }
    }
    let skel = open.load().map_err(|e| format!("load: {e}"))?;
    let mut links = Vec::new();
    {
        let p = &skel.progs;
        let writes = [&p.change_open, &p.change_truncate];
        // What is done before what is asked: nothing is noted that is not
        // looked at again.
        let others = [
            &p.changed_unlink,
            &p.changed_rename,
            &p.changed_link,
            &p.changed_symlink,
            &p.changed_permissions,
            &p.change_unlink,
            &p.change_rename,
            &p.change_link,
            &p.change_symlink,
            &p.change_chmod,
            &p.change_chown,
        ];
        let others = others.into_iter().filter(|_| !writes_only);
        for prog in writes.into_iter().chain(others) {
            let attached = prog.attach();
            links.push(attached.map_err(|e| format!("attach {:?}: {e}", prog.name()))?);
        }
    }
    Ok(Loaded {
        skel,
        writes_only,
        _links: links,
    })
}

/// The probe's counters: tasks whose pod it could not work out, and reports it
/// could not send.
pub(crate) fn stats(skel: &FileChangesSkel) -> [u64; 2] {
    counters(&skel.maps.change_stats)
}

fn log(ev: &ChangeEventData) {
    if ev.more != 0 {
        CHANGES.waiting().more.insert(ev.generation);
        return;
    }
    let Some(c) = ev.change() else {
        return;
    };
    let now = Utc::now().naive_utc();
    let mut waiting = CHANGES.waiting();
    let reg = CHANGES.registry();
    waiting.add(&reg, ev.generation, c.clone(), now);
    drop(waiting);
    let pod = reg.pods.get(&ev.generation).map(|g| &g.pod);
    let id = c.container.as_deref().unwrap_or_default();
    let container = pod
        .and_then(|p| p.containers.get(id))
        .map_or(id, |c| c.name.as_str());
    // Paths and process names are the container's own words: `?` escapes them.
    info!(
        namespace = pod.map_or("", |p| p.namespace.as_str()),
        pod = pod.map_or("", |p| p.pod_name.as_str()),
        container,
        path = ?c.path,
        change = c.change,
        process = ?c.process,
        count = c.count,
        "file changes: a container changed a watched file",
    );
}

/// The `file-changes` subsystem. Ends at once with the feature off, or when
/// this kernel cannot carry it: the rest of the Controller is worth keeping.
pub async fn run() -> Result<(), crate::Error> {
    if !CHANGES.on() {
        info!("file changes off");
        return Ok(());
    }
    tokio::spawn(CHANGES.report());
    let ended = tokio::task::spawn_blocking(watch)
        .await
        .map_err(|e| crate::Error::Custom(format!("file changes: {e}")))?;
    CHANGES.available.store(false, Ordering::Relaxed);
    ended
}

fn watch() -> Result<(), crate::Error> {
    let failed = |e: libbpf_rs::Error| crate::Error::Custom(format!("file changes: {e}"));
    let (extra, bad) = extra_paths(&std::env::var(PATHS_ENV).unwrap_or_default());
    for why in bad {
        error!("file changes: not watched: {why}");
    }
    let mut storage = MaybeUninit::uninit();
    let loaded = match load(&mut storage) {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "file changes not available on this node: nothing is reported");
            return Ok(());
        }
    };
    if loaded.writes_only {
        warn!("file changes: only opens for writing are seen on this node, not deletes, renames, links or permissions");
        WRITES_ONLY.store(true, Ordering::Relaxed);
    }
    if let Err(e) = write_tree(&loaded.skel, &extra) {
        error!(error = %e, "file changes not available on this node: nothing is reported");
        return Ok(());
    }
    let mut rb = RingBufferBuilder::new();
    rb.add(&loaded.skel.maps.change_events, |data: &[u8]| {
        if let Some(ev) = ChangeEventData::read(data) {
            log(&ev);
        }
        0
    })
    .map_err(failed)?;
    let rb = rb.build().map_err(failed)?;
    CHANGES
        .registry()
        .attach(MapHandle::try_from(&loaded.skel.maps.change_pods).map_err(failed)?);
    CHANGES.available.store(true, Ordering::Relaxed);
    info!(
        namespaces = ?CHANGES.config.namespaces,
        more_paths = ?extra,
        "file changes on"
    );
    CHANGES.poll(&rb, || stats(&loaded.skel)).map_err(failed)
}

#[cfg(test)]
#[path = "file_changes_tests.rs"]
mod tests;
