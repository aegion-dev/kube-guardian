//! Exec guard (`EXEC_GUARD`: off | audit | block, default off): reports, or
//! refuses to start, a program the container's image did not ship. What
//! counts as one, and what cannot be recognised, is in
//! `src/bpf/exec_guard.bpf.c`.
//!
//! The probe judges the pods in its list ([`crate::watched_pods`]), so what
//! runs before is a pod's containers already running when the Controller
//! started. Whenever the Controller does not run, nothing is refused.

use crate::bpf::kernel_can_fentry;
use crate::runtime_inventory::{classify, Origin, RuntimeEventData};
use crate::watched_pods::{self, counters, Config, Feature, Mode};
use chrono::Utc;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapHandle, OpenObject, RingBufferBuilder};
use serde::Serialize;
use std::mem::MaybeUninit;
use std::sync::atomic::Ordering;
use std::sync::LazyLock;
use tracing::{error, info, warn};

pub mod exec_guard_skel {
    include!(concat!(env!("OUT_DIR"), "/exec_guard.skel.rs"));
}
use exec_guard_skel::{ExecGuardSkel, ExecGuardSkelBuilder};

pub const MODE_ENV: &str = "EXEC_GUARD";
/// Comma-separated; empty means every namespace that is not excluded.
pub const NAMESPACES_ENV: &str = "EXEC_GUARD_NAMESPACES";
/// `off`, `audit` or `block` on a pod: instead of the node's mode, also in a
/// namespace [`NAMESPACES_ENV`] leaves out. Does nothing with the guard off.
pub const ANNOTATION: &str = "kguardian.dev/exec-guard";

const EXEC_SYMBOL: &str = "security_bprm_check";
const MMAP_SYMBOL: &str = "security_mmap_file";
pub(crate) static GUARD: LazyLock<Feature<Sighting>> = LazyLock::new(|| {
    let env = |name| std::env::var(name).ok();
    Feature::new(
        "exec guard",
        "runtime/guard",
        "guarded",
        Mode::as_str,
        config(env(MODE_ENV).as_deref(), env(NAMESPACES_ENV).as_deref()),
    )
});

fn config(mode: Option<&str>, namespaces: Option<&str>) -> Config {
    Config::from_values(ANNOTATION, &[Mode::Audit, Mode::Block], mode, namespaces)
}

/// Keep in sync with `struct guard_event` in the probe.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GuardEventData {
    pub file: RuntimeEventData,
    pub count: u64,
    pub blocked: u32,
    pub why: u32,
    pub comm: [u8; 16],
}

const WHY_DEV: u32 = 3;
const WHY_OWN_MOUNT: u32 = 4;

/// What happened, in the words of the log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sighting {
    #[serde(skip)]
    pub container: Option<String>,
    pub path: String,
    pub origin: &'static str,
    pub blocked: bool,
    /// Started by the dynamic loader (`ld.so <path>`), not on its own.
    pub by_loader: bool,
    /// Name of the process that tried.
    pub process: String,
    /// Times since the last report of this file. What follows within ten
    /// seconds of a report and is not tried again later is not reported.
    pub count: u64,
}

impl watched_pods::Sighting for Sighting {
    type Key = (String, bool, bool);
    fn key(&self) -> Self::Key {
        (self.path.clone(), self.blocked, self.by_loader)
    }
    fn container(&self) -> &str {
        self.container.as_deref().unwrap_or_default()
    }
    fn count(&mut self) -> &mut u64 {
        &mut self.count
    }
}

impl GuardEventData {
    pub fn read(data: &[u8]) -> Option<Self> {
        (data.len() >= std::mem::size_of::<Self>())
            .then(|| unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) })
    }

    pub fn sighting(&self) -> Sighting {
        let (path, _) = self.file.path();
        let origin = match self.why {
            WHY_DEV => "dev",
            WHY_OWN_MOUNT => "ownMount",
            _ => match classify(self.file.fs_magic, self.file.nlink, self.file.upper, &path) {
                Origin::Memfd => "memfd",
                Origin::WritableLayer => "writableLayer",
                _ => "deleted",
            },
        };
        let end = self.comm.iter().position(|b| *b == 0).unwrap_or(16);
        Sighting {
            container: self.file.container_id(),
            path,
            origin,
            blocked: self.blocked != 0,
            by_loader: self.file.kind == crate::runtime_inventory::KIND_LIB,
            process: String::from_utf8_lossy(&self.comm[..end]).into_owned(),
            count: self.count,
        }
    }
}

/// The loaded probe. Dropping the links ends all judging.
pub(crate) struct Loaded<'a> {
    pub skel: ExecGuardSkel<'a>,
    _links: [libbpf_rs::Link; 2],
}

/// Both hooks or none: without the second, `ld.so <file>` gets around the
/// first, and a guard that says it is on should not have that gap.
pub(crate) fn load(storage: &mut MaybeUninit<OpenObject>) -> Result<Loaded<'_>, String> {
    for symbol in [EXEC_SYMBOL, MMAP_SYMBOL] {
        if !kernel_can_fentry(symbol) {
            return Err(format!("this kernel has no {symbol} to attach to"));
        }
    }
    let skel = ExecGuardSkelBuilder::default()
        .open(storage)
        .and_then(OpenSkel::load)
        .map_err(|e| format!("load: {e}"))?;
    let _links = [
        skel.progs
            .guard_exec
            .attach()
            .map_err(|e| format!("attach {EXEC_SYMBOL}: {e}"))?,
        skel.progs
            .guard_mmap
            .attach()
            .map_err(|e| format!("attach {MMAP_SYMBOL}: {e}"))?,
    ];
    Ok(Loaded { skel, _links })
}

/// The probe's counters: tasks whose pod it could not work out (allowed), and
/// reports it could not send.
pub(crate) fn stats(skel: &ExecGuardSkel) -> [u64; 2] {
    counters(&skel.maps.guard_stats)
}

fn log(ev: &GuardEventData) {
    let s = ev.sighting();
    GUARD.waiting().add(
        &GUARD.registry(),
        ev.file.generation,
        s.clone(),
        Utc::now().naive_utc(),
    );
    let reg = GUARD.registry();
    let pod = reg.pods.get(&ev.file.generation).map(|g| &g.pod);
    let id = s.container.as_deref().unwrap_or_default();
    let container = pod
        .and_then(|p| p.containers.get(id))
        .map_or(id, |c| c.name.as_str());
    // Paths and process names are the container's own words: `?` escapes them.
    warn!(
        namespace = pod.map_or("", |p| p.namespace.as_str()),
        pod = pod.map_or("", |p| p.pod_name.as_str()),
        container,
        path = ?s.path,
        origin = s.origin,
        process = ?s.process,
        by_loader = s.by_loader,
        count = s.count,
        "exec guard: {} a program the image did not ship",
        if s.blocked { "blocked" } else { "would block" },
    );
}

/// The `exec-guard` subsystem. Ends at once with the guard off, or when this
/// kernel cannot carry it: the rest of the Controller is worth keeping.
pub async fn run() -> Result<(), crate::Error> {
    if !GUARD.on() {
        info!("exec guard off");
        return Ok(());
    }
    tokio::spawn(GUARD.report());
    let ended = tokio::task::spawn_blocking(guard)
        .await
        .map_err(|e| crate::Error::Custom(format!("exec guard: {e}")))?;
    GUARD.available.store(false, Ordering::Relaxed);
    ended
}

fn guard() -> Result<(), crate::Error> {
    let failed = |e: libbpf_rs::Error| crate::Error::Custom(format!("exec guard: {e}"));
    let mut storage = MaybeUninit::uninit();
    let loaded = match load(&mut storage) {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "exec guard not available on this node: nothing is reported or blocked");
            return Ok(());
        }
    };
    // The type the layer of a file is read from. Only missing when overlayfs
    // is a module without BTF; its functions then cannot be traced either.
    let whole = kernel_can_fentry("ovl_open");
    if !whole {
        warn!("exec guard: no type information for overlayfs; programs in a container's writable layer are not recognised on this node");
    }
    let mut rb = RingBufferBuilder::new();
    rb.add(&loaded.skel.maps.guard_events, |data: &[u8]| {
        if let Some(ev) = GuardEventData::read(data) {
            log(&ev);
        }
        0
    })
    .map_err(failed)?;
    let rb = rb.build().map_err(failed)?;
    GUARD
        .registry()
        .attach(MapHandle::try_from(&loaded.skel.maps.guard_modes).map_err(failed)?);
    GUARD.available.store(whole, Ordering::Relaxed);
    info!(
        mode = GUARD.config.mode.as_str(),
        namespaces = ?GUARD.config.namespaces,
        pods = GUARD.registry().pods.values().filter(|p| p.mode != Mode::Off).count(),
        "exec guard on"
    );

    GUARD.poll(&rb, || stats(&loaded.skel)).map_err(failed)
}

#[cfg(test)]
#[path = "exec_guard_tests.rs"]
pub(crate) mod tests;
