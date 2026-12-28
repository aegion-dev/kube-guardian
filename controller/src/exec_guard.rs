//! Exec guard (`EXEC_GUARD`: off | audit | block, default off): reports, or
//! refuses to start, a program the container's image did not ship. What
//! counts as one, and what cannot be recognised, is in
//! `src/bpf/exec_guard.bpf.c`.
//!
//! The probe judges a pod only while it is in the kernel's list of modes. The
//! pod watcher puts it there when it first sees the pod, before its
//! containers start, so what runs before that is a pod's containers already
//! running when the Controller started. Pods in excluded namespaces are never
//! listed. Whenever the Controller does not run, nothing is refused.

use crate::bpf::kernel_can_fentry;
use crate::runtime_inventory::{classify, pod_runtime, Origin, PodRuntime, RuntimeEventData};
use k8s_openapi::api::core::v1::Pod;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, MapHandle, OpenObject, RingBufferBuilder};
use std::collections::{HashMap, HashSet};
use std::mem::MaybeUninit;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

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
/// How often what the kernel could not judge or report is looked at.
const STATS_EVERY: Duration = Duration::from_secs(60);
const MAX_POLL_ERRORS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Audit,
    Block,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Mode::Off),
            "audit" => Some(Mode::Audit),
            "block" => Some(Mode::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Audit => "audit",
            Mode::Block => "block",
        }
    }

    /// Keep in sync with `guard_modes` in the probe.
    fn in_kernel(self) -> u32 {
        match self {
            Mode::Off => 0,
            Mode::Audit => 1,
            Mode::Block => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub namespaces: Vec<String>,
}

impl Config {
    /// A mode nobody knows is off: it must not refuse anything.
    pub fn from_values(mode: Option<&str>, namespaces: Option<&str>) -> Self {
        let mode = match mode.map(str::trim).filter(|m| !m.is_empty()) {
            None => Mode::Off,
            Some(m) => Mode::parse(m).unwrap_or_else(|| {
                error!("{MODE_ENV}={m:?} is not off, audit or block; the exec guard stays off");
                Mode::Off
            }),
        };
        let namespaces = namespaces
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .collect();
        Config { mode, namespaces }
    }

    /// The mode for a pod. `tracked`: its namespace is not excluded.
    fn mode_of(&self, pod: &Pod, tracked: bool) -> Mode {
        if self.mode == Mode::Off || !tracked {
            return Mode::Off;
        }
        let asked = pod
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANNOTATION))
            .and_then(|v| Mode::parse(v));
        if let Some(mode) = asked {
            return mode;
        }
        let ns = pod.metadata.namespace.as_deref().unwrap_or_default();
        if self.namespaces.is_empty() || self.namespaces.iter().any(|n| n == ns) {
            self.mode
        } else {
            Mode::Off
        }
    }
}

static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    Config::from_values(
        std::env::var(MODE_ENV).ok().as_deref(),
        std::env::var(NAMESPACES_ENV).ok().as_deref(),
    )
});

struct Guarded {
    pod: PodRuntime,
    mode: Mode,
    /// Under the generation of its own UID.
    own: bool,
    noted: Instant,
}

/// The pods to judge by generation, and the kernel's copy once it is loaded.
#[derive(Default)]
struct Registry {
    pods: HashMap<u32, Guarded>,
    kernel: Option<MapHandle>,
}

impl Registry {
    /// `own`: the generation is of the pod's UID. Any other comes from an
    /// annotation, and may not take the place of another pod.
    fn set(&mut self, generation: u32, pod: PodRuntime, mode: Mode, own: bool) {
        let taken = |b: &Guarded| b.pod.uid != pod.uid && (b.own || !own);
        if self.pods.get(&generation).is_some_and(taken) {
            return;
        }
        let guarded = Guarded {
            pod,
            mode,
            own,
            noted: Instant::now(),
        };
        let before = self.pods.insert(generation, guarded);
        if before.map(|b| b.mode) != Some(mode) {
            self.write(generation, mode);
        }
    }

    fn remove(&mut self, generation: u32, uid: &str) {
        if self.pods.get(&generation).is_none_or(|p| p.pod.uid != uid) {
            return;
        }
        if self.pods.remove(&generation).is_some() {
            if let Some(map) = &self.kernel {
                let _ = map.delete(&generation.to_ne_bytes());
            }
        }
    }

    fn write(&self, generation: u32, mode: Mode) {
        let Some(map) = &self.kernel else { return };
        if let Err(e) = map.update(
            &generation.to_ne_bytes(),
            &mode.in_kernel().to_ne_bytes(),
            MapFlags::ANY,
        ) {
            warn!(error = %e, "exec guard: a pod could not be listed and is not guarded");
        }
    }

    /// From here on `map` follows the registry.
    fn attach(&mut self, map: MapHandle) {
        self.kernel = Some(map);
        for (g, p) in &self.pods {
            self.write(*g, p.mode);
        }
    }
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Default::default);

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Guard a pod, or stop guarding it, as the settings say now. Called for every
/// event of a pod that holds an IP or will.
pub fn note_pod(pod: &Pod, tracked: bool) {
    if CONFIG.mode != Mode::Off {
        note(&mut registry(), &CONFIG, pod, tracked);
    }
}

fn note(reg: &mut Registry, config: &Config, pod: &Pod, tracked: bool) {
    let Some(rt) = pod_runtime(pod, None) else {
        return;
    };
    let mode = config.mode_of(pod, tracked);
    let gens = crate::runtime_inventory::generations(pod, &rt.uid);
    for (i, g) in gens.into_iter().enumerate() {
        if mode == Mode::Off {
            reg.remove(g, &rt.uid);
        } else {
            reg.set(g, rt.clone(), mode, i == 0);
        }
    }
}

/// Forget the pods that are not in `live`, the UIDs of a LIST from
/// `listed_at`. A pod noted since then can be newer than the list.
pub fn retain_pods(live: &HashSet<String>, listed_at: Instant) {
    if CONFIG.mode != Mode::Off {
        retain(&mut registry(), live, listed_at);
    }
}

fn retain(reg: &mut Registry, live: &HashSet<String>, listed_at: Instant) {
    let gone: Vec<(u32, String)> = reg
        .pods
        .iter()
        .filter(|(_, p)| !live.contains(&p.pod.uid) && p.noted < listed_at)
        .map(|(g, p)| (*g, p.pod.uid.clone()))
        .collect();
    for (g, uid) in gone {
        reg.remove(g, &uid);
    }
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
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
    [0u32, 1].map(|i| {
        skel.maps
            .guard_stats
            .lookup_percpu(&i.to_ne_bytes(), MapFlags::ANY)
            .ok()
            .flatten()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.get(..8)?.try_into().ok().map(u64::from_ne_bytes))
            .sum()
    })
}

fn log(ev: &GuardEventData) {
    let s = ev.sighting();
    let reg = registry();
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
    if CONFIG.mode == Mode::Off {
        info!("exec guard off");
        return Ok(());
    }
    tokio::task::spawn_blocking(guard)
        .await
        .map_err(|e| crate::Error::Custom(format!("exec guard: {e}")))?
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
    if !kernel_can_fentry("ovl_open") {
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
    registry().attach(MapHandle::try_from(&loaded.skel.maps.guard_modes).map_err(failed)?);
    info!(
        mode = CONFIG.mode.as_str(),
        namespaces = ?CONFIG.namespaces,
        pods = registry().pods.len(),
        "exec guard on"
    );

    let (mut errors, mut seen, mut looked) = (0, [0; 2], Instant::now());
    while !crate::bpf::ebpf_shutdown_requested() {
        match rb.poll(Duration::from_millis(500)) {
            Ok(()) => errors = 0,
            Err(e) => {
                errors += 1;
                debug!(error = %e, "exec guard: poll");
                if errors >= MAX_POLL_ERRORS {
                    return Err(failed(e));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        if looked.elapsed() >= STATS_EVERY {
            looked = Instant::now();
            let now = stats(&loaded.skel);
            if now != seen {
                warn!(
                    not_judged = now[0] - seen[0],
                    not_reported = now[1] - seen[1],
                    "exec guard: programs allowed because their pod could not be worked out, or reports lost"
                );
                seen = now;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "exec_guard_tests.rs"]
mod tests;
