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
//!
//! The Broker is told what was refused or reported every [`EVENTS_EVERY`], and
//! which workloads are guarded and how every [`STATE_EVERY`], also when this
//! node cannot guard them.

use crate::bpf::kernel_can_fentry;
use crate::runtime_inventory::{
    classify, generations, may_take, pod_runtime, Origin, PodRuntime, RuntimeEventData,
};
use chrono::{NaiveDateTime, Utc};
use k8s_openapi::api::core::v1::Pod;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, MapHandle, OpenObject, RingBufferBuilder};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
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
pub const EVENTS_EVERY: Duration = Duration::from_secs(10);
/// The Broker forgets a workload's mode after three of these.
pub const STATE_EVERY: Duration = Duration::from_secs(300);
/// Different programs waiting to be sent, and per container. A container can
/// make up any number of names; its first ones say enough.
const MAX_WAITING: usize = 1_000;
const MAX_WAITING_PER_CONTAINER: usize = 50;
/// Events per POST: with the longest paths well under what the Broker takes.
const MAX_EVENTS: usize = 100;
/// POSTs waiting for the Broker, and how often each is tried.
const MAX_UNSENT: usize = 20;
const MAX_TRIES: u32 = 60;
/// How long an event waits for its container's name.
const NAME_WAIT_SECS: i64 = 60;
/// How long a pod that is gone can still be named.
const GONE_KEPT: Duration = Duration::from_secs(300);
/// Workloads per POST.
const MAX_GUARDED: usize = 1_000;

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

/// With the mode in `guard_modes`: the pod has `hostUsers: false`.
const IN_USERNS: u32 = 4;

struct Guarded {
    pod: PodRuntime,
    mode: Mode,
    /// `IN_USERNS` or 0. A pod keeps it for life.
    userns: u32,
    noted: Instant,
    /// `pod` names the owning workload, not just the pod.
    resolved: bool,
    /// The kernel has the mode.
    listed: bool,
}

/// The pods to judge by generation, and the kernel's copy once it is loaded.
#[derive(Default)]
struct Registry {
    pods: HashMap<u32, Guarded>,
    /// Pods forgotten lately, whose reports may still be on their way.
    gone: HashMap<u32, (Guarded, Instant)>,
    kernel: Option<MapHandle>,
}

impl Registry {
    /// `Off` is remembered too: no other pod may then claim the generation.
    fn set(&mut self, generation: u32, mut pod: PodRuntime, mode: Mode, userns: u32) {
        let holder = self.pods.get(&generation).map(|b| b.pod.uid.as_str());
        if holder.is_some_and(|h| !may_take(generation, h, &pod.uid)) {
            return;
        }
        let before = self.pods.get(&generation).filter(|b| b.pod.uid == pod.uid);
        let changed = before.is_none_or(|b| b.mode != mode || !b.listed);
        let resolved = before.is_some_and(|b| b.resolved);
        if let Some(b) = before.filter(|b| b.resolved) {
            pod.workload_kind.clone_from(&b.pod.workload_kind);
            pod.workload_name.clone_from(&b.pod.workload_name);
        }
        let guarded = Guarded {
            pod,
            mode,
            userns,
            noted: Instant::now(),
            resolved,
            listed: !changed || self.write(generation, mode, userns),
        };
        self.pods.insert(generation, guarded);
    }

    fn remove(&mut self, generation: u32, uid: &str) {
        if self.pods.get(&generation).is_none_or(|p| p.pod.uid != uid) {
            return;
        }
        if let Some(p) = self.pods.remove(&generation) {
            self.gone.retain(|_, (_, at)| at.elapsed() < GONE_KEPT);
            self.gone.insert(generation, (p, Instant::now()));
            if let Some(map) = &self.kernel {
                let _ = map.delete(&generation.to_ne_bytes());
            }
        }
    }

    /// Whether the kernel has it now, or will when it is attached.
    fn write(&self, generation: u32, mode: Mode, userns: u32) -> bool {
        let Some(map) = &self.kernel else {
            return true;
        };
        if mode == Mode::Off {
            let _ = map.delete(&generation.to_ne_bytes());
            return true;
        }
        let written = map.update(
            &generation.to_ne_bytes(),
            &(mode.in_kernel() | userns).to_ne_bytes(),
            MapFlags::ANY,
        );
        if let Err(e) = &written {
            warn!(error = %e, "exec guard: a pod could not be listed and is not guarded");
        }
        written.is_ok()
    }

    /// From here on `map` follows the registry.
    fn attach(&mut self, map: MapHandle) {
        self.kernel = Some(map);
        let modes: Vec<(u32, Mode, u32)> = self
            .pods
            .iter()
            .map(|(g, p)| (*g, p.mode, p.userns))
            .collect();
        for (g, mode, userns) in modes {
            let listed = self.write(g, mode, userns);
            if let Some(p) = self.pods.get_mut(&g) {
                p.listed = listed;
            }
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

fn userns(pod: &Pod) -> u32 {
    let own = pod
        .spec
        .as_ref()
        .is_some_and(|s| s.host_users == Some(false));
    if own {
        IN_USERNS
    } else {
        0
    }
}

fn note(reg: &mut Registry, config: &Config, pod: &Pod, tracked: bool) {
    let Some(rt) = pod_runtime(pod, None) else {
        return;
    };
    let mode = config.mode_of(pod, tracked);
    for g in generations(pod, &rt.uid) {
        reg.set(g, rt.clone(), mode, userns(pod));
    }
}

/// Name the workload a guarded pod belongs to (None = the pod itself).
pub fn note_workload(pod: &Pod, workload: Option<(&str, &str)>) {
    if CONFIG.mode == Mode::Off {
        return;
    }
    name(&mut registry(), pod, workload);
}

fn name(reg: &mut Registry, pod: &Pod, workload: Option<(&str, &str)>) {
    let Some(rt) = pod_runtime(pod, workload) else {
        return;
    };
    for g in generations(pod, &rt.uid) {
        if let Some(p) = reg.pods.get_mut(&g).filter(|p| p.pod.uid == rt.uid) {
            p.pod = rt.clone();
            p.resolved = true;
        }
    }
}

/// The last word on a guarded pod that has ended or is ending: its containers'
/// names may only be known now.
pub fn note_ended(pod: &Pod) {
    if CONFIG.mode != Mode::Off {
        ended(&mut registry(), pod);
    }
}

fn ended(reg: &mut Registry, pod: &Pod) {
    let Some(rt) = pod_runtime(pod, None) else {
        return;
    };
    for g in generations(pod, &rt.uid) {
        if let Some(p) = reg.pods.get_mut(&g).filter(|p| p.pod.uid == rt.uid) {
            p.pod.containers.extend(rt.containers.clone());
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

// ---- For the Broker ------------------------------------------------------

/// A program refused or reported, as `POST /runtime/guard` takes it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EventPost {
    pub pod_namespace: String,
    pub pod_name: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub container_name: String,
    pub image_digest: String,
    pub path: String,
    pub origin: String,
    pub process: String,
    pub by_loader: bool,
    pub blocked: bool,
    /// Times since the last post.
    pub count: u64,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
}

/// How a workload's pods on this node are guarded: `block`, `audit`, or
/// `unavailable` when they should be but this node cannot, or not all of it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GuardedPost {
    pub pod_namespace: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub mode: &'static str,
    /// More programs were seen than are reported.
    pub more: bool,
}

/// (generation, container id, path, blocked, by the loader)
type WaitingKey = (u32, String, String, bool, bool);

#[derive(Debug, Default)]
struct Waiting {
    events: HashMap<WaitingKey, (Sighting, NaiveDateTime, NaiveDateTime)>,
    dropped: u64,
    /// Pods with events that were dropped.
    more: HashSet<u32>,
}

impl Waiting {
    fn add(&mut self, reg: &Registry, generation: u32, s: Sighting, now: NaiveDateTime) {
        let id = s.container.clone().unwrap_or_default();
        let key = (generation, id, s.path.clone(), s.blocked, s.by_loader);
        if let Some((seen, _, last)) = self.events.get_mut(&key) {
            seen.count += s.count;
            *last = now;
            return;
        }
        let here = self.events.keys().filter(|k| k.0 == key.0 && k.1 == key.1);
        if here.count() >= MAX_WAITING_PER_CONTAINER
            || (self.events.len() >= MAX_WAITING && !self.make_room(reg, generation))
        {
            self.drop_one(generation);
            return;
        }
        self.events.insert(key, (s, now, now));
    }

    fn drop_one(&mut self, generation: u32) {
        self.dropped += 1;
        self.more.insert(generation);
    }

    /// Takes a place from the namespace that has the most of them. False when
    /// that is the pod's own.
    fn make_room(&mut self, reg: &Registry, generation: u32) -> bool {
        let ns = |g: u32| reg.pods.get(&g).map_or("", |p| p.pod.namespace.as_str());
        let mut held: HashMap<&str, usize> = HashMap::new();
        for k in self.events.keys() {
            *held.entry(ns(k.0)).or_default() += 1;
        }
        let Some((most, _)) = held.into_iter().max_by_key(|(_, n)| *n) else {
            return true;
        };
        if most == ns(generation) {
            return false;
        }
        let Some(victim) = self.events.keys().find(|k| ns(k.0) == most).cloned() else {
            return false;
        };
        self.events.remove(&victim);
        self.drop_one(victim.0);
        true
    }

    /// What can be sent: events of pods whose workload is known. The others
    /// stay until it is, and go when the pod does.
    fn take(&mut self, reg: &Registry, now: NaiveDateTime) -> Vec<EventPost> {
        let mut out = Vec::new();
        self.events.retain(|(g, id, ..), (s, first, last)| {
            // Of a pod that is gone, what was known of it last.
            let gone = || reg.gone.get(g).map(|(p, _)| p);
            let live = reg.pods.get(g);
            let Some(p) = live.or_else(gone) else {
                return false;
            };
            if live.is_some() && !p.resolved {
                return true;
            }
            let c = p.pod.containers.get(id);
            // The pod's status can be behind its first program.
            if live.is_some()
                && c.is_none()
                && now - *first < chrono::TimeDelta::seconds(NAME_WAIT_SECS)
            {
                return true;
            }
            out.push(EventPost {
                pod_namespace: p.pod.namespace.clone(),
                pod_name: p.pod.pod_name.clone(),
                workload_kind: p.pod.workload_kind.clone(),
                workload_name: p.pod.workload_name.clone(),
                container_name: c.map(|c| c.name.clone()).unwrap_or_default(),
                image_digest: c.map(|c| c.digest.clone()).unwrap_or_default(),
                path: s.path.clone(),
                origin: s.origin.to_string(),
                process: s.process.clone(),
                by_loader: s.by_loader,
                blocked: s.blocked,
                count: s.count,
                first_seen: *first,
                last_seen: *last,
            });
            false
        });
        out
    }
}

/// The weakest mode of each workload's pods here (None: one is not guarded).
fn guarded(reg: &Registry, available: bool, more: &HashSet<u32>) -> Vec<GuardedPost> {
    let mut by: BTreeMap<(&str, &str, &str), (Option<Mode>, bool)> = BTreeMap::new();
    let on = |p: &Guarded| p.resolved && p.mode != Mode::Off;
    for (g, p) in reg.pods.iter().filter(|(_, p)| on(p)) {
        let (ns, kind, name) = (&p.pod.namespace, &p.pod.workload_kind, &p.pod.workload_name);
        let mode = (available && p.listed).then_some(p.mode);
        let w = by.entry((ns, kind, name)).or_insert((mode, false));
        if mode != Some(Mode::Block) && w.0.is_some() {
            w.0 = mode;
        }
        w.1 |= more.contains(g);
    }
    by.into_iter()
        .map(|((ns, kind, name), (mode, more))| GuardedPost {
            more,
            pod_namespace: ns.to_string(),
            workload_kind: kind.to_string(),
            workload_name: name.to_string(),
            mode: mode.map_or("unavailable", Mode::as_str),
        })
        .collect()
}

static WAITING: LazyLock<Mutex<Waiting>> = LazyLock::new(Default::default);
static AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Taken before [`registry`] where both are needed.
fn waiting() -> MutexGuard<'static, Waiting> {
    WAITING.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn post(guarded: &[GuardedPost], events: &[EventPost]) -> bool {
    let body = serde_json::json!({
        "node": std::env::var("CURRENT_NODE").unwrap_or_default(),
        "guarded": guarded,
        "events": events,
    });
    match crate::client::api_post_call_json(body, "runtime/guard").await {
        Ok(_) => true,
        Err(e) => {
            warn!(error = %e, guarded = guarded.len(), events = events.len(), "exec guard: report not taken by the broker");
            false
        }
    }
}

/// Sends what waits. What the Broker does not take is tried again for a while.
async fn report() {
    let mut tick = tokio::time::interval(EVENTS_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Soon after the start, once pods are known.
    let mut state_at = Instant::now() + EVENTS_EVERY * 3;
    let mut unsent: Vec<(Vec<EventPost>, u32)> = Vec::new();
    loop {
        tick.tick().await;
        let (new, dropped) = {
            let mut w = waiting();
            let new = if unsent.len() < MAX_UNSENT {
                w.take(&registry(), Utc::now().naive_utc())
            } else {
                Vec::new()
            };
            (new, std::mem::take(&mut w.dropped))
        };
        if dropped > 0 {
            warn!(
                dropped,
                "exec guard: more different programs than are reported; the log has them all"
            );
        }
        unsent.extend(new.chunks(MAX_EVENTS).map(|c| (c.to_vec(), 0)));
        let mut failed = Vec::new();
        for (events, tries) in unsent.drain(..) {
            // Two that fail: it is not about what is in them.
            if failed.len() >= 2 {
                failed.push((events, tries));
            } else if !post(&[], &events).await {
                if tries + 1 < MAX_TRIES {
                    failed.push((events, tries + 1));
                } else {
                    error!(
                        events = events.len(),
                        "exec guard: reports given up on; they are in the log above"
                    );
                }
            }
        }
        unsent = failed;
        if Instant::now() >= state_at {
            state_at = Instant::now() + STATE_EVERY;
            let more = waiting().more.clone();
            let all = guarded(&registry(), AVAILABLE.load(Ordering::Relaxed), &more);
            let mut taken = true;
            for chunk in all.chunks(MAX_GUARDED) {
                taken = taken && post(chunk, &[]).await;
            }
            if taken {
                waiting().more.retain(|g| !more.contains(g));
            }
        }
    }
}

fn log(ev: &GuardEventData) {
    let s = ev.sighting();
    waiting().add(
        &registry(),
        ev.file.generation,
        s.clone(),
        Utc::now().naive_utc(),
    );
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
    tokio::spawn(report());
    let ended = tokio::task::spawn_blocking(guard)
        .await
        .map_err(|e| crate::Error::Custom(format!("exec guard: {e}")))?;
    AVAILABLE.store(false, Ordering::Relaxed);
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
    registry().attach(MapHandle::try_from(&loaded.skel.maps.guard_modes).map_err(failed)?);
    AVAILABLE.store(whole, Ordering::Relaxed);
    info!(
        mode = CONFIG.mode.as_str(),
        namespaces = ?CONFIG.namespaces,
        pods = registry().pods.values().filter(|p| p.mode != Mode::Off).count(),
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
