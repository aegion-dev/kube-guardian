//! The pods a probe of its own watches ([`crate::exec_guard`],
//! [`crate::file_changes`], [`crate::connection_guard`], [`crate::dns_names`]): which ones and how, what was seen in them until
//! the Broker has it, and the reports to the Broker.
//!
//! A probe looks at a pod only while the pod is in its list in the kernel. The
//! pod watcher puts it there when it first sees the pod, before its containers
//! start. Pods in excluded namespaces are never listed.

use crate::runtime_inventory::{generations, may_take, pod_runtime, PodRuntime};
use chrono::{NaiveDateTime, Utc};
use k8s_openapi::api::core::v1::Pod;
use libbpf_rs::{MapCore, MapFlags, MapHandle, RingBuffer};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, error, warn};

/// How often what the kernel could not judge or report is looked at.
const STATS_EVERY: Duration = Duration::from_secs(60);
const MAX_POLL_ERRORS: u32 = 100;
pub const EVENTS_EVERY: Duration = Duration::from_secs(10);
/// The Broker forgets a workload's mode after three of these.
pub const STATE_EVERY: Duration = Duration::from_secs(300);
/// Different events waiting to be sent, and per container and group. A container can
/// make up any number of names; its first ones say enough.
pub(crate) const MAX_WAITING: usize = 1_000;
pub(crate) const MAX_WAITING_PER_CONTAINER: usize = 50;
/// Events per POST: with the longest paths well under what the Broker takes.
const MAX_EVENTS: usize = 100;
/// POSTs waiting for the Broker, and how often each is tried.
const MAX_UNSENT: usize = 20;
const MAX_TRIES: u32 = 60;
/// How long an event waits for its container's name.
const NAME_WAIT_SECS: i64 = 60;
/// A pod counts as watched less than it should after this long.
const LACKING_FOR: Duration = Duration::from_secs(60);
/// How long a pod that is gone can still be named.
const GONE_KEPT: Duration = Duration::from_secs(300);
/// Workloads per POST.
const MAX_WORKLOADS: usize = 1_000;

/// The weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    Off,
    /// Only in reports: on, but there is nothing to hold the pod to.
    NoPolicy,
    /// For a feature that only looks.
    On,
    Audit,
    Block,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Mode::Off),
            "on" => Some(Mode::On),
            "audit" => Some(Mode::Audit),
            "block" => Some(Mode::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::NoPolicy => "noPolicy",
            Mode::On => "on",
            Mode::Audit => "audit",
            Mode::Block => "block",
        }
    }

    /// Keep in sync with `guard_modes` in exec_guard.bpf.c.
    pub(crate) fn in_kernel(self) -> u32 {
        match self {
            Mode::Off | Mode::NoPolicy => 0,
            Mode::On | Mode::Audit => 1,
            Mode::Block => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The feature's, on a pod: a mode of its own.
    pub annotation: &'static str,
    /// Modes there are besides `off`.
    pub known: &'static [Mode],
    pub mode: Mode,
    pub namespaces: Vec<String>,
}

impl Config {
    /// A mode nobody knows is off: it must not refuse anything.
    pub fn from_values(
        annotation: &'static str,
        known: &'static [Mode],
        mode: Option<&str>,
        namespaces: Option<&str>,
    ) -> Self {
        let parse = |m| Mode::parse(m).filter(|m| *m == Mode::Off || known.contains(m));
        let mode = match mode.map(str::trim).filter(|m| !m.is_empty()) {
            None => Mode::Off,
            Some(m) => parse(m).unwrap_or_else(|| {
                error!("{annotation}: the mode {m:?} is not known; it stays off");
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
        Config {
            annotation,
            known,
            mode,
            namespaces,
        }
    }

    /// The mode for a pod. `tracked`: its namespace is not excluded.
    pub(crate) fn mode_of(&self, pod: &Pod, tracked: bool) -> Mode {
        if self.mode == Mode::Off || !tracked {
            return Mode::Off;
        }
        let asked = pod
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(self.annotation))
            .and_then(|v| Mode::parse(v))
            .filter(|m| *m == Mode::Off || self.known.contains(m));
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

/// With the mode in the kernel: the pod has `hostUsers: false`.
pub(crate) const IN_USERNS: u32 = 4;

pub(crate) struct Watched {
    pub pod: PodRuntime,
    pub mode: Mode,
    /// `IN_USERNS` or 0. A pod keeps it for life.
    userns: u32,
    noted: Instant,
    /// `pod` names the owning workload, not just the pod.
    resolved: bool,
    /// The kernel has the mode.
    pub listed: bool,
    /// Nothing of it runs any more, though the pod is still there.
    finished: bool,
}

/// The pods to watch by generation, and the kernel's copy once it is loaded.
#[derive(Default)]
pub(crate) struct Registry {
    annotation: &'static str,
    pub pods: HashMap<u32, Watched>,
    /// Pods forgotten lately, whose reports may still be on their way.
    gone: HashMap<u32, (Watched, Instant)>,
    kernel: Option<MapHandle>,
    /// Pods that are watched less than their mode says, since when, and how
    /// they are: `None` is not at all.
    lacking: HashMap<u32, (Option<Mode>, Instant)>,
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
        let watched = Watched {
            pod,
            mode,
            userns,
            noted: Instant::now(),
            resolved,
            listed: !changed || self.write(generation, mode, userns),
            finished: false,
        };
        self.pods.insert(generation, watched);
    }

    pub fn remove(&mut self, generation: u32, uid: &str) {
        if self.pods.get(&generation).is_none_or(|p| p.pod.uid != uid) {
            return;
        }
        if let Some(p) = self.pods.remove(&generation) {
            self.forget_gone(Instant::now());
            self.gone.insert(generation, (p, Instant::now()));
            if let Some(map) = &self.kernel {
                let _ = map.delete(&generation.to_ne_bytes());
            }
        }
    }

    /// Replaces what is known of pods that are watched less than they should.
    pub fn set_lacking(&mut self, now: HashMap<u32, Option<Mode>>, at: Instant) {
        let before = std::mem::take(&mut self.lacking);
        self.lacking = now
            .into_iter()
            .map(|(g, how)| (g, (how, before.get(&g).map_or(at, |(_, since)| *since))))
            .collect();
    }

    /// How the pod is watched, in truth. `None` when that says nothing about
    /// its workload: every new pod lacks something for a moment, and one that
    /// has finished for good.
    fn truly(&self, generation: u32, p: &Watched, now: Instant) -> Option<Option<Mode>> {
        match self.lacking.get(&generation) {
            _ if !p.listed => Some(None),
            Some((how, since)) => {
                let lasts = now.saturating_duration_since(*since) >= LACKING_FOR;
                (lasts && !p.finished).then_some(*how)
            }
            None => Some(Some(p.mode)),
        }
    }

    /// Pods that left a while ago: nothing more is to come from them.
    pub(crate) fn forget_gone(&mut self, now: Instant) {
        self.gone
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < GONE_KEPT);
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
            warn!(error = %e, "{}: a pod could not be listed and is left out", self.annotation);
        }
        written.is_ok()
    }

    /// From here on `map` follows the registry.
    pub fn attach(&mut self, map: MapHandle) {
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

pub(crate) fn note(reg: &mut Registry, config: &Config, pod: &Pod, tracked: bool) {
    let Some(rt) = pod_runtime(pod, None) else {
        return;
    };
    let mode = config.mode_of(pod, tracked);
    for g in generations(pod, &rt.uid) {
        reg.set(g, rt.clone(), mode, userns(pod));
    }
}

pub(crate) fn name(reg: &mut Registry, pod: &Pod, workload: Option<(&str, &str)>) {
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

pub(crate) fn ended(reg: &mut Registry, pod: &Pod) {
    let Some(rt) = pod_runtime(pod, None) else {
        return;
    };
    for g in generations(pod, &rt.uid) {
        if let Some(p) = reg.pods.get_mut(&g).filter(|p| p.pod.uid == rt.uid) {
            p.pod.containers.extend(rt.containers.clone());
            p.finished = crate::pod_watcher::pod_is_finished(pod);
        }
    }
}

pub(crate) fn retain(reg: &mut Registry, live: &HashSet<String>, listed_at: Instant) {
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

/// Something a container did, as a feature's probe tells it. Serialized it is
/// the feature's part of an [`EventPost`].
pub(crate) trait Sighting: Clone + Serialize {
    /// What makes it the same as another of the same container.
    type Key: Clone + Eq + Hash;
    fn key(&self) -> Self::Key;
    /// Room is kept for each group, so that many events of one do not push
    /// out those of another.
    fn group(&self) -> &'static str {
        ""
    }
    fn container(&self) -> &str;
    /// Takes in what `more`, the same again, says besides. False when not all
    /// of it could be.
    fn merge(&mut self, _more: &Self) -> bool {
        true
    }
    fn count(&mut self) -> &mut u64;
}

/// An event as the Broker takes it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct EventPost<S> {
    pub pod_namespace: String,
    pub pod_name: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub container_name: String,
    pub image_digest: String,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
    #[serde(flatten)]
    pub what: S,
}

/// How a workload's pods on this node are watched: the mode, in the feature's
/// words, or `unavailable` when they should be but this node cannot, or not
/// all of it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct WatchedPost {
    pub pod_namespace: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub mode: &'static str,
    /// More was seen than is reported.
    pub more: bool,
}

/// (generation, container id, what)
type WaitingKey<S> = (u32, String, <S as Sighting>::Key);

pub(crate) struct Waiting<S: Sighting> {
    pub events: HashMap<WaitingKey<S>, (S, NaiveDateTime, NaiveDateTime)>,
    pub dropped: u64,
    /// Pods with events that were dropped, until their workload is known.
    pub more: HashSet<u32>,
    /// Workloads with events that were dropped, until the Broker knows.
    pub short: Short,
}

/// (namespace, kind, name)
type Workload = (String, String, String);
/// With the mode of a pod that events were dropped of. It may be gone.
pub(crate) type Short = BTreeMap<Workload, Mode>;

fn workload(p: &PodRuntime) -> Workload {
    (
        p.namespace.clone(),
        p.workload_kind.clone(),
        p.workload_name.clone(),
    )
}

impl<S: Sighting> Default for Waiting<S> {
    fn default() -> Self {
        Waiting {
            events: HashMap::new(),
            dropped: 0,
            more: HashSet::new(),
            short: Short::new(),
        }
    }
}

impl<S: Sighting> Waiting<S> {
    /// False when there was no room for it, or for all of it.
    pub fn add(&mut self, reg: &Registry, generation: u32, mut s: S, now: NaiveDateTime) -> bool {
        let key = (generation, s.container().to_string(), s.key());
        if let Some((seen, _, last)) = self.events.get_mut(&key) {
            *seen.count() = seen.count().saturating_add(*s.count());
            *last = now;
            let whole = seen.merge(&s);
            if !whole {
                self.more.insert(generation);
            }
            return whole;
        }
        let group = s.group();
        let same = |(k, (e, ..)): &(&WaitingKey<S>, &(S, _, _))| {
            k.0 == key.0 && k.1 == key.1 && e.group() == group
        };
        let here = self.events.iter().filter(same);
        if here.count() >= MAX_WAITING_PER_CONTAINER
            || (self.events.len() >= MAX_WAITING && !self.make_room(reg, generation))
        {
            self.drop_one(generation);
            return false;
        }
        self.events.insert(key, (s, now, now));
        true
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

    /// Names the workloads of the pods that events were dropped of.
    pub fn settle(&mut self, reg: &Registry) {
        self.more.retain(|g| {
            let live = reg.pods.get(g);
            if live.is_some_and(|p| !p.resolved) {
                return true;
            }
            if let Some(p) = live.or_else(|| reg.gone.get(g).map(|(p, _)| p)) {
                self.short.insert(workload(&p.pod), p.mode);
            }
            false
        });
    }

    /// While nothing can be sent: the events of pods that are gone may be
    /// dropped before it can, and nothing would know whose they were.
    pub fn wait_longer(&mut self, reg: &Registry) {
        self.settle(reg);
        for (g, ..) in self.events.keys() {
            if let Some((p, _)) = reg.gone.get(g) {
                self.short.insert(workload(&p.pod), p.mode);
            }
        }
    }

    /// What can be sent: events of pods whose workload is known. The others
    /// stay until it is, and go when the pod does.
    pub fn take(&mut self, reg: &Registry, now: NaiveDateTime) -> Vec<EventPost<S>> {
        self.settle(reg);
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
                first_seen: *first,
                last_seen: *last,
                what: s.clone(),
            });
            false
        });
        out
    }
}

/// The weakest mode of each workload's pods here, in the words of `call`.
/// (`mode` None: a pod is not watched.) Those in `short` are named although
/// their last pod here is gone, but not while one is here of which nothing can
/// be said yet.
pub(crate) fn watched(
    reg: &Registry,
    available: bool,
    short: &Short,
    call: fn(Mode) -> &'static str,
) -> Vec<WatchedPost> {
    let mut by: BTreeMap<Workload, Option<Mode>> = BTreeMap::new();
    let on = |p: &Watched| p.resolved && p.mode != Mode::Off;
    let now = Instant::now();
    let mut not_yet = HashSet::new();
    for (g, p) in reg.pods.iter().filter(|(_, p)| on(p)) {
        let Some(mode) = reg.truly(*g, p, now) else {
            // Of one that has finished nothing more will be known.
            if !p.finished {
                not_yet.insert(workload(&p.pod));
            }
            continue;
        };
        let mode = mode.filter(|_| available);
        let w = by.entry(workload(&p.pod)).or_insert(mode);
        *w = mode.min(*w);
    }
    let said = |(w, m): &(&Workload, &Mode)| **m != Mode::Off && !not_yet.contains(*w);
    for (w, mode) in short.iter().filter(said) {
        by.entry(w.clone()).or_insert(available.then_some(*mode));
    }
    by.into_iter()
        .map(|(w, mode)| WatchedPost {
            more: short.contains_key(&w),
            pod_namespace: w.0,
            workload_kind: w.1,
            workload_name: w.2,
            mode: mode.map_or("unavailable", call),
        })
        .collect()
}

/// What the next report has to say of `short`: all of it when this one was not
/// taken, and otherwise the workloads that it left out.
pub(crate) fn unsaid(short: Short, all: &[WatchedPost], taken: bool) -> Short {
    let said: HashSet<Workload> = all
        .iter()
        .filter(|_| taken)
        .map(|p| {
            let kind = p.workload_kind.clone();
            (p.pod_namespace.clone(), kind, p.workload_name.clone())
        })
        .collect();
    short
        .into_iter()
        .filter(|(w, mode)| *mode != Mode::Off && !said.contains(w))
        .collect()
}

/// One feature that watches pods with a probe of its own.
pub(crate) struct Feature<S: Sighting> {
    /// In the log.
    pub name: &'static str,
    /// Where the Broker takes its reports, and what it calls the workloads.
    pub endpoint: &'static str,
    pub workloads: &'static str,
    pub mode_name: fn(Mode) -> &'static str,
    pub config: Config,
    registry: Mutex<Registry>,
    waiting: Mutex<Waiting<S>>,
    pub available: AtomicBool,
}

impl<S: Sighting + Send> Feature<S> {
    pub fn new(
        name: &'static str,
        endpoint: &'static str,
        workloads: &'static str,
        mode_name: fn(Mode) -> &'static str,
        config: Config,
    ) -> Self {
        Feature {
            name,
            endpoint,
            workloads,
            mode_name,
            registry: Mutex::new(Registry {
                annotation: config.annotation,
                ..Default::default()
            }),
            config,
            waiting: Mutex::default(),
            available: AtomicBool::new(false),
        }
    }

    pub fn on(&self) -> bool {
        self.config.mode != Mode::Off
    }

    pub fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Taken before [`Self::registry`] where both are needed.
    pub fn waiting(&self) -> MutexGuard<'_, Waiting<S>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Watch a pod, or stop watching it, as the settings say now. Called for
    /// every event of a pod that holds an IP or will.
    pub fn note_pod(&self, pod: &Pod, tracked: bool) {
        if self.on() {
            note(&mut self.registry(), &self.config, pod, tracked);
        }
    }

    /// Name the workload a watched pod belongs to (None = the pod itself).
    pub fn note_workload(&self, pod: &Pod, workload: Option<(&str, &str)>) {
        if self.on() {
            name(&mut self.registry(), pod, workload);
        }
    }

    /// The last word on a watched pod that has ended or is ending: its
    /// containers' names may only be known now.
    pub fn note_ended(&self, pod: &Pod) {
        if self.on() {
            ended(&mut self.registry(), pod);
        }
    }

    /// Forget the pods that are not in `live`, the UIDs of a LIST from
    /// `listed_at`. A pod noted since then can be newer than the list.
    pub fn retain_pods(&self, live: &HashSet<String>, listed_at: Instant) {
        if self.on() {
            retain(&mut self.registry(), live, listed_at);
        }
    }

    /// Something was not reported, and it is not known of which pod.
    pub(crate) fn missed(&self) {
        let mut waiting = self.waiting();
        let mut reg = self.registry();
        reg.forget_gone(Instant::now());
        waiting.more.extend(reg.pods.keys());
        waiting.more.extend(reg.gone.keys());
    }

    async fn post(&self, workloads: &[WatchedPost], events: &[EventPost<S>]) -> bool {
        let body = serde_json::json!({
            "node": std::env::var("CURRENT_NODE").unwrap_or_default(),
            self.workloads: workloads,
            "events": events,
        });
        match crate::client::api_post_call_json(body, self.endpoint).await {
            Ok(_) => true,
            Err(e) => {
                warn!(error = %e, workloads = workloads.len(), events = events.len(), "{}: report not taken by the broker", self.name);
                false
            }
        }
    }

    /// Sends what waits. What the Broker does not take is tried again for a
    /// while.
    pub async fn report(&self) {
        let mut tick = tokio::time::interval(EVENTS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Soon after the start, once pods are known.
        let mut state_at = Instant::now() + EVENTS_EVERY * 3;
        let mut unsent: Vec<(Vec<EventPost<S>>, u32)> = Vec::new();
        loop {
            tick.tick().await;
            let (new, dropped) = {
                let mut w = self.waiting();
                let new = if unsent.len() < MAX_UNSENT {
                    w.take(&self.registry(), Utc::now().naive_utc())
                } else {
                    w.wait_longer(&self.registry());
                    Vec::new()
                };
                (new, std::mem::take(&mut w.dropped))
            };
            if dropped > 0 {
                warn!(dropped, "{}: more was seen than is reported", self.name);
            }
            unsent.extend(new.chunks(MAX_EVENTS).map(|c| (c.to_vec(), 0)));
            let mut failed = Vec::new();
            for (events, tries) in unsent.drain(..) {
                // Two that fail: it is not about what is in them.
                if failed.len() >= 2 {
                    failed.push((events, tries));
                } else if !self.post(&[], &events).await {
                    if tries + 1 < MAX_TRIES {
                        failed.push((events, tries + 1));
                    } else {
                        error!(
                            events = events.len(),
                            "{}: reports given up on; they are in the log above", self.name
                        );
                        let of = events.iter().map(|e| {
                            let kind = e.workload_kind.clone();
                            (e.pod_namespace.clone(), kind, e.workload_name.clone())
                        });
                        // Its pods may each have asked for less.
                        let weakest = match self.config.mode {
                            Mode::Block => Mode::Audit,
                            mode => mode,
                        };
                        let mut w = self.waiting();
                        for workload in of {
                            w.short.entry(workload).or_insert(weakest);
                        }
                    }
                }
            }
            unsent = failed;
            if Instant::now() >= state_at {
                state_at = Instant::now() + STATE_EVERY;
                let short = std::mem::take(&mut self.waiting().short);
                let available = self.available.load(Ordering::Relaxed);
                let all = watched(&self.registry(), available, &short, self.mode_name);
                let mut taken = true;
                for chunk in all.chunks(MAX_WORKLOADS) {
                    taken = taken && self.post(chunk, &[]).await;
                }
                let mut w = self.waiting();
                for (workload, mode) in unsaid(short, &all, taken) {
                    w.short.entry(workload).or_insert(mode);
                }
            }
        }
    }

    /// Polls the probe's ring buffer until the Controller stops, and logs
    /// `lost` when its counters move: events whose pod could not be worked
    /// out, and events the kernel could not send.
    pub fn poll(
        &self,
        rb: &RingBuffer,
        stats: impl Fn() -> [u64; 2],
    ) -> Result<(), libbpf_rs::Error> {
        let (mut errors, mut seen, mut looked) = (0, [0; 2], Instant::now());
        while !crate::bpf::ebpf_shutdown_requested() {
            match rb.poll(Duration::from_millis(500)) {
                Ok(()) => errors = 0,
                Err(e) => {
                    errors += 1;
                    debug!(error = %e, "{}: poll", self.name);
                    if errors >= MAX_POLL_ERRORS {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            if looked.elapsed() >= STATS_EVERY {
                looked = Instant::now();
                let now = stats();
                if now != seen {
                    warn!(
                        not_judged = now[0] - seen[0],
                        not_reported = now[1] - seen[1],
                        "{}: events let through because their pod could not be worked out, or reports lost",
                        self.name
                    );
                    seen = now;
                    self.missed();
                }
            }
        }
        Ok(())
    }
}

/// [`Feature::note_pod`] for all of them, and so on.
pub fn note_pod(pod: &Pod, tracked: bool) {
    crate::exec_guard::GUARD.note_pod(pod, tracked);
    crate::file_changes::CHANGES.note_pod(pod, tracked);
    crate::connection_guard::GUARD.note_pod(pod, tracked);
    crate::dns_names::NAMES.note_pod(pod, tracked);
}

pub fn note_workload(pod: &Pod, workload: Option<(&str, &str)>) {
    crate::exec_guard::GUARD.note_workload(pod, workload);
    crate::file_changes::CHANGES.note_workload(pod, workload);
    crate::connection_guard::GUARD.note_workload(pod, workload);
    crate::dns_names::NAMES.note_workload(pod, workload);
}

pub fn note_ended(pod: &Pod) {
    crate::exec_guard::GUARD.note_ended(pod);
    crate::file_changes::CHANGES.note_ended(pod);
    crate::connection_guard::GUARD.note_ended(pod);
    crate::dns_names::NAMES.note_ended(pod);
}

pub fn retain_pods(live: &HashSet<String>, listed_at: Instant) {
    crate::exec_guard::GUARD.retain_pods(live, listed_at);
    crate::file_changes::CHANGES.retain_pods(live, listed_at);
    crate::connection_guard::GUARD.retain_pods(live, listed_at);
    crate::dns_names::NAMES.retain_pods(live, listed_at);
}

/// A per-CPU counter array with `N` counters, summed.
pub(crate) fn counters<const N: usize>(map: &impl MapCore) -> [u64; N] {
    std::array::from_fn(|i| {
        map.lookup_percpu(&(i as u32).to_ne_bytes(), MapFlags::ANY)
            .ok()
            .flatten()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.get(..8)?.try_into().ok().map(u64::from_ne_bytes))
            .sum()
    })
}
