//! Connection guard (`CONNECTION_GUARD`: off | audit | block, default off):
//! reports, or refuses, a connection a container starts to an address the
//! guarded policies of its pod do not have. What is judged, and what cannot
//! be, is in `src/bpf/connection_guard.bpf.c`.
//!
//! The policies are AuditNetworkPolicies with an annotation that says so. The
//! Evaluator works out which addresses and ports they allow, for each pod of
//! this node, and the Broker passes that on ([`Rules`]). Without an answer for
//! [`STALE_AFTER`] the rules are dropped and everything is allowed again: old
//! ones would refuse connections to pods that are new since.

use crate::bpf::kernel_can_fentry;
use crate::early_capture::container_id_from_segment;
use crate::runtime_inventory::c_str;
use crate::watched_pods::{self, counters, Config, Feature, Mode, Registry};
use chrono::Utc;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, MapHandle, OpenObject, RingBufferBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

pub mod connection_guard_skel {
    include!(concat!(env!("OUT_DIR"), "/connection_guard.skel.rs"));
}
use connection_guard_skel::{ConnectionGuardSkel, ConnectionGuardSkelBuilder};

pub const MODE_ENV: &str = "CONNECTION_GUARD";
/// Comma-separated; empty means every namespace that is not excluded.
pub const NAMESPACES_ENV: &str = "CONNECTION_GUARD_NAMESPACES";
/// `off`, `audit` or `block` on a pod: instead of the node's mode, also in a
/// namespace [`NAMESPACES_ENV`] leaves out. Does nothing with the guard off.
pub const ANNOTATION: &str = "kguardian.dev/connection-guard";

/// How long rules are good for after the last answer.
const STALE_AFTER: Duration = Duration::from_secs(60);
/// After a failed read.
const RETRY: Duration = Duration::from_secs(3);
/// How often pods that are new here are looked for.
const PODS_EVERY: Duration = Duration::from_millis(250);

const CONNECT_SYMBOL: &str = "security_socket_connect";
const SEND_SYMBOL: &str = "security_socket_sendmsg";
const BIND_SYMBOL: &str = "security_socket_bind";
const OPTION_SYMBOL: &str = "security_socket_setsockopt";
const HEARD_SYMBOL: &str = "__skb_recv_udp";

/// Keep in sync with the probe.
const MAX_PORTS: usize = 16;
const MAX_OWN: usize = 8;
const PROTO_RAW: u32 = 255;

pub(crate) static GUARD: LazyLock<Feature<Sighting>> = LazyLock::new(|| {
    let env = |name| std::env::var(name).ok();
    Feature::new(
        "connection guard",
        "runtime/connections",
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
    pub count: u64,
    pub cgroup_id: u64,
    pub addr: [u8; 16],
    pub generation: u32,
    pub pid: u32,
    pub proto: u32,
    pub blocked: u32,
    pub port: u16,
    pub _pad: [u8; 6],
    pub comm: [u8; 16],
    pub container: [u8; 128],
}

/// What happened, in the words of the log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sighting {
    #[serde(skip)]
    pub container: Option<String>,
    /// None for packets a program put together itself, whose address is not
    /// always known.
    pub address: Option<IpAddr>,
    pub port: u16,
    pub protocol: String,
    pub blocked: bool,
    /// Name of the process that tried.
    pub process: String,
    /// Times since the last report of this destination. What follows within
    /// ten seconds of a report and is not tried again later is not reported.
    pub count: u64,
}

impl watched_pods::Sighting for Sighting {
    type Key = (Option<IpAddr>, u16, String, bool);
    fn key(&self) -> Self::Key {
        (self.address, self.port, self.protocol.clone(), self.blocked)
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
        let address = Ipv6Addr::from(self.addr).to_canonical();
        Sighting {
            container: container_id_from_segment(&c_str(&self.container)),
            address: (!address.is_unspecified()).then_some(address),
            port: self.port,
            protocol: match self.proto {
                6 => "TCP".into(),
                17 => "UDP".into(),
                132 => "SCTP".into(),
                PROTO_RAW => "raw".into(),
                n => n.to_string(),
            },
            blocked: self.blocked != 0,
            process: c_str(&self.comm),
            count: self.count,
        }
    }
}

/// What the Evaluator says the pods of a node may reach.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Rules {
    /// Of this answer, to ask for the next one.
    pub revision: String,
    /// They are still those of the revision asked with, and left out.
    #[serde(default)]
    pub unchanged: bool,
    #[serde(default)]
    pub pods: Vec<PodRules>,
    #[serde(default)]
    pub sets: Vec<RuleSet>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PodRules {
    pub uid: String,
    /// [`RuleSet::key`]
    pub set: String,
    /// The pod's addresses and its node's, always allowed.
    #[serde(default)]
    pub own: Vec<IpAddr>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuleSet {
    /// Of the policies, not of what is in them.
    pub key: String,
    /// Of what is in them.
    #[serde(default)]
    pub revision: String,
    /// The entries are those of the same revision in an earlier answer, and
    /// left out.
    #[serde(default)]
    pub same: bool,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

/// What is allowed to the addresses of `cidr` that no narrower entry has.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Entry {
    pub cidr: String,
    /// Protocol number (0: any), first and last port.
    pub ports: Vec<(u8, u16, u16)>,
}

type Prefix = (u32, [u8; 16]);
/// Protocol, first and last port of each.
type Ports = Vec<(u8, u16, u16)>;

/// As in the kernel's list: IPv4 is ::ffff:a.b.c.d.
fn prefix(cidr: &str) -> Option<Prefix> {
    let (ip, len) = cidr.split_once('/')?;
    let (ip, len) = (ip.parse::<IpAddr>().ok()?, len.parse::<u32>().ok()?);
    match ip {
        IpAddr::V4(v4) if len <= 32 => Some((96 + len, v4.to_ipv6_mapped().octets())),
        IpAddr::V6(v6) if len <= 128 => Some((len, v6.octets())),
        _ => None,
    }
}

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// `struct allowed_key` and `struct allowed`.
fn allowed_key(set: u32, (len, addr): &Prefix) -> Vec<u8> {
    let mut k = Vec::with_capacity(24);
    k.extend((32 + len).to_ne_bytes());
    k.extend(set.to_ne_bytes());
    k.extend(addr);
    k
}

fn allowed_value(ports: &[(u8, u16, u16)]) -> Vec<u8> {
    let mut v = (ports.len() as u32).to_ne_bytes().to_vec();
    for (proto, lo, hi) in ports {
        v.extend(lo.to_ne_bytes());
        v.extend(hi.to_ne_bytes());
        v.extend(u32::from(*proto).to_ne_bytes());
    }
    v.resize(4 + 8 * MAX_PORTS, 0);
    v
}

/// `struct pod_rules`
fn pod_value(set: u32, open: bool, own: &[IpAddr]) -> Vec<u8> {
    let own = &own[..own.len().min(MAX_OWN)];
    let mut v = set.to_ne_bytes().to_vec();
    v.extend((own.len() as u16).to_ne_bytes());
    v.extend(u16::from(open).to_ne_bytes());
    v.extend(own.iter().flat_map(|ip| mapped(*ip)));
    v.resize(8 + 16 * MAX_OWN, 0);
    v
}

struct Set {
    id: u32,
    /// Anything may be sent anywhere.
    open: bool,
    entries: BTreeMap<Prefix, Ports>,
    /// All of it is in the kernel.
    whole: bool,
}

/// The rules as the kernel has them.
struct Applied {
    allowed: MapHandle,
    pods: MapHandle,
    sets: HashMap<String, Set>,
    next_id: u32,
    /// Generation -> what the kernel has for it.
    listed: HashMap<u32, Vec<u8>>,
}

impl Applied {
    fn new(allowed: MapHandle, pods: MapHandle) -> Self {
        Applied {
            allowed,
            pods,
            sets: HashMap::new(),
            next_id: 1,
            listed: HashMap::new(),
        }
    }

    /// Makes the kernel's lists those of `rules`, for the pods in `reg`. What
    /// is new goes in before what is old goes out, so that nothing is refused
    /// on the way that both allow.
    fn apply(&mut self, rules: &Rules, reg: &Registry) -> HashMap<u32, Option<Mode>> {
        let mut stale: Vec<(u32, Prefix)> = Vec::new();
        for s in &rules.sets {
            let Some(entries) = entries_of(s) else {
                error!(policies = %s.key, "connection guard: rules that cannot be read; their pods are left alone");
                // Out of the kernel below, like one that is gone.
                continue;
            };
            let next_id = &mut self.next_id;
            let have = self.sets.entry(s.key.clone()).or_insert_with(|| {
                let id = *next_id;
                *next_id += 1;
                Set {
                    id,
                    open: false,
                    entries: BTreeMap::new(),
                    whole: true,
                }
            });
            let mut whole = true;
            // Narrow ones first: a wider one can stop allowing what a narrower
            // one allows from now on.
            for (p, ports) in entries.iter().rev() {
                if have.whole && have.entries.get(p) == Some(ports) {
                    continue;
                }
                if let Err(e) = self.allowed.update(
                    &allowed_key(have.id, p),
                    &allowed_value(ports),
                    MapFlags::ANY,
                ) {
                    warn!(error = %e, policies = %s.key, entries = entries.len(), "connection guard: no room for all rules; their pods are left alone");
                    whole = false;
                    break;
                }
            }
            stale.extend(
                have.entries
                    .keys()
                    .filter(|p| !entries.contains_key(*p))
                    .map(|p| (have.id, *p)),
            );
            have.open = is_open(&entries);
            have.entries = entries;
            have.whole = whole;
        }
        let keys: HashSet<&str> = rules
            .sets
            .iter()
            .filter(|s| entries_of(s).is_some())
            .map(|s| s.key.as_str())
            .collect();
        let lacking = self.pods(rules, reg, &keys);
        // No pod points to these any more.
        self.sets.retain(|key, s| {
            let keep = keys.contains(key.as_str());
            if !keep {
                stale.extend(s.entries.keys().map(|p| (s.id, *p)));
            }
            keep
        });
        for (id, p) in stale {
            let _ = self.allowed.delete(&allowed_key(id, &p));
        }
        lacking
    }

    /// Returns the pods that nothing is held to: `None` when it should be, but
    /// cannot.
    fn pods(
        &mut self,
        rules: &Rules,
        reg: &Registry,
        keys: &HashSet<&str>,
    ) -> HashMap<u32, Option<Mode>> {
        let of: HashMap<&str, &PodRules> = rules.pods.iter().map(|p| (p.uid.as_str(), p)).collect();
        let mut want: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut lacking = HashMap::new();
        for (g, p) in &reg.pods {
            let Some(r) = of.get(p.pod.uid.as_str()) else {
                lacking.insert(*g, Some(Mode::NoPolicy));
                continue;
            };
            let set = self
                .sets
                .get(&r.set)
                .filter(|s| s.whole && keys.contains(r.set.as_str()));
            if let Some(set) = set {
                want.insert(*g, pod_value(set.id, set.open, &r.own));
            } else {
                lacking.insert(*g, None);
            }
        }
        want.retain(|g, v| {
            if self.listed.get(g) == Some(v) {
                return true;
            }
            match self.pods.update(&g.to_ne_bytes(), v, MapFlags::ANY) {
                Ok(()) => true,
                Err(e) => {
                    warn!(error = %e, "connection guard: a pod could not be listed and is left alone");
                    lacking.insert(*g, None);
                    false
                }
            }
        });
        for g in self.listed.keys().filter(|g| !want.contains_key(g)) {
            let _ = self.pods.delete(&g.to_ne_bytes());
        }
        self.listed = want;
        lacking
    }
}

fn is_open(entries: &BTreeMap<Prefix, Ports>) -> bool {
    ["0.0.0.0/0", "::/0"]
        .iter()
        .all(|all| prefix(all).is_some_and(|p| entries.contains_key(&p)))
        && entries.values().all(|p| p.contains(&(0, 0, u16::MAX)))
}

/// None when any of it is not understood: a rule left out would refuse what it
/// allows.
fn entries_of(s: &RuleSet) -> Option<BTreeMap<Prefix, Ports>> {
    s.entries
        .iter()
        .map(|e| {
            let ok = e.ports.len() <= MAX_PORTS;
            Some((prefix(&e.cidr).filter(|_| ok)?, e.ports.clone()))
        })
        .collect()
}

/// The loaded probe. Dropping the links ends all judging.
pub(crate) struct Loaded<'a> {
    pub skel: ConnectionGuardSkel<'a>,
    _links: Vec<libbpf_rs::Link>,
}

/// All hooks or none: without the second a send gets around the first, and
/// without the last a UDP server could not answer.
pub(crate) fn load(storage: &mut MaybeUninit<OpenObject>) -> Result<Loaded<'_>, String> {
    for symbol in [
        CONNECT_SYMBOL,
        SEND_SYMBOL,
        BIND_SYMBOL,
        OPTION_SYMBOL,
        HEARD_SYMBOL,
    ] {
        if !kernel_can_fentry(symbol) {
            return Err(format!("this kernel has no {symbol} to attach to"));
        }
    }
    let skel = ConnectionGuardSkelBuilder::default()
        .open(storage)
        .and_then(OpenSkel::load)
        .map_err(|e| format!("load: {e}"))?;
    let failed = |symbol: &'static str| move |e| format!("attach {symbol}: {e}");
    let heard = skel.progs.guard_heard_udp.attach();
    let mut links = vec![heard.map_err(failed(HEARD_SYMBOL))?];
    let bind = skel.progs.guard_bind.attach();
    links.push(bind.map_err(failed(BIND_SYMBOL))?);
    let option = skel.progs.guard_setsockopt.attach();
    links.push(option.map_err(failed(OPTION_SYMBOL))?);
    let connect = skel.progs.guard_connect.attach();
    links.push(connect.map_err(failed(CONNECT_SYMBOL))?);
    let send = skel.progs.guard_send.attach();
    links.push(send.map_err(failed(SEND_SYMBOL))?);
    Ok(Loaded {
        skel,
        _links: links,
    })
}

fn log(ev: &GuardEventData) {
    let s = ev.sighting();
    let reg = GUARD.registry();
    let pod = reg.pods.get(&ev.generation).map(|g| &g.pod);
    let id = s.container.as_deref().unwrap_or_default();
    let container = pod
        .and_then(|p| p.containers.get(id))
        .map_or(id, |c| c.name.as_str());
    warn!(
        namespace = pod.map_or("", |p| p.namespace.as_str()),
        pod = pod.map_or("", |p| p.pod_name.as_str()),
        container,
        address = s.address.map(|a| a.to_string()).unwrap_or_default(),
        port = s.port,
        protocol = s.protocol,
        process = ?s.process,
        count = s.count,
        "connection guard: {} a connection no guarded policy allows",
        if s.blocked { "blocked" } else { "would block" },
    );
}

/// The last answer, and when it came. `None` until the first one, and again
/// once it is stale.
static RULES: Mutex<Option<(Rules, Instant)>> = Mutex::new(None);

fn rules() -> std::sync::MutexGuard<'static, Option<(Rules, Instant)>> {
    RULES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps an answer. What it leaves out is in the one before it; when that was
/// dropped as stale in the meantime it is no use, and the next one is whole.
fn store(held: &mut Option<(Rules, Instant)>, mut r: Rules, asked: Instant) {
    if r.unchanged {
        if let Some((_, at)) = held {
            *at = asked;
        }
        return;
    }
    let before = held.as_ref().map_or(&[][..], |(b, _)| &b.sets);
    for s in r.sets.iter_mut().filter(|s| s.same) {
        let Some(b) = before
            .iter()
            .find(|b| b.key == s.key && b.revision == s.revision)
        else {
            *held = None;
            return;
        };
        s.entries.clone_from(&b.entries);
        s.same = false;
    }
    *held = Some((r, asked));
}

/// The revisions of the largest sets, which need not be sent again. Bounded, as
/// they go into a URL.
fn have(r: &Rules) -> String {
    let mut sets: Vec<&RuleSet> = r.sets.iter().filter(|s| !s.revision.is_empty()).collect();
    sets.sort_by_key(|s| std::cmp::Reverse(s.entries.len()));
    let all: Vec<&str> = sets.iter().take(100).map(|s| s.revision.as_str()).collect();
    all.join(",")
}

/// Asks for the rules of this node, over and over. The Broker answers when
/// they are others than those of `revision`, or after a while.
async fn follow(node: String) {
    let mut failing = false;
    loop {
        let (since, have) = rules()
            .as_ref()
            .map_or_else(Default::default, |(r, _)| (r.revision.clone(), have(r)));
        let path = format!("runtime/connection-rules?node={node}&since={since}&have={have}");
        let asked = Instant::now();
        let answer = match crate::client::api_get_bytes(&path).await {
            Ok(Some(body)) => serde_json::from_slice::<Rules>(&body).map_err(|e| e.to_string()),
            Ok(None) => Err("the Broker does not know them".into()),
            Err(e) => Err(e.to_string()),
        };
        match answer {
            Ok(r) => {
                let quick = asked.elapsed() < PODS_EVERY;
                if std::mem::take(&mut failing) {
                    info!("connection guard: rules are read again");
                }
                debug!(revision = %r.revision, pods = r.pods.len(), sets = r.sets.len(), "connection guard: rules");
                store(&mut rules(), r, asked);
                // Changes that come one after the other go together.
                if quick {
                    tokio::time::sleep(PODS_EVERY).await;
                }
            }
            Err(e) => {
                if !std::mem::replace(&mut failing, true) {
                    warn!(error = %e, "connection guard: rules cannot be read; after a minute of this nothing is refused");
                }
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

/// Since when there have been no rules.
#[derive(Default)]
struct Without(Option<Instant>);

impl Without {
    /// Whether rules are back after so long that pods may have come and gone
    /// without them. Counted from the start too.
    fn over(&mut self, held: bool, now: Instant) -> bool {
        if held {
            let since = self.0.take();
            return since.is_some_and(|s| now.saturating_duration_since(s) >= STALE_AFTER);
        }
        self.0.get_or_insert(now);
        false
    }
}

/// Keeps the kernel's lists as the rules and the pods are.
fn keep(mut applied: Applied, stop: &AtomicBool) {
    let none = Rules::default();
    let mut last = String::new();
    let mut without = Without::default();
    while !crate::bpf::ebpf_shutdown_requested() && !stop.load(Ordering::Relaxed) {
        let mut stale = false;
        let back;
        {
            let mut held = rules();
            if let Some(at) = held
                .as_ref()
                .map(|(_, at)| *at)
                .filter(|at| at.elapsed() > STALE_AFTER)
            {
                without.0 = Some(at);
                error!(
                    "connection guard: no rules for a minute; nothing is refused until there are"
                );
                *held = None;
                stale = true;
            }
            let now = held.as_ref().map_or(&none, |(r, _)| r);
            let mut reg = GUARD.registry();
            let lacking = if now.revision != last {
                last.clone_from(&now.revision);
                applied.apply(now, &reg)
            } else {
                let keys = now.sets.iter().map(|s| s.key.as_str()).collect();
                applied.pods(now, &reg, &keys)
            };
            reg.set_lacking(lacking, Instant::now());
            // Without rules nothing is judged, whatever the kernel can do.
            GUARD.available.store(held.is_some(), Ordering::Relaxed);
            back = without.over(held.is_some(), Instant::now());
        }
        // Nothing is judged in between. It can be over before the next report of
        // the modes, and would leave no trace: of the pods there are when it
        // begins, and of those that came since.
        if stale || back {
            GUARD.missed();
        }
        std::thread::sleep(PODS_EVERY);
    }
}

/// The `connection-guard` subsystem. Ends at once with the guard off, or when
/// this kernel cannot carry it: the rest of the Controller is worth keeping.
pub async fn run() -> Result<(), crate::Error> {
    if !GUARD.on() {
        info!("connection guard off");
        return Ok(());
    }
    let node = std::env::var("CURRENT_NODE").unwrap_or_default();
    let following = tokio::spawn(follow(node));
    tokio::spawn(GUARD.report());
    let ended = tokio::task::spawn_blocking(guard)
        .await
        .map_err(|e| crate::Error::Custom(format!("connection guard: {e}")))?;
    following.abort();
    GUARD.available.store(false, Ordering::Relaxed);
    ended
}

fn guard() -> Result<(), crate::Error> {
    let failed = |e: libbpf_rs::Error| crate::Error::Custom(format!("connection guard: {e}"));
    let mut storage = MaybeUninit::uninit();
    let loaded = match load(&mut storage) {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "connection guard not available on this node: nothing is reported or blocked");
            return Ok(());
        }
    };
    let maps = &loaded.skel.maps;
    let mut rb = RingBufferBuilder::new();
    rb.add(&maps.guard_events, |data: &[u8]| {
        if let Some(ev) = GuardEventData::read(data) {
            log(&ev);
            let mut waiting = GUARD.waiting();
            waiting.add(
                &GUARD.registry(),
                ev.generation,
                ev.sighting(),
                Utc::now().naive_utc(),
            );
        }
        0
    })
    .map_err(failed)?;
    let rb = rb.build().map_err(failed)?;
    let handle = |m: &libbpf_rs::MapMut| MapHandle::try_from(m).map_err(failed);
    GUARD.registry().attach(handle(&maps.guard_modes)?);
    let applied = Applied::new(handle(&maps.guard_allowed)?, handle(&maps.guard_pods)?);
    info!(
        mode = GUARD.config.mode.as_str(),
        namespaces = ?GUARD.config.namespaces,
        "connection guard on"
    );
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| keep(applied, &stop));
        let ended = GUARD
            .poll(&rb, || counters(&maps.guard_stats))
            .map_err(failed);
        stop.store(true, Ordering::Relaxed);
        ended
    })
}

#[cfg(test)]
#[path = "connection_guard_tests.rs"]
pub(crate) mod tests;
