//! DNS names (`DNS_NAMES`: off | on, default off): the names containers look
//! up and the addresses they get, so that a connection out of the cluster can
//! be shown with its name. What the probe sees, and what it cannot, is in
//! `src/bpf/dns_names.bpf.c`.

use crate::bpf::kernel_can_fentry;
use crate::early_capture::container_id_from_segment;
use crate::runtime_inventory::c_str;
use crate::watched_pods::{self, counters, Config, Feature, Mode};
use chrono::Utc;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapHandle, OpenObject, RingBufferBuilder};
use serde::Serialize;
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tracing::{debug, error, info};

pub mod dns_names_skel {
    include!(concat!(env!("OUT_DIR"), "/dns_names.skel.rs"));
}
use dns_names_skel::{DnsNamesSkel, DnsNamesSkelBuilder};

pub const MODE_ENV: &str = "DNS_NAMES";
/// Comma-separated; empty means every namespace that is not excluded.
pub const NAMESPACES_ENV: &str = "DNS_NAMES_NAMESPACES";
/// `off` or `on` on a pod: instead of the node's mode, also in a namespace
/// [`NAMESPACES_ENV`] leaves out. Does nothing with the feature off.
pub const ANNOTATION: &str = "kguardian.dev/dns-names";

const HOOKS: [&str; 2] = ["udp_sendmsg", "udp_recvmsg"];
/// Not there on a node without IPv6.
const HOOKS_V6: [&str; 2] = ["udpv6_sendmsg", "udpv6_recvmsg"];
/// Keep in sync with the probe.
const MAX_LEN: usize = 1536;
/// Of a name in one report, as the Broker takes them.
const MAX_ADDRESSES: usize = 64;
/// The same is not sent again for this long: most pods look the same few names
/// up all the time.
const SAID_FOR: Duration = Duration::from_secs(60);
/// Names with an address, for each pod. Above it they are sent more often.
const MAX_SAID: usize = 2_000;
/// The cluster's DNS domain.
pub const DOMAIN_ENV: &str = "DNS_NAMES_CLUSTER_DOMAIN";

fn config(mode: Option<&str>, namespaces: Option<&str>) -> Config {
    Config::from_values(ANNOTATION, &[Mode::On], mode, namespaces)
}

pub(crate) static NAMES: LazyLock<Feature<Answer>> = LazyLock::new(|| {
    let env = |name| std::env::var(name).ok();
    Feature::new(
        "DNS names",
        "runtime/dns",
        "watched",
        |_| "on",
        config(env(MODE_ENV).as_deref(), env(NAMESPACES_ENV).as_deref()),
    )
});

/// Keep in sync with `struct dns_event` in the probe.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AnswerEventData {
    pub cgroup_id: u64,
    pub generation: u32,
    pub len: u32,
    pub whole: u32,
    pub _pad: u32,
    pub container: [u8; 128],
    pub data: [u8; MAX_LEN],
}

/// A name and what it led to, as `POST /runtime/dns` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Answer {
    #[serde(skip)]
    pub container: Option<String>,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub count: u64,
}

impl watched_pods::Sighting for Answer {
    type Key = String;
    fn key(&self) -> Self::Key {
        self.name.clone()
    }
    fn merge(&mut self, more: &Self) -> bool {
        for a in &more.addresses {
            if !self.addresses.contains(a) {
                if self.addresses.len() >= MAX_ADDRESSES {
                    return false;
                }
                self.addresses.push(*a);
            }
        }
        true
    }
    fn container(&self) -> &str {
        self.container.as_deref().unwrap_or_default()
    }
    fn count(&mut self) -> &mut u64 {
        &mut self.count
    }
}

/// What a message says. `whole`: all of its addresses could be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub whole: bool,
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

/// The name at `at` and where what follows it is: lower case, without the dot at
/// its end. The name is `None` when no host can have it, so that nothing odd
/// reaches a policy or the UI.
fn name_at(d: &[u8], mut at: usize) -> Option<(Option<String>, usize)> {
    let (mut name, mut next, mut fine) = (String::new(), None, true);
    // The rest of a name can be elsewhere in the message, always before it.
    let mut before = d.len();
    loop {
        let n = *d.get(at)? as usize;
        match n {
            0 => break,
            0xc0.. => {
                let to = (n & 0x3f) << 8 | *d.get(at + 1)? as usize;
                next = next.or(Some(at + 2));
                if to >= before.min(at) {
                    return None;
                }
                (before, at) = (to, to);
            }
            64.. => return None,
            _ => {
                let label = d.get(at + 1..at + 1 + n)?;
                let ok = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
                fine &= label.iter().all(ok) && name.len() + n < 254;
                if fine {
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
                }
                at += 1 + n;
            }
        }
    }
    let name = (fine && !name.is_empty() && name.len() <= 253).then_some(name);
    Some((name, next.unwrap_or(at + 1)))
}

/// The addresses a message gives for the name it was asked for. Those of a name
/// it is an alias of count for it too: the program connects to them. Of a name
/// in the cluster's `domain`, such as a Service of type ExternalName, it is the
/// first one outside that it is an alias of.
pub(crate) fn parse(d: &[u8], domain: &str) -> Option<Parsed> {
    const TYPE_A: u16 = 1;
    const TYPE_CNAME: u16 = 5;
    const TYPE_AAAA: u16 = 28;
    const CLASS_IN: u16 = 1;
    // One question, as every resolver sends.
    if be16(d, 4)? != 1 {
        return None;
    }
    let truncated = d.get(2)? & 0x02 != 0;
    let (name, after) = name_at(d, 12)?;
    let mut name = name?;
    let mut at = after + 4;
    let mut addresses = Vec::new();
    let mut read = 0;
    let answers = be16(d, 6)?;
    while read < answers {
        let Some((kind, class, data, next)) = record(d, at) else {
            break;
        };
        addresses.extend(match (kind, class) {
            (TYPE_A, CLASS_IN) => <[u8; 4]>::try_from(data)
                .ok()
                .map(|b| Ipv4Addr::from(b).into()),
            (TYPE_AAAA, CLASS_IN) => <[u8; 16]>::try_from(data)
                .ok()
                .map(|b| Ipv6Addr::from(b).to_canonical()),
            (TYPE_CNAME, CLASS_IN) => {
                if of_the_cluster(&name, domain) {
                    let to = name_at(d, next - data.len()).and_then(|(n, _)| n);
                    name = to.unwrap_or(name);
                }
                None
            }
            _ => None,
        });
        at = next;
        read += 1;
    }
    addresses.sort();
    addresses.dedup();
    // `0.0.0.0` is how blockers say no.
    addresses.retain(|a| !a.is_unspecified() && !a.is_loopback());
    let whole = read == answers && !truncated && addresses.len() <= MAX_ADDRESSES;
    addresses.truncate(MAX_ADDRESSES);
    Some(Parsed {
        name,
        addresses,
        whole,
    })
}

/// Its type, class and data, and where the next one is.
fn record(d: &[u8], at: usize) -> Option<(u16, u16, &[u8], usize)> {
    let (_, at) = name_at(d, at)?;
    let (kind, class, len) = (be16(d, at)?, be16(d, at + 2)?, be16(d, at + 8)? as usize);
    let data = d.get(at + 10..at + 10 + len)?;
    Some((kind, class, data, at + 10 + len))
}

/// Names of Services and pods: the cluster knows whose addresses those are.
fn of_the_cluster(name: &str, domain: &str) -> bool {
    let within = name.strip_suffix(domain);
    within.is_some_and(|n| n.ends_with('.')) || name.ends_with(".svc")
}

fn domain(set: Option<String>) -> String {
    let set = set.unwrap_or_default();
    let set = set.trim().trim_matches('.').to_ascii_lowercase();
    if set.is_empty() {
        "cluster.local".into()
    } else {
        set
    }
}

static DOMAIN: LazyLock<String> = LazyLock::new(|| domain(std::env::var(DOMAIN_ENV).ok()));

impl AnswerEventData {
    pub fn read(data: &[u8]) -> Option<Self> {
        (data.len() >= std::mem::size_of::<Self>())
            .then(|| unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) })
    }

    pub(crate) fn parsed(&self, domain: &str) -> Option<Parsed> {
        let mut p = parse(self.data.get(..self.len as usize)?, domain)?;
        p.whole &= self.len == self.whole;
        Some(p)
    }

    fn container(&self) -> Option<String> {
        container_id_from_segment(&c_str(&self.container))
    }
}

/// What was sent lately: of each pod, by container and name, the addresses.
#[derive(Default)]
struct Said {
    pods: HashMap<u32, Pairs>,
    purged: Option<Instant>,
}

#[derive(Default)]
struct Pairs {
    names: HashMap<(String, String), HashMap<IpAddr, Instant>>,
    count: usize,
}

impl Said {
    fn fresh(at: &Instant, now: Instant) -> bool {
        now.saturating_duration_since(*at) < SAID_FOR
    }

    fn key(answer: &Answer) -> (String, String) {
        let container = answer.container.clone().unwrap_or_default();
        (container, answer.name.clone())
    }

    /// Leaves the addresses that are to be sent now.
    fn only_news(&mut self, generation: u32, answer: &mut Answer, now: Instant) {
        if self.purged.is_none_or(|at| !Self::fresh(&at, now)) {
            self.purged = Some(now);
            self.pods.retain(|_, p| {
                p.names.retain(|_, all| {
                    all.retain(|_, at| Self::fresh(at, now));
                    !all.is_empty()
                });
                p.count = p.names.values().map(HashMap::len).sum();
                p.count > 0
            });
        }
        let pod = self.pods.get(&generation);
        if let Some(all) = pod.and_then(|p| p.names.get(&Self::key(answer))) {
            let news = |a: &IpAddr| !all.get(a).is_some_and(|at| Self::fresh(at, now));
            answer.addresses.retain(news);
        }
    }

    fn sent(&mut self, generation: u32, answer: &Answer, now: Instant) {
        let pod = self.pods.entry(generation).or_default();
        for a in &answer.addresses {
            if pod.count >= MAX_SAID {
                return;
            }
            let all = pod.names.entry(Self::key(answer)).or_default();
            pod.count += usize::from(all.insert(*a, now).is_none());
        }
    }
}

fn note(said: &mut Said, ev: &AnswerEventData) {
    let Some(p) = ev.parsed(&DOMAIN) else {
        return;
    };
    if of_the_cluster(&p.name, &DOMAIN) {
        return;
    }
    if !p.whole {
        NAMES.waiting().more.insert(ev.generation);
    }
    let mut answer = Answer {
        container: ev.container(),
        name: p.name,
        addresses: p.addresses,
        count: 1,
    };
    let now = Instant::now();
    said.only_news(ev.generation, &mut answer, now);
    if answer.addresses.is_empty() {
        return;
    }
    debug!(name = %answer.name, addresses = ?answer.addresses, "DNS names: an answer");
    let mut waiting = NAMES.waiting();
    let reg = NAMES.registry();
    // One there is no room for is not said: it is sent when it comes again.
    if waiting.add(&reg, ev.generation, answer.clone(), Utc::now().naive_utc()) {
        said.sent(ev.generation, &answer, now);
    }
}

/// The pods the probe lost an answer of since the last time.
fn lost(map: &impl MapCore) -> Vec<u32> {
    let keys: Vec<Vec<u8>> = map.keys().collect();
    let gone = |k: &Vec<u8>| map.delete(k).is_ok();
    keys.iter()
        .filter(|k| gone(k))
        .filter_map(|k| k.as_slice().try_into().ok().map(u32::from_ne_bytes))
        .collect()
}

// ---- The probe -----------------------------------------------------------

/// The loaded probe. Dropping the links ends it.
pub(crate) struct Loaded<'a> {
    pub skel: DnsNamesSkel<'a>,
    _links: Vec<libbpf_rs::Link>,
}

pub(crate) fn load(storage: &mut MaybeUninit<OpenObject>) -> Result<Loaded<'_>, String> {
    if let Some(symbol) = HOOKS.into_iter().find(|s| !kernel_can_fentry(s)) {
        return Err(format!("this kernel has no {symbol} to attach to"));
    }
    let v6 = HOOKS_V6.into_iter().all(kernel_can_fentry);
    let mut open = DnsNamesSkelBuilder::default()
        .open(storage)
        .map_err(|e| format!("open: {e}"))?;
    open.progs.dns_asks_v6.set_autoload(v6);
    open.progs.dns_received_v6.set_autoload(v6);
    let skel = open.load().map_err(|e| format!("load: {e}"))?;
    let p = &skel.progs;
    let mut links = Vec::new();
    for prog in [
        &p.dns_received,
        &p.dns_received_v6,
        &p.dns_asks,
        &p.dns_asks_v6,
    ] {
        if prog.autoload() {
            let attached = prog.attach();
            links.push(attached.map_err(|e| format!("attach {:?}: {e}", prog.name()))?);
        }
    }
    Ok(Loaded {
        skel,
        _links: links,
    })
}

/// The `dns-names` subsystem. Ends at once with the feature off, or when this
/// kernel cannot carry it: the rest of the Controller is worth keeping.
pub async fn run() -> Result<(), crate::Error> {
    if !NAMES.on() {
        info!("DNS names off");
        return Ok(());
    }
    tokio::spawn(NAMES.report());
    let ended = tokio::task::spawn_blocking(watch)
        .await
        .map_err(|e| crate::Error::Custom(format!("DNS names: {e}")))?;
    NAMES.available.store(false, Ordering::Relaxed);
    ended
}

fn watch() -> Result<(), crate::Error> {
    let failed = |e: libbpf_rs::Error| crate::Error::Custom(format!("DNS names: {e}"));
    let mut storage = MaybeUninit::uninit();
    let loaded = match load(&mut storage) {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "DNS names not available on this node: nothing is reported");
            return Ok(());
        }
    };
    let said = std::cell::RefCell::new(Said::default());
    let mut rb = RingBufferBuilder::new();
    rb.add(&loaded.skel.maps.dns_events, |data: &[u8]| {
        if let Some(ev) = AnswerEventData::read(data) {
            note(&mut said.borrow_mut(), &ev);
        }
        0
    })
    .map_err(failed)?;
    let rb = rb.build().map_err(failed)?;
    NAMES
        .registry()
        .attach(MapHandle::try_from(&loaded.skel.maps.dns_pods).map_err(failed)?);
    NAMES.available.store(true, Ordering::Relaxed);
    info!(namespaces = ?NAMES.config.namespaces, "DNS names on");
    NAMES
        .poll(&rb, || {
            NAMES
                .waiting()
                .more
                .extend(lost(&loaded.skel.maps.dns_lost));
            counters(&loaded.skel.maps.dns_stats)
        })
        .map_err(failed)
}

#[cfg(test)]
#[path = "dns_names_tests.rs"]
mod tests;
