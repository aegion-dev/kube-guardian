use crate::early_flows::{with_pods, Flow};
use crate::models::ContainerMap;
use crate::{api_post_call, Error, PodInspect, PodTraffic};
use chrono::Utc;
use moka::future::Cache;
use serde_json::json;
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

// Network event kind constants (from eBPF program). The eBPF probe in
// network_probe.bpf.c emits these values; userspace must agree on the
// numeric → (direction, protocol) mapping.
pub(crate) const KIND_EGRESS_TCP: u16 = 1;
pub(crate) const KIND_INGRESS_TCP: u16 = 2;
const KIND_EGRESS_UDP: u16 = 3;
const KIND_INGRESS_UDP: u16 = 4;

lazy_static::lazy_static! {
    static ref TRAFFIC_CACHE: Arc<Cache<TrafficKey, ()>> = Arc::new(
        Cache::builder()
            .max_capacity(10_000)
            .time_to_live(REPORTED_FOR)
            .build()
    );
}

/// A flow that goes on is reported once more after this long, which is how the
/// Broker knows that it does. Shorter than REPORT_AGAIN_NS in network_probe.bpf.c:
/// what the kernel lets through again must not be stopped here.
const REPORTED_FOR: Duration = Duration::from_secs(55 * 60);

pub mod network_probe {
    include!(concat!(env!("OUT_DIR"), "/network_probe.skel.rs"));
}

pub mod netpolicy_drop {
    include!(concat!(env!("OUT_DIR"), "/netpolicy_drop.skel.rs"));
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct TrafficKey {
    pod_name: String,
    pod_ip: String,
    pod_port: String,
    traffic_in_out_ip: String,
    traffic_in_out_port: String,
    traffic_type: String,
    ip_protocol: String,
    decision: String,
}

/// Wire length of an address as the eBPF probes emit it. IPv4 travels
/// v4-mapped (::ffff:a.b.c.d) inside these 16 bytes — see
/// `wire_addr_to_ip`.
pub const WIRE_ADDR_LEN: usize = 16;

/// Mirror of `struct network_event_data` in
/// controller/src/bpf/network_probe.bpf.c.
///
/// The ring-buffer callback in bpf.rs reinterprets raw ring-buffer bytes
/// as this type with a pointer cast, so field order, width AND padding
/// must match the C struct exactly — a mismatch is silent memory
/// corruption, not a compile error. Both sides carry static assertions
/// on the same offsets (`_Static_assert` in the .bpf.c, the
/// `wire_layout_*` tests below); change one and you must change both.
///
/// C layout (56 bytes):
///   0  u64 inum | 8  u8 saddr[16] | 24 u8 daddr[16]
///   40 u16 sport | 42 u16 dport | 44 u16 kind | 46 u16 _pad
///   48 u64 cgroup
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetworkEventData {
    pub inum: u64,
    pub(crate) saddr: [u8; WIRE_ADDR_LEN],
    pub(crate) daddr: [u8; WIRE_ADDR_LEN],
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub kind: u16,
    pub(crate) _pad: u16,
    /// Who made the socket, on the node's own network. See `network_owner`.
    pub(crate) cgroup: u64,
}

/// Mirror of `struct policy_drop_event` in
/// controller/src/bpf/netpolicy_drop.bpf.c. Same pointer-cast contract
/// as `NetworkEventData` above.
///
/// C layout (72 bytes):
///   0  u64 timestamp | 8  u64 inum | 16 u8 saddr[16] | 32 u8 daddr[16]
///   48 u16 sport | 50 u16 dport | 52 u32 syn_retries | 56 u8 protocol
///   57 u8 _pad[7] | 64 u64 cgroup
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PolicyDropEvent {
    pub timestamp: u64,
    pub inum: u64,
    pub saddr: [u8; WIRE_ADDR_LEN],
    pub daddr: [u8; WIRE_ADDR_LEN],
    pub sport: u16,
    pub dport: u16,
    pub syn_retries: u32,
    pub protocol: u8,
    pub _pad: [u8; 7],
    pub cgroup: u64,
}

/// Turn the 16-byte wire address the eBPF probes emit into an `IpAddr`,
/// un-mapping v4-mapped addresses (::ffff:a.b.c.d) back to a real
/// `Ipv4Addr`.
///
/// THIS IS THE ONLY PLACE THAT UN-MAPS, AND IT MUST RUN EXACTLY ONCE PER
/// ADDRESS. The kernel side deliberately has a single representation —
/// 16 bytes, IPv4 carried v4-mapped — so there is one code path in BPF
/// and no family discriminator on the wire. Everything downstream of
/// here (the broker's pod/service correlation, the advisor's policy
/// generation) matches addresses as strings against `pod_ip` /
/// `svc_ip`, which are plain dotted quads for IPv4. An address that
/// escapes still spelled "::ffff:10.0.0.1" matches no pod anywhere and
/// silently degrades that flow's generated rule to an ipBlock — no
/// error, no log, just worse policy. Do not add a second un-mapping
/// step, and do not remove this one.
///
/// Note `to_ipv4_mapped` (not `to_ipv4`): the latter also converts
/// IPv4-*compatible* addresses (::a.b.c.d) and would turn `::1` into
/// `0.0.0.1`.
pub fn wire_addr_to_ip(addr: [u8; WIRE_ADDR_LEN]) -> IpAddr {
    let v6 = Ipv6Addr::from(addr);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

/// Inverse of `wire_addr_to_ip`: render an `IpAddr` in the 16-byte
/// v4-mapped wire form the eBPF maps are keyed on. Used to write the
/// `ignore_ips` map key from bpf.rs; the kernel compares that key
/// byte-for-byte against what `read_sock_addrs` produced, so the two
/// representations must agree exactly.
pub fn ip_to_wire_addr(ip: IpAddr) -> [u8; WIRE_ADDR_LEN] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Canonical string form for every IP that leaves the controller.
///
/// Cross-component contract: the broker canonicalises inbound lookups
/// the same way, so both sides must agree on spelling — lowercase,
/// `::`-compressed for IPv6, plain dotted quad for IPv4. That is
/// exactly `IpAddr::to_string()`, so parse and re-render rather than
/// forwarding whatever text the Kubernetes API happened to hand us
/// ("2001:DB8:0:0::1" and "2001:db8::1" are the same address but not
/// the same map key).
///
/// Deliberately routed through the same wire round-trip the eBPF path
/// uses, so a v4-mapped spelling ("::ffff:10.0.0.1") collapses to the
/// dotted quad here exactly as it does in `wire_addr_to_ip`. One
/// address must have one spelling no matter which side produced it.
///
/// Anything unparseable is passed through untouched — it is not this
/// function's job to drop data it doesn't understand, and the callers
/// already filter non-addresses like the literal "None" clusterIP.
pub fn canonicalize_ip(s: &str) -> String {
    match s.parse::<IpAddr>() {
        Ok(ip) => wire_addr_to_ip(ip_to_wire_addr(ip)).to_string(),
        Err(_) => s.to_string(),
    }
}

pub async fn handle_network_events(
    event_receiver: tokio::sync::mpsc::Receiver<NetworkEventData>,
    container_map: ContainerMap,
) -> Result<(), Error> {
    let build = |f: Flow<NetworkEventData>| async move {
        let flow = build_traffic_event(&f.event, &f.pod).await?;
        Some(PodTraffic {
            time_stamp: f.at,
            ..flow
        })
    };
    let (to, flows) = tokio::sync::mpsc::channel(1024);
    tokio::join!(
        with_pods(event_receiver, to, container_map, |e| (e.inum, e.cgroup)),
        deliver(flows, build, post_flows, Duration::from_secs(1)),
    );
    Ok(())
}

/// Flows per POST.
const MAX_POST: usize = 500;
/// A POST does not wait for more than this.
const ENOUGH_TO_POST: usize = 100;
/// Flows held while the Broker cannot take them. Each is a different flow, as
/// TRAFFIC_CACHE has let it through: 20,000 are some 15 MB.
const MAX_WAITING: usize = 20_000;
/// The longest wait between two attempts while the Broker is down.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(30);

/// Set when flows were lost and the Broker takes them again. The kernel side
/// reports a flow once an hour: the poll loop in bpf.rs then makes it forget what it
/// has reported.
static REPORT_AGAIN: AtomicBool = AtomicBool::new(false);

/// Whether the kernel has to report every flow again. True once per request.
pub(crate) fn take_report_again() -> bool {
    REPORT_AGAIN.swap(false, Ordering::Relaxed)
}

async fn post_flows(flows: Vec<PodTraffic>) -> (Vec<PodTraffic>, Result<(), Error>) {
    // Says that hostNetwork pods are told apart (`network_owner`): the Broker
    // stores theirs from nobody who does not.
    let sent = api_post_call(json!(flows), "pod/traffic/batch?owners=sockets").await;
    (flows, sent)
}

/// Flows on their way to the Broker.
struct Outbox {
    waiting: VecDeque<PodTraffic>,
    /// Flows in the next POST. Halved when one fails: if the Broker cannot
    /// take one particular flow, the others get past it.
    size: usize,
    /// When to post next.
    at: Instant,
    /// How long to wait after the next failure. Zero while all is well.
    retry: Duration,
    /// Flows dropped since the kernel was last asked to report all again.
    lost: usize,
    max: usize,
}

impl Outbox {
    fn new(max: usize) -> Self {
        Outbox {
            waiting: VecDeque::new(),
            size: MAX_POST,
            at: Instant::now(),
            retry: Duration::ZERO,
            lost: 0,
            max,
        }
    }

    fn push(&mut self, flow: PodTraffic, every: Duration) {
        if self.waiting.len() >= self.max {
            if self.lost == 0 {
                error!(
                    waiting = self.waiting.len(),
                    "The Broker has been away for too long: new flows are dropped until it is \
                     back, and reported when they next occur after that"
                );
            }
            self.lost += 1;
            return;
        }
        if self.waiting.is_empty() && self.retry.is_zero() {
            self.at = Instant::now() + every;
        }
        self.waiting.push_back(flow);
        if self.waiting.len() >= ENOUGH_TO_POST && self.retry.is_zero() {
            self.at = Instant::now();
        }
    }

    fn next(&mut self) -> Vec<PodTraffic> {
        let n = self.size.min(self.waiting.len());
        self.waiting.drain(..n).collect()
    }

    /// True when flows were lost and the kernel can report them again.
    fn posted(&mut self, flows: Vec<PodTraffic>, sent: Result<(), Error>) -> bool {
        match sent {
            Ok(()) => {
                if !self.retry.is_zero() {
                    info!(waiting = self.waiting.len(), "The Broker takes flows again");
                }
                self.retry = Duration::ZERO;
                self.size = (self.size * 2).min(MAX_POST);
                self.at = Instant::now();
                if self.lost == 0 || self.waiting.len() > self.max / 2 {
                    return false;
                }
                warn!(
                    lost = self.lost,
                    "Flows were dropped while the Broker was away. Every flow is reported again \
                     when it next occurs; a connection that stays open is not until it is opened \
                     anew"
                );
                self.lost = 0;
                true
            }
            Err(e) => {
                self.retry = (self.retry * 2).clamp(Duration::from_secs(1), MAX_RETRY_WAIT);
                self.at = Instant::now() + self.retry;
                self.size = (flows.len() / 2).max(1);
                // Behind the others, which may do better.
                self.waiting.extend(flows);
                error!(
                    waiting = self.waiting.len(),
                    retry_in = ?self.retry,
                    "Flows could not be sent to the Broker: {e}"
                );
                false
            }
        }
    }
}

/// Turn events into flows and post them, until the channel closes.
///
/// Events are taken in while a POST is under way. The thread that reads the
/// kernel's ring buffers waits when the channel is full, and it reads those of
/// every probe.
async fn deliver<E, B, BF, P, PF>(
    mut events: tokio::sync::mpsc::Receiver<E>,
    build: B,
    post: P,
    every: Duration,
) where
    B: Fn(E) -> BF,
    BF: Future<Output = Option<PodTraffic>>,
    P: Fn(Vec<PodTraffic>) -> PF,
    PF: Future<Output = (Vec<PodTraffic>, Result<(), Error>)>,
{
    let mut out = Outbox::new(MAX_WAITING);
    let mut posting = std::pin::pin!(None);
    loop {
        let busy = posting.is_some();
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else { break };
                if let Some(flow) = build(event).await {
                    out.push(flow, every);
                }
            }
            (flows, sent) = async { posting.as_mut().as_pin_mut().expect("busy").await }, if busy => {
                posting.set(None);
                if out.posted(flows, sent) {
                    report_all_again();
                }
            }
            () = tokio::time::sleep_until(out.at), if !busy && !out.waiting.is_empty() => {
                posting.set(Some(post(out.next())));
            }
        }
    }
    // The Controller is stopping: one attempt at what is left.
    if let Some(p) = posting.as_mut().as_pin_mut() {
        let (flows, sent) = p.await;
        out.posted(flows, sent);
    }
    while out.retry.is_zero() && !out.waiting.is_empty() {
        let (flows, sent) = post(out.next()).await;
        out.posted(flows, sent);
    }
}

/// Forget which flows were reported, here first and then in the kernel: the
/// other way round, one that comes in between is taken for a duplicate.
pub(crate) fn report_all_again() {
    TRAFFIC_CACHE.invalidate_all();
    REPORT_AGAIN.store(true, Ordering::Relaxed);
}

/// True for the one caller that may report this flow.
async fn claim(key: &TrafficKey) -> bool {
    // Not entry().or_insert(): with that, several can win.
    let mut won = false;
    let first = async { won = true };
    TRAFFIC_CACHE.get_with_by_ref(key, first).await;
    won
}

async fn build_traffic_event(data: &NetworkEventData, pod_data: &PodInspect) -> Option<PodTraffic> {
    let src = wire_addr_to_ip(data.saddr);
    let dst = wire_addr_to_ip(data.daddr);
    let sport = data.sport;
    let dport = data.dport;

    // Use pattern matching for cleaner event kind handling
    let (traffic_type, protocol, pod_port, traffic_in_out_port) = match data.kind {
        KIND_INGRESS_TCP => ("INGRESS", "TCP", sport, 0),
        KIND_EGRESS_TCP => ("EGRESS", "TCP", 0, dport),
        KIND_EGRESS_UDP => ("EGRESS", "UDP", 0, dport),
        KIND_INGRESS_UDP => ("INGRESS", "UDP", sport, 0),
        _ => {
            debug!("Unknown network event kind: {}", data.kind);
            return None;
        }
    };

    let traffic_in_out_ip = dst.to_string();

    debug!(
        "Inum : {} src {}:{},dst {}:{}, traffic type {:?} kind {:?}",
        data.inum, src, sport, dst, dport, traffic_type, data.kind
    );

    // Skip if source and destination are the same (early return before allocations)
    if pod_data.status.pod_ip.eq(&traffic_in_out_ip) {
        return None;
    }

    // Build cache key with minimal allocations to check duplicates first
    let cache_key = TrafficKey {
        pod_name: pod_data.status.pod_name.to_string(),
        pod_ip: pod_data.status.pod_ip.to_string(),
        pod_port: pod_port.to_string(),
        traffic_in_out_ip: traffic_in_out_ip.clone(),
        traffic_in_out_port: traffic_in_out_port.to_string(),
        traffic_type: traffic_type.to_string(),
        ip_protocol: protocol.to_string(),
        decision: "ALLOW".to_string(),
    };

    // Check cache to avoid duplicates - return early if duplicate
    if !claim(&cache_key).await {
        debug!(
            "Skipping duplicate network event for pod: {}",
            pod_data.status.pod_name
        );
        return None;
    }

    // Only allocate traffic struct if not in cache
    let traffic = PodTraffic {
        uuid: Uuid::new_v4().to_string(),
        pod_name: pod_data.status.pod_name.to_string(),
        pod_namespace: pod_data.status.pod_namespace.to_owned(),
        pod_ip: pod_data.status.pod_ip.to_string(),
        pod_port: Some(pod_port.to_string()),
        traffic_in_out_ip: Some(traffic_in_out_ip),
        traffic_in_out_port: Some(traffic_in_out_port.to_string()),
        traffic_type: Some(traffic_type.to_string()),
        ip_protocol: Some(protocol.to_string()),
        decision: Some("ALLOW".to_string()),
        time_stamp: Utc::now().naive_utc(),
        // An observed flow that completed has no retransmission
        // evidence to carry.
        syn_retries: None,
    };

    debug!("Adding traffic event to batch: {:?}", cache_key);

    Some(traffic)
}

fn proto_to_string(proto: u8) -> String {
    match proto {
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        1 => "ICMP".to_string(),
        58 => "ICMPv6".to_string(),
        _ => format!("UNKNOWN({})", proto),
    }
}

pub async fn handle_policy_drop_events(
    event_receiver: tokio::sync::mpsc::Receiver<PolicyDropEvent>,
    container_map: ContainerMap,
) -> Result<(), Error> {
    let build = |f: Flow<PolicyDropEvent>| async move {
        let flow = build_policy_drop_event(&f.event, &f.pod).await?;
        Some(PodTraffic {
            time_stamp: f.at,
            ..flow
        })
    };
    let (to, flows) = tokio::sync::mpsc::channel(1024);
    tokio::join!(
        with_pods(event_receiver, to, container_map, |e| (e.inum, e.cgroup)),
        deliver(flows, build, post_flows, Duration::from_secs(2)),
    );
    Ok(())
}

async fn build_policy_drop_event(
    data: &PolicyDropEvent,
    pod_data: &PodInspect,
) -> Option<PodTraffic> {
    let s_ip = wire_addr_to_ip(data.saddr);
    let d_ip = wire_addr_to_ip(data.daddr);
    // Deliberately 0, not `data.sport`, even though the probe captures the
    // real source port and this looks like an oversight. It feeds the dedup
    // cache key below, and every connect attempt draws a fresh ephemeral
    // source port: keying on it would make each retry of the same blocked
    // flow a distinct key, so the dedup would never hit, every failed
    // connect would take a slot in the 10,000-entry TRAFFIC_CACHE shared
    // with the ALLOW path, and each would evict a live ALLOW entry. The
    // ALLOW EGRESS arms zero pod_port for the same reason.
    //
    // It also reaches `pod_port` on the emitted row, where the broker's TCP
    // dedup (add.rs `stored`) includes pod_port — so a real port there would
    // additionally defeat dedup at the DB and insert a row per attempt.
    //
    // Reviewed 2026-09 and kept: if you want the port for forensics, add a
    // separate field, do not thread it through here.
    let s_port = 0;
    let d_port = data.dport;
    let protocol_str = proto_to_string(data.protocol);

    // Says what was observed, not what caused it. The probe sees a TCP
    // handshake that retransmitted its SYN `syn_retries` times without
    // reaching ESTABLISHED; it has no visibility into why. Calling this
    // a "Network Policy Drop" sent operators to audit policies that in
    // many clusters do not exist. The evaluator classifies the cause
    // later, from the policies actually installed.
    debug!(
        "TCP connect never completed: Pod: {}, Namespace: {:?}, Src: {}:{}, Dst: {}:{}, Protocol: {}, SYN Retries: {}",
        pod_data.status.pod_name,
        pod_data.status.pod_namespace,
        s_ip,
        s_port,
        d_ip,
        d_port,
        protocol_str,
        data.syn_retries
    );

    let d_ip_str = d_ip.to_string();

    // Skip if source and destination are the same (early return before allocations)
    if pod_data.status.pod_ip.eq(&d_ip_str) {
        return None;
    }

    // Build cache key with minimal allocations to check duplicates first
    let cache_key = TrafficKey {
        pod_name: pod_data.status.pod_name.to_string(),
        pod_ip: pod_data.status.pod_ip.to_string(),
        pod_port: s_port.to_string(),
        traffic_in_out_ip: d_ip_str.clone(),
        traffic_in_out_port: d_port.to_string(),
        traffic_type: "EGRESS".to_string(),
        ip_protocol: protocol_str.clone(),
        decision: "DROP".to_string(),
    };

    // Check cache to avoid duplicates - return early if duplicate
    if !claim(&cache_key).await {
        debug!(
            "Skipping duplicate network policy drop event for pod: {}",
            pod_data.status.pod_name
        );
        return None;
    }

    // Only allocate drop event if not in cache
    let drop_event = PodTraffic {
        uuid: Uuid::new_v4().to_string(),
        pod_name: pod_data.status.pod_name.to_string(),
        pod_namespace: pod_data.status.pod_namespace.to_owned(),
        pod_ip: pod_data.status.pod_ip.to_string(),
        pod_port: Some(s_port.to_string()),
        traffic_in_out_ip: Some(d_ip_str),
        traffic_in_out_port: Some(d_port.to_string()),
        traffic_type: Some("EGRESS".to_string()),
        ip_protocol: Some(protocol_str),
        decision: Some("DROP".to_string()),
        time_stamp: Utc::now().naive_utc(),
        // The probe has always captured this and the line above has
        // always logged it, but it stopped at the process boundary, so
        // the only evidence an operator could weigh never reached them.
        // Four retries is roughly seven seconds of trying, which also
        // catches a peer that is alive but overloaded: 4 versus 40 is
        // the difference between slow and blackholed.
        syn_retries: Some(data.syn_retries),
    };

    Some(drop_event)
}

#[cfg(test)]
#[path = "udp_flows_tests.rs"]
mod udp_flows_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // ---- wire layout ----------------------------------------------
    //
    // These pin the Rust mirrors to the byte layout of the C structs in
    // src/bpf/*.bpf.c, which carry matching _Static_asserts. bpf.rs
    // reinterprets raw ring-buffer bytes as these types with a pointer
    // cast, so a divergence is not a compile error — it is silently
    // reading the wrong bytes (ports out of an address, an address out
    // of a timestamp) with no diagnostic anywhere.

    #[test]
    fn wire_layout_network_event_data() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<NetworkEventData>(), 56);
        assert_eq!(align_of::<NetworkEventData>(), 8);
        assert_eq!(offset_of!(NetworkEventData, inum), 0);
        assert_eq!(offset_of!(NetworkEventData, saddr), 8);
        assert_eq!(offset_of!(NetworkEventData, daddr), 24);
        assert_eq!(offset_of!(NetworkEventData, sport), 40);
        assert_eq!(offset_of!(NetworkEventData, dport), 42);
        assert_eq!(offset_of!(NetworkEventData, kind), 44);
        assert_eq!(offset_of!(NetworkEventData, _pad), 46);
        assert_eq!(offset_of!(NetworkEventData, cgroup), 48);
    }

    #[test]
    fn wire_layout_policy_drop_event() {
        use std::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<PolicyDropEvent>(), 72);
        assert_eq!(align_of::<PolicyDropEvent>(), 8);
        assert_eq!(offset_of!(PolicyDropEvent, timestamp), 0);
        assert_eq!(offset_of!(PolicyDropEvent, inum), 8);
        assert_eq!(offset_of!(PolicyDropEvent, saddr), 16);
        assert_eq!(offset_of!(PolicyDropEvent, daddr), 32);
        assert_eq!(offset_of!(PolicyDropEvent, sport), 48);
        assert_eq!(offset_of!(PolicyDropEvent, dport), 50);
        assert_eq!(offset_of!(PolicyDropEvent, syn_retries), 52);
        assert_eq!(offset_of!(PolicyDropEvent, protocol), 56);
        assert_eq!(offset_of!(PolicyDropEvent, _pad), 57);
        assert_eq!(offset_of!(PolicyDropEvent, cgroup), 64);
    }

    /// Decode a wire event the way bpf.rs does — raw bytes straight out
    /// of the ring buffer through a pointer cast — using a byte string
    /// laid out by hand from the C struct definition. If the Rust mirror
    /// ever drifts from the C one, this reads garbage and fails.
    #[test]
    fn wire_bytes_decode_as_the_c_struct_laid_them_out() {
        let mut raw = [0u8; 56];
        raw[0..8].copy_from_slice(&4026531840u64.to_ne_bytes()); // inum

        // saddr = ::ffff:10.0.0.1
        raw[8 + 10] = 0xff;
        raw[8 + 11] = 0xff;
        raw[8 + 12..8 + 16].copy_from_slice(&[10, 0, 0, 1]);
        // daddr = 2001:db8::53
        raw[24..40].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x53,
        ]);
        raw[40..42].copy_from_slice(&45678u16.to_ne_bytes()); // sport
        raw[42..44].copy_from_slice(&53u16.to_ne_bytes()); // dport
        raw[44..46].copy_from_slice(&KIND_EGRESS_UDP.to_ne_bytes()); // kind

        // read_unaligned, not a deref: a local [u8; 56] has no alignment
        // guarantee, and a plain `*(ptr as *const NetworkEventData)` is UB
        // that aborts under the misaligned-pointer check whenever the
        // array lands off an 8-byte boundary. The production path in
        // bpf.rs may keep the deref — libbpf hands ring-buffer samples
        // out 8-byte aligned.
        let ev: NetworkEventData =
            unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const NetworkEventData) };
        assert_eq!(ev.inum, 4026531840);
        assert_eq!(wire_addr_to_ip(ev.saddr).to_string(), "10.0.0.1");
        assert_eq!(wire_addr_to_ip(ev.daddr).to_string(), "2001:db8::53");
        assert_eq!(ev.sport, 45678);
        assert_eq!(ev.dport, 53);
        assert_eq!(ev.kind, KIND_EGRESS_UDP);
    }

    // ---- address conversion ---------------------------------------
    //
    // wire_addr_to_ip is the single un-mapping point for every address
    // the eBPF layer produces. If a v4 flow escapes as "::ffff:10.0.0.1"
    // instead of "10.0.0.1" it matches no pod_ip string downstream and
    // every existing pod correlation silently regresses to an ipBlock.

    fn v4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; WIRE_ADDR_LEN] {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
    }

    #[test]
    fn wire_addr_v4_mapped_unmaps_to_ipv4() {
        let ip = wire_addr_to_ip(v4_mapped(10, 42, 0, 7));
        assert!(ip.is_ipv4(), "v4-mapped must come back as IpAddr::V4");
        // The exact string a pod_ip column holds — no "::ffff:" prefix.
        assert_eq!(ip.to_string(), "10.42.0.7");
    }

    #[test]
    fn wire_addr_native_v6_stays_v6() {
        let addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1).octets();
        let ip = wire_addr_to_ip(addr);
        assert!(ip.is_ipv6());
        // Canonical form: lowercase hex, :: compression.
        assert_eq!(ip.to_string(), "2001:db8::1");
    }

    #[test]
    fn wire_addr_loopback_v6_is_not_mistaken_for_ipv4() {
        // ::1 is an IPv4-*compatible* address, so Ipv6Addr::to_ipv4()
        // would turn it into 0.0.0.1. to_ipv4_mapped() must not.
        let ip = wire_addr_to_ip(Ipv6Addr::LOCALHOST.octets());
        assert_eq!(ip.to_string(), "::1");
    }

    #[test]
    fn wire_addr_v4_mapped_loopback_unmaps() {
        assert_eq!(
            wire_addr_to_ip(v4_mapped(127, 0, 0, 1)).to_string(),
            "127.0.0.1"
        );
    }

    #[test]
    fn wire_addr_unspecified_both_families() {
        // :: stays ::; ::ffff:0.0.0.0 un-maps to 0.0.0.0. The eBPF side
        // filters both, so neither should reach userspace — but the
        // mapping must still be unambiguous if one ever does.
        assert_eq!(wire_addr_to_ip([0u8; WIRE_ADDR_LEN]).to_string(), "::");
        assert_eq!(
            wire_addr_to_ip(v4_mapped(0, 0, 0, 0)).to_string(),
            "0.0.0.0"
        );
    }

    #[test]
    fn wire_addr_v4_compatible_is_not_unmapped() {
        // ::0.0.0.2 (IPv4-compatible, deprecated) is NOT v4-mapped and
        // must not be silently turned into 0.0.0.2.
        let mut addr = [0u8; WIRE_ADDR_LEN];
        addr[15] = 2;
        assert!(wire_addr_to_ip(addr).is_ipv6());
    }

    #[test]
    fn ip_to_wire_addr_round_trips() {
        for s in [
            "10.0.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "::",
            "2001:db8::53",
            "fe80::1ff:fe23:4567:890a",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert_eq!(
                wire_addr_to_ip(ip_to_wire_addr(ip)),
                ip,
                "round trip failed for {s}"
            );
        }
    }

    #[test]
    fn ip_to_wire_addr_writes_v4_mapped_for_ipv4() {
        // The eBPF side compares this byte-for-byte against what
        // read_sock_addrs built, so the ::ffff: prefix is mandatory —
        // a bare 4-byte-in-16 key would never match.
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(ip_to_wire_addr(ip), v4_mapped(10, 0, 0, 1));
    }

    #[test]
    fn canonicalize_ip_normalises_v6_spelling() {
        assert_eq!(
            canonicalize_ip("2001:0DB8:0000:0000:0000:0000:0000:0001"),
            "2001:db8::1"
        );
        assert_eq!(canonicalize_ip("::FFFF:10.0.0.1"), "10.0.0.1");
        assert_eq!(canonicalize_ip("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn canonicalize_ip_passes_through_non_addresses() {
        // Headless Services carry the literal "None"; callers filter it,
        // but this helper must not mangle or panic on it.
        assert_eq!(canonicalize_ip("None"), "None");
        assert_eq!(canonicalize_ip(""), "");
    }

    #[test]
    fn proto_to_string_known_protocols() {
        // IANA protocol numbers we surface to operators. Drift here
        // would silently mislabel network-policy drop events.
        assert_eq!(proto_to_string(6), "TCP");
        assert_eq!(proto_to_string(17), "UDP");
        assert_eq!(proto_to_string(1), "ICMP");
        assert_eq!(proto_to_string(58), "ICMPv6");
    }

    #[test]
    fn proto_to_string_unknown_carries_value() {
        // Unknown protocol numbers must round-trip the value into the
        // log string so operators can grep for `UNKNOWN(132)` etc.
        assert_eq!(proto_to_string(132), "UNKNOWN(132)");
        assert_eq!(proto_to_string(0), "UNKNOWN(0)");
        assert_eq!(proto_to_string(255), "UNKNOWN(255)");
    }

    // should_flush is the rate-shaping policy for the network event
    // batcher. The pre-fix bug: under steady sub-batch-rate traffic
    // (events arriving every <BATCH_TIMEOUT), `tokio::time::timeout`
    // resets on each recv so the timeout-branch flush never fires —
    // and the success branch only flushed on batch-full. Steady-state
    // light traffic was never reaching the broker. Pinning the policy
    // here so a future refactor can't silently regress it.

    use std::time::Duration;

    fn make_traffic(uuid: &str) -> PodTraffic {
        PodTraffic {
            uuid: uuid.to_string(),
            pod_name: String::new(),
            pod_namespace: None,
            pod_ip: String::new(),
            pod_port: None,
            ip_protocol: None,
            traffic_type: None,
            traffic_in_out_ip: None,
            traffic_in_out_port: None,
            decision: None,
            time_stamp: chrono::NaiveDateTime::default(),
            syn_retries: None,
        }
    }

    type Posts = Arc<std::sync::Mutex<Vec<(Duration, Vec<String>)>>>;

    /// `deliver` for a number of flows, with a Broker that answers as `ok` says.
    async fn delivered(n: usize, took: Duration, ok: fn(Duration, &[String]) -> bool) -> Posts {
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let (posts, start) = (Posts::default(), Instant::now());
        let seen = Arc::clone(&posts);
        let post = move |flows: Vec<PodTraffic>| {
            let seen = Arc::clone(&seen);
            async move {
                tokio::time::sleep(took).await;
                let ids: Vec<String> = flows.iter().map(|f| f.uuid.clone()).collect();
                let at = start.elapsed();
                if !ok(at, &ids) {
                    return (flows, Err(Error::Custom("down".into())));
                }
                seen.lock().unwrap().push((at, ids));
                (flows, Ok(()))
            }
        };
        let build = |i: usize| async move { Some(make_traffic(&i.to_string())) };
        let run = tokio::spawn(deliver(rx, build, post, Duration::from_secs(1)));
        for i in 0..n {
            tokio::time::timeout(Duration::from_millis(1), tx.send(i))
                .await
                .expect("taken in at once")
                .unwrap();
        }
        tokio::time::sleep(Duration::from_secs(900)).await;
        assert!(!run.is_finished());
        drop(tx);
        run.await.unwrap();
        posts
    }

    fn ids(posts: &Posts) -> Vec<usize> {
        let posts = posts.lock().unwrap();
        let mut ids: Vec<usize> = posts
            .iter()
            .flat_map(|p| &p.1)
            .map(|i| i.parse().unwrap())
            .collect();
        ids.sort_unstable();
        ids
    }

    #[tokio::test(start_paused = true)]
    async fn a_few_flows_are_posted_together_within_a_second() {
        let posts = delivered(3, Duration::ZERO, |_, _| true).await;
        let posts = posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, ["0", "1", "2"]);
        assert!(posts[0].0 < Duration::from_millis(1100), "{:?}", posts[0].0);
    }

    /// Three times what used to be kept, and the Broker hangs: every flow is
    /// taken in at once and none is lost.
    #[tokio::test(start_paused = true)]
    async fn flows_seen_while_the_broker_is_away_arrive_when_it_is_back() {
        let posts = delivered(3_000, Duration::from_secs(5), |at, _| at.as_secs() > 120).await;
        assert_eq!(ids(&posts), (0..3_000).collect::<Vec<_>>());
        assert!(posts.lock().unwrap().iter().all(|p| p.1.len() <= MAX_POST));
    }

    #[tokio::test(start_paused = true)]
    async fn a_flow_the_broker_never_takes_does_not_hold_up_the_others() {
        let posts = delivered(400, Duration::ZERO, |_, f| !f.contains(&"7".to_string())).await;
        assert_eq!(
            ids(&posts),
            (0..400).filter(|i| *i != 7).collect::<Vec<_>>()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lost_flows_are_asked_for_again_once_there_is_room() {
        let mut out = Outbox::new(10);
        for i in 0..13 {
            out.push(make_traffic(&i.to_string()), Duration::ZERO);
        }
        assert_eq!((out.waiting.len(), out.lost), (10, 3));
        out.size = 4;
        let first = out.next();
        assert!(!out.posted(first, Err(Error::Custom("down".into()))));
        assert_eq!((out.waiting.len(), out.size), (10, 2));
        let next = out.next();
        assert!(!out.posted(next, Ok(())), "still nearly full");
        let next = out.next();
        assert!(out.posted(next, Ok(())));
        let next = out.next();
        assert!(!out.posted(next, Ok(())), "asked for once");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_flow_is_claimed_once() {
        let key = |i: usize| TrafficKey {
            pod_name: format!("claimed-{i}"),
            pod_ip: String::new(),
            pod_port: String::new(),
            traffic_in_out_ip: String::new(),
            traffic_in_out_port: String::new(),
            traffic_type: String::new(),
            ip_protocol: String::new(),
            decision: String::new(),
        };
        for i in 0..200 {
            let racers: Vec<_> = (0..8)
                .map(|_| tokio::spawn(async move { claim(&key(i)).await }))
                .collect();
            let mut won = 0;
            for r in racers {
                won += usize::from(r.await.unwrap());
            }
            assert_eq!(won, 1);
        }
    }

    /// The network probe must never mark a flow as reported before it
    /// has actually been published.
    ///
    /// A source-level assertion because the property lives in C that no
    /// Rust test can execute, and because losing it is silent: the probe
    /// keeps working, the suite stays green, and the only symptom is a
    /// flow class that stops being reported. `conn_key` carries no source
    /// port, so one entry marked-but-never-delivered silences every later
    /// connection matching (netns, saddr, daddr, dport, proto, direction),
    /// and `connections` keeps an entry for an hour, so nothing reclaims
    /// it on a node that never approaches 65536 keys.
    ///
    /// Checks the ordering rather than the presence of a repair, because
    /// publish-then-mark makes the bug unrepresentable where
    /// mark-then-unwind only makes it avoidable.
    ///
    /// Limits worth knowing, because this is a tripwire and should look
    /// like one:
    ///
    /// - It matches source text, so a macro or a helper renamed in only
    ///   one place defeats it.
    /// - All four tokens match CALL syntax (a trailing paren), so writing
    ///   any of them with a paren in prose breaks the count. That fails
    ///   loudly rather than silently, which is the acceptable direction.
    /// - It reads the file as one token stream, so it assumes emitters do
    ///   not interleave.
    /// - It checks that each emitter deduplicates at all, not that it
    ///   deduplicates on the right key: a `connection_already_seen` call
    ///   against the wrong conn_key satisfies it.
    ///
    /// Above all it pins SOURCE SHAPE, not behaviour. Four tokens in the
    /// right order is not evidence the verifier accepts the program or
    /// that the map behaves under concurrent CPUs. Verifying that needs
    /// `bpf_prog_test_run` against a mocked map, or a vmtest-style job in
    /// CI; it is a different tool, not a stricter regex here.
    #[test]
    fn network_probe_marks_the_dedup_entry_only_after_publishing() {
        let src = include_str!("bpf/network_probe.bpf.c");

        // The lookup half must not insert. If it does, the emitters are
        // marking before publishing again whatever the call sites say.
        let seen_fn = src
            .split("static __always_inline bool connection_already_seen")
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .expect("connection_already_seen not found - was it renamed?");
        assert!(
            !seen_fn.contains("bpf_map_update_elem"),
            "connection_already_seen inserts into `connections`. It must be a \
             pure lookup: marking is mark_connection_seen's job, and it runs \
             only after bpf_ringbuf_submit."
        );

        // Interleaving, not per-site lookback. An earlier version compared
        // each mark against the nearest preceding reserve and submit found
        // anywhere in the file, which passes trivially from the second
        // emitter onward: the tokens it finds belong to the PREVIOUS
        // emitter, which is correctly ordered, so a mark-before-reserve at
        // sites two or three went undetected. Verified by regressing each
        // site in turn.
        //
        // The dedup check is part of the stream on purpose. Without it the
        // assertion passes when `connection_already_seen` is deleted
        // outright: ordering is still check-less reserve, submit, mark, and
        // the emitter republishes on every packet forever. Verified by
        // removing it from one emitter and watching this test stay green.
        let mut tokens: Vec<(usize, &str)> = Vec::new();
        for (i, _) in src.match_indices("connection_already_seen(&") {
            tokens.push((i, "check"));
        }
        for (i, _) in src.match_indices("bpf_ringbuf_reserve(") {
            tokens.push((i, "reserve"));
        }
        for (i, _) in src.match_indices("bpf_ringbuf_submit(") {
            tokens.push((i, "submit"));
        }
        for (i, _) in src.match_indices("mark_connection_seen(&") {
            tokens.push((i, "mark"));
        }
        tokens.sort_by_key(|(i, _)| *i);

        assert!(
            !tokens.is_empty(),
            "no emitter tokens found in network_probe.bpf.c - did it move?"
        );

        // An hour there, less here: see REPORTED_FOR.
        assert!(src.contains("#define REPORT_AGAIN_NS (3600ULL * 1000000000ULL)"));
        assert!(REPORTED_FOR < Duration::from_secs(3600));

        let expected = ["check", "reserve", "submit", "mark"];
        assert_eq!(
            tokens.len() % expected.len(),
            0,
            "expected check/reserve/submit/mark in fours, found {} tokens: {:?}. \
             If a new emitter legitimately does not dedup, update this test \
             rather than adding a mark it does not need.",
            tokens.len(),
            tokens.iter().map(|(_, t)| *t).collect::<Vec<_>>()
        );

        for (n, chunk) in tokens.chunks(expected.len()).enumerate() {
            let got: Vec<&str> = chunk.iter().map(|(_, t)| *t).collect();
            assert_eq!(
                got, expected,
                "emitter {n} is not check -> reserve -> submit -> mark. \
                 mark_connection_seen must run only after a successful \
                 bpf_ringbuf_submit: marking before the reserve leaves the \
                 flow class marked while userspace never received it, and \
                 nothing reclaims it. A missing `check` means that emitter \
                 has stopped deduplicating and will republish every packet. \
                 See the invariant above `connections`."
            );
        }
    }

    /// The drop probe carries the same publish-then-mark ordering, and
    /// nothing pinned it.
    ///
    /// Of the three probes holding this invariant, two now fail loudly
    /// when it is broken and this one used to fail silently, which is
    /// precisely the failure mode the invariant exists to prevent: the
    /// probe keeps working, the suite stays green, and a flow class
    /// quietly stops being reported.
    ///
    /// Narrower than the network-probe test because this file has one
    /// reserve site: it asserts the mark that ends the reported path
    /// (`established = 1`) follows the submit rather than preceding it.
    #[test]
    fn netpolicy_drop_marks_only_after_publishing() {
        let src = include_str!("bpf/netpolicy_drop.bpf.c");

        let reserve = src
            .find("bpf_ringbuf_reserve(")
            .expect("no reserve in netpolicy_drop.bpf.c - did the file move?");
        let submit = src[reserve..]
            .find("bpf_ringbuf_submit(")
            .map(|i| reserve + i)
            .expect("reserve with no matching submit");
        let mark = src[reserve..]
            .find("established = 1")
            .map(|i| reserve + i)
            .expect("no `established = 1` after the reserve - was the mark renamed?");

        assert!(
            mark > submit,
            "netpolicy_drop marks the connection established before publishing \
             it. On a failed bpf_ringbuf_reserve that records the drop as \
             reported while userspace never received it, and the retransmit \
             path will not retry. Mark after the submit, as network_probe does."
        );
    }

    /// The syscall probe carries the same invariant by the other route:
    /// it marks first and deletes on a failed reserve. Guarded here
    /// because the two probes solve this differently and only one of them
    /// had a test.
    #[test]
    fn syscall_probe_unmarks_when_the_reserve_fails() {
        // Every syscall emitter: the registered path (seen_syscalls) and
        // the startup-capture pending path (pending_seen). The cgroup
        // mkdir emitter reserves on a different ring buffer and has no
        // dedup entry to undo, so it is not matched here.
        let src = include_str!("bpf/syscall.bpf.c");
        let sites: Vec<usize> = src
            .match_indices("bpf_ringbuf_reserve(&syscall_events")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            sites.len(),
            2,
            "expected two syscall_events emitters (registered + pending) in \
             syscall.bpf.c; if one was added or removed, update this test"
        );
        for i in sites {
            let window = &src[i..];
            let end = window
                .find("bpf_ringbuf_submit(")
                .unwrap_or(window.len().min(1200));
            assert!(
                window[..end].contains("bpf_map_delete_elem"),
                "a syscall emitter does not delete its dedup entry when the \
                 ring-buffer reserve fails, so a syscall would be recorded as \
                 reported while userspace never received it - a hole in the \
                 generated seccomp profile caused by a busy moment."
            );
        }
    }
}
