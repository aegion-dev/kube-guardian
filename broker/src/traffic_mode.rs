//! How much of a pod's traffic is kept: `kguardian.dev/traffic` on the pod or
//! its namespace, or `controller.traffic.mode` in the chart. The Controller
//! works out which counts and posts it with the pod.
//!
//! - `full`: every peer by its address (NULL is the same). Of the internet's
//!   addresses that send UDP to one port, the first 200.
//! - `summary`: peers on the internet become one row for each direction,
//!   protocol and port, with [`INTERNET_V4`] or [`INTERNET_V6`] as the address
//!   and [`PEER_KIND_INTERNET`] as the peer. Everything else is as in `full`.
//! - `in-cluster`: recorded as in `summary`, so that the map shows it, but the
//!   generated policies leave the internet out and say so.
//! - `off`: nothing. The Controller does not send any.
//!
//! Private addresses are always kept: one may be a pod the Broker has not heard
//! of yet, and a server in the company network is worth a rule of its own.

use crate::add::StoredRow;
use crate::schema::{pod_details, pod_traffic, svc_details};
use crate::PodTraffic;
use diesel::prelude::*;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

type DbError = Box<dyn std::error::Error + Send + Sync>;

pub const PEER_KIND_INTERNET: &str = "internet";
pub const INTERNET_V4: &str = "0.0.0.0/0";
/// What is given out of IPv6 so far. Private and link-local ones are elsewhere.
pub const INTERNET_V6: &str = "2000::/3";
/// What [`INTERNET_V4`] does not mean here. A policy leaves them out as well:
/// the cloud's metadata server is among them.
pub const NOT_INTERNET_V4: [&str; 6] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
];

/// Ports of one pod on the internet that get a row of their own, from 1024 on.
/// Further ones share a row with port [`OTHER_PORTS`]. A peer-to-peer program
/// uses thousands.
const PORTS_MAX: usize = 20;
pub const OTHER_PORTS: &str = "0";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    #[default]
    Full,
    Summary,
    InCluster,
    Off,
}

impl Mode {
    /// Anything unknown is `Full`: what was meant to be left out is then kept,
    /// and not the other way round.
    pub fn of(stored: Option<&str>) -> Self {
        match stored {
            Some("summary") => Mode::Summary,
            Some("in-cluster") => Mode::InCluster,
            Some("off") => Mode::Off,
            _ => Mode::Full,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::Summary => "summary",
            Mode::InCluster => "in-cluster",
            Mode::Off => "off",
        }
    }
}

/// A posted mode as it is stored; NULL for one that is not known.
pub fn normalise(posted: Option<String>) -> Option<String> {
    let posted = posted?;
    let mode = Mode::of(Some(posted.trim()));
    (mode.name() == posted.trim()).then(|| mode.name().to_string())
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [a, b, ..] = a.octets();
            !(matches!(a, 0 | 10 | 127 | 224..)
                || (a == 100 && (64..128).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(a) => a.segments()[0] >> 13 == 1,
    }
}

/// The network an address is taken to be in: some clusters give their pods
/// public addresses, and then a neighbour of a pod may be one.
fn network(ip: IpAddr) -> [u8; 7] {
    let mut out = [0; 7];
    match ip {
        IpAddr::V4(a) => {
            out[0] = 4;
            out[1..3].copy_from_slice(&a.octets()[..2]);
        }
        IpAddr::V6(a) => {
            out[0] = 6;
            out[1..7].copy_from_slice(&a.octets()[..6]);
        }
    }
    out
}

/// The networks of the cluster's own public addresses, read once a minute.
#[derive(Default)]
struct Own {
    read: Option<Instant>,
    networks: HashSet<[u8; 7]>,
}

static OWN: Mutex<Option<Own>> = Mutex::new(None);
const READ_AGAIN: Duration = Duration::from_secs(60);

fn own_networks(conn: &mut PgConnection) -> Result<HashSet<[u8; 7]>, DbError> {
    if let Some(own) = OWN.lock().expect("not poisoned").as_ref() {
        if own.read.is_some_and(|at| at.elapsed() < READ_AGAIN) {
            return Ok(own.networks.clone());
        }
    }
    let networks = read_own_networks(conn)?;
    *OWN.lock().expect("not poisoned") = Some(Own {
        read: Some(Instant::now()),
        networks: networks.clone(),
    });
    Ok(networks)
}

fn read_own_networks(conn: &mut PgConnection) -> Result<HashSet<[u8; 7]>, DbError> {
    let pods: Vec<(String, Option<serde_json::Value>)> = pod_details::table
        .filter(pod_details::is_dead.eq(false))
        .select((pod_details::pod_ip, pod_details::pod_ips))
        .load(conn)?;
    let services: Vec<String> = svc_details::table.select(svc_details::svc_ip).load(conn)?;
    let more = pods
        .iter()
        .flat_map(|(_, ips)| ips.iter().filter_map(|v| v.as_array()).flatten())
        .filter_map(|v| v.as_str());
    Ok(pods
        .iter()
        .map(|(ip, _)| ip.as_str())
        .chain(more)
        .chain(services.iter().map(String::as_str))
        .filter_map(|ip| ip.parse().ok())
        .filter(|ip| is_public(*ip))
        .map(network)
        .collect())
}

/// A direction, protocol, decision, the pod's port and the peer's, and which
/// of the two internets.
type Key = (String, String, String, String, String, &'static str);

/// What the rows about the internet are of one pod.
#[derive(Default)]
struct Stored {
    keys: HashMap<Key, StoredRow>,
    /// Ports from 1024 on that have a row, by the key without the port.
    ports: HashMap<Key, HashSet<String>>,
}

impl Stored {
    fn add(&mut self, key: Key, row: StoredRow) {
        if is_high(&key.4) {
            self.ports
                .entry(without_port(&key))
                .or_default()
                .insert(key.4.clone());
        }
        self.keys.insert(key, row);
    }

    /// The key of the row this flow gets, or the row it has already.
    fn place(&mut self, mut key: Key, flow: &PodTraffic) -> Result<Key, StoredRow> {
        if let Some(row) = self.keys.get(&key) {
            return Err(row.clone());
        }
        let ports = self.ports.get(&without_port(&key)).map_or(0, HashSet::len);
        if is_high(&key.4) && ports >= PORTS_MAX {
            key.4 = OTHER_PORTS.into();
            if let Some(row) = self.keys.get(&key) {
                return Err(row.clone());
            }
        }
        self.add(key.clone(), row_of(flow));
        Ok(key)
    }
}

fn row_of(row: &PodTraffic) -> StoredRow {
    StoredRow {
        uuid: row.uuid.clone(),
        last_seen: row.last_seen.unwrap_or(row.time_stamp),
    }
}

fn is_high(port: &str) -> bool {
    port.parse::<u16>().is_ok_and(|p| p >= 1024)
}

fn without_port(key: &Key) -> Key {
    let mut key = key.clone();
    key.4.clear();
    key
}

fn key_of(row: &PodTraffic, internet: &'static str) -> Key {
    let of = |v: &Option<String>| v.clone().unwrap_or_default();
    (
        of(&row.traffic_type).to_uppercase(),
        of(&row.ip_protocol),
        of(&row.decision),
        of(&row.pod_port),
        of(&row.traffic_in_out_port),
        internet,
    )
}

/// Which internet this address is of, if it is not the cluster's own.
fn internet(address: Option<&str>, own: &HashSet<[u8; 7]>) -> Option<&'static str> {
    let ip: IpAddr = address?.parse().ok()?;
    if !is_public(ip) || own.contains(&network(ip)) {
        return None;
    }
    Some(if ip.is_ipv4() {
        INTERNET_V4
    } else {
        INTERNET_V6
    })
}

/// `row` with the internet as its peer.
fn summarised(row: &PodTraffic, key: Key) -> PodTraffic {
    let mut out = row.clone();
    crate::peer::PeerIdentity::apply(None, &mut out, row.time_stamp);
    out.traffic_in_out_ip = Some(key.5.into());
    out.traffic_in_out_port = Some(key.4);
    out.peer_kind = Some(PEER_KIND_INTERNET.into());
    out.peer_resolved_at = Some(out.time_stamp);
    out
}

/// The flows of a batch that are not stored one by one.
pub struct Batch {
    own: HashSet<[u8; 7]>,
    stored: HashMap<(String, String), Stored>,
    /// Rows to insert.
    pub rows: Vec<PodTraffic>,
    /// The first flow of each, with its address, for the audit policies.
    pub first: Vec<PodTraffic>,
    /// Rows that were there and were seen once more, and when.
    pub again: Vec<(String, chrono::NaiveDateTime)>,
}

/// `pods` are those of the batch some flow of which may be summarised, each with
/// the time from which its rows count.
pub fn batch(
    conn: &mut PgConnection,
    pods: &HashMap<(String, String), Option<chrono::NaiveDateTime>>,
) -> Result<Option<Batch>, DbError> {
    if pods.is_empty() {
        return Ok(None);
    }
    let names: Vec<&str> = pods.keys().map(|(_, name)| name.as_str()).collect();
    let rows: Vec<PodTraffic> = pod_traffic::table
        .filter(pod_traffic::pod_name.eq_any(names))
        .filter(pod_traffic::peer_kind.eq(PEER_KIND_INTERNET))
        .load(conn)?;
    let mut stored: HashMap<_, Stored> = HashMap::new();
    for row in rows {
        let Some(pod) = row.pod_namespace.clone().zip(row.pod_name.clone()) else {
            continue;
        };
        let since = pods.get(&pod).copied().flatten();
        if pods.contains_key(&pod) && since.is_none_or(|at| row.time_stamp >= at) {
            add_stored(&mut stored, pod, &row);
        }
    }
    Ok(Some(Batch {
        own: own_networks(conn)?,
        stored,
        rows: Vec::new(),
        first: Vec::new(),
        again: Vec::new(),
    }))
}

fn add_stored(
    stored: &mut HashMap<(String, String), Stored>,
    pod: (String, String),
    row: &PodTraffic,
) {
    let v6 = row.traffic_in_out_ip.as_deref() == Some(INTERNET_V6);
    let key = key_of(row, if v6 { INTERNET_V6 } else { INTERNET_V4 });
    stored.entry(pod).or_default().add(key, row_of(row));
}

impl Batch {
    pub fn is_internet(&self, flow: &PodTraffic) -> bool {
        internet(flow.traffic_in_out_ip.as_deref(), &self.own).is_some()
    }

    /// Whether the flow is dealt with here and gets no row of its own.
    pub fn takes(&mut self, mode: Mode, flow: &PodTraffic) -> bool {
        if mode == Mode::Off {
            return true;
        }
        let Some(net) = internet(flow.traffic_in_out_ip.as_deref(), &self.own) else {
            return false;
        };
        let pod = flow.pod_namespace.clone().zip(flow.pod_name.clone());
        if let Some(pod) = pod {
            let stored = self.stored.entry(pod).or_default();
            match stored.place(key_of(flow, net), flow) {
                Ok(key) => {
                    self.rows.push(summarised(flow, key));
                    self.first.push(flow.clone());
                }
                Err(row) => self.again.extend(row.seen_again(flow)),
            }
        }
        true
    }
}

/// How many rows are read at once by [`fold`].
const FOLD_ROWS: i64 = 5_000;

/// `POD_TRAFFIC_COMBINE_OLDER`, off unless the chart says so: an annotation is
/// the pod owner's, and this forgets which addresses the pod talked to.
pub fn combines_older() -> bool {
    std::env::var("POD_TRAFFIC_COMBINE_OLDER").is_ok_and(|v| v.trim() == "true")
}

/// Brings what was stored before a pod's mode was set in line with it. Returns
/// how many rows went and how many came for them.
pub fn fold(conn: &mut PgConnection) -> Result<(usize, usize), DbError> {
    let pods: Vec<(Option<String>, String)> = pod_details::table
        .filter(pod_details::traffic_mode.eq_any(["summary", "in-cluster"]))
        .select((pod_details::pod_namespace, pod_details::pod_name))
        .load(conn)?;
    if pods.is_empty() {
        return Ok((0, 0));
    }
    let own = read_own_networks(conn)?;
    let (mut gone, mut made) = (0, 0);
    for (ns, name) in pods {
        let Some(ns) = ns else { continue };
        let (g, m) = fold_pod(conn, &(ns, name), &own)?;
        gone += g;
        made += m;
    }
    Ok((gone, made))
}

fn fold_pod(
    conn: &mut PgConnection,
    pod: &(String, String),
    own: &HashSet<[u8; 7]>,
) -> Result<(usize, usize), DbError> {
    use crate::schema::pod_traffic::dsl as pt;
    let of_pod = || {
        pt::pod_traffic
            .filter(pt::pod_name.eq(&pod.1))
            .filter(pt::pod_namespace.eq(&pod.0))
    };
    let mut stored = HashMap::new();
    let there: Vec<PodTraffic> = of_pod()
        .filter(pt::peer_kind.eq(PEER_KIND_INTERNET))
        .load(conn)?;
    for row in &there {
        add_stored(&mut stored, pod.clone(), row);
    }
    let mut stored = stored.remove(pod).unwrap_or_default();
    let (mut gone, mut made) = (0, 0);
    let mut after = String::new();
    loop {
        let rows: Vec<PodTraffic> = of_pod()
            .filter(pt::peer_kind.is_null())
            .filter(pt::uuid.gt(&after))
            .order(pt::uuid)
            .limit(FOLD_ROWS)
            .load(conn)?;
        let Some(last) = rows.last() else { break };
        after.clone_from(&last.uuid);
        let (mut old, mut new, mut again) = (Vec::new(), Vec::new(), Vec::new());
        for row in &rows {
            let Some(net) = internet(row.traffic_in_out_ip.as_deref(), own) else {
                continue;
            };
            old.push(row.uuid.as_str());
            let row = PodTraffic {
                uuid: uuid::Uuid::new_v4().to_string(),
                ..row.clone()
            };
            match stored.place(key_of(&row, net), &row) {
                Ok(key) => new.push(summarised(&row, key)),
                Err(kept) => again.push((kept.uuid, row_of(&row).last_seen)),
            }
        }
        if !old.is_empty() {
            conn.transaction::<_, DbError, _>(|conn| {
                made += diesel::insert_into(pt::pod_traffic)
                    .values(&new)
                    .execute(conn)?;
                crate::add::mark_seen(conn, &again)?;
                gone +=
                    diesel::delete(pt::pod_traffic.filter(pt::uuid.eq_any(&old))).execute(conn)?;
                Ok(())
            })?;
        }
        if rows.len() < FOLD_ROWS as usize {
            break;
        }
    }
    Ok((gone, made))
}

/// Why no policy can be made for a pod whose traffic is not recorded.
pub fn no_policy(namespace: &str, pod: &str) -> String {
    format!(
        "kguardian does not record the traffic of {namespace}/{pod}: it is turned off with \
         kguardian.dev/traffic on the pod or its namespace, or with controller.traffic.mode in \
         the chart. A policy made without it would deny everything the pod does."
    )
}

/// Whether a row's peer is on the internet, however it was recorded.
pub fn with_internet(peer_kind: &str, address: &str) -> bool {
    peer_kind == PEER_KIND_INTERNET
        || (peer_kind.is_empty() && address.parse().is_ok_and(is_public))
}

/// What to know of a policy for a pod that more internet addresses sent UDP to
/// than have a row each.
pub fn crowd_note(ports: &std::collections::BTreeSet<&str>) -> Vec<String> {
    if ports.is_empty() {
        return Vec::new();
    }
    let ports: Vec<&str> = ports.iter().copied().take(PORTS_NAMED).collect();
    vec![
        format!(
            "WARNING: more than {} internet addresses sent UDP to port {} of this pod.",
            crate::add::UDP_SENDERS_MAX,
            ports.join(", ")
        ),
        "Only the first ones are allowed here. If anybody may call, record the pod with".into(),
        "kguardian.dev/traffic: summary and generate the policy again.".into(),
    ]
}

/// The ports [`notes`] names for one direction.
const PORTS_NAMED: usize = 10;

/// What to know of a policy that does not allow all that was seen. `left_out`:
/// what `in-cluster` keeps out of it, as "to port 443/TCP"; `other_ports`: the
/// directions with more ports than have a row.
pub fn notes(
    left_out: &std::collections::BTreeSet<(u32, String)>,
    other_ports: &[&str],
) -> Vec<String> {
    let mut out = Vec::new();
    if !left_out.is_empty() {
        let mut named: Vec<&str> = left_out
            .iter()
            .take(PORTS_NAMED)
            .map(|(_, said)| said.as_str())
            .collect();
        let more = format!("{} more", left_out.len().saturating_sub(PORTS_NAMED));
        if left_out.len() > PORTS_NAMED {
            named.push(&more);
        }
        out.push(format!(
            "WARNING: this pod talks to the internet ({}), which is left out of this policy",
            named.join(", ")
        ));
        out.push(
            "(kguardian.dev/traffic: in-cluster). It is denied unless you add rules for it.".into(),
        );
    }
    for direction in other_ports {
        out.push(format!(
            "WARNING: {direction} the internet used more than {PORTS_MAX} ports from 1024 on. The rules allow the first {PORTS_MAX}; the others are denied unless you add them."
        ));
    }
    out
}

#[cfg(test)]
#[path = "traffic_mode_tests.rs"]
mod tests;
