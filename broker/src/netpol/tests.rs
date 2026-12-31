//! Every golden of test/fixtures/generators/networkpolicy, compared as parsed
//! YAML and ordered `#` lines, and direct checks of
//! the Kubernetes / Cilium meaning of the output.

use super::*;
use std::collections::HashMap;
use std::path::PathBuf;

// ---- stub broker -----------------------------------------------------------

#[derive(Default, Clone)]
struct Stub {
    /// PodByIP, keyed by IP.
    pods: HashMap<String, PodDetail>,
    /// ServiceByIP, keyed by IP.
    svcs: HashMap<String, SvcDetail>,
    /// The /pod/info listing.
    all_pods: Vec<PodDetail>,
}

impl BrokerData for Stub {
    fn pod_by_ip(&self, ip: &str) -> Option<PodDetail> {
        self.pods.get(ip).cloned()
    }
    fn service_by_ip(&self, ip: &str) -> Option<SvcDetail> {
        self.svcs.get(ip).cloned()
    }
    fn pods(&self) -> Vec<PodDetail> {
        self.all_pods.clone()
    }
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// fixturePodDetail
fn pod(name: &str, ns: &str, ip: &str, l: &[(&str, &str)]) -> PodDetail {
    PodDetail {
        pod_name: name.into(),
        pod_namespace: ns.into(),
        pod_ip: ip.into(),
        labels: labels(l),
        ..Default::default()
    }
}

/// hostFixturePodDetail
fn host_pod(
    name: &str,
    ns: &str,
    ip: &str,
    l: &[(&str, &str)],
    node: &str,
    workload: &str,
    host_network: bool,
) -> PodDetail {
    PodDetail {
        node_name: node.into(),
        workload_name: workload.into(),
        host_network: Some(host_network),
        ..pod(name, ns, ip, l)
    }
}

/// v4FixturePod
#[allow(clippy::too_many_arguments)]
fn v4_pod(
    name: &str,
    ns: &str,
    ip: &str,
    l: &[(&str, &str)],
    node: &str,
    workload: &str,
    started_at: &str,
    dead: bool,
) -> PodDetail {
    PodDetail {
        node_name: node.into(),
        workload_name: workload.into(),
        started_at: started_at.into(),
        is_dead: dead,
        ..pod(name, ns, ip, l)
    }
}

/// A fixture Service with one TCP port whose targetPort is omitted (so it
/// defaults to the port). A Service with no
/// ports cannot map an observed port and its rule gains a comment.
fn svc(name: &str, ns: &str, ip: &str, selector: &[(&str, &str)], port: i64) -> SvcDetail {
    svc_ports(
        name,
        ns,
        ip,
        selector,
        vec![ServicePort {
            port,
            protocol: "TCP".into(),
            target_port: None,
        }],
    )
}

fn svc_ports(
    name: &str,
    ns: &str,
    ip: &str,
    selector: &[(&str, &str)],
    ports: Vec<ServicePort>,
) -> SvcDetail {
    SvcDetail {
        svc_ip: ip.into(),
        svc_name: name.into(),
        svc_namespace: ns.into(),
        selector: labels(selector),
        ports,
        spec_unknown: false,
    }
}

fn svc_port(port: i64, protocol: &str, target: Option<PortValue>) -> ServicePort {
    ServicePort {
        port,
        protocol: protocol.into(),
        target_port: target,
    }
}

fn ingress(src: &str, pod_port: &str, peer: &str) -> PodTraffic {
    PodTraffic {
        traffic_type: "INGRESS".into(),
        pod_ip: src.into(),
        pod_port: pod_port.into(),
        traffic_in_out_ip: peer.into(),
        ip_protocol: "TCP".into(),
        ..Default::default()
    }
}

fn egress(src: &str, peer: &str, peer_port: &str) -> PodTraffic {
    PodTraffic {
        traffic_type: "EGRESS".into(),
        pod_ip: src.into(),
        traffic_in_out_ip: peer.into(),
        traffic_in_out_port: peer_port.into(),
        ip_protocol: "TCP".into(),
        ..Default::default()
    }
}

fn at(mut t: PodTraffic, ts: &str) -> PodTraffic {
    t.time_stamp = ts.into();
    t
}

fn with_peer_port(mut t: PodTraffic, port: &str) -> PodTraffic {
    t.traffic_in_out_port = port.into();
    t
}

fn stored(mut t: PodTraffic, kind: &str, ns: &str, name: &str, uid: &str) -> PodTraffic {
    t.peer_kind = kind.into();
    t.peer_namespace = ns.into();
    t.peer_name = name.into();
    t.peer_uid = uid.into();
    t
}

// ---- scenarios, one per golden ---------------------------------------------

struct Scenario {
    stub: Stub,
    target: PodDetail,
    traffic: Vec<PodTraffic>,
}

fn with_traffic() -> Scenario {
    Scenario {
        stub: Stub::default(),
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            ingress("10.0.0.1", "8080", "10.0.0.7"),
            egress("10.0.0.1", "10.96.0.10", "5432"),
        ],
    }
}

fn default_deny() -> Scenario {
    Scenario {
        stub: Stub::default(),
        target: pod("idle", "prod", "10.0.0.2", &[("app", "idle")]),
        traffic: vec![],
    }
}

fn endpoint_resolved() -> Scenario {
    let mut stub = Stub::default();
    stub.svcs.insert(
        "10.96.0.10".into(),
        svc("db", "prod", "10.96.0.10", &[("app", "db")], 5432),
    );
    stub.pods.insert(
        "10.0.0.7".into(),
        pod("frontend-1", "prod", "10.0.0.7", &[("app", "frontend")]),
    );
    Scenario {
        stub,
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            egress("10.0.0.1", "10.96.0.10", "5432"),
            ingress("10.0.0.1", "8080", "10.0.0.7"),
        ],
    }
}

fn dual_stack() -> Scenario {
    Scenario {
        stub: Stub::default(),
        target: pod("web6", "prod", "fd00::1", &[("app", "web")]),
        traffic: vec![
            ingress("fd00::1", "8080", "fd00::7"),
            egress("fd00::1", "fd00:96::a", "5432"),
            egress("fd00::1", "10.96.0.10", "5432"),
        ],
    }
}

fn hostnetwork_egress() -> Scenario {
    let mut stub = Stub::default();
    stub.pods.insert(
        "192.168.50.101".into(),
        host_pod(
            "node-exporter-abc12",
            "monitoring",
            "192.168.50.101",
            &[("app", "node-exporter")],
            "worker-1",
            "node-exporter",
            true,
        ),
    );
    stub.pods.insert(
        "192.168.50.102".into(),
        host_pod(
            "node-exporter-def34",
            "monitoring",
            "192.168.50.102",
            &[("app", "node-exporter")],
            "worker-2",
            "node-exporter",
            true,
        ),
    );
    Scenario {
        stub,
        target: host_pod(
            "prometheus",
            "monitoring",
            "10.0.0.5",
            &[("app", "prometheus")],
            "worker-3",
            "prometheus",
            false,
        ),
        traffic: vec![
            egress("10.0.0.5", "192.168.50.101", "9100"),
            egress("10.0.0.5", "192.168.50.102", "9100"),
            egress("10.0.0.5", "10.96.0.10", "5432"),
        ],
    }
}

fn hostnetwork_ingress() -> Scenario {
    let mut stub = Stub::default();
    stub.pods.insert(
        "192.168.50.101".into(),
        host_pod(
            "ingress-nginx-controller-abc12",
            "ingress-nginx",
            "192.168.50.101",
            &[("app.kubernetes.io/name", "ingress-nginx")],
            "worker-1",
            "ingress-nginx-controller",
            true,
        ),
    );
    stub.pods.insert(
        "10.0.0.7".into(),
        host_pod(
            "frontend-1",
            "prod",
            "10.0.0.7",
            &[("app", "frontend")],
            "worker-2",
            "frontend",
            false,
        ),
    );
    Scenario {
        stub,
        target: host_pod(
            "web",
            "prod",
            "10.0.0.1",
            &[("app", "web")],
            "worker-3",
            "web",
            false,
        ),
        traffic: vec![
            ingress("10.0.0.1", "8080", "192.168.50.101"),
            ingress("10.0.0.1", "8080", "10.0.0.7"),
        ],
    }
}

fn hostnetwork_target() -> Scenario {
    let mut stub = Stub::default();
    stub.pods.insert(
        "10.0.0.5".into(),
        host_pod(
            "prometheus",
            "monitoring",
            "10.0.0.5",
            &[("app", "prometheus")],
            "worker-3",
            "prometheus",
            false,
        ),
    );
    Scenario {
        stub,
        target: host_pod(
            "node-exporter-abc12",
            "monitoring",
            "192.168.50.101",
            &[("app", "node-exporter")],
            "worker-1",
            "node-exporter",
            true,
        ),
        traffic: vec![ingress("192.168.50.101", "9100", "10.0.0.5")],
    }
}

fn hostnetwork_service() -> Scenario {
    let mut stub = Stub::default();
    stub.svcs.insert(
        "10.96.0.20".into(),
        svc(
            "node-exporter",
            "monitoring",
            "10.96.0.20",
            &[("app", "node-exporter")],
            9100,
        ),
    );
    stub.svcs.insert(
        "10.96.0.10".into(),
        svc("db", "prod", "10.96.0.10", &[("app", "db")], 5432),
    );
    stub.all_pods = vec![
        host_pod(
            "node-exporter-def34",
            "monitoring",
            "192.168.50.102",
            &[("app", "node-exporter")],
            "worker-2",
            "node-exporter",
            true,
        ),
        host_pod(
            "node-exporter-abc12",
            "monitoring",
            "192.168.50.101",
            &[("app", "node-exporter")],
            "worker-1",
            "node-exporter",
            true,
        ),
        host_pod(
            "db-0",
            "prod",
            "10.0.0.9",
            &[("app", "db")],
            "worker-3",
            "db",
            false,
        ),
    ];
    Scenario {
        stub,
        target: host_pod(
            "prometheus",
            "monitoring",
            "10.0.0.5",
            &[("app", "prometheus")],
            "worker-3",
            "prometheus",
            false,
        ),
        traffic: vec![
            egress("10.0.0.5", "10.96.0.20", "9100"),
            egress("10.0.0.5", "10.96.0.10", "5432"),
        ],
    }
}

fn cross_namespace() -> Scenario {
    let mut stub = Stub::default();
    stub.pods.insert(
        "10.0.0.30".into(),
        pod("sonarr-0", "downloads", "10.0.0.30", &[("app", "sonarr")]),
    );
    stub.pods.insert(
        "10.0.0.40".into(),
        pod(
            "maintainerr-0",
            "media",
            "10.0.0.40",
            &[("app", "maintainerr")],
        ),
    );
    stub.svcs.insert(
        "10.96.0.50".into(),
        svc(
            "prometheus",
            "monitoring",
            "10.96.0.50",
            &[("app", "prometheus")],
            9090,
        ),
    );
    Scenario {
        stub,
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            egress("10.0.0.1", "10.0.0.30", "8989"),
            egress("10.0.0.1", "10.96.0.50", "9090"),
            ingress("10.0.0.1", "8080", "10.0.0.40"),
        ],
    }
}

fn stale_ip_peer() -> Scenario {
    let stub = Stub {
        all_pods: vec![
            v4_pod(
                "autobrr-7d9c4b8f6-q2x9k",
                "home-system",
                "10.244.12.199",
                &[("app", "autobrr")],
                "worker-2",
                "autobrr",
                "2026-08-04T09:12:41",
                false,
            ),
            v4_pod(
                "cmangos-web-0",
                "game-servers",
                "10.244.5.8",
                &[("app", "cmangos-web")],
                "worker-1",
                "cmangos-web",
                "2026-07-01T00:00:00",
                false,
            ),
        ],
        ..Default::default()
    };
    Scenario {
        stub,
        target: pod(
            "cmangos-database",
            "game-servers",
            "10.244.3.17",
            &[("app", "cmangos-database")],
        ),
        traffic: vec![
            at(
                with_peer_port(ingress("10.244.3.17", "3306", "10.244.12.199"), "51234"),
                "2026-05-21T08:30:00",
            ),
            at(
                with_peer_port(ingress("10.244.3.17", "3306", "10.244.12.199"), "51235"),
                "2026-07-23T10:00:00",
            ),
            at(
                egress("10.244.3.17", "10.244.5.8", "8080"),
                "2026-07-23T10:00:05",
            ),
        ],
    }
}

fn stored_peer_identity() -> Scenario {
    let mut backup = v4_pod(
        "cmangos-backup-29271840-x7k2p",
        "game-servers",
        "10.244.12.199",
        &[("app", "cmangos-backup")],
        "worker-1",
        "cmangos-backup",
        "2026-09-03T04:59:30",
        true,
    );
    backup.uid = "0d1e2f3a-4b5c-6d7e-8f90-a1b2c3d4e5f6".into();
    let mut node_exporter = v4_pod(
        "node-exporter-abc12",
        "monitoring",
        "192.168.50.101",
        &[("app", "node-exporter")],
        "worker-1",
        "node-exporter",
        "2026-08-01T00:00:00",
        false,
    );
    node_exporter.host_network = Some(true);
    node_exporter.uid = "9c8b7a6f-5e4d-3c2b-1a09-f8e7d6c5b4a3".into();
    let mut stub = Stub::default();
    stub.svcs.insert(
        "10.96.0.10".into(),
        svc("db", "game-servers", "10.96.0.10", &[("app", "db")], 5432),
    );
    stub.all_pods = vec![
        v4_pod(
            "autobrr-7d9c4b8f6-q2x9k",
            "home-system",
            "10.244.12.199",
            &[("app", "autobrr")],
            "worker-2",
            "autobrr",
            "",
            false,
        ),
        backup,
        node_exporter,
    ];
    Scenario {
        stub,
        target: pod(
            "cmangos-database",
            "game-servers",
            "10.244.3.17",
            &[("app", "cmangos-database")],
        ),
        traffic: vec![
            stored(
                at(
                    with_peer_port(ingress("10.244.3.17", "3306", "10.244.12.199"), "51234"),
                    "2026-09-03T05:00:00",
                ),
                "pod",
                "game-servers",
                "cmangos-backup-29271840-x7k2p",
                "0d1e2f3a-4b5c-6d7e-8f90-a1b2c3d4e5f6",
            ),
            stored(
                at(
                    egress("10.244.3.17", "10.96.0.10", "5432"),
                    "2026-09-03T05:00:01",
                ),
                "service",
                "game-servers",
                "db",
                "",
            ),
            stored(
                at(
                    egress("10.244.3.17", "192.168.50.101", "9100"),
                    "2026-09-03T05:00:02",
                ),
                "node",
                "monitoring",
                "node-exporter-abc12",
                "9c8b7a6f-5e4d-3c2b-1a09-f8e7d6c5b4a3",
            ),
        ],
    }
}

/// service_target_port: egress to Services observed on the Service port
/// (pre-DNAT) must allow the backend targetPort. Also carries malformed ports
/// (" 80", "0x50", "1e2", "+80", "80.0") that the generator skips.
fn service_target_port() -> Scenario {
    use PortValue::{Name, Number};
    let mut stub = Stub::default();
    stub.svcs.insert(
        "10.96.1.10".into(),
        svc_ports(
            "api",
            "prod",
            "10.96.1.10",
            &[("app", "api")],
            vec![
                svc_port(80, "TCP", Some(Number(8080))),
                svc_port(9090, "TCP", Some(Name("metrics".into()))),
                svc_port(8081, "TCP", Some(Name("8080-tcp".into()))),
                svc_port(7000, "TCP", Some(Name("on".into()))),
            ],
        ),
    );
    stub.svcs.insert(
        "10.96.1.20".into(),
        svc_ports(
            "cache",
            "prod",
            "10.96.1.20",
            &[("app", "cache")],
            vec![svc_port(6379, "", None)],
        ),
    );
    stub.svcs.insert(
        "10.96.1.30".into(),
        svc_ports("legacy", "prod", "10.96.1.30", &[("app", "legacy")], vec![]),
    );
    stub.svcs.insert(
        "10.96.1.40".into(),
        svc_ports(
            "exporter",
            "monitoring",
            "10.96.1.40",
            &[("app", "node-exporter")],
            vec![svc_port(80, "TCP", Some(Name("metrics".into())))],
        ),
    );
    stub.svcs.insert(
        "10.96.1.41".into(),
        svc_ports(
            "agent",
            "monitoring",
            "10.96.1.41",
            &[("app", "agent")],
            vec![
                svc_port(80, "TCP", Some(Name("http".into()))),
                svc_port(81, "TCP", Some(Name("missing".into()))),
            ],
        ),
    );
    stub.svcs.insert(
        "10.96.1.53".into(),
        svc_ports(
            "dns",
            "kube-system",
            "10.96.1.53",
            &[("k8s-app", "kube-dns")],
            vec![
                svc_port(53, "UDP", Some(Number(5353))),
                svc_port(53, "TCP", Some(Number(5354))),
            ],
        ),
    );
    let cport = |name: &str, n: i64, protocol: &str| ContainerPort {
        name: name.into(),
        container_port: n,
        protocol: protocol.into(),
    };
    let with_ports = |mut p: PodDetail, ports: Vec<ContainerPort>| {
        p.container_ports = ports;
        p
    };
    stub.all_pods = vec![
        with_ports(
            host_pod(
                "node-exporter-abc12",
                "monitoring",
                "192.168.50.101",
                &[("app", "node-exporter")],
                "worker-1",
                "node-exporter",
                true,
            ),
            vec![cport("metrics", 9100, "TCP")],
        ),
        with_ports(
            host_pod(
                "agent-a",
                "monitoring",
                "192.168.50.103",
                &[("app", "agent")],
                "worker-3",
                "agent",
                true,
            ),
            vec![cport("http", 8080, "")],
        ),
        with_ports(
            host_pod(
                "agent-b",
                "monitoring",
                "192.168.50.104",
                &[("app", "agent")],
                "worker-4",
                "agent",
                true,
            ),
            vec![cport("http", 8081, "TCP"), cport("missing", 9999, "UDP")],
        ),
    ];
    let udp = |t: PodTraffic| PodTraffic {
        ip_protocol: "UDP".into(),
        ..t
    };
    Scenario {
        stub,
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            egress("10.0.0.1", "10.96.1.10", "9090"),
            egress("10.0.0.1", "10.96.1.10", "80"),
            egress("10.0.0.1", "10.96.1.10", "8081"),
            egress("10.0.0.1", "10.96.1.10", "7000"),
            egress("10.0.0.1", "10.96.1.20", "6380"),
            egress("10.0.0.1", "10.96.1.20", "6379"),
            egress("10.0.0.1", "10.96.1.30", "8443"),
            egress("10.0.0.1", "10.96.1.40", "80"),
            egress("10.0.0.1", "10.96.1.41", "80"),
            egress("10.0.0.1", "10.96.1.41", "81"),
            udp(egress("10.0.0.1", "10.96.1.53", "53")),
            egress("10.0.0.1", "10.96.1.53", "53"),
            egress("10.0.0.1", "10.96.1.99", " 80"),
            egress("10.0.0.1", "10.96.1.99", "0x50"),
            egress("10.0.0.1", "10.96.1.99", "1e2"),
            egress("10.0.0.1", "10.96.1.99", "+80"),
            egress("10.0.0.1", "10.96.1.99", "80.0"),
        ],
    }
}

fn run(kind: PolicyKind, s: &Scenario) -> GeneratedPolicy {
    generate(
        kind,
        &s.target.pod_name,
        &s.traffic,
        &s.target,
        &s.stub,
        None,
    )
    .expect("generate")
}

// ---- parity -----------------------------------------------------------------

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../test/fixtures/generators/networkpolicy")
}

fn comment_lines(yaml: &str) -> Vec<String> {
    yaml.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn parse_yaml(y: &str) -> Value {
    serde_norway::from_str(y).expect("parse yaml")
}

type Golden = (&'static str, PolicyKind, fn() -> Scenario);

const GOLDENS: &[Golden] = &[
    ("standard_with_traffic", PolicyKind::Standard, with_traffic),
    ("cilium_with_traffic", PolicyKind::Cilium, with_traffic),
    ("standard_default_deny", PolicyKind::Standard, default_deny),
    ("cilium_default_deny", PolicyKind::Cilium, default_deny),
    (
        "cilium_endpoint_resolved",
        PolicyKind::Cilium,
        endpoint_resolved,
    ),
    ("standard_dualstack", PolicyKind::Standard, dual_stack),
    ("cilium_dualstack", PolicyKind::Cilium, dual_stack),
    (
        "standard_hostnetwork_egress_peer",
        PolicyKind::Standard,
        hostnetwork_egress,
    ),
    (
        "cilium_hostnetwork_egress_peer",
        PolicyKind::Cilium,
        hostnetwork_egress,
    ),
    (
        "standard_hostnetwork_ingress_peer",
        PolicyKind::Standard,
        hostnetwork_ingress,
    ),
    (
        "cilium_hostnetwork_ingress_peer",
        PolicyKind::Cilium,
        hostnetwork_ingress,
    ),
    (
        "standard_hostnetwork_target",
        PolicyKind::Standard,
        hostnetwork_target,
    ),
    (
        "cilium_hostnetwork_target",
        PolicyKind::Cilium,
        hostnetwork_target,
    ),
    (
        "standard_hostnetwork_service_peer",
        PolicyKind::Standard,
        hostnetwork_service,
    ),
    (
        "cilium_hostnetwork_service_peer",
        PolicyKind::Cilium,
        hostnetwork_service,
    ),
    (
        "standard_cross_namespace_peer",
        PolicyKind::Standard,
        cross_namespace,
    ),
    (
        "cilium_cross_namespace_peer",
        PolicyKind::Cilium,
        cross_namespace,
    ),
    (
        "standard_stale_ip_peer",
        PolicyKind::Standard,
        stale_ip_peer,
    ),
    ("cilium_stale_ip_peer", PolicyKind::Cilium, stale_ip_peer),
    (
        "standard_stored_peer_identity",
        PolicyKind::Standard,
        stored_peer_identity,
    ),
    (
        "cilium_stored_peer_identity",
        PolicyKind::Cilium,
        stored_peer_identity,
    ),
    (
        "standard_service_target_port",
        PolicyKind::Standard,
        service_target_port,
    ),
    (
        "cilium_service_target_port",
        PolicyKind::Cilium,
        service_target_port,
    ),
];

#[test]
fn every_golden_file_has_a_scenario() {
    let mut on_disk: Vec<String> = std::fs::read_dir(golden_dir())
        .expect("golden dir")
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            name.strip_suffix(".golden.yaml").map(str::to_string)
        })
        // The Broker writes no policies with DNS names: someone has to pick them.
        .filter(|name| name != "cilium_names")
        .collect();
    on_disk.sort();
    let mut covered: Vec<String> = GOLDENS.iter().map(|(n, _, _)| n.to_string()).collect();
    covered.sort();
    assert_eq!(on_disk, covered);
}

#[test]
fn every_golden_matches() {
    let mut failures = Vec::new();
    for (name, kind, scenario) in GOLDENS {
        let path = golden_dir().join(format!("{name}.golden.yaml"));
        let want = std::fs::read_to_string(&path).expect("read golden");
        let got = run(*kind, &scenario());

        let (want_v, got_v) = (parse_yaml(&want), parse_yaml(&got.yaml));
        if want_v != got_v {
            failures.push(format!(
                "{name}: parsed policy differs\n--- want ---\n{want}\n--- got ---\n{}",
                got.yaml
            ));
        }
        if got_v != got.policy {
            failures.push(format!("{name}: GeneratedPolicy.policy != its own YAML"));
        }
        let (want_c, got_c) = (comment_lines(&want), comment_lines(&got.yaml));
        if want_c != got_c {
            failures.push(format!(
                "{name}: comment lines differ\nwant {want_c:#?}\ngot  {got_c:#?}"
            ));
        }
        let listed: Vec<String> = got.comments.iter().map(|c| format!("# {c}")).collect();
        if render_yaml(&got.policy, &got.comment_set).as_deref() != Ok(got.yaml.as_str()) {
            failures.push(format!("{name}: render_yaml(policy, comment_set) != yaml"));
        }
        if listed != got_c {
            failures.push(format!("{name}: GeneratedPolicy.comments != YAML comments"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

// ---- semantics ----------------------------------------------------------------

fn spec(p: &GeneratedPolicy) -> &Value {
    &p.policy["spec"]
}

fn rules<'a>(p: &'a GeneratedPolicy, dir: &str) -> &'a Vec<Value> {
    spec(p)[dir].as_array().expect("rules")
}

#[test]
fn cilium_cross_namespace_peer_carries_namespace_label() {
    let p = run(PolicyKind::Cilium, &cross_namespace());
    let eg = rules(&p, "egress");
    let ing = rules(&p, "ingress");
    let ns_of = |r: &Value, f: &str| {
        r[f][0]["matchLabels"][CILIUM_NAMESPACE_LABEL]
            .as_str()
            .map(str::to_string)
    };
    assert_eq!(ns_of(&eg[0], "toEndpoints").as_deref(), Some("downloads")); // pod peer
    assert_eq!(ns_of(&eg[1], "toEndpoints").as_deref(), Some("monitoring")); // service peer
    assert_eq!(ns_of(&ing[0], "fromEndpoints").as_deref(), Some("media"));
    // The policy's own selector never names a namespace (the policy's
    // metadata.namespace scopes it).
    let own = spec(&p)["endpointSelector"]["matchLabels"]
        .as_object()
        .unwrap();
    assert!(own.keys().all(|k| !k.contains("namespace")));
    assert_eq!(p.policy["metadata"]["namespace"], "prod");
}

#[test]
fn cilium_same_namespace_peer_has_no_namespace_label() {
    let p = run(PolicyKind::Cilium, &endpoint_resolved());
    for (dir, f) in [("egress", "toEndpoints"), ("ingress", "fromEndpoints")] {
        let m = rules(&p, dir)[0][f][0]["matchLabels"].as_object().unwrap();
        assert!(!m.contains_key(CILIUM_NAMESPACE_LABEL), "{dir}: {m:?}");
        assert!(m.keys().all(|k| k.starts_with("k8s:")));
    }
}

#[test]
fn networkpolicy_cross_namespace_peer_is_one_and_entry() {
    let p = run(PolicyKind::Standard, &cross_namespace());
    for (dir, field, ns, app) in [
        ("egress", "to", "downloads", "sonarr"),
        ("egress", "to", "monitoring", "prometheus"),
        ("ingress", "from", "media", "maintainerr"),
    ] {
        let rule = rules(&p, dir)
            .iter()
            .find(|r| r[field][0]["podSelector"]["matchLabels"]["app"] == app)
            .unwrap_or_else(|| panic!("{dir} rule for {app}"));
        let peers = rule[field].as_array().unwrap();
        // Exactly ONE peer entry holding both selectors = AND. Two entries
        // (one podSelector, one namespaceSelector) would be OR and admit the
        // whole namespace / same-labelled pods in the policy namespace.
        assert_eq!(peers.len(), 1, "{app}: {peers:?}");
        assert_eq!(
            peers[0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            ns
        );
        assert!(peers[0].get("ipBlock").is_none());
    }
}

#[test]
fn ip_blocks_are_single_host_per_family() {
    let s = dual_stack();
    let std = run(PolicyKind::Standard, &s);
    let cidrs: Vec<&str> = ["ingress", "egress"]
        .iter()
        .flat_map(|d| rules(&std, d))
        .flat_map(|r| {
            r.get("from")
                .or(r.get("to"))
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
        })
        .filter_map(|p| p["ipBlock"]["cidr"].as_str())
        .collect();
    assert!(cidrs.contains(&"fd00::7/128"));
    assert!(cidrs.contains(&"fd00:96::a/128"));
    assert!(cidrs.contains(&"10.96.0.10/32"));

    let cil = run(PolicyKind::Cilium, &s);
    assert_eq!(rules(&cil, "ingress")[0]["fromCIDR"][0], "fd00::7/128");

    assert_eq!(host_cidr("::ffff:10.0.0.1").as_deref(), Some("10.0.0.1/32"));
    assert_eq!(host_cidr("FD00::0:1").as_deref(), Some("fd00::1/128"));
    assert_eq!(host_cidr("fe80::1%eth0"), None);
    assert_eq!(host_cidr("not-an-ip"), None);
}

#[test]
fn ingress_uses_own_port_egress_uses_peer_port() {
    let s = Scenario {
        stub: Stub::default(),
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            // Peer's ephemeral source port 51000 must NOT appear on ingress.
            with_peer_port(ingress("10.0.0.1", "8080", "10.0.0.7"), "51000"),
            // Our pod_port on an egress row must NOT appear on egress.
            PodTraffic {
                pod_port: "40000".into(),
                ..egress("10.0.0.1", "10.0.0.8", "5432")
            },
        ],
    };
    let std = run(PolicyKind::Standard, &s);
    assert_eq!(rules(&std, "ingress")[0]["ports"][0]["port"], 8080);
    assert_eq!(rules(&std, "egress")[0]["ports"][0]["port"], 5432);
    let cil = run(PolicyKind::Cilium, &s);
    assert_eq!(
        rules(&cil, "ingress")[0]["toPorts"][0]["ports"][0]["port"],
        "8080"
    );
    assert_eq!(
        rules(&cil, "egress")[0]["toPorts"][0]["ports"][0]["port"],
        "5432"
    );
}

#[test]
fn default_deny_without_traffic() {
    let std = run(PolicyKind::Standard, &default_deny());
    assert_eq!(
        spec(&std)["policyTypes"],
        serde_json::json!(["Ingress", "Egress"])
    );
    // Absent rule lists with both policyTypes = deny all both ways.
    assert!(spec(&std).get("ingress").is_none() && spec(&std).get("egress").is_none());
    assert_eq!(spec(&std)["podSelector"]["matchLabels"]["app"], "idle");

    let cil = run(PolicyKind::Cilium, &default_deny());
    assert_eq!(spec(&cil)["enableDefaultDeny"]["ingress"], true);
    assert_eq!(spec(&cil)["enableDefaultDeny"]["egress"], true);
    // One empty rule per direction: the CRD's spec anyOf needs a section.
    assert_eq!(spec(&cil)["ingress"], serde_json::json!([{}]));
    assert_eq!(spec(&cil)["egress"], serde_json::json!([{}]));

    // Traffic that yields no usable rule at all also falls back to deny-all.
    let s = Scenario {
        traffic: vec![egress("10.0.0.2", "10.0.0.2", "80")], // self-traffic only
        ..default_deny()
    };
    assert_eq!(
        run(PolicyKind::Standard, &s).policy["metadata"]["name"],
        "idle-standard-policy-deny-all"
    );
    assert_eq!(
        run(PolicyKind::Cilium, &s).policy["metadata"]["name"],
        "idle-cilium-policy-deny-all"
    );
}

// The cilium.io/v2 CiliumNetworkPolicy CRD (Cilium 1.17; datree CRDs-catalog
// cilium.io/ciliumnetworkpolicy_v2.json) constrains spec with anyOf over these
// keys; a spec carrying none of them is rejected by the API server.
const CILIUM_SPEC_ANY_OF: [&str; 4] = ["ingress", "ingressDeny", "egress", "egressDeny"];

struct CrdCase {
    name: &'static str,
    scenario: Scenario,
    /// Sections the spec must carry; every other anyOf key must be absent.
    sections: &'static [&'static str],
    deny_all: bool,
}

fn crd_case(
    name: &'static str,
    scenario: Scenario,
    sections: &'static [&'static str],
    deny_all: bool,
) -> CrdCase {
    CrdCase {
        name,
        scenario,
        sections,
        deny_all,
    }
}

fn cilium_crd_cases() -> Vec<CrdCase> {
    let web = |traffic: Vec<PodTraffic>| Scenario {
        stub: Stub::default(),
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic,
    };
    vec![
        crd_case(
            "deny-all without traffic",
            default_deny(),
            &["ingress", "egress"],
            true,
        ),
        crd_case(
            "deny-all when every rule is dropped",
            Scenario {
                traffic: vec![egress("10.0.0.2", "10.0.0.2", "80")],
                ..default_deny()
            },
            &["ingress", "egress"],
            true,
        ),
        crd_case(
            "ingress only",
            web(vec![ingress("10.0.0.1", "8080", "10.0.0.7")]),
            &["ingress"],
            false,
        ),
        crd_case(
            "egress only",
            web(vec![egress("10.0.0.1", "10.96.0.10", "5432")]),
            &["egress"],
            false,
        ),
        crd_case(
            "egress only after every ingress peer is dropped",
            web(vec![
                ingress("10.0.0.1", "8080", "10.0.0.1"),
                egress("10.0.0.1", "10.96.0.10", "5432"),
            ]),
            &["egress"],
            false,
        ),
        crd_case(
            "both directions",
            with_traffic(),
            &["ingress", "egress"],
            false,
        ),
    ]
}

#[test]
fn cilium_spec_satisfies_crd_any_of() {
    for c in cilium_crd_cases() {
        let cil = run(PolicyKind::Cilium, &c.scenario);
        let sp = parse_yaml(&cil.yaml)["spec"].clone();
        let present: Vec<&str> = CILIUM_SPEC_ANY_OF
            .iter()
            .copied()
            .filter(|k| sp.get(k).is_some())
            .collect();
        assert!(
            !present.is_empty(),
            "{}: spec has none of {CILIUM_SPEC_ANY_OF:?}; the CRD rejects it:\n{}",
            c.name,
            cil.yaml
        );
        assert_eq!(present, c.sections, "{}:\n{}", c.name, cil.yaml);
        assert_eq!(
            sp.get("enableDefaultDeny").is_some(),
            c.deny_all,
            "{}:\n{}",
            c.name,
            cil.yaml
        );
        if c.deny_all {
            for k in ["ingress", "egress"] {
                assert_eq!(sp[k], serde_json::json!([{}]), "{}: spec.{k}", c.name);
            }
        }
    }
}

/// Full CRD validation with kubeconform over every generated Cilium document
/// and every committed cilium_* golden. Returns early with a note when the
/// binary is not installed; KUBECONFORM names it and
/// KUBECONFORM_SCHEMA_LOCATION overrides the datree catalog.
#[test]
fn cilium_output_validates_against_crd_with_kubeconform() {
    let bin = std::env::var("KUBECONFORM").unwrap_or_else(|_| "kubeconform".into());
    let dir = std::env::temp_dir().join(format!("kg-netpol-crd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tempdir");
    let mut files = Vec::new();
    for c in cilium_crd_cases() {
        let f = dir.join(format!("{}.yaml", c.name.replace(' ', "_")));
        std::fs::write(&f, run(PolicyKind::Cilium, &c.scenario).yaml).expect("write");
        files.push(f);
    }
    for (name, kind, _) in GOLDENS {
        if *kind == PolicyKind::Cilium {
            files.push(golden_dir().join(format!("{name}.golden.yaml")));
        }
    }
    let location = std::env::var("KUBECONFORM_SCHEMA_LOCATION").unwrap_or_else(|_| {
        "https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"
            .into()
    });
    let cache = std::env::temp_dir().join("kguardian-kubeconform-cache");
    std::fs::create_dir_all(&cache).expect("cache dir");
    let out = std::process::Command::new(&bin)
        .args(["-strict", "-summary", "-cache"])
        .arg(&cache)
        .arg("-schema-location")
        .arg(&location)
        .args(&files)
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: {bin} not installed ({e}); install kubeconform or set KUBECONFORM");
        }
        Err(e) => panic!("run {bin}: {e}"),
        Ok(o) => assert!(
            o.status.success(),
            "kubeconform failed:\n{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    }
}

fn has_pod_selector(v: &Value) -> bool {
    match v {
        Value::Object(m) => {
            m.contains_key("podSelector") && m.contains_key("namespaceSelector")
                || m.values().any(has_pod_selector)
        }
        Value::Array(a) => a.iter().any(has_pod_selector),
        _ => false,
    }
}

#[test]
fn host_network_peers_never_become_selectors() {
    for s in [
        hostnetwork_egress(),
        hostnetwork_ingress(),
        hostnetwork_service(),
    ] {
        let std = run(PolicyKind::Standard, &s);
        let cil = run(PolicyKind::Cilium, &s);
        for dir in ["ingress", "egress"] {
            let Some(rs) = spec(&std)[dir].as_array() else {
                continue;
            };
            for r in rs {
                let peers = r.get("from").or(r.get("to")).unwrap();
                let text = peers.to_string();
                if text.contains("node-exporter") || text.contains("ingress-nginx") {
                    panic!("host-network peer rendered as a selector: {text}");
                }
            }
        }
        // Every host-network peer's labels are absent from the Cilium output;
        // those peers are entities rules instead.
        let text = cil.policy.to_string();
        assert!(!text.contains("k8s:app\":\"node-exporter"), "{text}");
        assert!(!text.contains("ingress-nginx\""), "{text}");
        assert!(text.contains("remote-node"));
    }
    // The ordinary peer in the same scenario still gets its selector.
    let std = run(PolicyKind::Standard, &hostnetwork_ingress());
    assert!(has_pod_selector(&std.policy["spec"]["ingress"][0]));
    // The Service backed by host-network pods pins the backend node IPs,
    // never its ClusterIP.
    let svc = run(PolicyKind::Standard, &hostnetwork_service());
    assert!(!svc.yaml.contains("10.96.0.20"));
}

#[test]
fn stale_ip_is_never_attributed_to_the_current_holder() {
    for kind in [PolicyKind::Standard, PolicyKind::Cilium] {
        let p = run(kind, &stale_ip_peer());
        assert!(!p.policy.to_string().contains("autobrr"));
        assert_eq!(
            p.comments,
            vec!["unattributed peer 10.244.12.199 at 2026-07-23T10:00:00".to_string()]
        );
    }
}

#[test]
fn output_is_independent_of_row_order() {
    for (name, kind, scenario) in GOLDENS {
        let s = scenario();
        let base = run(*kind, &s);
        let n = s.traffic.len();
        // Every rotation plus the reversal (deterministic "shuffles").
        let mut orders: Vec<Vec<PodTraffic>> = (0..n)
            .map(|i| {
                let mut t = s.traffic.clone();
                t.rotate_left(i);
                t
            })
            .collect();
        orders.push(s.traffic.iter().rev().cloned().collect());
        for t in orders {
            let got = generate(*kind, &s.target.pod_name, &t, &s.target, &s.stub, None).unwrap();
            assert_eq!(got.yaml, base.yaml, "{name}: order-dependent output");
        }
    }
}

#[test]
fn ports_dedup_and_sort_and_protocols_coexist() {
    let s = Scenario {
        stub: Stub::default(),
        target: pod("dns-client", "prod", "10.0.0.1", &[("app", "c")]),
        traffic: vec![
            egress("10.0.0.1", "10.96.0.10", "53"),
            PodTraffic {
                ip_protocol: "UDP".into(),
                ..egress("10.0.0.1", "10.96.0.10", "53")
            },
            egress("10.0.0.1", "10.96.0.10", "53"),
            egress("10.0.0.1", "10.96.0.10", "443"),
            egress("10.0.0.1", "10.96.0.10", "80"),
            egress("10.0.0.1", "10.96.0.10", "80junk"), // dropped (Atoi)
            egress("10.0.0.1", "10.96.0.10", "70000"),  // dropped (range)
        ],
    };
    let p = run(PolicyKind::Standard, &s);
    let eg = rules(&p, "egress");
    assert_eq!(eg.len(), 1);
    assert_eq!(
        eg[0]["ports"],
        serde_json::json!([
            {"port": 53, "protocol": "TCP"},
            {"port": 53, "protocol": "UDP"},
            {"port": 80, "protocol": "TCP"},
            {"port": 443, "protocol": "TCP"},
        ])
    );
}

#[test]
fn guard_excludes_late_starts_unknown_starts_and_long_dead_pods() {
    let flow = "2026-07-23T10:00:00";
    let mut p = pod("x", "ns", "10.0.0.9", &[("app", "x")]);
    // Unknown start: excluded.
    assert!(excluded_by_guard(&p, flow));
    // Started after the flow: excluded.
    p.started_at = "2026-07-23T10:00:01".into();
    assert!(excluded_by_guard(&p, flow));
    // Started before, alive: kept.
    p.started_at = "2026-07-01T00:00:00.123456".into();
    assert!(!excluded_by_guard(&p, flow));
    // Dead and last seen before the flow: excluded; last seen after: kept.
    p.is_dead = true;
    p.time_stamp = "2026-07-22T00:00:00".into();
    assert!(excluded_by_guard(&p, flow));
    p.time_stamp = "2026-07-24T00:00:00Z".into();
    assert!(!excluded_by_guard(&p, flow));
    // No row time: nothing to compare, kept.
    assert!(!excluded_by_guard(&pod("y", "ns", "", &[]), ""));
}

#[test]
fn stored_identity_that_vanished_is_pinned_not_re_resolved() {
    let mut s = stored_peer_identity();
    s.stub
        .all_pods
        .retain(|p| !p.pod_name.starts_with("cmangos-backup"));
    let p = run(PolicyKind::Cilium, &s);
    assert!(!p.policy.to_string().contains("autobrr"));
    assert_eq!(rules(&p, "ingress")[0]["fromCIDR"][0], "10.244.12.199/32");
    assert!(p
        .comments
        .contains(&"unattributed peer 10.244.12.199 at 2026-09-03T05:00:00".to_string()));
}

#[test]
fn wire_json_deserialises_with_nulls() {
    let t: PodTraffic = serde_json::from_value(serde_json::json!({
        "uuid": "u", "pod_name": "web", "pod_ip": "10.0.0.1", "pod_port": "8080",
        "ip_protocol": "TCP", "traffic_type": "INGRESS", "traffic_in_out_ip": "10.0.0.7",
        "traffic_in_out_port": null, "decision": null, "time_stamp": "2026-07-23T10:00:00",
        "peer_kind": null, "peer_namespace": null
    }))
    .unwrap();
    assert_eq!(t.traffic_in_out_port, "");
    assert_eq!(t.peer_kind, "");
    let mut d: PodDetail = serde_json::from_value(serde_json::json!({
        "pod_name": "web", "pod_ip": "10.0.0.1", "pod_namespace": "prod",
        "host_network": null, "pod_ips": null, "is_dead": false
    }))
    .unwrap();
    d.apply_pod_obj(&serde_json::json!({
        "metadata": {"labels": {"app": "web"}, "uid": "abc"}, "spec": {"nodeName": "n1",
            "containers": [{"ports": [{"name": "metrics", "containerPort": 9100}]}, {"name": "sidecar"}]}
    }));
    assert_eq!(
        d.container_ports,
        vec![ContainerPort {
            name: "metrics".into(),
            container_port: 9100,
            protocol: String::new()
        }]
    );
    assert_eq!(d.labels, labels(&[("app", "web")]));
    assert_eq!((d.uid.as_str(), d.spec_node_name.as_str()), ("abc", "n1"));
    assert_eq!(
        SvcDetail::selector_from_service_spec(
            &serde_json::json!({"spec": {"selector": {"app": "db"}}})
        ),
        labels(&[("app", "db")])
    );
}

#[test]
fn service_egress_allows_the_target_port_not_the_service_port() {
    let p = run(PolicyKind::Standard, &service_target_port());
    let eg = rules(&p, "egress");
    // api: 80 -> 8080, the named ports stay names (a digit-led one too).
    assert_eq!(
        eg[0]["ports"],
        serde_json::json!([
            {"port": 8080, "protocol": "TCP"},
            {"port": "8080-tcp", "protocol": "TCP"},
            {"port": "metrics", "protocol": "TCP"},
            {"port": "on", "protocol": "TCP"},
        ])
    );
    // A YAML 1.1 boolean word is quoted, so a 1.1 decoder keeps the string.
    assert!(
        p.yaml.contains("port: 'on'") || p.yaml.contains("port: \"on\""),
        "{}",
        p.yaml
    );
    // exporter: host-network backends resolve the name to the containerPort.
    assert_eq!(
        eg[3]["ports"],
        serde_json::json!([{"port": 9100, "protocol": "TCP"}])
    );
    // dns: the mapping follows the protocol.
    assert_eq!(
        eg[5]["ports"],
        serde_json::json!([
            {"port": 5353, "protocol": "UDP"},
            {"port": 5354, "protocol": "TCP"},
        ])
    );
    // No rule for the malformed ports.
    assert!(!p.yaml.contains("10.96.1.99"));
    // Ingress keeps the target's own port even when the peer is a Service.
    let mut s = service_target_port();
    s.traffic = vec![ingress("10.0.0.1", "80", "10.96.1.10")];
    let p = run(PolicyKind::Standard, &s);
    assert_eq!(rules(&p, "ingress")[0]["ports"][0]["port"], 80);
    assert!(p.comments.is_empty());
}

#[test]
fn service_ports_parse_from_the_stored_manifest() {
    let ports = SvcDetail::ports_from_service_spec(&serde_json::json!({"spec": {"ports": [
        {"port": 80, "protocol": "TCP", "targetPort": 8080},
        {"port": 81, "targetPort": "http"},
        {"port": 82},
        {"port": 83, "targetPort": 0},
        {"port": 84, "targetPort": ""},
    ]}}));
    assert_eq!(
        ports,
        vec![
            svc_port(80, "TCP", Some(PortValue::Number(8080))),
            svc_port(81, "", Some(PortValue::Name("http".into()))),
            svc_port(82, "", None),
            svc_port(83, "", None),
            svc_port(84, "", None),
        ]
    );
    assert!(SvcDetail::ports_from_service_spec(&serde_json::json!({"spec": {}})).is_empty());
}

#[test]
fn ports_must_be_plain_decimal() {
    for bad in [
        "", " 80", "80 ", "0x50", "1e2", "+80", "-80", "80.0", "0", "65536",
    ] {
        assert_eq!(parse_port(bad), None, "{bad:?}");
    }
    assert_eq!(parse_port("0080"), Some(80));
    assert_eq!(parse_port("65535"), Some(65535));
}

#[test]
fn yaml11_boolean_words_are_quoted_and_real_booleans_are_not() {
    let words = [
        "y", "Y", "yes", "YES", "n", "no", "No", "on", "On", "ON", "off", "OFF", "true", "True",
        "FALSE", "null", "Null", "NULL", "~", "8080-tcp", "metrics",
    ];
    let v = serde_json::json!({
        "words": words,
        "labels": {"a": "on", "b": "Yes"},
        "flag": true,
        "none": null,
    });
    let y = render_yaml(&v, &PolicyComments::default()).unwrap();
    assert!(y.contains("flag: true\n"), "{y}");
    assert!(y.contains("none: null\n"), "{y}");
    assert!(
        y.contains("a: \"on\"\n") && y.contains("b: \"Yes\"\n"),
        "{y}"
    );
    // Every string survives a YAML 1.1-style reading: no bare boolean/null word.
    for line in y.lines() {
        let value = line
            .rsplit(": ")
            .next()
            .unwrap()
            .trim_start_matches("- ")
            .trim();
        assert!(
            !["y", "yes", "n", "no", "on", "off", "true", "false", "null", "~"]
                .iter()
                .any(|w| value.eq_ignore_ascii_case(w))
                || line.ends_with("flag: true")
                || line.ends_with("none: null"),
            "bare YAML 1.1 word in {line:?}\n{y}"
        );
    }
    assert_eq!(parse_yaml(&y), v);
}

// ---- selectors, and what the comments say of them ------------------------------

/// `selector_labels.json`: the same cases the UI, the assistant and the plugin
/// were held to, for the pod as the target and as a peer.
#[test]
fn selectors_and_their_notes_match_the_shared_cases() {
    let raw = std::fs::read_to_string(golden_dir().join("selector_labels.json")).unwrap();
    let f: Value = serde_json::from_str(&raw).unwrap();
    let text = |v: &Value, at: &str| v.pointer(at).unwrap().as_str().unwrap().to_string();
    let lines = |v: &Value| -> Vec<String> {
        let all = v.as_array().map(Vec::as_slice).unwrap_or_default();
        all.iter().map(|l| l.as_str().unwrap().into()).collect()
    };
    let pod_of = |v: &Value| {
        let mut p: PodDetail = serde_json::from_value(v.clone()).unwrap();
        p.apply_pod_obj(&v["pod_obj"]);
        p
    };
    let mut keys: Vec<String> = lines(&f["revision_label_keys"]);
    keys.sort();
    assert_eq!(keys, REVISION_LABEL_KEYS);
    let own: [String; 1] = ["it".into()];
    for c in f["cases"].as_array().unwrap() {
        let pod = pod_of(&c["pod"]);
        for (kind, prefix, target_at, peer_at) in [
            (
                PolicyKind::Standard,
                "",
                "/spec/podSelector/matchLabels",
                "/spec/ingress/0/from/0/podSelector/matchLabels",
            ),
            (
                PolicyKind::Cilium,
                "k8s:",
                "/spec/endpointSelector/matchLabels",
                "/spec/ingress/0/fromEndpoints/0/matchLabels",
            ),
        ] {
            let what = format!("{} {kind:?}", c["name"]);
            let labels = |p: &GeneratedPolicy, at: &str| p.policy.pointer(at).cloned();
            let prefixed = |v: &Value| {
                v.as_object().filter(|m| !m.is_empty()).map(|m| {
                    let m = m.iter().map(|(k, v)| (format!("{prefix}{k}"), v.clone()));
                    Value::Object(m.collect())
                })
            };
            let out = egress(
                &pod.pod_ip,
                &text(&f, "/target_scenario/egress_ip"),
                &text(&f, "/target_scenario/egress_port"),
            );
            for traffic in [vec![out], vec![egress(&pod.pod_ip, &pod.pod_ip, "80")]] {
                let made =
                    generate(kind, "x", &traffic, &pod, &Stub::default(), Some(&own)).unwrap();
                assert_eq!(labels(&made, target_at), prefixed(&c["selector"]), "{what}");
                assert_eq!(
                    comment_lines(&made.yaml),
                    lines(&c["target_comments"]),
                    "{what}"
                );
            }
            let peers = &f["peer_scenario"];
            let target = pod_of(&peers["target"]);
            let row = at(
                ingress(&target.pod_ip, &text(peers, "/ingress_port"), &pod.pod_ip),
                &text(peers, "/time_stamp"),
            );
            let mut rows = vec![row.clone()];
            if lines(&peers["stored_cases"]).contains(&text(c, "/name")) {
                let away = PodTraffic {
                    traffic_in_out_ip: text(peers, "/stored_row_ip"),
                    ..row
                };
                rows.push(stored(away, "pod", &pod.pod_namespace, &pod.pod_name, ""));
            }
            let stub = Stub {
                all_pods: vec![pod.clone(), target.clone()],
                ..Default::default()
            };
            for row in rows {
                let made = generate(kind, "x", &[row], &target, &stub, Some(&own)).unwrap();
                let mut want = lines(&peers["target_comments"]);
                want.extend(lines(&c["peer_comments"]));
                assert_eq!(comment_lines(&made.yaml), want, "{what} as a peer");
                let mut got = labels(&made, peer_at);
                if let Some(m) = got.as_mut().and_then(Value::as_object_mut) {
                    m.remove(CILIUM_NAMESPACE_LABEL);
                }
                assert_eq!(got, prefixed(&c["peer_selector"]), "{what} as a peer");
            }
        }
    }
}

#[test]
fn a_policy_from_several_pods_says_which() {
    let mut target = pod("web-1", "shop", "10.0.0.1", &[("app", "web")]);
    let names: Vec<String> = (1..=5).map(|i| format!("web-{i}")).collect();
    let traffic = [
        egress("10.0.0.1", "203.0.113.1", "443"),
        egress("10.0.0.2", "203.0.113.2", "443"),
        egress("10.0.0.2", "10.0.0.2", "9000"),
    ];
    let made = |t: &PodDetail| {
        generate(
            PolicyKind::Standard,
            "x",
            &traffic,
            t,
            &Stub::default(),
            Some(&names),
        )
        .unwrap()
    };
    let own = made(&target);
    assert_eq!(
        rules(&own, "egress").len(),
        2,
        "not what a pod sends itself"
    );
    assert_eq!(
        own.comments.last().unwrap(),
        "Its rules come from the traffic observed on 5 pods: web-1, web-2, web-3 and 2 more, not on this pod alone."
    );
    target.workload_selector_labels = serde_json::json!({"app": "web"});
    assert_eq!(
        made(&target).comments[1],
        "Its rules come from the traffic observed on 5 pods: web-1, web-2, web-3 and 2 more."
    );
}

/// The API server's Service has no selector. Cilium has a name for it.
#[test]
fn a_service_without_a_selector_is_not_mistaken_for_an_address_outside() {
    let mut s = svc("kubernetes", "default", "10.96.0.1", &[], 443);
    s.ports[0].target_port = Some(PortValue::Number(6443));
    let mut stub = Stub::default();
    stub.svcs.insert("10.96.0.1".into(), s.clone());
    let target = pod("web-1", "shop", "10.0.0.1", &[("app", "web")]);
    let row = egress("10.0.0.1", "10.96.0.1", "443");
    let rows = [
        row.clone(),
        stored(row.clone(), "service", "default", "kubernetes", ""),
    ];
    for row in rows {
        let made = |kind, stub: &Stub| {
            generate(kind, "x", std::slice::from_ref(&row), &target, stub, None).unwrap()
        };
        let cilium = made(PolicyKind::Cilium, &stub);
        assert_eq!(
            rules(&cilium, "egress")[0]["toEntities"],
            serde_json::json!(["kube-apiserver"])
        );
        assert_eq!(
            rules(&cilium, "egress")[0]["toPorts"][0]["ports"][0]["port"],
            "6443"
        );
        assert_eq!(
            cilium.comments,
            ["Service default/kubernetes has no selector — kube-apiserver entity covers its endpoints"]
        );
        let standard = made(PolicyKind::Standard, &stub);
        assert_eq!(
            standard.comments,
            ["Service default/kubernetes has no selector — ipBlock 10.96.0.1 is its ClusterIP and will not match after DNAT"]
        );
        // One whose spec was never stored may well have a selector.
        let mut unknown = stub.clone();
        let entry = unknown.svcs.get_mut("10.96.0.1").unwrap();
        entry.spec_unknown = true;
        let c = made(PolicyKind::Cilium, &unknown);
        assert!(c.yaml.contains("toCIDR"), "{}", c.yaml);
    }
}

/// The assistant and the plugin put DNS names into this policy in their tests.
#[test]
fn the_policy_names_are_put_into_is_the_brokers() {
    let raw = std::fs::read_to_string(golden_dir().join("cilium_names.json")).unwrap();
    let f: Value = serde_json::from_str(&raw).unwrap();
    let spec = &f["service"]["service_spec"];
    let mut service: SvcDetail = serde_json::from_value(f["service"].clone()).unwrap();
    service.selector = SvcDetail::selector_from_service_spec(spec);
    service.ports = SvcDetail::ports_from_service_spec(spec);
    let mut stub = Stub::default();
    stub.svcs.insert(service.svc_ip.clone(), service);
    let traffic: Vec<PodTraffic> = serde_json::from_value(f["traffic"].clone()).unwrap();
    let target = pod("web", "prod", "10.0.0.1", &[("app", "web")]);
    let made = generate(PolicyKind::Cilium, "web", &traffic, &target, &stub, None).unwrap();
    let mut want = f["generated"]["policy"].clone();
    want["status"] = serde_json::json!({});
    assert_eq!(made.policy, want);
    assert_eq!(
        serde_json::to_value(&made.comment_set).unwrap(),
        f["generated"]["comments"]
    );
}

#[test]
fn a_name_with_a_line_break_stays_inside_its_comment() {
    let target = pod("web", "prod", "10.0.0.1", &[("app", "web")]);
    let names = ["web".into(), "x\nkind: Evil\u{85}a: b\u{2028}c: d".into()];
    let made = generate(
        PolicyKind::Standard,
        "web",
        &[],
        &target,
        &Stub::default(),
        Some(&names),
    )
    .unwrap();
    assert!(
        made.yaml.contains("x kind: Evil a: b c: d"),
        "{}",
        made.yaml
    );
    assert!(made
        .comment_set
        .header
        .iter()
        .all(|l| !l.contains(breaks_line)));
}

#[test]
fn the_replicas_of_one_workload_give_one_rule() {
    let mut stub = Stub::default();
    let dns = [("k8s-app", "kube-dns")];
    for (name, ip) in [
        ("coredns-a", "10.0.1.1"),
        ("coredns-b", "10.0.1.2"),
        ("coredns-c", "10.0.1.4"),
    ] {
        stub.pods
            .insert(ip.into(), pod(name, "kube-system", ip, &dns));
    }
    stub.pods.insert(
        "10.0.1.3".into(),
        pod("other", "kube-system", "10.0.1.3", &[("app", "other")]),
    );
    let target = pod("web", "prod", "10.0.0.1", &[("app", "web")]);
    let rows = [
        egress("10.0.0.1", "10.0.1.1", "53"),
        egress("10.0.0.1", "10.0.1.2", "53"),
        egress("10.0.0.1", "10.0.1.3", "53"),
        // Other ports are another rule.
        egress("10.0.0.1", "10.0.1.4", "9153"),
    ];
    for kind in [PolicyKind::Standard, PolicyKind::Cilium] {
        let made = generate(kind, "web", &rows, &target, &stub, None).unwrap();
        let rules = made.policy["spec"]["egress"].as_array().unwrap();
        assert_eq!(rules.len(), 3, "{kind:?}: {}", made.yaml);
    }

    let same = serde_json::json!({"to": []});
    let mut notes = BTreeMap::from([
        (0, vec!["a".to_string()]),
        (1, vec!["b".to_string()]),
        (2, vec!["a".to_string(), "c".to_string()]),
    ]);
    let rules = once_each(
        vec![same.clone(), serde_json::json!({"to": [1]}), same],
        &mut notes,
    );
    assert_eq!(rules.len(), 2);
    assert_eq!(notes[&0], ["a", "c"]);
    assert_eq!(notes[&1], ["b"]);
}

#[test]
fn what_one_replica_sends_another_is_in_the_policy() {
    let raft = |name: &str, ip: &str| pod(name, "data", ip, &[("app", "raft")]);
    let s = Scenario {
        stub: Stub {
            all_pods: vec![raft("raft-0", "10.0.0.1"), raft("raft-1", "10.0.0.2")],
            ..Default::default()
        },
        target: raft("raft-0", "10.0.0.1"),
        traffic: vec![
            // raft-0 only ever calls, raft-1 only ever answers.
            egress("10.0.0.1", "10.0.0.2", "7000"),
            ingress("10.0.0.2", "7000", "10.0.0.1"),
            // With itself, each.
            egress("10.0.0.1", "10.0.0.1", "7001"),
            egress("10.0.0.2", "10.0.0.2", "7001"),
        ],
    };
    let std = run(PolicyKind::Standard, &s);
    for side in ["ingress", "egress"] {
        let r = rules(&std, side);
        assert_eq!(r.len(), 1, "{side}");
        assert_eq!(r[0]["ports"][0]["port"], 7000);
        assert_eq!(r[0]["ports"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn a_rule_for_what_never_answered_says_so() {
    let failed = |t: PodTraffic| PodTraffic { failed: true, ..t };
    let s = Scenario {
        stub: Stub::default(),
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![
            failed(egress("10.0.0.1", "10.9.0.7", "5432")),
            egress("10.0.0.1", "10.9.0.7", "443"),
            // Answered at another time.
            failed(egress("10.0.0.1", "10.9.0.8", "443")),
            egress("10.0.0.1", "10.9.0.8", "443"),
        ],
    };
    for kind in [PolicyKind::Standard, PolicyKind::Cilium] {
        let yaml = run(kind, &s).yaml;
        assert_eq!(
            yaml.matches("never answered on 5432/TCP: leave out")
                .count(),
            1,
            "{yaml}"
        );
        assert_eq!(yaml.matches("never answered").count(), 1, "{yaml}");
    }
}

#[test]
fn a_node_nobody_could_name_a_pod_on_is_still_a_node() {
    let node = |t| stored(t, "node", "", "worker-1", "");
    let s = Scenario {
        stub: Stub::default(),
        target: pod("web", "prod", "10.0.0.1", &[("app", "web")]),
        traffic: vec![node(egress("10.0.0.1", "192.168.1.7", "9999"))],
    };
    let std = run(PolicyKind::Standard, &s);
    assert_eq!(
        rules(&std, "egress")[0]["to"][0]["ipBlock"]["cidr"],
        "192.168.1.7/32"
    );
    assert!(
        std.yaml
            .contains("# node worker-1, or something on its network"),
        "{}",
        std.yaml
    );
    let cil = run(PolicyKind::Cilium, &s);
    assert!(cil.yaml.contains("remote-node"), "{}", cil.yaml);
}

#[test]
fn a_policy_too_large_for_kubectl_apply_says_so() {
    let target = pod("client", "media", "10.0.0.1", &[("app", "client")]);
    let made = |peers: usize, mode: Mode| {
        let rows: Vec<PodTraffic> = (0..peers)
            .map(|i| PodTraffic {
                traffic_type: "EGRESS".into(),
                traffic_in_out_ip: format!("203.{}.{}.1", i / 256, i % 256),
                traffic_in_out_port: "443".into(),
                ip_protocol: "TCP".into(),
                time_stamp: "2026-07-01T10:00:00".into(),
                ..Default::default()
            })
            .collect();
        let target = PodDetail {
            traffic_mode: mode,
            ..target.clone()
        };
        generate(
            PolicyKind::Standard,
            "client",
            &rows,
            &target,
            &Stub::default(),
            None,
        )
        .unwrap()
        .comment_set
        .header
        .join("\n")
    };
    assert!(!made(100, Mode::Full).contains("server-side"));
    let full = made(4000, Mode::Full);
    assert!(full.contains("kubectl apply --server-side"), "{full}");
    assert!(full.contains("kguardian.dev/traffic=summary"), "{full}");
    assert!(made(4000, Mode::Summary).contains("cleaned up"));
}
