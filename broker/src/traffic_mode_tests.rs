use super::*;
use crate::add::{create_pod_traffic_batch, upsert_pod_details};
use crate::netpol::{self, PolicyKind};
use actix_web::web::Json;
use diesel::connection::SimpleConnection;
use diesel_migrations::MigrationHarness;
use serde_json::json;

const M: diesel_migrations::EmbeddedMigrations =
    diesel_migrations::embed_migrations!("./db/migrations");

#[test]
fn only_known_modes_are_stored_and_the_rest_is_full() {
    for mode in ["full", "summary", "in-cluster", "off"] {
        assert_eq!(normalise(Some(mode.into())).as_deref(), Some(mode));
        assert_eq!(Mode::of(Some(mode)).name(), mode);
    }
    assert_eq!(normalise(Some("none".into())), None);
    assert_eq!(normalise(None), None);
    assert_eq!(Mode::of(Some("OFF?")), Mode::Full);
    assert!(Mode::Off > Mode::InCluster && Mode::InCluster > Mode::Summary);
}

#[test]
fn the_internet_is_what_the_policy_allows_as_such() {
    let public = |ip: &str| is_public(ip.parse().unwrap());
    for ip in [
        "1.1.1.1",
        "172.32.0.1",
        "100.128.0.1",
        "198.20.0.1",
        "2606:4700::1",
    ] {
        assert!(public(ip), "{ip}");
    }
    for ip in [
        "10.0.0.1",
        "172.31.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "198.18.0.1",
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "fd00::1",
        "fe80::1",
        "::1",
        "ff02::1",
    ] {
        assert!(!public(ip), "{ip}");
    }
}

#[test]
fn a_neighbour_of_a_pod_with_a_public_address_is_not_the_internet() {
    let own = HashSet::from([network("203.10.4.1".parse().unwrap())]);
    assert_eq!(internet(Some("203.10.200.9"), &own), None);
    assert_eq!(internet(Some("203.11.0.1"), &own), Some(INTERNET_V4));
    assert_eq!(internet(Some("2606:4700::1"), &own), Some(INTERNET_V6));
    assert_eq!(internet(Some("nonsense"), &own), None);
}

fn flow(pod: &str, way: &str, ip: &str, port: &str) -> PodTraffic {
    let (mine, theirs) = if way == "EGRESS" {
        ("0", port)
    } else {
        (port, "0")
    };
    serde_json::from_value(json!({
        "uuid": uuid::Uuid::new_v4().to_string(), "pod_name": pod, "pod_namespace": "tm",
        "pod_ip": "10.88.0.1", "pod_port": mine, "ip_protocol": "TCP", "traffic_type": way,
        "traffic_in_out_ip": ip, "traffic_in_out_port": theirs, "decision": "ALLOW",
        "time_stamp": chrono::Utc::now().naive_utc(),
    }))
    .unwrap()
}

fn pod(name: &str, mode: Option<&str>) -> crate::PodDetail {
    serde_json::from_value(json!({
        "pod_name": name, "pod_ip": "10.88.0.1", "pod_namespace": "tm", "node_name": "n1",
        "is_dead": false, "time_stamp": chrono::Utc::now().naive_utc(), "traffic_mode": mode,
        "pod_obj": {"metadata": {"labels": {"app": name}}, "spec": {}},
    }))
    .unwrap()
}

/// "way peer mine theirs" of every row of a pod.
fn rows(c: &mut PgConnection, pod: &str) -> Vec<String> {
    use crate::schema::pod_traffic::dsl::*;
    let all: Vec<PodTraffic> = pod_traffic.filter(pod_name.eq(pod)).load(c).unwrap();
    let mut out: Vec<String> = all
        .into_iter()
        .map(|r| {
            let of = Option::unwrap_or_default;
            let peer = r.peer_kind.map(|k| format!("({k})")).unwrap_or_default();
            format!(
                "{} {}{peer} {} {}",
                of(r.traffic_type),
                of(r.traffic_in_out_ip),
                of(r.pod_port),
                of(r.traffic_in_out_port)
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_each_mode_keeps_what_it_says() {
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut conn = PgConnection::establish(&url).unwrap();
    conn.run_pending_migrations(M).unwrap();
    conn.begin_test_transaction().unwrap();
    let c = &mut conn;
    c.batch_execute("DELETE FROM pod_details; DELETE FROM pod_traffic; DELETE FROM svc_details;")
        .unwrap();
    for (name, mode) in [
        ("full", None),
        ("sum", Some("summary")),
        ("in", Some("in-cluster")),
        ("off", Some("off")),
    ] {
        upsert_pod_details(c, Json(pod(name, mode))).unwrap();
    }
    let send = |c: &mut PgConnection, flows: Vec<PodTraffic>| {
        create_pod_traffic_batch(c, Json(flows)).unwrap()
    };
    let some = |pod: &str| {
        vec![
            flow(pod, "EGRESS", "10.77.0.5", "5432"),
            flow(pod, "EGRESS", "1.1.1.1", "443"),
            flow(pod, "EGRESS", "8.8.8.8", "443"),
            flow(pod, "EGRESS", "2606:4700::1", "443"),
            flow(pod, "INGRESS", "9.9.9.9", "8080"),
        ]
    };
    for name in ["full", "sum", "in", "off"] {
        send(c, some(name));
    }
    assert_eq!(rows(c, "full").len(), 5);
    let summary = [
        "EGRESS 0.0.0.0/0(internet) 0 443",
        "EGRESS 10.77.0.5 0 5432",
        "EGRESS 2000::/3(internet) 0 443",
        "INGRESS 0.0.0.0/0(internet) 8080 0",
    ];
    assert_eq!(rows(c, "sum"), summary);
    assert_eq!(rows(c, "in"), summary, "the map shows it all the same");
    assert!(rows(c, "off").is_empty());

    // Again, with other addresses: nothing new. The audit policies get the
    // address of the first flow with a port.
    assert!(send(c, vec![flow("sum", "EGRESS", "4.4.4.4", "443")]).is_empty());
    let new = send(
        c,
        vec![
            flow("sum", "EGRESS", "4.4.4.4", "80"),
            flow("sum", "EGRESS", "4.4.4.5", "80"),
        ],
    );
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].traffic_in_out_ip.as_deref(), Some("4.4.4.4"));

    // A program that uses very many ports.
    let many = (0..300)
        .map(|n| flow("sum", "EGRESS", "5.5.5.5", &(20_000 + n).to_string()))
        .collect();
    send(c, many);
    let of_sum = rows(c, "sum");
    assert_eq!(of_sum.len(), 5 + PORTS_MAX + 1);
    assert!(of_sum.contains(&"EGRESS 0.0.0.0/0(internet) 0 0".to_string()));

    // What a pod had before it got its mode.
    upsert_pod_details(c, Json(pod("full", Some("summary")))).unwrap();
    assert_eq!(fold(c).unwrap(), (4, 3));
    assert_eq!(rows(c, "full"), summary);
    assert_eq!(fold(c).unwrap(), (0, 0), "nothing is left to do");
    // Back to full.
    upsert_pod_details(c, Json(pod("full", Some("full")))).unwrap();
    assert_eq!(
        send(c, vec![flow("full", "EGRESS", "1.1.1.1", "443")]).len(),
        1
    );
    // An older Controller does not say: the mode stays.
    upsert_pod_details(c, Json(pod("in", None))).unwrap();
    send(c, some("in"));
    assert_eq!(rows(c, "in"), summary);
}

struct Nobody;
impl netpol::BrokerData for Nobody {
    fn pod_by_ip(&self, _: &str) -> Option<netpol::PodDetail> {
        None
    }
    fn service_by_ip(&self, _: &str) -> Option<netpol::SvcDetail> {
        None
    }
    fn pods(&self) -> Vec<netpol::PodDetail> {
        Vec::new()
    }
}

#[test]
fn a_policy_allows_the_internet_by_port_and_says_what_is_missing() {
    let to = |port: &str| netpol::PodTraffic {
        pod_ip: "10.88.0.1".into(),
        pod_port: "0".into(),
        traffic_type: "EGRESS".into(),
        traffic_in_out_ip: INTERNET_V4.into(),
        traffic_in_out_port: port.into(),
        ip_protocol: "TCP".into(),
        peer_kind: PEER_KIND_INTERNET.into(),
        ..Default::default()
    };
    let mut target = netpol::PodDetail {
        pod_name: "web".into(),
        pod_namespace: "tm".into(),
        traffic_mode: Mode::Summary,
        ..Default::default()
    };
    let make = |kind, flows: &[netpol::PodTraffic], target: &netpol::PodDetail| {
        netpol::generate(kind, "web", flows, target, &Nobody, None).unwrap()
    };
    let made = make(
        PolicyKind::Standard,
        &[to("443"), to("80"), to(OTHER_PORTS)],
        &target,
    );
    let egress = &made.policy["spec"]["egress"];
    assert_eq!(egress.as_array().unwrap().len(), 1);
    assert_eq!(
        egress[0]["to"][0]["ipBlock"],
        json!({"cidr": INTERNET_V4, "except": NOT_INTERNET_V4})
    );
    assert_eq!(
        egress[0]["ports"].as_array().unwrap().len(),
        2,
        "not all ports"
    );
    assert!(made.yaml.contains("more than 20 ports"), "{}", made.yaml);

    let made = make(PolicyKind::Cilium, &[to("443")], &target);
    assert_eq!(
        made.policy["spec"]["egress"][0]["toCIDRSet"],
        json!([{"cidr": INTERNET_V4, "except": NOT_INTERNET_V4}])
    );
    assert!(!made.yaml.contains("WARNING"));

    // Senders of UDP that share a row, for a pod whose every peer is recorded:
    // anybody can cause it, so the port is not opened to everybody.
    let sent = |address: &str, kind: &str| netpol::PodTraffic {
        pod_port: "27015".into(),
        traffic_type: "INGRESS".into(),
        traffic_in_out_ip: address.into(),
        peer_kind: kind.into(),
        ip_protocol: "UDP".into(),
        ..Default::default()
    };
    let flows = [sent("1.1.1.1", ""), sent(INTERNET_V4, PEER_KIND_INTERNET)];
    let mode = std::mem::replace(&mut target.traffic_mode, Mode::Full);
    for kind in [PolicyKind::Standard, PolicyKind::Cilium] {
        let made = make(kind, &flows, &target);
        assert!(made.yaml.contains("1.1.1.1/32"), "{}", made.yaml);
        assert!(!made.yaml.contains(INTERNET_V4), "{}", made.yaml);
        let said = "more than 200 internet addresses sent UDP to port 27015";
        assert!(made.yaml.contains(said), "{}", made.yaml);
    }
    target.traffic_mode = mode;
    let made = make(PolicyKind::Standard, &flows, &target);
    assert!(made.yaml.contains(INTERNET_V4), "asked for: {}", made.yaml);

    // Seen and left out: the policy says so, and closes that direction, also
    // when nothing else was seen in it.
    target.traffic_mode = Mode::InCluster;
    let from = netpol::PodTraffic {
        pod_port: "8080".into(),
        traffic_type: "INGRESS".into(),
        traffic_in_out_ip: "10.77.0.5".into(),
        ip_protocol: "TCP".into(),
        ..Default::default()
    };
    // As it was recorded before the pod had its mode.
    let old = netpol::PodTraffic {
        traffic_in_out_ip: "1.1.1.1".into(),
        peer_kind: String::new(),
        ..to("53")
    };
    let flows = [from.clone(), to("443"), old, to(OTHER_PORTS)];
    let made = make(PolicyKind::Standard, &flows, &target);
    let spec = &made.policy["spec"];
    assert_eq!(spec["policyTypes"], json!(["Ingress", "Egress"]));
    assert!(spec.get("egress").is_none());
    let said = "(to port 53/TCP, to port 443/TCP, to other ports/TCP)";
    assert!(made.yaml.contains(said), "{}", made.yaml);
    let made = make(PolicyKind::Cilium, &flows, &target);
    assert_eq!(made.policy["spec"]["egress"], json!([{}]));

    let made = make(PolicyKind::Standard, &[from], &target);
    assert!(!made.yaml.contains("WARNING"), "nothing was left out");
    let types = &made.policy["spec"]["policyTypes"];
    assert_eq!(types, &json!(["Ingress", "Egress"]), "no direction is open");
}
