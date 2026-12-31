use super::*;
use tokio::sync::mpsc;

fn uid(n: u8) -> String {
    format!("7c5a7c1e-6f7d-4b7a-9a50-6d1f3c2b1a{n:02x}")
}

fn cgroup(n: u8) -> String {
    let id = "ab".repeat(32);
    format!("/kubepods/burstable/pod{}/{id}", uid(n))
}

fn pod(n: u8, traffic: TrafficMode) -> PodInspect {
    let mut p = PodInspect {
        traffic,
        ..Default::default()
    };
    p.info.config.metadata.uid = uid(n);
    p.status.pod_name = format!("pod-{n}");
    p
}

#[tokio::test(start_paused = true)]
async fn the_first_connections_wait_until_the_pod_is_known() {
    let (tx, rx) = mpsc::channel(8);
    let (to, mut out) = mpsc::channel(8);
    let pods = ContainerMap::default();
    pods.insert(5, Arc::new(pod(0, TrafficMode::Full)));
    tokio::spawn(with_pods(rx, to, pods, |e: &(u64, u64, &str)| (e.0, e.1)));
    let mut name = async |ms: u64| {
        let got = tokio::time::timeout(Duration::from_millis(ms), out.recv()).await;
        got.ok().flatten().map(|f| {
            let name = f.pod.status.pod_name.clone();
            (name, f.event.2, f.at)
        })
    };
    let is = |got: Option<(String, &str, _)>, pod: &str, what: &str| {
        let got = got.expect("a flow");
        assert_eq!((got.0.as_str(), got.1), (pod, what));
        got.2
    };

    // One that is registered, as ever.
    tx.send((5, 0, "registered")).await.unwrap();
    is(name(100).await, "pod-0", "registered");

    // The connection comes first, then whose cgroup it is, then the pod. The
    // network says another pod: its number was used before.
    tx.send((5, 71 | EARLY, "init")).await.unwrap();
    let sent = Utc::now().naive_utc();
    assert!(name(1500).await.is_none());
    note_cgroup(71, &cgroup(1));
    assert!(name(1500).await.is_none());
    note_pod(pod(1, TrafficMode::Full));
    let at = is(name(1500).await, "pod-1", "init");
    assert!(
        (at - sent).num_milliseconds().abs() < 500,
        "when it happened"
    );
    // At once from then on.
    tx.send((5, 71 | EARLY, "app")).await.unwrap();
    is(name(100).await, "pod-1", "app");

    // Nobody's: not a container, an excluded pod, and one that never turns up.
    note_cgroup(72, &format!("/kubepods/burstable/pod{}", uid(2)));
    assert!(!lock(&CGROUPS).contains_key(&72));
    note_cgroup(73, &cgroup(3));
    note_pod(pod(3, TrafficMode::Off));
    tx.send((5, 73 | EARLY, "excluded")).await.unwrap();
    tx.send((5, 74 | EARLY, "too late")).await.unwrap();
    assert!(name(601_000).await.is_none());
    note_cgroup(74, &cgroup(1));
    assert!(name(5_000).await.is_none());

    // One container cannot have all the places.
    for _ in 0..MAX_OF_ONE + 50 {
        tx.send((5, 75 | EARLY, "many")).await.unwrap();
    }
    tx.send((5, 76 | EARLY, "other")).await.unwrap();
    note_cgroup(76, &cgroup(1));
    is(name(1500).await, "pod-1", "other");
    note_cgroup(75, &cgroup(1));
    let mut n = 0;
    while name(1500).await.is_some() {
        n += 1;
    }
    assert_eq!(n, MAX_OF_ONE);

    let before = std::time::Instant::now() - Duration::from_secs(1);
    retain_pods(&HashSet::new(), before);
    assert!(pod_of_new(71).is_some(), "newer than the list");
}
