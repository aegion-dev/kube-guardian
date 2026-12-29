use super::*;

/// The evaluator's test posts this same file.
const POST: &str = include_str!("../../test/fixtures/contracts/outside-access-post.json");

fn posted() -> Vec<Group> {
    sanitise(serde_json::from_str(POST).unwrap()).unwrap().1
}

fn read_of(groups: Vec<Group>, age: i64) -> Read {
    Read {
        complete: !groups.is_empty(),
        groups,
        updated_at: (Utc::now() - chrono::Duration::seconds(age)).naive_utc(),
    }
}

#[test]
fn the_evaluators_post_is_parsed_in_full() {
    let raw: Value = serde_json::from_str(POST).unwrap();
    assert_eq!(json!(posted()), raw["groups"]);
    assert!(serde_json::from_str::<Ingest>(&POST.replace("\"open\"", "\"fine\"")).is_err());
}

#[test]
fn bounds_hold() {
    let mut g = posted().remove(1);
    g.ways = vec![g.ways[0].clone(); 90];
    g.ways[0].hosts = vec!["h".repeat(5_000); 50];
    let (_, got) = sanitise(Ingest {
        namespace: "shop".into(),
        groups: vec![g],
    })
    .unwrap();
    assert_eq!(
        (got[0].ways.len(), got[0].ways[0].hosts.len()),
        (MAX_WAYS, MAX_LIST)
    );
    assert!(got[0].ways[0].hosts[0].len() < 5_000);
}

#[test]
fn one_way_in_is_enough_and_none_takes_every_pod() {
    let now = Utc::now();
    let g = posted();
    let (none, open) = (g[0].clone(), g[1].clone());
    let unknown = Group {
        state: State::Unknown,
        reason: "why".into(),
        ..none.clone()
    };
    for (groups, want, reason) in [
        (vec![none.clone()], State::None, ""),
        (vec![none.clone(), open.clone()], State::Open, ""),
        (vec![unknown.clone(), open.clone()], State::Open, "why"),
        (vec![none.clone(), unknown.clone()], State::Unknown, "why"),
        (
            vec![],
            State::Unknown,
            "not all of its running pods have been reported on yet",
        ),
    ] {
        let v = view(&read_of(groups, 0), now);
        assert_eq!((v.state, v.reason.as_str()), (want, reason));
    }
    // A rollout: a pod nobody reported on yet.
    let mut r = read_of(vec![none], 0);
    r.complete = false;
    assert_eq!(view(&r, now).state, State::Unknown);
    // An old answer is no answer.
    let v = view(&read_of(vec![open.clone()], STALE_SECS + 5), now);
    assert_eq!((v.state, v.ways.len()), (State::Unknown, 0));
    // The same way for two sets of pods is named once, internet addresses first.
    let mut turned = open.clone();
    turned.ways.reverse();
    let v = view(&read_of(vec![turned, open.clone()], 0), now);
    assert_eq!(v.ways.len(), 2);
    assert_eq!(v.ways[0].scope, Scope::Public);
    // One line for a DaemonSet on every node, not one for each.
    let node = |i: usize, name: &str| {
        let mut g = open.clone();
        g.ways.truncate(1);
        g.ways[0].addresses = vec![format!("192.168.1.{i}")];
        g.ways[0].name = name.into();
        g
    };
    let v = view(&read_of((0..60).map(|i| node(i, "Pod")).collect(), 0), now);
    assert_eq!(
        (v.ways.len(), v.ways[0].addresses.len(), v.ways[0].more),
        (1, MAX_LIST, 50)
    );
    assert_eq!(v.reason, "");
    let many = (0..60).map(|i| node(i, &format!("Pod{i}"))).collect();
    let v = view(&read_of(many, 0), now);
    assert_eq!(v.ways.len(), MAX_WAYS);
    assert_eq!(v.reason, "only 50 of 60 ways in are listed");
}
