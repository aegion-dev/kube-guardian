use super::*;
use serde_json::json;

fn node(name: &str, urgent: Option<usize>) -> NodeView {
    NodeView {
        newer_kernel: None,
        name: name.into(),
        os: serde_json::from_value(json!({})).unwrap(),
        kernel: String::new(),
        source: "dpkg".into(),
        complete: true,
        reason: String::new(),
        updated_at: Utc::now(),
        stale: false,
        packages: 10,
        not_compared: 0,
        counts: Some(node_packages::Counts {
            urgent,
            ..Default::default()
        }),
        matched_at: Some(Utc::now()),
        db_built: Some(Utc::now()),
        list_id: String::new(),
    }
}

fn status(n: NodeView) -> Status {
    software(&n, Utc::now()).0
}

#[test]
fn only_a_complete_current_comparison_passes() {
    assert_eq!(status(node("a", Some(0))), Status::Pass);
    assert_eq!(status(node("a", Some(2))), Status::Fail);
    let cases: [fn(&mut NodeView); 9] = [
        |n| n.stale = true,
        |n| n.counts = None,
        // Stored by a version that did not count them.
        |n| n.counts.as_mut().unwrap().urgent = None,
        |n| n.db_built = None,
        |n| n.db_built = Some(Utc::now() - Duration::days(MAX_DB_AGE_DAYS + 1)),
        |n| n.complete = false,
        |n| n.packages = 0,
        |n| n.not_compared = 1,
        |n| n.newer_kernel = Some("6.1.0-28".into()),
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut n = node("a", Some(0));
        change(&mut n);
        assert_eq!(status(n), Status::Unknown, "case {i}");
    }
    // Something found counts even if not everything could be read.
    let mut n = node("a", Some(1));
    (n.complete, n.not_compared) = (false, 3);
    assert_eq!(status(n), Status::Fail);
    let mut n = node("a", Some(1));
    n.stale = true;
    assert_eq!(status(n), Status::Unknown);
}

#[test]
fn a_node_that_sent_no_packages_is_unknown_once_another_did() {
    let c = find("nodeVulnerabilities").unwrap();
    let report = NodeReport {
        node: "b".into(),
        components: vec![],
        results: BTreeMap::new(),
        updated_at: Utc::now().naive_utc(),
    };
    let mut n = Nodes {
        reports: vec![report],
        packages: vec![],
        seen: vec![],
    };
    assert!(n.per_node(c, Utc::now()).is_empty());
    assert!(n.not_seen(&[c.id]).contains("nodePackages"));
    assert!(!n.not_seen(&["kubeletAnonymousAuth"]).contains("Turn on"));
    n.packages.push(node("a", Some(0)));
    let got: Vec<_> = n
        .per_node(c, Utc::now())
        .into_iter()
        .map(|r| (r.node, r.status))
        .collect();
    assert_eq!(
        got,
        [("a".into(), Status::Pass), ("b".into(), Status::Unknown)]
    );
}
