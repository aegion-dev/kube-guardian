use super::*;
use std::io::{Read, Write};

const AGENTS: &str = "system:serviceaccount:kguardian:controller";

fn answer(account: &str, audience: &str, node: Option<&str>) -> Value {
    let mut v = json!({"status": {"authenticated": true, "audiences": [audience],
        "user": {"username": account, "extra": {}}}});
    if let Some(n) = node {
        v["status"]["user"]["extra"][NODE_NAME] = json!([n]);
    }
    v
}

#[test]
fn only_an_agents_token_for_the_broker_names_a_node() {
    let is = |v: &Value| identity(v, AGENTS);
    let bad = Identity::Not(Verdict::BadToken);
    assert_eq!(
        is(&answer(AGENTS, AUDIENCE, Some("n1"))),
        Identity::Node("n1".into())
    );
    assert_eq!(
        is(&answer(AGENTS, AUDIENCE, None)),
        Identity::Not(Verdict::NoNode)
    );
    // Another workload's token, or one made for the API server.
    let other = "system:serviceaccount:shop:web";
    assert_eq!(is(&answer(other, AUDIENCE, Some("n1"))), bad);
    let api = "https://kubernetes.default.svc";
    assert_eq!(is(&answer(AGENTS, api, Some("n1"))), bad);
    let mut no = answer(AGENTS, AUDIENCE, Some("n1"));
    no["status"]["authenticated"] = json!(false);
    assert_eq!(is(&no), bad);
    assert_eq!(is(&json!({})), bad);
}

/// Answers each connection with the next of `answers` and sends what it got.
fn api(answers: Vec<(u16, String)>) -> (String, std::sync::mpsc::Receiver<String>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let (mut c, _) = l.accept().unwrap();
            let (mut got, mut buf) = (String::new(), [0u8; 4096]);
            while !got.contains("audiences") || !got.ends_with('}') {
                let n = c.read(&mut buf).unwrap();
                got.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            let _ = write!(
                c,
                "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tx.send(got);
        }
    });
    (url, rx)
}

fn reviewer(url: String, refuse: bool) -> Reviewer {
    let own = std::env::temp_dir().join(format!("kg-node-identity-{}", uuid::Uuid::new_v4()));
    std::fs::write(&own, "broker-token\n").unwrap();
    Reviewer {
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
        url,
        token: own,
        account: AGENTS.into(),
        known: Mutex::default(),
        refuse,
        hasher: Default::default(),
    }
}

#[tokio::test]
async fn kubernetes_is_asked_once_per_token_and_a_failure_is_not_an_answer() {
    let ok = answer(AGENTS, AUDIENCE, Some("n1")).to_string();
    let (url, got) = api(vec![(201, ok), (403, "{}".into())]);
    let r = reviewer(url, false);
    for _ in 0..3 {
        assert_eq!(r.identify("agent-token").await, Identity::Node("n1".into()));
    }
    let sent = got.recv().unwrap();
    assert!(sent
        .to_lowercase()
        .contains("authorization: bearer broker-token\r\n"));
    assert!(sent.contains("agent-token") && sent.contains(AUDIENCE));
    assert_eq!(
        r.identify("second").await,
        Identity::Not(Verdict::Unavailable)
    );
    let long = "x".repeat(MAX_TOKEN + 1);
    assert_eq!(r.identify(&long).await, Identity::Not(Verdict::BadToken));
    std::fs::remove_file(&r.token).unwrap();
}

/// An API server that is away does not stop the agents it has vouched for.
#[tokio::test]
async fn an_agent_stays_known_while_kubernetes_cannot_be_asked() {
    let ok = answer(AGENTS, AUDIENCE, Some("n1")).to_string();
    let (url, _got) = api(vec![(201, ok), (500, "{}".into()), (500, "{}".into())]);
    let r = reviewer(url, true);
    let node = Identity::Node("n1".into());
    assert_eq!(r.identify("t").await, node);
    let age = |by: Duration| {
        for (until, asked, _) in r.known.lock().unwrap().values_mut() {
            (*until, *asked) = (Instant::now(), asked.checked_sub(by).unwrap());
        }
    };
    age(Duration::from_secs(1));
    assert_eq!(r.identify("t").await, node);
    age(PROVEN);
    assert_eq!(r.identify("t").await, Identity::Not(Verdict::Unavailable));
    std::fs::remove_file(&r.token).unwrap();
}

#[test]
fn every_verdict_has_its_own_counter() {
    for (i, (v, _)) in Verdict::ALL.iter().enumerate() {
        assert_eq!(*v as usize, i);
    }
}

#[test]
fn one_node_cannot_take_every_second_look() {
    let mine: Vec<_> = (0..MAX_LATER).map(|_| Later::take("later-a")).collect();
    assert!(mine.iter().all(Option::is_some));
    assert!(Later::take("later-a").is_none());
    assert!(Later::take("later-b").is_some());
    drop(mine);
    assert!(Later::take("later-a").is_some());
    let left = LATER.lock().unwrap();
    assert!(!left.contains_key("later-a") && !left.contains_key("later-b"));
}

#[test]
fn what_cannot_be_looked_up_is_not_called_the_nodes_own() {
    let long = "x".repeat(MAX_NAME + 1);
    for name in [
        None,
        Some(" "),
        Some(long.as_str()),
        Some("a\0b"),
        Some("A"),
    ] {
        let a = About::pods([(Some("ns"), name)].into_iter());
        assert!(a.unnamed && a.pods.is_empty());
    }
    let names: Vec<String> = (0..MAX_PODS + 5).map(|i| format!("p{i}")).collect();
    let a = About::pods(names.iter().map(|n| (Some("ns"), Some(n.as_str()))));
    assert!(a.crowded && a.pods.is_empty());
    let a = About::pods(
        names[..MAX_PODS]
            .iter()
            .map(|n| (Some("ns"), Some(n.as_str()))),
    );
    assert!(!a.crowded && a.pods.len() == MAX_PODS);
}

/// A new route for agents has to be put in one of these on purpose.
#[test]
fn every_agent_write_is_checked_or_left_out_on_purpose() {
    const CHECKED: [&str; 7] = [
        "/pod/traffic/batch",
        "/pod/spec",
        "/pod/mark_dead",
        "/pod/syscalls",
        "/node/facts",
        "/node/checks",
        "/node/packages",
    ];
    // Listed in the docs as not checked.
    const NOT: [&str; 16] = [
        // A read: a node may ask what the pods of another may reach.
        "/runtime/connection-rules",
        "/svc/spec",
        "/svc/present",
        "/pod/compute/batch",
        "/pod/compute/history/batch",
        "/seccomp/node-status",
        "/seccomp/denials",
        "/runtime/executables",
        "/runtime/coverage",
        "/runtime/capabilities",
        "/runtime/guard",
        "/runtime/connections",
        "/runtime/files",
        "/runtime/dns",
        "/seccomp/crs/{namespace}/{name}",
        "/seccomp/crs/{namespace}/{name}",
    ];
    let mut routes = crate::auth::agent_routes();
    let mut known: Vec<&str> = CHECKED.iter().chain(&NOT).copied().collect();
    routes.sort_unstable();
    known.sort_unstable();
    assert_eq!(routes, known);
}

#[test]
fn one_node_cannot_fill_the_log() {
    assert!(worth_logging("log-a"));
    assert!(!worth_logging("log-a"));
    assert!(worth_logging("log-b"));
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_database_a_write_is_judged_by_where_the_evaluator_saw_the_pod() {
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let pool: DbPool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::<PgConnection>::new(url))
        .unwrap();
    let mut conn = pool.get().unwrap();
    use diesel_migrations::MigrationHarness;
    const SHIPPED: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    conn.run_pending_migrations(SHIPPED).expect("migrations");
    let run = |c: &mut PgConnection, sql: &str| sql_query(sql).execute(c).unwrap();
    run(&mut conn, "TRUNCATE pod_locations");
    let say = |c: &mut PgConnection, node: &str, pods: &[&str]| {
        let pods = pods.iter().map(|p| p.to_string()).collect();
        let nodes = BTreeMap::from([(node.to_string(), pods)]);
        store(c, &Locations { nodes }).unwrap()
    };
    let data = web::Data::new(pool.clone());
    let about = |pods: &[&str]| {
        About::pods(
            pods.iter()
                .map(|p| p.split_once('/').unwrap())
                .map(|(a, b)| (Some(a), Some(b))),
        )
    };
    // Before the evaluator has said anything, nothing is wrong and nothing is right.
    assert_eq!(
        judge(&data, "n1", &about(&["shop/web"])).await.0,
        Verdict::Unlocated
    );

    assert_eq!(
        say(&mut conn, "n1", &["shop/web", "shop/db", "nonsense", "/x"]),
        2
    );
    assert_eq!(
        judge(&data, "n1", &about(&["shop/web", "shop/db"])).await.0,
        Verdict::Own
    );
    say(&mut conn, "n2", &["bank/web", "bank/only-n2"]);
    // A pod of the same name elsewhere is another pod.
    assert_eq!(
        judge(&data, "n1", &about(&["shop/web"])).await.0,
        Verdict::Own
    );
    // A made-up namespace, or none, does not hide whose name it is.
    for ns in [Some("nowhere"), Some("X"), Some("a\0b"), None] {
        let forged = About::pods([(ns, Some("only-n2"))].into_iter());
        assert_eq!(judge(&data, "n1", &forged).await.0, Verdict::Other);
        assert_eq!(
            judge(&data, "n2", &forged).await.0,
            if ns.is_none() {
                Verdict::Own
            } else {
                Verdict::Unlocated
            }
        );
    }
    let (v, which) = judge(&data, "n1", &about(&["shop/web", "bank/web"])).await;
    assert_eq!(
        (v, which.to_string().as_str()),
        (Verdict::Other, "pod bank/web")
    );
    assert_eq!(
        judge(&data, "n1", &about(&["shop/db", "shop/new"])).await.0,
        Verdict::Unlocated
    );
    // A pod nobody has seen, as when a short Job is marked as finished.
    let unseen = About::pods([(None, Some("gone"))].into_iter());
    assert_eq!(judge(&data, "n1", &unseen).await.0, Verdict::Unlocated);
    // One bad name does not keep the others from being looked up.
    let bad = [(Some("x"), Some("a\0b")), (Some("bank"), Some(" only-n2 "))];
    let bad = About::pods(bad.into_iter());
    assert_eq!(judge(&data, "n1", &bad).await.0, Verdict::Other);
    // Padding does not hide what else is in there.
    let padding: Vec<String> = (0..=MAX_PODS).map(|i| format!("p{i}")).collect();
    let padded = padding.iter().map(|n| (Some("0"), Some(n.as_str())));
    let padded = About::pods(padded.chain([(Some("bank"), Some("only-n2"))]));
    assert_eq!(judge(&data, "n1", &padded).await.0, Verdict::Other);
    let nameless = About::pods([(None, Some("web"))].into_iter());
    assert_eq!(judge(&data, "n1", &nameless).await.0, Verdict::Shared);
    assert_eq!(
        judge(&data, "n1", &About::node("n2")).await.0,
        Verdict::Other
    );
    assert_eq!(judge(&data, "n1", &About::node("n1")).await.0, Verdict::Own);
    // A claim to a pod elsewhere, under the agent's own node name.
    let claim = about(&["bank/web"]).and_node("n1");
    assert_eq!(judge(&data, "n1", &claim).await.0, Verdict::Other);

    // With `refuse`: no token, a wrong one, another node, another node's pod.
    let ok = answer(AGENTS, AUDIENCE, Some("n1")).to_string();
    let bad = answer("system:serviceaccount:shop:web", AUDIENCE, Some("n1")).to_string();
    let (api_url, _got) = api(vec![(201, ok), (201, bad), (500, "{}".into())]);
    let r = reviewer(api_url, true);
    let send =
        |token: Option<&str>, a: About| Agent(token.map(String::from)).admitted_by(&r, &data, a);
    let status = |r: Result<Option<Held>, Error>| {
        r.err()
            .map(|e| e.as_response_error().status_code().as_u16())
    };
    let own = || about(&["shop/web"]);
    assert_eq!(status(send(Some("t"), own()).await), None);
    assert_eq!(status(send(None, own()).await), Some(403));
    assert_eq!(status(send(Some("other"), own()).await), Some(403));
    assert_eq!(status(send(Some("unknown"), own()).await), Some(503));
    assert_eq!(status(send(Some("t"), About::node("n2")).await), Some(403));
    // Without its namespace, a name that both nodes have.
    say(&mut conn, "n2", &["bank/both"]);
    say(&mut conn, "n1", &["shop/both"]);
    assert_eq!(status(send(Some("t"), about(&["/both"])).await), Some(403));
    assert_eq!(status(send(Some("t"), about(&["shop/both"])).await), None);
    // One the evaluator has not seen is let through.
    assert!(send(Some("t"), about(&["shop/new"]))
        .await
        .unwrap()
        .is_none());
    // Only the rows about the other node's pods are held, and stored later only
    // if they turn out to be the agent's own.
    let mixed = || about(&["shop/web", "bank/web", "shop/db"]);
    run(&mut conn, "DELETE FROM pod_locations WHERE name = 'db'");
    say(&mut conn, "n2", &["shop/db"]);
    let mut held = send(Some("t"), mixed()).await.unwrap().unwrap();
    assert!(held.has(Some("bank"), Some("web")) && held.has(Some("shop"), Some("db")));
    assert!(!held.has(Some("shop"), Some("web")));
    say(&mut conn, "n1", &["shop/db"]);
    let (tx, rx) = std::sync::mpsc::channel();
    run(&mut conn, "DELETE FROM pod_locations WHERE name = 'both'");
    let rows = vec![("bank", "web"), ("shop", "both"), ("shop", "db")];
    held.settle(
        data.clone(),
        rows,
        |r| (Some(r.0), Some(r.1)),
        move |_, rows| Ok(tx.send(rows)?),
    )
    .await;
    assert_eq!(rx.recv().unwrap(), [("shop", "db")]);
    drop(held);
    std::fs::remove_file(&r.token).unwrap();
    run(&mut conn, "DELETE FROM pod_locations WHERE name = 'db'");
    say(&mut conn, "n1", &["shop/db"]);

    // It moves: both nodes may still write about it.
    say(&mut conn, "n2", &["shop/db"]);
    for node in ["n1", "n2"] {
        assert_eq!(
            judge(&data, node, &about(&["shop/db"])).await.0,
            Verdict::Own
        );
    }
    // Said again at once: nothing to write.
    assert_eq!(say(&mut conn, "n2", &["shop/db"]), 0);

    // The evaluator stops: old locations do not make anyone wrong.
    run(
        &mut conn,
        "UPDATE pod_locations SET seen_at = seen_at - INTERVAL '30 minutes'",
    );
    assert_eq!(
        judge(&data, "n1", &about(&["bank/web"])).await.0,
        Verdict::Unlocated
    );
    // It is back, and what it no longer sees goes in time.
    run(
        &mut conn,
        "UPDATE pod_locations SET seen_at = seen_at - INTERVAL '60 minutes'",
    );
    say(&mut conn, "n1", &["shop/db"]);
    assert_eq!(
        judge(&data, "n1", &about(&["shop/db"])).await.0,
        Verdict::Own
    );
    assert_eq!(run(&mut conn, "DELETE FROM pod_locations"), 1);
}
