use std::io::{Read, Write};

use super::*;
use crate::access_log::BUCKET_END_SQL;

fn parse(vars: &[(&str, &str)]) -> Result<Option<Config>, &'static str> {
    Config::parse(|k| {
        let on = &[("ENABLED", "true")];
        vars.iter()
            .chain(on)
            .find(|(n, _)| format!("ACCESS_LOG_FORWARD_{n}") == k)
            .map(|(_, v)| v.to_string())
    })
}

fn row(id: i64, sending: i64, forwarded: i64) -> Row {
    let at = DateTime::from_timestamp(1_800_000_000, 500_000_000)
        .unwrap()
        .naive_utc();
    Row {
        id,
        first_at: at,
        last_at: at,
        sending,
        forwarded,
        action: "view".into(),
        method: "GET".into(),
        route: "/compliance".into(),
        target: "/compliance?namespace=shop".into(),
        status: 200,
        credential: "read".into(),
        reported_user: "ann@example.com".into(),
        client: "10.0.0.8".into(),
    }
}

#[test]
fn a_bad_setting_is_off_and_says_nothing_secret() {
    assert!(parse(&[("ENABLED", "false")]).unwrap().is_none());
    assert!(Config::parse(|_| None).unwrap().is_none());
    // Meant to be on: an empty address is a mistake, not a way to turn it off.
    for bad in [
        vec![],
        vec![("URL", "  ")],
        vec![("URL", "https://siem"), ("ENABLED", "s3cret")],
        vec![("URL", "ftp://siem/s3cret")],
        vec![("URL", "s3cret")],
        vec![("URL", "https://siem"), ("FORMAT", "s3cret")],
        vec![("URL", "https://siem"), ("HEADER", "s3cret header")],
        vec![("URL", "https://siem"), ("TOKEN", "s3cret\nX: y")],
    ] {
        let Err(e) = parse(&bad) else {
            panic!("{bad:?}")
        };
        assert!(!e.contains("s3cret"), "{e}");
    }
}

#[test]
fn the_token_goes_where_the_receiver_looks_for_it() {
    let auth = |more: &[(&str, &str)]| {
        let vars = [&[("URL", "https://siem"), ("TOKEN", "t0k")], more].concat();
        let (n, v) = parse(&vars).unwrap().unwrap().auth.unwrap();
        assert!(v.is_sensitive());
        format!("{n}: {}", v.to_str().unwrap())
    };
    assert_eq!(auth(&[]), "authorization: Bearer t0k");
    assert_eq!(auth(&[("FORMAT", "splunk")]), "authorization: Splunk t0k");
    assert_eq!(auth(&[("HEADER", "DD-API-KEY")]), "dd-api-key: t0k");
    assert_eq!(auth(&[("HEADER", "Authorization")]), "authorization: t0k");
}

#[test]
fn every_format_has_every_entry() {
    let rows = [row(1, 5, 0), row(2, 9, 4)];
    let of = |f: &str| {
        let c = parse(&[("URL", "https://siem"), ("FORMAT", f), ("CLUSTER", "prod")]);
        body(&c.unwrap().unwrap(), &rows)
    };
    let (kind, json) = of("json");
    assert_eq!(kind, "application/json");
    let json: Vec<Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(json.len(), 2);
    // Only what was not sent before, so that a sum over both is right.
    assert_eq!(json[1]["count"], 5);
    assert_eq!(json[1]["total"], 9);
    assert_eq!(json[1]["cluster"], "prod");
    assert_eq!(json[1]["reportedUser"], "ann@example.com");
    assert_eq!(json[1]["lastAt"], "2027-01-15T08:00:00.500Z");

    let lines = |s: String| -> Vec<Value> {
        s.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    assert_eq!(lines(of("ndjson").1), json);
    let splunk = lines(of("splunk").1);
    assert_eq!(splunk[0]["time"], 1_800_000_000.5);
    assert_eq!(splunk[0]["sourcetype"], "kguardian:access");
    assert_eq!(splunk[1]["event"], json[1]);
}

/// Answer each request with the next status; hand back head and body of each.
fn receiver(
    answers: Vec<&'static str>,
) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/s3cret", l.local_addr().unwrap());
    let h = std::thread::spawn(move || {
        let one = |answer: &str| {
            let (mut c, _) = l.accept().unwrap();
            let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = c.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let head = head.to_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "));
                if body.len() < len.unwrap().parse::<usize>().unwrap() {
                    continue;
                }
                write!(c, "HTTP/1.1 {answer}\r\ncontent-length: 0\r\nlocation: http://elsewhere\r\nconnection: close\r\n\r\n").unwrap();
                return (head, body.to_string());
            }
        };
        answers.into_iter().map(one).collect()
    });
    (url, h)
}

#[actix_web::test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
async fn live_database_every_request_is_sent_on_once() {
    use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
    const M: EmbeddedMigrations = embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let pool = Pool::builder()
        .max_size(2)
        .build(ConnectionManager::<PgConnection>::new(url))
        .unwrap();
    let mut c = pool.get().unwrap();
    c.run_pending_migrations(M).unwrap();
    sql_query("DELETE FROM access_log").execute(&mut c).unwrap();
    // Five minutes, an hour and a day that go on, and one each that is over.
    let now = Utc::now().timestamp();
    let buckets = [
        now / 300,
        (1 << 39) + now / 3600,
        (1 << 40) + now / 86_400,
        now / 300 - 2,
        (1 << 39) + now / 3600 - 2,
        (1 << 40) + now / 86_400 - 2,
    ];
    let add = |c: &mut PgConnection, bucket: i64| {
        sql_query(
            "INSERT INTO access_log (bucket, first_at, last_at, count, action, method, route, \
                 target, status, credential, reported_user, client) \
             VALUES ($1, now(), now(), 3, 'view', 'GET', '/r', '/r', 200, 'read', '', '') \
             ON CONFLICT (bucket, action, method, route, target, status, credential, \
                 reported_user, client) DO UPDATE SET count = access_log.count + 3",
        )
        .bind::<BigInt, _>(bucket)
        .execute(c)
        .unwrap();
    };
    buckets.iter().for_each(|b| add(&mut c, *b));

    let http = crate::alerts::client().unwrap();
    let run = |url: String, batch: usize| {
        let (pool, http) = (pool.clone(), http.clone());
        async move {
            let cfg = parse(&[("URL", &url), ("TOKEN", "t0k")]).unwrap().unwrap();
            let mut pace = Pace::new();
            pace.batch = batch;
            let r = deliver(&pool, &http, &cfg, &mut pace, || true).await;
            (r.map_err(|e| e.to_string()), pace)
        }
    };
    let due = |c: &mut PgConnection| waiting(c, Utc::now()).unwrap();
    let counts = |got: &[(String, String)]| -> Vec<i64> {
        let all = got
            .iter()
            .flat_map(|(_, b)| serde_json::from_str::<Vec<Value>>(b).unwrap());
        all.map(|e| e["count"].as_i64().unwrap()).collect()
    };

    // Refused, and a redirect is no yes either: all of it stays.
    let (to, h) = receiver(vec!["500 No"]);
    let (r, _) = run(to, 4).await;
    assert_eq!(r.unwrap_err(), "the receiver answered 500");
    h.join().unwrap();
    let (to, h) = receiver(vec!["302 Found"]);
    assert_eq!(run(to, 4).await.0.unwrap_err(), "the receiver answered 302");
    h.join().unwrap();
    assert_eq!(due(&mut c), 6);
    let (r, _) = run("http://127.0.0.1:1/s3cret".into(), 4).await;
    assert_eq!(r.unwrap_err(), "the connection was refused");

    // Too much at once: less, and then all.
    let (to, h) = receiver(vec!["413 Too large", "200 OK", "200 OK"]);
    let (r, pace) = run(to, 4).await;
    // 2, and then more again: 4.
    assert_eq!((r.unwrap(), pace.batch), (6, 8));
    let got = h.join().unwrap();
    assert!(
        got[1].0.contains("authorization: bearer t0k"),
        "{}",
        got[1].0
    );
    assert_eq!(counts(&got[1..]), [3; 6]);
    assert_eq!(due(&mut c), 0);

    // Repeats go out when their time is over, and only the repeats.
    buckets.iter().for_each(|b| add(&mut c, *b));
    let (to, h) = receiver(vec!["204 No Content"]);
    assert_eq!(run(to, 500).await.0.unwrap(), 3);
    assert_eq!(counts(&h.join().unwrap()), [3; 3]);
    // Nothing new: nothing is sent, so nobody has to answer.
    assert_eq!(run("http://127.0.0.1:1".into(), 500).await.0.unwrap(), 0);

    // It arrived, but that was never noted, and meanwhile there is more: the
    // same numbers again, and only then the rest.
    sql_query("DELETE FROM access_log").execute(&mut c).unwrap();
    add(&mut c, buckets[3]);
    let first = take(&mut c, 9, &[], Utc::now()).unwrap();
    add(&mut c, buckets[3]);
    let again = take(&mut c, 9, &[], Utc::now()).unwrap();
    let told = |r: &[Row]| (r[0].id, r[0].forwarded, r[0].sending);
    assert_eq!(told(&first), (first[0].id, 0, 3));
    assert_eq!(told(&again), told(&first));
    assert_eq!(mark(&mut c, &again).unwrap(), 0);
    let rest = take(&mut c, 9, &[], Utc::now()).unwrap();
    assert_eq!(told(&rest), (first[0].id, 3, 6));
    // Late, from a Broker that was the leader: takes nothing back.
    assert_eq!(mark(&mut c, &rest).unwrap(), 0);
    assert_eq!(mark(&mut c, &first).unwrap(), 0);
    assert_eq!(due(&mut c), 0);

    // The log is writing a row: neither waits for the other.
    add(&mut c, buckets[4]);
    let rows = take(&mut c, 9, &[], Utc::now()).unwrap();
    let mut other = pool.get().unwrap();
    other
        .transaction(|o| {
            add(o, buckets[4]);
            assert_eq!(mark(&mut c, &rows)?, 1);
            assert!(take(&mut c, 9, &[], Utc::now())?.is_empty());
            Ok::<_, diesel::result::Error>(())
        })
        .unwrap();
    drop(other);
    assert_eq!(mark(&mut c, &rows).unwrap(), 0);
    assert_eq!(due(&mut c), 1);

    // One the receiver will not have does not hold up the others.
    sql_query("DELETE FROM access_log").execute(&mut c).unwrap();
    buckets[..3].iter().for_each(|b| add(&mut c, *b));
    let cfg = |url: &str| parse(&[("URL", url)]).unwrap().unwrap();
    let mut pace = Pace::new();
    pace.batch = 2;
    let (to, h) = receiver(vec!["400 Bad", "400 Bad", "200 OK", "200 OK"]);
    let r = deliver(&pool, &http, &cfg(&to), &mut pace, || true).await;
    assert_eq!((r.unwrap(), pace.refused.len()), (2, 1));
    h.join().unwrap();
    assert_eq!(due(&mut c), 1);
    // Left out for now, so nobody is asked.
    let r = deliver(&pool, &http, &cfg(&to), &mut pace, || true).await;
    assert_eq!(r.unwrap(), 0);
    // When its time is over it is tried again. All that is sent is refused:
    // then it is the receiver, and no entry is left out for it.
    *pace.refused.values_mut().next().unwrap() = Instant::now();
    let (to, h) = receiver(vec!["400 Bad"]);
    let r = deliver(&pool, &http, &cfg(&to), &mut pace, || true).await;
    assert_eq!(r.unwrap_err().to_string(), "the receiver answered 400");
    assert!(pace.refused.is_empty());
    h.join().unwrap();
    // No longer the leader: nobody is asked.
    let r = deliver(&pool, &http, &cfg(&to), &mut Pace::new(), || false).await;
    assert_eq!(r.unwrap(), 0);

    #[derive(QueryableByName)]
    struct End {
        #[diesel(sql_type = BigInt)]
        bucket: i64,
        #[diesel(sql_type = BigInt)]
        at: i64,
    }
    let ends: Vec<End> = sql_query(format!(
        "SELECT bucket, ({BUCKET_END_SQL})::bigint AS at FROM access_log"
    ))
    .load(&mut c)
    .unwrap();
    for e in ends {
        let over =
            |t: i64| crate::access_log::over(e.bucket, DateTime::from_timestamp(t, 0).unwrap());
        assert!(!over(e.at - 61) && over(e.at - 60), "{}", e.bucket);
    }
    sql_query("DELETE FROM access_log").execute(&mut c).unwrap();
}
