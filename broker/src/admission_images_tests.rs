use super::*;
use diesel::connection::SimpleConnection;
use diesel::Connection;

fn d(n: u8) -> String {
    format!("sha256:{n:064x}")
}

fn found(count: i64, id: &str) -> Vulnerabilities {
    Vulnerabilities {
        count,
        ids: vec![id.into()],
    }
}

#[test]
fn a_ci_scan_adds_and_never_takes_away() {
    let mut items = vec![
        Image {
            digest: d(1),
            refs: vec!["docker.io/library/a:1".into()],
            scanned: true,
            exploited: found(2, "CVE-A"),
            urgent: found(3, "CVE-A"),
            secrets: vec!["private key".into()],
        },
        Image {
            digest: d(2),
            ..Default::default()
        },
    ];
    let before = items[0].clone();
    merge(
        &mut items,
        vec![
            Image {
                digest: d(1),
                scanned: true,
                ..Default::default()
            },
            Image {
                digest: d(2),
                scanned: true,
                urgent: found(1, "CVE-B"),
                ..Default::default()
            },
            Image {
                digest: d(3),
                scanned: true,
                exploited: found(1, "CVE-C"),
                ..Default::default()
            },
        ],
    );
    assert_eq!(items[0], before, "a clean CI scan clears nothing");
    assert!(
        !items[1].scanned && !items[2].scanned,
        "CI vouches for none"
    );
    assert_eq!(items[1].urgent, found(1, "CVE-B"));
    assert_eq!((items.len(), &items[2].digest), (3, &d(3)));
}

#[test]
#[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
fn live_images_are_judged_by_what_is_known_about_them() {
    use diesel_migrations::MigrationHarness;
    const M: diesel_migrations::EmbeddedMigrations =
        diesel_migrations::embed_migrations!("./db/migrations");
    let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
    let mut conn = PgConnection::establish(&url).unwrap();
    conn.run_pending_migrations(M).unwrap();
    conn.test_transaction::<_, diesel::result::Error, _>(|c| {
        c.batch_execute("DELETE FROM images; DELETE FROM ci_scans; DELETE FROM vuln_cve_facts;")?;
        let (hot, high, clean, moved, unseen, secret) = (d(1), d(2), d(3), d(4), d(5), d(6));
        for (i, (dig, repo, tags)) in [
            (&hot, "docker.io/library/a", "1"),
            (&high, "ghcr.io/x/b", "1,latest"),
            (&clean, "ghcr.io/x/c", "1"),
            (&moved, "docker.io/library/a", "1,0.9"),
            (&unseen, "ghcr.io/x/d", ""),
            (&secret, "ghcr.io/x/e", "1"),
        ]
        .into_iter()
        .enumerate()
        {
            // `moved` had the tag before `hot` did, and was seen since.
            let first = if dig == &moved { 100 } else { 10 };
            c.batch_execute(&format!(
                "INSERT INTO images (digest, repository, tags, digest_kind, first_seen, last_seen) \
                 VALUES ('{dig}', '{repo}', string_to_array('{tags}', ','), 'repo', \
                    timezone('UTC', now()) - interval '{first} hours', \
                    timezone('UTC', now()) - interval '{i} minutes')"
            ))?;
            if dig != &unseen {
                c.batch_execute(&format!(
                    "INSERT INTO vuln_sources (digest, source, kind, digest_kind, scanned_at, \
                     content_hash) VALUES ('{dig}', 'grype', 'vulnerabilities', 'index', \
                     timezone('UTC', now()), 'h')"
                ))?;
            }
        }
        let vuln = |c: &mut PgConnection, dig: &str, id: &str, sev: i16, kev: &str, epss: &str| {
            c.batch_execute(&format!(
                "INSERT INTO image_vulnerabilities (digest, source, vuln_id, pkg_name, \
                 installed_version, severity, severity_rank, scanned_at, class, kev, epss) \
                 VALUES ('{dig}', 'grype', '{id}', 'p', '1', 'X', {sev}, timezone('UTC', now()), \
                 'os-pkgs', {kev}, {epss})"
            ))
        };
        vuln(c, &hot, "CVE-1-KEV", 3, "true", "NULL")?;
        vuln(c, &hot, "CVE-1-EPSS", 3, "NULL", "0.5")?;
        vuln(c, &hot, "CVE-1-HIGH", 4, "false", "0.01")?;
        vuln(c, &hot, "CVE-1-LOW", 2, "false", "0.01")?;
        vuln(c, &high, "CVE-2-CRIT", 5, "NULL", "NULL")?;
        vuln(c, &clean, "CVE-3-MED", 3, "false", "0.01")?;
        c.batch_execute(&format!(
            "INSERT INTO node_catalog_claims (inventory_digest, state, completeness, content_hash, \
             platform, secrets) VALUES ('{secret}', 'done', 'full', 'h', 'linux/amd64', \
             '{{\"found\": [{{\"path\": \"/a\", \"what\": \"private key\"}}, \
             {{\"path\": \"/b\", \"what\": \"private key\"}}], \"more\": 0, \"complete\": true}}'); \
             INSERT INTO ci_scans (image, repository, digest, distro_eol, distro_unknown, scanner, \
             ignored, not_fixed, critical, high, medium, low, none, unknown, kev, findings, \
             findings_omitted) \
             SELECT 'n', 'n', x.d, false, false, 'grype', 0, 0, 0, 0, 0, 0, 0, 0, 0, x.f::jsonb, 0 \
             FROM (VALUES ('{0}', '[{{\"id\": \"CVE-7\", \"severity\": \"CRITICAL\", \"kev\": false, \
             \"epss\": null, \"fixedVersions\": []}}]'), \
             ('{hot}', '[]'), ('{1}', '[]')) AS x(d, f)",
            d(7),
            d(8)
        ))?;

        let t = TierSettings::default();
        let a = load(c, false, &t, 100)?;
        assert!(!a.truncated);
        let by = |a: &Answer, dig: &str| a.items.iter().find(|i| i.digest == dig).cloned().unwrap();
        assert_eq!(a.items.len(), 6);
        assert_eq!(a.items[0].digest, hot, "the last seen first");
        let x = by(&a, &hot);
        assert_eq!(x.refs, ["docker.io/library/a:1"]);
        assert_eq!(x.exploited.count, 2);
        assert_eq!(x.exploited.ids, ["CVE-1-KEV", "CVE-1-EPSS"]);
        assert_eq!(x.urgent.count, 3);
        assert_eq!(x.urgent.ids, ["CVE-1-KEV", "CVE-1-EPSS", "CVE-1-HIGH"]);
        let x = by(&a, &high);
        assert_eq!((x.exploited.count, x.urgent.count), (0, 1));
        assert_eq!(x.refs, ["ghcr.io/x/b:1", "ghcr.io/x/b:latest"]);
        let x = by(&a, &clean);
        assert_eq!((x.scanned, x.urgent.count), (true, 0));
        assert_eq!(
            by(&a, &moved).refs,
            ["docker.io/library/a:0.9"],
            "the tag belongs to the newer image"
        );
        assert!(!by(&a, &unseen).scanned);
        assert_eq!(by(&a, &secret).secrets, ["private key"]);

        let a = load(c, true, &t, 100)?;
        assert_eq!(a.items.len(), 8);
        assert_eq!(by(&a, &d(7)).urgent, found(1, "CVE-7"));
        assert!(by(&a, &d(7)).refs.is_empty());
        assert_eq!(by(&a, &d(8)).urgent.count, 0);
        assert_eq!(by(&a, &hot).exploited.count, 2, "CI cleared nothing");

        let a = load(c, true, &t, 3)?;
        assert_eq!((a.items.len(), a.truncated), (5, true), "3 known, 2 more from CI");
        let a = load(c, true, &t, 6)?;
        assert!(!a.truncated, "CI scans take no room from known images");
        Ok(())
    });
}
