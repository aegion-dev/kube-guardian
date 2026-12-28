use super::*;

fn env(name: &str, value: &str) -> Vec<String> {
    let e = EnvVar {
        name: name.into(),
        value: Some(value.into()),
        ..Default::default()
    };
    find(Some(&[e]), None, None)
}

/// Built at run time, so that no scanner takes this file for a leak.
fn fake(prefix: &str, n: usize) -> String {
    format!("{prefix}{}", "A1b2C3d4".repeat(n / 8 + 1).split_at(n).0)
}

#[test]
fn a_known_format_counts_under_any_name_and_is_never_repeated() {
    let aws = format!("{}{}", "AKIA", "A1B2C3D4E5F6G7H8");
    for (value, what) in [
        (aws, "AWS access key"),
        (fake("ghp_", 36), "GitHub token"),
        (fake("glpat-", 20), "GitLab token"),
        (fake("sk_live_", 24), "Stripe key"),
        (
            format!("-----BEGIN RSA {}-----\nabc", "PRIVATE KEY"),
            "private key",
        ),
        (
            format!("postgres://app:{}@db:5432/x", "hunter2"),
            "password in a URL",
        ),
    ] {
        let got = env("SETTING", &value);
        assert_eq!(got, [format!("SETTING ({what})")]);
    }
}

#[test]
fn a_name_that_says_so_counts() {
    for (n, v) in [
        ("DB_PASSWORD", "abc"),
        ("spring.datasource.password", "abc"),
        ("REDIS_PASS", "12345"),
        ("SESSION_SECRET", "Zk3qPz81mmA"),
        ("API_KEY", "8b1f6a52-0f7e-4f0c-9d8e-3c2f1a7b6d5e"),
    ] {
        assert_eq!(env(n, v), [n], "{n}");
    }
}

#[test]
fn what_only_looks_like_a_secret_does_not_count() {
    for (n, v) in [
        ("DB_PASSWORD", ""),
        ("DB_PASSWORD", "$(FROM_ELSEWHERE)"),
        ("DB_PASSWORD_FILE", "/run/secrets/db"),
        ("DB_PASSWORD", "/run/secrets/db"),
        ("TLS_SECRET", "web-tls"),
        ("CERT_SECRET", "cert-manager-webhook-ca2"),
        ("MAX_TOKEN", "100000000"),
        ("REQUIRE_TOKEN", "true"),
        ("TOKEN_ISSUER", "Https-Something1"),
        ("PWD", "Work1dir"),
        ("DATABASE_URL", "postgres://app:$(DB_PASS)@db/x"),
        ("DATABASE_URL", "postgres://app@db:5432/x"),
        ("AUTH_TOKEN", "https://issuer.example.com/token"),
    ] {
        assert!(env(n, v).is_empty(), "{n}={v}");
    }
}

#[test]
fn arguments_are_read_in_both_forms() {
    let args = |l: &[&str]| {
        let l: Vec<String> = l.iter().map(|s| s.to_string()).collect();
        find(None, None, Some(&l))
    };
    assert_eq!(args(&["--db-password=abc"]), ["--db-password"]);
    assert_eq!(args(&["--password", "abc", "--v"]), ["--password"]);
    assert_eq!(
        args(&["-c", &format!("curl https://u:{}@h/", "pw")]),
        ["an argument (password in a URL)"]
    );
    assert!(args(&["--password", "$(PW)", "--token-file=/x/y"]).is_empty());
    assert!(args(&["--password", "--other"]).is_empty());
    // The command and its arguments are one line.
    let c = ["app".to_string(), "--api-key".to_string()];
    let a = ["Zk3qPz81mmA".to_string()];
    assert_eq!(find(None, Some(&c), Some(&a)), ["--api-key"]);
}

#[test]
fn a_long_value_with_wide_characters_is_cut_safely() {
    assert_eq!(
        env("A_PASSWORD", &"é".repeat(MAX_LOOKED_AT)),
        ["A_PASSWORD"]
    );
}

#[test]
fn a_secret_as_a_variable_is_seen() {
    let e: EnvVar = serde_json::from_value(serde_json::json!({
        "name": "P", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}))
    .unwrap();
    assert!(secret_in_env(Some(std::slice::from_ref(&e)), None));
    assert!(find(Some(&[e]), None, None).is_empty());
    let f = |k: &str| serde_json::from_value(serde_json::json!({k: {"name": "x"}})).unwrap();
    assert!(secret_in_env(None, Some(&[f("secretRef")])));
    assert!(!secret_in_env(None, Some(&[f("configMapRef")])));
}

#[test]
fn many_are_counted_and_not_all_named() {
    let l: Vec<EnvVar> = (0..9)
        .map(|i| EnvVar {
            name: format!("P{i}_PASSWORD"),
            value: Some("abc".into()),
            ..Default::default()
        })
        .collect();
    let got = find(Some(&l), None, None);
    assert_eq!((got.len(), got[4].as_str()), (MAX_NAMED, "5 more"));
}

#[test]
fn a_value_attached_to_its_option_is_not_repeated() {
    for line in [
        &["mysqladmin", "-pRootPassword", "ping"][..],
        &["mysqladmin", "-pRoot-PASSWORD", "ping"],
        &["app", "-pHunter2Token=Zk3qPz81mmA"],
        &["app", "-Hunter2Secret=postgres://a:Hunter2@db"],
        &["app", "--Hunter2 PASSWORD=Hunter2"],
        &["sh", "-c", "app -pHunter2 postgres://a:Hunter2@db"],
    ] {
        let l: Vec<String> = line.iter().map(|s| s.to_string()).collect();
        for hit in find(None, Some(&l), None) {
            assert!(hit.starts_with("an argument"), "{line:?}: {hit}");
        }
    }
    let l: Vec<String> = ["-password", "abc"].map(String::from).into();
    assert_eq!(find(None, None, Some(&l)), ["-password"]);
    let token = format!("--{}", fake("ghp_", 36));
    let l = [format!("{token}-password=abc")];
    assert_eq!(find(None, None, Some(&l)), ["an argument"]);
}

/// The evaluator, which searches ConfigMaps, reads this same file.
#[test]
fn the_cases_shared_with_the_evaluator_hold() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        value: String,
        want: String,
    }
    // {text:n} is n characters of text, repeated.
    let repeated = Regex::new(r"\{([^{}:]+):(\d+)\}").unwrap();
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../test/fixtures/contracts/plain-secrets.json"
    ))
    .unwrap();
    assert!(cases.len() > 20);
    for c in cases {
        let v = repeated.replace_all(&c.value, |m: &regex::Captures| {
            m[1].chars()
                .cycle()
                .take(m[2].parse().unwrap())
                .collect::<String>()
        });
        assert_eq!(env(&c.name, &v).join(""), c.want, "{}={}", c.name, c.value);
    }
}
