//! Passwords, keys and tokens written into a container's spec, where everyone
//! who can read the workload can read them.
//!
//! The values are only looked at here. What leaves this module is the name of
//! the setting and, for a known format, what it is: never the value or a part
//! of it.
//!
//! Two rules. A value in the format of a known credential counts wherever it
//! is. Otherwise the name has to say so (`DB_PASSWORD`), and the value must not
//! be something else: a reference to another variable, a path, or the name of a
//! Secret (`TLS_SECRET=web-tls`).

use k8s_openapi::api::core::v1::{EnvFromSource, EnvVar};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Entries per container. With more, the last one says how many.
const MAX_NAMED: usize = 5;
const MAX_NAME: usize = 48;
/// The start of a longer value is enough to know it by.
const MAX_LOOKED_AT: usize = 64 * 1024;

static FORMATS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"-----BEGIN [A-Z ]*PRIVATE KEY", "private key"),
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key"),
        (
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
            "GitHub token",
        ),
        (r"\bglpat-[A-Za-z0-9_-]{20,}", "GitLab token"),
        (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
        (
            r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+",
            "Slack webhook",
        ),
        (r"\b[sr]k_live_[A-Za-z0-9]{16,}", "Stripe key"),
        (r"\bAIza[A-Za-z0-9_-]{35}", "Google API key"),
        (
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}",
            "signed token",
        ),
    ]
    .into_iter()
    .map(|(r, what)| (Regex::new(r).expect("valid"), what))
    .collect()
});

/// The password in `scheme://user:password@host`.
static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]*:([^\s/@]+)@").expect("valid")
});
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$").expect("valid")
});
/// What a Kubernetes object, a host or a mode is called.
static A_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z]+([-./][a-z0-9]+)*$").expect("valid"));

/// An option that can be repeated. `-pPASSWORD` is a password with its option
/// in front, so one dash is only trusted before a whole word that is known.
static OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:--[A-Za-z][A-Za-z0-9._-]*|-(?:password|passwd|passphrase|secret|token|api-?key|(?:access|secret|private)[-_]key))$",
    )
    .expect("valid")
});

/// `$(VAR)`, `${VAR}`, `$VAR` or `{{ template }}`: the value is elsewhere.
fn is_reference(v: &str) -> bool {
    v.starts_with('$') || v.starts_with("{{") || v.starts_with('<')
}

fn known_format(v: &str) -> Option<&'static str> {
    if let Some((_, what)) = FORMATS.iter().find(|(r, _)| r.is_match(v)) {
        return Some(what);
    }
    URL_PASSWORD
        .captures_iter(v)
        .any(|c| !is_reference(&c[1]) && !c[1].chars().all(|x| x == '*'))
        .then_some("password in a URL")
}

/// Whether a setting called `name` with this value holds a secret.
fn named_secret(name: &str, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty()
        || is_reference(v)
        || v.starts_with('/')
        || v.contains("://")
        || ["true", "false", "yes", "no", "none", "null"]
            .iter()
            .any(|b| v.eq_ignore_ascii_case(b))
    {
        return false;
    }
    let name = name.to_ascii_uppercase().replace(['-', '.'], "_");
    let ends = |l: &[&str]| l.iter().any(|s| name.ends_with(s));
    if ends(&["PASSWORD", "PASSWD", "PASSPHRASE", "_PASS", "_PWD"]) {
        return name != "OLD_PWD";
    }
    // These are also what a reference to a secret is called, or a limit.
    ends(&[
        "SECRET",
        "TOKEN",
        "SECRET_KEY",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "ENCRYPTION_KEY",
        "MASTER_KEY",
        "AUTH_KEY",
        "CREDENTIALS",
    ]) && v.len() >= 8
        && !v.bytes().all(|b| b.is_ascii_digit())
        && (UUID.is_match(v) || !A_NAME.is_match(v))
}

fn head(v: &str) -> &str {
    let mut end = v.len().min(MAX_LOOKED_AT);
    while !v.is_char_boundary(end) {
        end -= 1;
    }
    &v[..end]
}

fn short(name: &str) -> String {
    name.chars().take(MAX_NAME).collect()
}

/// What to call an option: never a part of the command line that may be a
/// value.
fn option_name(o: &str) -> String {
    if OPTION.is_match(o) && known_format(o).is_none() {
        short(o)
    } else {
        "an argument".into()
    }
}

fn judge(name: &str, shown: String, value: &str) -> Option<String> {
    let value = head(value);
    match known_format(value) {
        Some(what) => Some(format!("{shown} ({what})")),
        None => named_secret(name, value).then_some(shown),
    }
}

/// `--name=value` and `--name value`, and known formats anywhere.
fn in_arguments(args: &[String]) -> Vec<String> {
    let mut out = vec![];
    for (i, a) in args.iter().enumerate() {
        let a = head(a);
        let flag = a.starts_with('-') && !a.contains(char::is_whitespace);
        let hit = match a.split_once('=') {
            Some((n, v)) if flag => judge(n, option_name(n), v),
            None if flag => args
                .get(i + 1)
                .filter(|v| !v.starts_with('-') && named_secret(a, head(v)))
                .map(|_| option_name(a)),
            _ => known_format(a).map(|what| format!("an argument ({what})")),
        };
        out.extend(hit);
    }
    out
}

/// Names of the settings of a container that hold a secret in plain text.
pub fn find(
    env: Option<&[EnvVar]>,
    command: Option<&[String]>,
    args: Option<&[String]>,
) -> Vec<String> {
    let mut found: BTreeSet<String> = env
        .into_iter()
        .flatten()
        .filter_map(|e| judge(&e.name, short(&e.name), e.value.as_deref()?))
        .collect();
    let line: Vec<String> = [command, args]
        .into_iter()
        .flatten()
        .flatten()
        .cloned()
        .collect();
    found.extend(in_arguments(&line));
    let all = found.len();
    let mut out: Vec<String> = found.into_iter().collect();
    if all > MAX_NAMED {
        out.truncate(MAX_NAMED - 1);
        out.push(format!("{} more", all - out.len()));
    }
    out
}

/// Whether a Secret is given to the container as environment variables.
pub fn secret_in_env(env: Option<&[EnvVar]>, from: Option<&[EnvFromSource]>) -> bool {
    env.into_iter().flatten().any(|e| {
        e.value_from
            .as_ref()
            .is_some_and(|v| v.secret_key_ref.is_some())
    }) || from.into_iter().flatten().any(|f| f.secret_ref.is_some())
}

#[cfg(test)]
#[path = "plain_secrets_tests.rs"]
mod tests;
