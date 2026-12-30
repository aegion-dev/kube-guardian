//! `docs/api-reference/openapi.json` against the code. A route or a query
//! parameter that is missing there, or is there and not in the code, fails.
//!
//! What only kguardian's own components call is not in it: every route that
//! takes one of their tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use crate::auth::{Access, Scope, ROUTES};

/// Query parameters that are in the struct and cannot be used: a query string
/// has no lists. The same struct is the body of the POST, where they work.
const NOT_USABLE: &[(&str, &str, &str)] = &[
    (
        "GET",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        "add",
    ),
    (
        "GET",
        "/seccomp/profiles/{namespace}/{kind}/{name}/export",
        "remove",
    ),
];

fn spec() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/api-reference/openapi.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// `METHOD /path` of everything in the reference.
fn documented(spec: &Value) -> BTreeMap<String, &Value> {
    let mut out = BTreeMap::new();
    for (path, ops) in spec["paths"].as_object().unwrap() {
        for (method, op) in ops.as_object().unwrap() {
            out.insert(format!("{} {path}", method.to_uppercase()), op);
        }
    }
    out
}

fn of_kind(op: &Value, kind: &str) -> BTreeSet<String> {
    let all = op["parameters"].as_array().into_iter().flatten();
    all.filter(|p| p["in"] == kind)
        .map(|p| {
            assert!(
                p["description"].as_str().is_some_and(|d| !d.is_empty()),
                "{p} has no description"
            );
            p["name"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn every_route_for_people_is_in_the_reference() {
    let public: BTreeSet<String> = ROUTES
        .iter()
        .filter(|r| {
            matches!(
                r.access,
                Access::Requires(
                    Scope::Read
                        | Scope::Admin
                        | Scope::Ci
                        | Scope::Audit
                        | Scope::ApiKeys
                        | Scope::FollowUps
                        | Scope::Exceptions
                        | Scope::Roles
                )
            )
        })
        .map(|r| format!("{} {}", r.method, r.pattern))
        .collect();
    let spec = spec();
    let there: BTreeSet<String> = documented(&spec).into_keys().collect();
    assert_eq!(
        public.difference(&there).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "not in docs/api-reference/openapi.json"
    );
    assert_eq!(
        there.difference(&public).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "in docs/api-reference/openapi.json, and no route"
    );
}

/// The text up to the bracket that closes the one before `s`.
fn closed(s: &str) -> &str {
    let mut depth = 1;
    for (i, c) in s.char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return &s[..i];
        }
    }
    panic!("not closed: {}", &s[..s.len().min(80)]);
}

fn after<'a>(s: &'a str, what: &str) -> Option<&'a str> {
    s.find(what).map(|i| &s[i + what.len()..])
}

fn word(s: &str) -> &str {
    let end = s.find(|c: char| !c.is_alphanumeric() && c != '_');
    &s[..end.unwrap_or(s.len())]
}

fn quoted(s: &str) -> Option<&str> {
    let s = after(s, "\"")?;
    s.find('"').map(|e| &s[..e])
}

fn camel(s: &str) -> String {
    let mut up = false;
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '_' => up = true,
            c if up => {
                out.extend(c.to_uppercase());
                up = false;
            }
            c => out.push(c),
        }
    }
    out
}

/// The names serde takes for the fields of `name`.
fn fields(file: &str, name: &str) -> BTreeSet<String> {
    let at = file
        .find(&format!("struct {name} {{"))
        .unwrap_or_else(|| panic!("struct {name} is not in the handler's file"));
    let head = &file[..at];
    let attrs = &head[head.rfind("\n\n").unwrap_or(0)..];
    let is_camel = attrs.contains("rename_all = \"camelCase\"");
    // Comments first: they may hold any bracket or comma.
    let text: String = file[at..]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| [l, "\n"])
        .collect();
    let mut rest = closed(after(&text, "{").unwrap());
    let mut out = BTreeSet::new();
    let mut renamed = None;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return out;
        }
        if let Some(r) = rest.strip_prefix("#[") {
            let attr = closed(r);
            assert!(!attr.contains("flatten"), "{name}: flatten is not read");
            renamed = after(attr, "rename = ").and_then(quoted).or(renamed);
            rest = &r[attr.len() + 1..];
        } else {
            let (field, r) = rest
                .split_once(':')
                .unwrap_or_else(|| panic!("{name}: not a field: {rest}"));
            let field = field.split_whitespace().last().unwrap();
            out.insert(match renamed.take() {
                Some(n) => n.to_string(),
                None if is_camel => camel(field),
                None => field.to_string(),
            });
            rest = r.split_once(",\n").map_or("", |x| x.1);
        }
    }
}

/// The query parameters of `handler`, or `None` when it is in another file.
fn query(file: &str, handler: &str) -> Option<BTreeSet<String>> {
    let args = closed(after(file, &format!("fn {handler}("))?);
    Some(match after(args, "Query<") {
        Some(q) => fields(file, word(q)),
        None => BTreeSet::new(),
    })
}

/// `METHOD /path` → its query parameters, from the source of every handler.
fn in_code() -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
            continue;
        }
        let file = std::fs::read_to_string(&p).unwrap();
        for m in ["get", "post", "put", "delete"] {
            for start in [format!("\n#[{m}("), format!("\n#[actix_web::{m}(")] {
                let mut rest = file.as_str();
                while let Some(r) = after(rest, &start) {
                    let path = quoted(r).unwrap();
                    let handler = word(after(r, "fn ").unwrap());
                    if let Some(q) = query(&file, handler) {
                        out.insert(format!("{} {path}", m.to_uppercase()), q);
                    }
                    rest = r;
                }
            }
        }
        // In two parts, or the scan in auth.rs takes this line for a route.
        let resource = concat!("web::", "resource(");
        let mut rest = file.as_str();
        while let Some(r) = after(rest, resource) {
            rest = r;
            let Some(path) = quoted(closed(r)).filter(|p| p.starts_with('/')) else {
                continue;
            };
            let end = r.find("\n}").unwrap_or(r.len());
            for m in ["get", "post", "put", "delete"] {
                let mut routes = &r[..end];
                while let Some(x) = after(routes, &format!("web::{m}()")) {
                    routes = x;
                    let to = closed(after(x, ".to(").unwrap()).trim();
                    let handler = to.rsplit("::").next().unwrap();
                    if let Some(q) = query(&file, handler) {
                        out.insert(format!("{} {path}", m.to_uppercase()), q);
                    }
                }
            }
        }
    }
    out
}

#[test]
fn the_reference_has_every_parameter() {
    let spec = spec();
    let code = in_code();
    for (route, op) in documented(&spec) {
        let mut want = code
            .get(&route)
            .unwrap_or_else(|| panic!("{route}: its handler was not found"))
            .clone();
        want.retain(|p| {
            !NOT_USABLE
                .iter()
                .any(|(m, r, n)| format!("{m} {r}") == route && n == p)
        });
        assert_eq!(of_kind(op, "query"), want, "query parameters of {route}");
        let in_path: BTreeSet<String> = route
            .split('{')
            .skip(1)
            .map(|p| p.split('}').next().unwrap().to_string())
            .collect();
        assert_eq!(of_kind(op, "path"), in_path, "path parameters of {route}");
    }
}

/// So that the reader above does not quietly find nothing.
#[test]
fn the_parameters_are_read_from_the_code() {
    let code = in_code();
    let of = |r: &str| code[r].iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(of("GET /pod/ip/{ip}"), ["at"]);
    assert_eq!(
        of("GET /attestations/policy"),
        ["acknowledgePartial", "format", "mode", "namespace"]
    );
    assert_eq!(of("GET /ci/scans"), ["before", "limit", "repository"]);
    assert!(of("GET /version").is_empty());
}
