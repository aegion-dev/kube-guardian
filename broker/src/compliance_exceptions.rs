//! Accepted failures of the compliance report ([`crate::compliance`]).
//!
//! They come from a file the chart writes (`broker.compliance.exceptions`),
//! never from the API: an exception is a decision someone answers for, so it
//! is reviewed and recorded where the rest of the configuration is. The file
//! is read for every report, so an edit needs no restart.
//!
//! An exception turns `fail` into `accepted` for the named workloads and
//! checks, until its last day ends (UTC). It never touches `unknown`, and
//! nothing accepted is ever reported as passing. An entry that cannot be used
//! is listed with the reason and changes nothing.

use chrono::{DateTime, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

pub const FILE_ENV: &str = "COMPLIANCE_EXCEPTIONS_FILE";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_ENTRIES: usize = 500;
const MAX_TEXT: usize = 500;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub namespace: String,
    /// Both unset = every workload of the namespace.
    pub kind: Option<String>,
    pub name: Option<String>,
    pub checks: Vec<String>,
    pub reason: String,
    pub owner: String,
    /// The last day it applies.
    pub expires: NaiveDate,
}

impl Exception {
    fn problem(&self) -> Option<String> {
        for (field, v) in [
            ("namespace", &self.namespace),
            ("reason", &self.reason),
            ("owner", &self.owner),
        ] {
            if v.trim().is_empty() {
                return Some(format!("{field} is empty"));
            }
            if v.chars().count() > MAX_TEXT {
                return Some(format!("{field} is longer than {MAX_TEXT} characters"));
            }
        }
        if self.name.is_some() != self.kind.is_some() {
            return Some("kind and name must be set together".into());
        }
        if self.checks.is_empty() {
            return Some("checks is empty".into());
        }
        self.checks
            .iter()
            .find(|c| !crate::compliance::CHECKS.iter().any(|k| k.0 == *c))
            .map(|c| format!("no check is called {c:?}"))
    }

    fn active(&self, now: DateTime<Utc>) -> bool {
        now.date_naive() <= self.expires
    }

    fn covers(&self, ns: &str, kind: &str, name: &str, check: &str) -> bool {
        self.namespace == ns
            && self.kind.as_deref().is_none_or(|k| k == kind)
            && self.name.as_deref().is_none_or(|n| n == name)
            && self.checks.iter().any(|c| c == check)
    }
}

/// What the file holds, in its order.
#[derive(Debug, Default)]
pub struct Exceptions {
    entries: Vec<Result<Exception, String>>,
    /// The file could not be used at all; nothing is accepted.
    pub error: Option<String>,
}

impl Exceptions {
    pub fn load() -> Self {
        match std::env::var(FILE_ENV) {
            Ok(p) if !p.trim().is_empty() => Self::read(p.trim()),
            _ => Self::default(),
        }
    }

    fn read(path: &str) -> Self {
        let failed = |e: String| {
            tracing::warn!(error = %e, "compliance exceptions not used");
            Exceptions {
                entries: vec![],
                error: Some(e),
            }
        };
        match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_FILE_BYTES => return failed("the file is over 1 MiB".into()),
            Ok(_) => {}
            Err(e) => return failed(format!("the file cannot be read: {}", e.kind())),
        }
        match std::fs::read(path) {
            Ok(b) => Self::parse(&b).unwrap_or_else(failed),
            Err(e) => failed(format!("the file cannot be read: {}", e.kind())),
        }
    }

    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let list: Vec<Value> =
            serde_json::from_slice(raw).map_err(|_| "the file is not a JSON list".to_string())?;
        if list.len() > MAX_ENTRIES {
            return Err(format!("more than {MAX_ENTRIES} exceptions"));
        }
        let entries = list
            .into_iter()
            .map(|v| {
                let e: Exception = serde_json::from_value(v)
                    .map_err(|e| e.to_string().chars().take(200).collect::<String>())?;
                match e.problem() {
                    Some(p) => Err(p),
                    None => Ok(e),
                }
            })
            .collect();
        Ok(Exceptions {
            entries,
            error: None,
        })
    }

    /// The first active exception for a failed check, with its position.
    pub fn find(
        &self,
        (ns, kind, name): (&str, &str, &str),
        check: &str,
        now: DateTime<Utc>,
    ) -> Option<(usize, &Exception)> {
        self.entries.iter().enumerate().find_map(|(i, e)| {
            let e = e.as_ref().ok()?;
            (e.active(now) && e.covers(ns, kind, name, check)).then_some((i, e))
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The list for the report, only `ns` when given. `used[i]` = failures the
    /// i-th entry accepted.
    pub fn listed(&self, ns: Option<&str>, used: &[usize], now: DateTime<Utc>) -> Vec<Value> {
        self.entries
            .iter()
            .zip(used)
            .enumerate()
            .filter_map(|(i, (e, used))| match e {
                Ok(e) if ns.is_none_or(|n| n == e.namespace) => Some(json!({
                    "namespace": e.namespace, "kind": e.kind, "name": e.name, "checks": e.checks,
                    "reason": e.reason, "owner": e.owner, "expires": e.expires,
                    "status": if e.active(now) { "active" } else { "expired" },
                    "accepted": used, "problem": null,
                })),
                Ok(_) => None,
                // Its namespace may be what is wrong, so it is always shown.
                Err(p) => Some(json!({
                    "namespace": null, "kind": null, "name": null, "checks": [],
                    "reason": null, "owner": null, "expires": null,
                    "status": "invalid", "accepted": 0,
                    "problem": format!("exception {}: {p}", i + 1),
                })),
            })
            .collect()
    }
}
