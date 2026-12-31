//! What the compliance report knows about the nodes: how the kubelets and the
//! control plane are configured ([`crate::node_checks`]), what the provider of a
//! managed cluster says about it, and what is wrong
//! with the nodes' own software ([`crate::node_packages`]).

use crate::node_checks::{self, Check, NodeReport, NodeResult, Status};
use crate::node_packages::{self, NodeView};
use chrono::{DateTime, Duration, Utc};
use diesel::pg::PgConnection;
use std::collections::{BTreeMap, BTreeSet};

type DbError = Box<dyn std::error::Error + Send + Sync>;

/// A vulnerability database older than this says nothing about today. The
/// matcher itself refuses one that is older than five days.
const MAX_DB_AGE_DAYS: i64 = 7;

static SOFTWARE: Check = Check {
    id: "nodeVulnerabilities",
    component: "node",
    title: "The node's own software has no urgent known vulnerability",
};

pub fn all() -> impl Iterator<Item = &'static Check> {
    node_checks::CHECKS.iter().chain([&SOFTWARE])
}

pub fn find(id: &str) -> Option<&'static Check> {
    all().find(|c| c.id == id)
}

fn of_provider(id: &str) -> bool {
    find(id).is_some_and(|c| c.component == node_checks::PROVIDER)
}

#[derive(Debug, Default)]
pub struct Nodes {
    pub reports: Vec<NodeReport>,
    pub packages: Vec<NodeView>,
    /// Every node an agent was heard from in the last day.
    pub seen: Vec<String>,
}

pub fn read(conn: &mut PgConnection, now: DateTime<Utc>) -> Result<Nodes, DbError> {
    Ok(Nodes {
        reports: node_checks::read(conn)?,
        packages: node_packages::read(conn, None, now)?,
        seen: crate::node_status::recent(conn, now.naive_utc())?,
    })
}

/// Why a node cannot pass, or `None`.
fn doubt(n: &NodeView, now: DateTime<Utc>) -> Option<String> {
    let old = |t: DateTime<Utc>| now - t > Duration::days(MAX_DB_AGE_DAYS);
    if n.stale {
        Some("this node has not reported its packages for over 13 hours".into())
    } else if n.counts.as_ref().and_then(|c| c.urgent).is_none() {
        Some("its packages were not compared yet".into())
    } else if n.db_built.is_none_or(old) {
        Some("its packages were compared with an old vulnerability database".into())
    } else if !n.complete {
        Some(format!("not every package is known: {}", n.reason))
    } else if n.packages == 0 {
        Some("no package was found".into())
    } else if n.not_compared > 0 {
        Some(format!(
            "{} of {} packages could not be compared",
            n.not_compared, n.packages
        ))
    } else {
        // Only what is installed was compared.
        n.newer_kernel.as_ref().map(|k| {
            format!("kernel {k} is installed but not running, and nothing is known about the one that is")
        })
    }
}

fn software(n: &NodeView, now: DateTime<Utc>) -> (Status, String) {
    let urgent = n.counts.as_ref().and_then(|c| c.urgent).unwrap_or(0);
    // What was found on a node that went quiet may be fixed by now.
    if urgent > 0 && !n.stale {
        let s = if urgent == 1 { "y" } else { "ies" };
        return (Status::Fail, format!("{urgent} urgent vulnerabilit{s}"));
    }
    match doubt(n, now) {
        Some(why) => (Status::Unknown, why),
        None => (Status::Pass, format!("{} packages compared", n.packages)),
    }
}

impl Nodes {
    /// One check on every node it applies to. Empty when nothing was seen that
    /// it could apply to.
    pub fn per_node(&self, c: &Check, now: DateTime<Utc>) -> Vec<NodeResult> {
        if c.id != SOFTWARE.id {
            return node_checks::per_node(c, &self.reports, &self.seen, now);
        }
        if self.packages.is_empty() {
            return vec![];
        }
        let known: BTreeSet<&str> = self.packages.iter().map(|n| n.name.as_str()).collect();
        let reported = self.reports.iter().filter(|r| !r.managed());
        let silent: BTreeSet<&str> = reported
            .map(|r| r.node.as_str())
            .chain(self.seen.iter().map(String::as_str))
            .filter(|n| !known.contains(n))
            .collect();
        let silent = silent.into_iter().map(|n| NodeResult {
            node: n.to_string(),
            status: Status::Unknown,
            detail: "this node has not reported its packages".into(),
        });
        self.packages
            .iter()
            .map(|n| {
                let (status, detail) = software(n, now);
                NodeResult {
                    node: n.name.clone(),
                    status,
                    detail,
                }
            })
            .chain(silent)
            .collect()
    }

    /// Why a control with these checks was not assessed for the whole cluster.
    pub fn not_seen(&self, checks: &[&str]) -> &'static str {
        if checks.contains(&SOFTWARE.id) {
            "No node reported its packages. Turn on nodeCatalog.nodePackages in the chart."
        } else if checks.iter().all(|c| of_provider(c)) {
            if self.asked() {
                "The cloud provider's API does not say."
            } else {
                "Only a cloud provider can say. If this is EKS, GKE or AKS, set evaluator.managedCluster in the chart."
            }
        } else if self.reports.iter().all(|r| r.managed()) {
            "No node was checked. Turn on controller.nodeChecks.enabled in the chart."
        } else {
            "No node runs this component as a process of its own. If this is EKS, GKE or AKS, set evaluator.managedCluster in the chart: the provider can say some of it."
        }
    }

    /// Whether a cloud provider was asked about the control plane.
    fn asked(&self) -> bool {
        self.reports.iter().any(|r| r.managed())
    }

    /// The same for one check, beside others that were seen. `None` when nobody
    /// expects an answer: a cluster of your own has no provider to ask.
    pub fn why_unseen(&self, c: &Check) -> Option<String> {
        if of_provider(c.id) {
            return self
                .asked()
                .then(|| "the cloud provider's API does not say".into());
        }
        Some(if self.reports.iter().all(|r| r.managed()) {
            "no node was checked: turn on controller.nodeChecks.enabled in the chart".into()
        } else {
            format!("no node runs {} as a process of its own", c.component)
        })
    }

    /// When each node reported last, the older of the two.
    pub fn reported_at(&self) -> BTreeMap<&str, DateTime<Utc>> {
        let mut out: BTreeMap<&str, DateTime<Utc>> = BTreeMap::new();
        let checks = self
            .reports
            .iter()
            .map(|r| (r.node.as_str(), r.updated_at.and_utc()));
        let packages = self
            .packages
            .iter()
            .map(|n| (n.name.as_str(), n.updated_at));
        for (n, t) in checks.chain(packages) {
            out.entry(n).and_modify(|x| *x = t.min(*x)).or_insert(t);
        }
        out
    }
}

#[cfg(test)]
#[path = "compliance_nodes_tests.rs"]
mod tests;
