//! What the exec guard, the connection guard and file changes have in common: how each node watches
//! the workloads it runs, as its controller reports it every five minutes.

use crate::image_inventory::DEFAULT_CLUSTER_ID;
use crate::rbac_inventory::clamp;
use crate::workload_profile::Key;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Array, Bool, Integer, Nullable, Text};
use serde::Deserialize;

pub(crate) const MAX_PATH_LEN: usize = 1024;
/// Three reports.
const FRESH_MINUTES: i32 = 15;
/// A finding stands while it was last seen within this many days.
pub(crate) const RECENT_DAYS: i64 = 7;

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Watched {
    pub pod_namespace: String,
    pub workload_kind: String,
    pub workload_name: String,
    pub mode: String,
    /// The controller saw more than it reported.
    pub more: bool,
}

impl Watched {
    pub(crate) fn valid(self, modes: &[&str]) -> Option<Self> {
        let named = [
            &self.pod_namespace,
            &self.workload_kind,
            &self.workload_name,
        ];
        if named.iter().any(|s| s.trim().is_empty()) || !modes.contains(&self.mode.as_str()) {
            return None;
        }
        Some(Watched {
            pod_namespace: clamp(&self.pod_namespace),
            workload_kind: clamp(&self.workload_kind),
            workload_name: clamp(&self.workload_name),
            ..self
        })
    }
}

/// A path as a container wrote it, without control characters and not too long.
pub(crate) fn container_words(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let end = (0..=MAX_PATH_LEN.min(s.len()))
        .rev()
        .find(|i| s.is_char_boundary(*i));
    s[..end.unwrap_or(0)].to_string()
}

/// `table`: one of the `_modes` in [`PRUNES`].
pub(crate) fn store(
    conn: &mut PgConnection,
    table: &'static str,
    node: &str,
    watched: &[Watched],
) -> QueryResult<()> {
    if watched.is_empty() {
        return Ok(());
    }
    let col = |f: fn(&Watched) -> &str| -> Vec<&str> { watched.iter().map(f).collect() };
    sql_query(format!(
        "INSERT INTO {table} AS r (cluster_id, pod_namespace, workload_kind, workload_name, node_name, \
             mode, more_at, updated_at) \
         SELECT DISTINCT ON (t.ns, t.wk, t.wn) $1, t.ns, t.wk, t.wn, $2, t.mode, \
             CASE WHEN t.more THEN timezone('UTC', NOW()) END, timezone('UTC', NOW()) \
         FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::bool[]) AS t(ns, wk, wn, mode, more) \
         ORDER BY t.ns, t.wk, t.wn, t.mode \
         ON CONFLICT (cluster_id, pod_namespace, workload_kind, workload_name, node_name) \
         DO UPDATE SET mode = EXCLUDED.mode, more_at = COALESCE(EXCLUDED.more_at, r.more_at), \
             updated_at = EXCLUDED.updated_at"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(node)
    .bind::<Array<Text>, _>(col(|g| &g.pod_namespace))
    .bind::<Array<Text>, _>(col(|g| &g.workload_kind))
    .bind::<Array<Text>, _>(col(|g| &g.workload_name))
    .bind::<Array<Text>, _>(col(|g| &g.mode))
    .bind::<Array<Bool>, _>(watched.iter().map(|g| g.more).collect::<Vec<_>>())
    .execute(conn)?;
    Ok(())
}

/// How the nodes of a workload watch it.
#[derive(Debug, Clone, Default)]
pub struct Modes {
    /// Those reported lately.
    pub lately: Vec<String>,
    /// A node once reported one.
    pub ever: bool,
    /// A node lately saw more than it reported.
    pub more: bool,
}

pub(crate) fn read(conn: &mut PgConnection, table: &'static str, key: &Key) -> QueryResult<Modes> {
    #[derive(QueryableByName)]
    struct M {
        #[diesel(sql_type = Nullable<Array<Text>>)]
        modes: Option<Vec<String>>,
        #[diesel(sql_type = Bool)]
        ever: bool,
        #[diesel(sql_type = Bool)]
        more: bool,
    }
    let m: M = sql_query(format!(
        "SELECT array_agg(DISTINCT mode::text) FILTER ( \
             WHERE updated_at > timezone('UTC', NOW()) - make_interval(mins => $5)) AS modes,              COUNT(*) > 0 AS ever, \
             COALESCE(bool_or(more_at > timezone('UTC', NOW()) - make_interval(days => $6)), false) AS more \
         FROM {table} \
         WHERE cluster_id = $1 AND pod_namespace = $2 AND workload_kind = $3 AND workload_name = $4"
    ))
    .bind::<Text, _>(DEFAULT_CLUSTER_ID)
    .bind::<Text, _>(&key.namespace)
    .bind::<Text, _>(&key.kind)
    .bind::<Text, _>(&key.name)
    .bind::<Integer, _>(FRESH_MINUTES)
    .bind::<Integer, _>(RECENT_DAYS as i32)
    .get_result(conn)?;
    Ok(Modes {
        lately: m.modes.unwrap_or_default(),
        ever: m.ever,
        more: m.more,
    })
}

/// `modes` lists the weakest first.
pub(crate) fn weakest(modes: &[&'static str], reported: &Modes) -> Option<&'static str> {
    modes
        .iter()
        .copied()
        .find(|m| reported.lately.iter().any(|r| r == m))
}

macro_rules! prune_sql {
    ($table:literal, $at:literal) => {
        concat!(
            "WITH expired AS (SELECT ctid AS row FROM ",
            $table,
            " WHERE ",
            $at,
            " < timezone('UTC', NOW()) - $1::interval ORDER BY ",
            $at,
            " LIMIT $2) DELETE FROM ",
            $table,
            " r USING expired e WHERE r.ctid = e.row"
        )
    };
}

/// (table, statement), pruned with the runtime inventory.
pub(crate) const PRUNES: [(&str, &str); 8] = [
    (
        "exec_guard_events",
        prune_sql!("exec_guard_events", "last_seen"),
    ),
    (
        "exec_guard_modes",
        prune_sql!("exec_guard_modes", "updated_at"),
    ),
    (
        "connection_guard_events",
        prune_sql!("connection_guard_events", "last_seen"),
    ),
    (
        "connection_guard_modes",
        prune_sql!("connection_guard_modes", "updated_at"),
    ),
    ("file_changes", prune_sql!("file_changes", "last_seen")),
    (
        "file_change_modes",
        prune_sql!("file_change_modes", "updated_at"),
    ),
    ("dns_names", prune_sql!("dns_names", "last_seen")),
    ("dns_name_modes", prune_sql!("dns_name_modes", "updated_at")),
];
