//! Secrets in image files: bounds, storage and read.
//!
//! The node cataloger searches the files of a running image and reports which
//! ones hold a private key, token or password. The values stay in the scan.
//! The result comes with the image's package list and is kept on its
//! `node_catalog_claims` row; the workload profile shows it as `imageSecrets`.
//!
//! An image that was not searched, or not in full, is `unknown`.

use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Array, Jsonb, Text};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::rbac_inventory::clamp;

/// The cataloger lists at most as many (cataloger/internal/protocol).
const MAX_FILES: usize = 50;
/// Entries in the answer about one workload.
const MAX_FOUND: usize = 20;
/// Read-budget charge for one image: [`MAX_FOUND`] paths and kinds.
pub const ROW_COST_BYTES: u64 = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct File {
    pub path: String,
    pub what: String,
}

/// One image's result, on the wire and as stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    #[serde(deserialize_with = "de_files")]
    pub found: Vec<File>,
    #[serde(default)]
    pub more: u32,
    /// Required: a result that does not say so is not a clean one.
    pub complete: bool,
}

/// One entry over the limit is kept, for [`bound`] to count.
fn de_files<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<File>, D::Error> {
    crate::supplychain::bounded_vec(d, MAX_FILES + 1, false)
}

pub fn bound(mut f: Found) -> Found {
    if f.found.len() > MAX_FILES {
        f.more = f.more.saturating_add((f.found.len() - MAX_FILES) as u32);
        f.found.truncate(MAX_FILES);
    }
    for x in &mut f.found {
        x.path = clamp(&x.path);
        x.what = clamp(&x.what);
    }
    f
}

/// Results by digest, each with at most [`MAX_FOUND`] files; a digest without
/// one was not searched.
pub type Read = BTreeMap<String, Found>;

pub fn read(conn: &mut PgConnection, pairs: &[(String, String)]) -> QueryResult<Read> {
    #[derive(QueryableByName)]
    struct R {
        #[diesel(sql_type = Text)]
        digest: String,
        #[diesel(sql_type = Jsonb)]
        secrets: Value,
    }
    let digests: Vec<&str> = pairs
        .iter()
        .map(|(_, d)| d.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if digests.is_empty() {
        return Ok(Read::new());
    }
    let rows: Vec<R> = sql_query(
        "SELECT inventory_digest AS digest, secrets || jsonb_build_object( \
             'found', COALESCE((SELECT jsonb_agg(f ORDER BY n) \
                 FROM jsonb_array_elements(secrets -> 'found') WITH ORDINALITY x(f, n) \
                 WHERE n <= $2), '[]'::jsonb), \
             'more', LEAST(1000000, COALESCE((secrets ->> 'more')::bigint, 0) \
                 + GREATEST(0, jsonb_array_length(secrets -> 'found') - $2))) AS secrets \
         FROM node_catalog_claims \
         WHERE inventory_digest = ANY($1) AND secrets IS NOT NULL",
    )
    .bind::<Array<Text>, _>(&digests)
    .bind::<diesel::sql_types::BigInt, _>(MAX_FOUND as i64)
    .load(conn)?;
    Ok(rows
        .into_iter()
        .filter_map(|r| Some((r.digest, serde_json::from_value(r.secrets).ok()?)))
        .collect())
}

/// `imageSecrets` in the profile.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// `web: private key in /app/tls.key`.
    pub found: Vec<String>,
    /// Why an empty `found` does not mean there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<&'static str>,
}

/// `None` when none of the images was searched.
pub fn view(r: &Read, current: &[(String, String)], truncated: bool) -> Option<View> {
    let mut entries = BTreeSet::new();
    let mut more = 0;
    let (mut searched, mut missing, mut partial) = (false, truncated, false);
    for (container, digest) in current {
        let Some(f) = r.get(digest) else {
            missing = true;
            continue;
        };
        searched = true;
        partial |= !f.complete;
        more += f.more as usize;
        for x in &f.found {
            entries.insert(format!("{container}: {} in {}", x.what, x.path));
        }
    }
    if !searched {
        return None;
    }
    let mut found: Vec<String> = entries.into_iter().collect();
    if found.len() + usize::from(more > 0) > MAX_FOUND {
        more += found.len() - (MAX_FOUND - 1);
        found.truncate(MAX_FOUND - 1);
    }
    if more > 0 {
        found.push(format!("{more} more"));
    }
    Some(View {
        found,
        gap: if missing {
            Some("not all of its images have been searched yet")
        } else if partial {
            Some("some files of its images could not be searched")
        } else {
            None
        },
    })
}

/// The profile's finding, next to the ones about settings and ConfigMaps.
pub(crate) fn finding(v: &View) -> Option<crate::workload_profile::Finding> {
    if v.found.is_empty() {
        return None;
    }
    Some(crate::workload_profile::mk_finding(
        "podSecurity",
        "podSecurity.imageSecrets".into(),
        "high",
        None,
        "Its images contain secrets".into(),
        format!(
            "{}. Everyone who can pull the image can read them, and deleting a file in a later layer does not remove it. Replace the values, rebuild the image without them, and give the new ones as a Secret.",
            v.found.join(", ")
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(paths: &[&str], more: u32, complete: bool) -> Found {
        Found {
            found: paths
                .iter()
                .map(|p| File {
                    path: p.to_string(),
                    what: "private key".into(),
                })
                .collect(),
            more,
            complete,
        }
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn an_empty_answer_counts_only_when_every_image_was_searched_in_full() {
        let two = pairs(&[("web", "d1"), ("proxy", "d2")]);
        assert_eq!(view(&Read::new(), &two, false), None);
        let mut r = Read::from([("d1".to_string(), f(&[], 0, true))]);
        assert!(view(&r, &two, false).unwrap().gap.is_some());
        r.insert("d2".into(), f(&[], 0, false));
        assert!(view(&r, &two, false).unwrap().gap.is_some());
        r.insert("d2".into(), f(&[], 0, true));
        let clean = view(&r, &two, false).unwrap();
        assert!(clean.gap.is_none() && finding(&clean).is_none());
        assert!(view(&r, &two, true).unwrap().gap.is_some());
    }

    #[test]
    fn a_hit_names_the_container_and_file() {
        let r = Read::from([("d1".to_string(), f(&["/app/tls.key"], 0, false))]);
        let v = view(&r, &pairs(&[("web", "d1")]), false).unwrap();
        assert_eq!(v.found, ["web: private key in /app/tls.key"]);
        assert!(finding(&v).unwrap().detail.contains("/app/tls.key"));
        let many: Vec<String> = (0..30).map(|i| format!("/{i:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let r = Read::from([("d1".to_string(), f(&many, 5, true))]);
        let v = view(&r, &pairs(&[("web", "d1")]), false).unwrap().found;
        assert_eq!((v.len(), v[19].as_str()), (20, "16 more"));
        let r = Read::from([("d1".to_string(), f(&["/a"], 5, true))]);
        let v = view(&r, &pairs(&[("web", "d1")]), false).unwrap().found;
        assert_eq!(v[1], "5 more");
    }

    /// The cataloger's and the Controller's tests write this same file.
    #[test]
    fn the_nodes_result_is_parsed_in_full() {
        let raw = include_str!("../../test/fixtures/contracts/image-secrets.json");
        let got: Found = serde_json::from_str(raw).unwrap();
        assert_eq!(got.found[1].path, "/app/tls.key");
        assert_eq!(got.found[1].what, "private key");
        assert_eq!((got.found.len(), got.more, got.complete), (2, 3, false));
    }

    #[test]
    fn a_result_is_bounded_and_must_say_whether_it_is_complete() {
        let long = format!("/{}\n", "x".repeat(5_000));
        let b = bound(f(&vec![long.as_str(); MAX_FILES + 1], 2, true));
        assert_eq!((b.found.len(), b.more), (MAX_FILES, 3));
        assert!(b.found[0].path.len() < 400 && !b.found[0].path.contains('\n'));
        assert!(serde_json::from_str::<Found>(r#"{"found":[]}"#).is_err());
        assert!(serde_json::from_str::<Found>(r#"{"complete":true}"#).is_err());
    }
}
