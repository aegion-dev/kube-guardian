//! `GET /admission/images` (read): what the chart's image admission policies
//! warn about, per image kguardian knows.
//!
//! The evaluator copies it into the ConfigMap the API server looks images up
//! in (`admissionPolicies.images`), so the answer holds what a message needs
//! and no more: vulnerability ids, and the kinds of secret but not the files.
//!
//! An image is known by its digest, and by the tags it was last seen under. A
//! tag that has since moved belongs to the newer image only.
//!
//! How urgent a vulnerability is depends on the workload. There is none yet,
//! so it is judged as for one that kguardian knows nothing about: the package
//! is in use, and the network exposure unknown.
//!
//! CI scans are left out unless asked for: whoever holds the `ci` token can
//! post any result for any digest. They can add to what is said about an
//! image, never take away from it, and never name one by its tag.

use crate::image_inventory::is_valid_digest;
use crate::in_use::TierSettings;
use crate::read_budget::{cost_kib, ReadBudget};
use actix_web::{get, web, HttpResponse};
use diesel::pg::PgConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Bool, Double, Text};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

type DbPool = Pool<ConnectionManager<PgConnection>>;

/// Images in the answer, the last seen first. The rest are reported as
/// `truncated`: a ConfigMap holds 1 MiB.
pub const MAX_IMAGES: i64 = 2000;
/// Every tag the inventory keeps: one left out could not be recognised.
const MAX_REFS: i64 = crate::image_inventory::MAX_TAGS_PER_IMAGE as i64;
/// Vulnerability ids per image.
const MAX_IDS: i64 = 3;
/// One image at its caps.
const ROW_COST_BYTES: u64 = 9 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    #[serde(default)]
    pub ci_scans: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Vulnerabilities {
    pub count: i64,
    /// The worst few.
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Image {
    pub digest: String,
    /// `docker.io/library/nginx:1.27`, spelled in full. A name too long for a
    /// ConfigMap key is left out.
    pub refs: Vec<String>,
    /// Whether kguardian looked for vulnerabilities in it. When not, the counts
    /// below are at most what a CI scan said.
    pub scanned: bool,
    /// Listed as exploited, or likely to be (EPSS).
    pub exploited: Vulnerabilities,
    /// Exploited, or critical or high.
    pub urgent: Vulnerabilities,
    /// Kinds of secret in its files.
    pub secrets: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    /// The last seen first.
    pub items: Vec<Image>,
    pub truncated: bool,
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Text)]
    digest: String,
    #[diesel(sql_type = Array<Text>)]
    refs: Vec<String>,
    #[diesel(sql_type = Bool)]
    scanned: bool,
    #[diesel(sql_type = BigInt)]
    exploited: i64,
    #[diesel(sql_type = Array<Text>)]
    exploited_ids: Vec<String>,
    #[diesel(sql_type = BigInt)]
    urgent: i64,
    #[diesel(sql_type = Array<Text>)]
    urgent_ids: Vec<String>,
    #[diesel(sql_type = Array<Text>)]
    secrets: Vec<String>,
}

/// Findings are grouped the way the image page groups them
/// (`supplychain_read::IMAGE_VULNS_SQL`), and judged by the same function.
const IMAGES_SQL: &str = "\
WITH img AS MATERIALIZED ( \
    SELECT digest, last_seen FROM images ORDER BY last_seen DESC, digest LIMIT $1 \
), named AS ( \
    SELECT DISTINCT ON (i.repository, t.tag) i.digest, i.repository || ':' || t.tag AS ref \
    FROM images i CROSS JOIN LATERAL unnest(i.tags) AS t(tag) \
    WHERE length(i.repository) + length(t.tag) < 250 \
    ORDER BY i.repository, t.tag, i.first_seen DESC, i.digest \
), refs AS ( \
    SELECT digest, (array_agg(ref ORDER BY ref))[1:$2] AS refs FROM named GROUP BY digest \
), cand AS ( \
    SELECT l.image_digest, l.source, l.digest, l.join_rank \
    FROM supplychain_image_links l JOIN img ON img.digest = l.image_digest \
    UNION ALL \
    SELECT vs.digest, vs.source, vs.digest, 4::smallint \
    FROM vuln_sources vs JOIN img ON img.digest = vs.digest WHERE vs.kind = 'vulnerabilities' \
), eff AS MATERIALIZED ( \
    SELECT DISTINCT ON (c.image_digest, c.source) c.image_digest, c.source, c.digest \
    FROM cand c JOIN vuln_sources vs ON vs.digest = c.digest AND vs.source = c.source \
        AND vs.kind = 'vulnerabilities' \
    ORDER BY c.image_digest, c.source, c.join_rank, vs.scanned_at DESC \
), g AS ( \
    SELECT e.image_digest, v.vuln_id, max(v.severity_rank) AS sr, \
        bool_or(v.fixed_version IS NOT NULL) AS fx, bool_or(v.kev) AS kev, max(v.epss) AS ep \
    FROM eff e JOIN image_vulnerabilities v ON v.digest = e.digest AND v.source = e.source \
    GROUP BY e.image_digest, v.vuln_id, v.pkg_name, v.installed_version \
), f AS ( \
    SELECT g.image_digest, g.vuln_id, max(g.sr) AS sr, \
        bool_or(COALESCE(kg_kev_merge(c.kev, g.kev), false)) AS kev, \
        max(GREATEST(c.epss, g.ep)) AS ep, \
        min(kg_vuln_tier('unknown', g.sr, kg_kev_merge(c.kev, g.kev), GREATEST(c.epss, g.ep), \
            NULL, g.fx, $4, $5)) AS tier \
    FROM g LEFT JOIN vuln_cve_facts c ON c.vuln_id = g.vuln_id \
    GROUP BY g.image_digest, g.vuln_id \
), h AS ( \
    SELECT f.*, (f.kev OR COALESCE(f.ep >= $4, false)) AS hot FROM f WHERE f.tier <= 1 \
), n AS ( \
    SELECT image_digest, count(*) FILTER (WHERE hot) AS exploited, count(*) AS urgent, \
        COALESCE((array_agg(left(vuln_id, 64) ORDER BY kev DESC, ep DESC NULLS LAST, vuln_id) \
            FILTER (WHERE hot))[1:$3], '{}') AS exploited_ids, \
        (array_agg(left(vuln_id, 64) ORDER BY hot DESC, kev DESC, sr DESC, ep DESC NULLS LAST, \
            vuln_id))[1:$3] AS urgent_ids \
    FROM h GROUP BY image_digest \
) \
SELECT img.digest, COALESCE(refs.refs, '{}') AS refs, \
    EXISTS (SELECT 1 FROM eff WHERE eff.image_digest = img.digest) AS scanned, \
    COALESCE(n.exploited, 0) AS exploited, COALESCE(n.exploited_ids, '{}') AS exploited_ids, \
    COALESCE(n.urgent, 0) AS urgent, COALESCE(n.urgent_ids, '{}') AS urgent_ids, \
    COALESCE((SELECT array_agg(DISTINCT x ->> 'what' ORDER BY x ->> 'what') \
        FROM node_catalog_claims k CROSS JOIN LATERAL jsonb_array_elements(k.secrets -> 'found') x \
        WHERE k.inventory_digest = img.digest AND k.secrets IS NOT NULL \
          AND x ->> 'what' IS NOT NULL), '{}') AS secrets \
FROM img LEFT JOIN refs ON refs.digest = img.digest LEFT JOIN n ON n.image_digest = img.digest \
ORDER BY img.last_seen DESC, img.digest";

/// The newest scan of each digest. A scan that hid findings still counts for
/// those it shows.
const CI_SQL: &str = "\
WITH s AS ( \
    SELECT DISTINCT ON (d.digest) d.digest, c.id, c.findings \
    FROM ci_scans c CROSS JOIN LATERAL (VALUES (c.digest), (c.manifest_digest)) AS d(digest) \
    WHERE d.digest IS NOT NULL ORDER BY d.digest, c.id DESC \
), g AS ( \
    SELECT s.digest, s.id, x ->> 'id' AS vuln_id, \
        CASE x ->> 'severity' WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 ELSE 0 END::smallint AS sr, \
        COALESCE(kg_kev_merge(f.kev, (x ->> 'kev')::boolean), false) AS kev, \
        GREATEST(f.epss, (x ->> 'epss')::real) AS ep, \
        jsonb_array_length(x -> 'fixedVersions') > 0 AS fx \
    FROM s LEFT JOIN LATERAL jsonb_array_elements(s.findings) x ON true \
    LEFT JOIN vuln_cve_facts f ON f.vuln_id = x ->> 'id' \
), t AS ( \
    SELECT digest, id, vuln_id, max(sr) AS sr, bool_or(kev) AS kev, max(ep) AS ep, \
        bool_or(kev OR COALESCE(ep >= $2, false)) AS hot, \
        min(kg_vuln_tier('unknown', sr, kev, ep, NULL, COALESCE(fx, false), $2, $3)) AS tier \
    FROM g GROUP BY digest, id, vuln_id \
) \
SELECT digest, '{}'::text[] AS refs, true AS scanned, \
    count(vuln_id) FILTER (WHERE hot) AS exploited, \
    COALESCE((array_agg(left(vuln_id, 64) ORDER BY kev DESC, ep DESC NULLS LAST, vuln_id) \
        FILTER (WHERE vuln_id IS NOT NULL AND hot))[1:$4], '{}') AS exploited_ids, \
    count(vuln_id) FILTER (WHERE tier <= 1) AS urgent, \
    COALESCE((array_agg(left(vuln_id, 64) ORDER BY hot DESC, kev DESC, sr DESC, ep DESC NULLS LAST, \
        vuln_id) FILTER (WHERE vuln_id IS NOT NULL AND tier <= 1))[1:$4], '{}') AS urgent_ids, \
    '{}'::text[] AS secrets \
FROM t GROUP BY digest, id ORDER BY id DESC, digest LIMIT $1";

fn image(r: Row) -> Image {
    Image {
        digest: r.digest,
        refs: r.refs,
        scanned: r.scanned,
        exploited: Vulnerabilities {
            count: r.exploited,
            ids: r.exploited_ids,
        },
        urgent: Vulnerabilities {
            count: r.urgent,
            ids: r.urgent_ids,
        },
        secrets: r.secrets,
    }
}

/// Adds CI scans: an image keeps the worse of the two answers. It does not
/// become `scanned`, or the CI token could vouch for an image.
fn merge(items: &mut Vec<Image>, ci: Vec<Image>) {
    let at: BTreeMap<String, usize> = items
        .iter()
        .enumerate()
        .map(|(i, x)| (x.digest.clone(), i))
        .collect();
    for c in ci {
        let Some(&i) = at.get(&c.digest) else {
            items.push(Image {
                scanned: false,
                ..c
            });
            continue;
        };
        let mine = &mut items[i];
        for (a, b) in [
            (&mut mine.exploited, c.exploited),
            (&mut mine.urgent, c.urgent),
        ] {
            if b.count > a.count {
                *a = b;
            }
        }
    }
}

pub fn load(
    conn: &mut PgConnection,
    ci_scans: bool,
    t: &TierSettings,
    max: i64,
) -> QueryResult<Answer> {
    let known: Vec<Row> = sql_query(IMAGES_SQL)
        .bind::<BigInt, _>(max + 1)
        .bind::<BigInt, _>(MAX_REFS)
        .bind::<BigInt, _>(MAX_IDS)
        .bind::<Double, _>(t.epss_threshold)
        .bind::<Bool, _>(t.unknown_exposure_as_exposed)
        .load(conn)?;
    let mut items: Vec<Image> = known.into_iter().map(image).collect();
    items.retain(|i| is_valid_digest(&i.digest));
    // About kguardian's own images: CI scans must not push any of them out.
    let truncated = items.len() as i64 > max;
    items.truncate(max as usize);
    if ci_scans {
        let rows: Vec<Row> = sql_query(CI_SQL)
            .bind::<BigInt, _>(crate::ci_scans::MAX_TOTAL)
            .bind::<Double, _>(t.epss_threshold)
            .bind::<Bool, _>(t.unknown_exposure_as_exposed)
            .bind::<BigInt, _>(MAX_IDS)
            .load(conn)?;
        merge(&mut items, rows.into_iter().map(image).collect());
    }
    Ok(Answer { items, truncated })
}

#[get(
    "/admission/images",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn get_admission_images(
    pool: web::Data<DbPool>,
    budget: web::Data<ReadBudget>,
    query: web::Query<Query>,
) -> actix_web::Result<HttpResponse> {
    let _permit = match budget
        .acquire(cost_kib(
            MAX_IMAGES + 1 + crate::ci_scans::MAX_TOTAL,
            ROW_COST_BYTES,
        ))
        .await
    {
        Ok(p) => p,
        Err(shed) => return Ok(shed.into_response()),
    };
    let ci = query.ci_scans;
    let answer = web::block(move || {
        let mut conn = pool.get()?;
        load(&mut conn, ci, &TierSettings::from_env(), MAX_IMAGES)
            .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
    })
    .await?
    .map_err(actix_web::error::ErrorInternalServerError)?;
    Ok(HttpResponse::Ok().json(answer))
}

#[cfg(test)]
#[path = "admission_images_tests.rs"]
mod tests;
