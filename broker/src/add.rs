use crate::ip::{canonical_ip, canonicalise_opt};
use crate::node_identity::{About, Agent};
use crate::traffic_mode::Mode;
use crate::{schema, AuditClient, PodDetail, PodInputSyscalls, PodSyscalls, PodTraffic, SvcDetail};
use actix_web::{post, web, Error, HttpResponse};
use chrono::NaiveDateTime;
use diesel::pg::PgConnection;
use diesel::r2d2::{self, ConnectionManager};
use std::clone::Clone;

use diesel::prelude::*;
use tracing::{debug, info};

type DbPool = r2d2::Pool<ConnectionManager<PgConnection>>;
type DbError = Box<dyn std::error::Error + Send + Sync>;

#[derive(serde::Deserialize)]
pub struct Sent {
    owners: Option<String>,
}

impl Sent {
    /// A Controller before 1.18 credits a hostNetwork pod with everything on the
    /// node's network. One still runs on each node for a while after the Broker
    /// was updated, and what it reports then would stay.
    fn tells_host_pods_apart(&self) -> bool {
        self.owners.as_deref() == Some("sockets")
    }
}

/// Drops the flows of hostNetwork pods.
fn without_host_pods(
    conn: &mut PgConnection,
    rows: Vec<PodTraffic>,
) -> QueryResult<Vec<PodTraffic>> {
    use schema::pod_details::dsl as p;
    let named: Vec<&str> = rows.iter().filter_map(|r| r.pod_name.as_deref()).collect();
    let host: std::collections::HashSet<(Option<String>, String)> = p::pod_details
        .filter(p::pod_name.eq_any(named).and(p::host_network.eq(true)))
        .select((p::pod_namespace, p::pod_name))
        .load(conn)?
        .into_iter()
        .collect();
    Ok(rows
        .into_iter()
        .filter(|r| {
            let name = r.pod_name.clone().unwrap_or_default();
            !host.contains(&(r.pod_namespace.clone(), name))
        })
        .collect())
}

#[post(
    "/pod/traffic/batch",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_pods_batch(
    pool: web::Data<DbPool>,
    audit: web::Data<AuditClient>,
    agent: Agent,
    sent: web::Query<Sent>,
    mut form: web::Json<Vec<PodTraffic>>,
) -> Result<HttpResponse, Error> {
    let apart = sent.tells_host_pods_apart();
    fn of(e: &PodTraffic) -> (Option<&str>, Option<&str>) {
        (e.pod_namespace.as_deref(), e.pod_name.as_deref())
    }
    let held = agent
        .admit(&pool, || About::pods(form.iter().map(of)))
        .await?;
    if let Some(held) = held {
        let (later, now) = std::mem::take(&mut form.0)
            .into_iter()
            .partition(|e| held.has(of(e).0, of(e).1));
        form.0 = now;
        let audit = audit.clone();
        held.retry(pool.clone(), later, of, move |conn, mut rows| {
            if !apart {
                rows = without_host_pods(conn, rows)?;
            }
            let got = ingest_pod_traffic(conn, web::Json(rows))?;
            for event in got.new.into_iter().chain(got.judge_again) {
                audit.try_enqueue(event);
            }
            Ok(())
        });
    }
    let received = form.len();
    debug!("Received batch of {} network traffic events", received);

    // Run the dedup-and-insert in the blocking pool. The returned vec
    // is the subset of `form` that was actually new (not already in
    // pod_traffic). Pre-fix we cloned the full batch for the audit
    // forwarder before filtering — so a batch where 90/100 events
    // were duplicates fired 100 evaluator round-trips for 10 actually-
    // new flows. eBPF reports the same flow on every cycle, so most
    // batches are >90% duplicate; the wasted audit traffic was
    // pinning the evaluator semaphore and starving real audit work.
    let pool_for_insert = pool.clone();
    let Ingested {
        new: inserted,
        judge_again,
    } = web::block(move || {
        let mut conn = pool_for_insert.get()?;
        if !apart {
            form.0 = without_host_pods(&mut conn, form.0)?;
        }
        ingest_pod_traffic(&mut conn, form)
    })
    .await?
    .map_err(crate::db_error_response)?;

    info!(
        "Inserted {} new network traffic events ({} duplicates filtered)",
        inserted.len(),
        received - inserted.len()
    );

    // Enqueue new flows for best-effort audit eval. try_enqueue never blocks
    // the ingest hot path and never back-pressures capture: a backed-up
    // evaluator sheds load (the bounded queue drops the overflow and counts it)
    // instead of accumulating unbounded waiting tasks. The dispatcher drains the
    // queue under a concurrency cap.
    if audit.enabled() {
        for event in inserted.iter().cloned().chain(judge_again) {
            audit.try_enqueue(event);
        }
    }

    // Wire format unchanged: respond with the count of newly-inserted
    // rows (a usize JSON-encoded as a number). The controllers caller
    // discards the body, so we could return more — but tightening the
    // wire is a separate concern.
    Ok(HttpResponse::Ok().json(inserted.len()))
}

/// The content columns that identify a duplicate `PodTraffic` event —
/// the same set `PodTraffic::stored` compares. `uuid` and `time_stamp` differ on
/// every eBPF emit by design and are intentionally excluded so that
/// repeated emits of the same flow collapse to one row.
type TrafficContentKey = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn traffic_content_key(e: &PodTraffic) -> TrafficContentKey {
    (
        e.pod_namespace.clone(),
        e.pod_name.clone(),
        e.pod_ip.clone(),
        e.pod_port.clone(),
        e.ip_protocol.clone(),
        e.traffic_type.clone(),
        e.traffic_in_out_ip.clone(),
        e.traffic_in_out_port.clone(),
        e.decision.clone(),
    )
}

/// Canonicalise the two IP columns of every event in an ingest batch,
/// in place.
///
/// This has to run ahead of the dedup, not just ahead of the insert.
/// `traffic_content_key` and `PodTraffic::stored` both compare these
/// strings, so the same IPv6 flow rendered "FD00::1" on one eBPF emit
/// and "fd00::1" on the next looks like two distinct flows — duplicate
/// rows in pod_traffic AND a duplicate evaluator round-trip for each.
///
/// It also has to happen on the way IN rather than at read time:
/// `traffic_in_out_ip` is the value the policy generator feeds back to
/// /pod/ip/<ip> and /svc/ip/<ip> to resolve a peer, so the stored form
/// and the looked-up form have to agree. IPv4 is unaffected —
/// canonicalisation is a no-op for it — so rows written before this
/// existed still match.
fn canonicalise_traffic_ips(batch: &mut [PodTraffic]) {
    for event in batch.iter_mut() {
        canonicalise_opt(&mut event.pod_ip);
        canonicalise_opt(&mut event.traffic_in_out_ip);
    }
}

/// What became of a batch.
#[derive(Default)]
pub(crate) struct Ingested {
    /// The rows it added.
    pub new: Vec<PodTraffic>,
    /// Flows that have a row and go on, for the audit policies made since they were
    /// judged. Each about every [`JUDGE_AGAIN_SECS`].
    pub judge_again: Vec<PodTraffic>,
}

/// Well inside the day that verdicts are counted over, so that a flow which goes
/// on always has one there.
const JUDGE_AGAIN_SECS: i64 = 6 * 3600;

/// Whether a flow last seen at `before` and again at `now` is due to be judged
/// again. Every row has its own times, so that not all are due at once.
fn judged_again(row: &str, before: NaiveDateTime, now: NaiveDateTime) -> bool {
    let offset =
        ::uuid::Uuid::parse_str(row).map_or(0, |u| (u.as_u128() % JUDGE_AGAIN_SECS as u128) as i64);
    let turn = |t: NaiveDateTime| (t.and_utc().timestamp() + offset) / JUDGE_AGAIN_SECS;
    turn(before) < turn(now)
}

#[cfg(test)]
pub(crate) fn create_pod_traffic_batch(
    conn: &mut PgConnection,
    batch: web::Json<Vec<PodTraffic>>,
) -> Result<Vec<PodTraffic>, DbError> {
    Ok(ingest_pod_traffic(conn, batch)?.new)
}

pub(crate) fn ingest_pod_traffic(
    conn: &mut PgConnection,
    mut batch: web::Json<Vec<PodTraffic>>,
) -> Result<Ingested, DbError> {
    use schema::pod_traffic::dsl::*;

    if batch.is_empty() {
        return Ok(Ingested::default());
    }

    debug!("Processing batch of {} network traffic events", batch.len());

    canonicalise_traffic_ips(&mut batch);
    let now = chrono::Utc::now().naive_utc();
    for event in batch.iter_mut() {
        // Which row it is, and that it was before now, is not for a client to say:
        // it could move the time of any row, or keep one for good.
        event.uuid = ::uuid::Uuid::new_v4().to_string();
        event.time_stamp = event.time_stamp.min(now);
        event.last_seen = Some(event.time_stamp);
    }

    // Filter out duplicates by checking each event against existing records.
    // The returned vec is what the HTTP handler uses to drive audit
    // forwarding — only events that were genuinely new should hit the
    // evaluator, so the dedup decision lives here as the single source
    // of truth.
    let mut events_to_insert = Vec::new();
    // Collapse byte-identical events within THIS batch before the
    // per-event DB check. eBPF re-emits the same flow every cycle and a
    // batch accumulates over BATCH_TIMEOUT, so identical events commonly
    // arrive together. Without this, both pass stored (neither is
    // committed yet), double-insert into pod_traffic, AND double-fire
    // the audit evaluator — inflating verdict/flow counts. Key on the
    // same content columns stored compares; uuid/time_stamp differ per
    // event by design and are excluded.
    let mut seen_in_batch = std::collections::HashSet::new();
    // Ports kept per pod, address and range of ports: those stored and those
    // of this batch.
    let mut udp_ports = std::collections::HashMap::new();
    let subjects = subjects(conn, &batch)?;
    let less: std::collections::HashMap<_, _> = subjects
        .iter()
        .filter(|(_, of)| of.mode != Mode::Full)
        .map(|(pod, of)| (pod.clone(), of.since))
        .collect();
    // UDP from the internet is summarised for any pod, past a number of peers.
    let mut may_summarise = less;
    for event in batch.iter().filter(|e| e.is_inbound_udp()) {
        if let Some(pod) = event.pod() {
            let since = subjects.get(&pod).and_then(|of| of.since);
            may_summarise.entry(pod).or_insert(since);
        }
    }
    let mut summary = crate::traffic_mode::batch(conn, &may_summarise)?;
    let mut udp_senders = std::collections::HashMap::new();
    let mut repeats = Vec::new();
    for event in batch.iter() {
        let of = event
            .pod()
            .and_then(|pod| subjects.get(&pod).copied())
            .unwrap_or_default();
        if !seen_in_batch.insert(event.key()) {
            debug!(
                "Skipping in-batch duplicate traffic event for pod: {:?}",
                event.pod_name
            );
            continue;
        }
        if let Some(summary) = summary.as_mut().filter(|_| of.mode != Mode::Full) {
            if summary.takes(of.mode, event) {
                continue;
            }
        }
        let rows = event.stored(conn, of)?;
        if !rows.is_empty() {
            repeats.push((event.clone(), rows));
            debug!(
                "Skipping duplicate traffic event for pod: {:?}",
                event.pod_name
            );
            continue;
        }
        if let Some(summary) = summary.as_mut().filter(|_| event.is_inbound_udp()) {
            let internet = summary.is_internet(event);
            let mut key = event.key();
            key.6 = None;
            let kept = match udp_senders.entry(key) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(event.stored_senders(conn, of, summary)?)
                }
            };
            let kept = if internet { &mut kept.0 } else { &mut kept.1 };
            if *kept >= UDP_SENDERS_MAX {
                if internet {
                    summary.takes(Mode::Summary, event);
                    continue;
                }
                let mut one = [event.clone()];
                crate::peer::resolve_batch(conn, &mut one)?;
                if one[0].peer_kind.is_none() {
                    tracing::warn!(
                        pod = event.pod_name.as_deref().unwrap_or_default(),
                        namespace = event.pod_namespace.as_deref().unwrap_or_default(),
                        port = event.pod_port.as_deref().unwrap_or_default(),
                        "too many unknown private addresses sent UDP to this port; \
                         further ones are not stored"
                    );
                    continue;
                }
            } else {
                *kept += 1;
            }
        }
        let limit = (event.ip_protocol.as_deref() == Some("UDP"))
            .then(|| udp_limit(event.traffic_in_out_port.as_deref()))
            .flatten();
        if let Some((range, max)) = limit {
            let mut key = event.key();
            // The range stands in for the port.
            key.7 = Some(range.start().to_string());
            let kept = match udp_ports.entry(key) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(event.stored_ports(conn, of, &range)?)
                }
            };
            if *kept >= max {
                debug!(
                    "Enough UDP ports of this address are stored for pod: {:?}",
                    event.pod_name
                );
                continue;
            }
            *kept += 1;
        }
        events_to_insert.push(event.clone());
    }

    let Repeats {
        mut again,
        new: new_peers,
        judge_again,
    } = of_the_same_peer(conn, repeats)?;
    events_to_insert.extend(new_peers);
    again.extend(summary.iter_mut().flat_map(|s| s.again.drain(..)));
    mark_seen(conn, &again)?;

    let callers: Vec<PodTraffic> = summary.as_ref().map_or_else(Vec::new, |s| {
        let of_the_cluster = |e: &&PodTraffic| e.is_inbound_udp() && !s.is_internet(e);
        events_to_insert
            .iter()
            .filter(of_the_cluster)
            .cloned()
            .collect()
    });
    let (summary, mut first) = summary.map(|s| (s.rows, s.first)).unwrap_or_default();
    if events_to_insert.is_empty() && summary.is_empty() {
        debug!("All events in batch were duplicates, nothing to insert");
        return Ok(Ingested {
            new: Vec::new(),
            judge_again,
        });
    }

    debug!(
        "Inserting {} new network traffic events (filtered {} duplicates)",
        events_to_insert.len() + summary.len(),
        batch.len() - events_to_insert.len() - summary.len()
    );

    // Stamp the peer's identity NOW, while pod_details still knows who
    // holds each address: the IP will be recycled, the row's identity
    // must not be. One candidate lookup per distinct peer IP; whatever
    // the client put in the peer_* fields is overwritten. Runs after the
    // dedup on purpose — the content key never includes peer_* — and
    // only for the rows that will actually be written.
    crate::peer::resolve_batch(conn, &mut events_to_insert)?;

    // Bulk insert only the new events
    let all: Vec<&PodTraffic> = events_to_insert.iter().chain(&summary).collect();
    diesel::insert_into(pod_traffic).values(all).execute(conn)?;
    forget_replies(conn, &callers)?;

    debug!(
        "Successfully inserted {} network traffic events",
        events_to_insert.len() + summary.len()
    );
    events_to_insert.append(&mut first);
    Ok(Ingested {
        new: events_to_insert,
        judge_again,
    })
}

/// Where the kernel takes the ports from that nobody asked for.
const EPHEMERAL: u16 = 32768;

/// Controllers before 1.18 did not see UDP arrive and stored a server's replies
/// as flows of its own. Now that a peer is known to call this pod, its rows to
/// a port that peer had at random are those replies: they go, or the map shows
/// the arrow the wrong way round and a policy allows what nobody needs.
///
/// Only what is older than this release, so that no packet can make what is
/// recorded from now on disappear.
fn forget_replies(conn: &mut PgConnection, callers: &[PodTraffic]) -> Result<(), DbError> {
    use diesel::sql_types::{Nullable, Varchar};
    for event in callers {
        let gone = diesel::sql_query(FORGET_REPLIES_SQL)
            .bind::<Nullable<Varchar>, _>(&event.pod_name)
            .bind::<Nullable<Varchar>, _>(&event.pod_namespace)
            .bind::<Nullable<Varchar>, _>(&event.pod_ip)
            .bind::<Nullable<Varchar>, _>(&event.traffic_in_out_ip)
            .execute(conn)?;
        if gone > 0 {
            info!(
                pod = event.pod_name.as_deref().unwrap_or_default(),
                rows = gone,
                "UDP replies that an older Controller stored as connections were deleted"
            );
        }
    }
    Ok(())
}

/// The migration is the first of the release that knows who opened a UDP flow.
const FORGET_REPLIES_SQL: &str = "\
    DELETE FROM pod_traffic \
    WHERE pod_name = $1 AND pod_namespace IS NOT DISTINCT FROM $2 AND pod_ip = $3 \
      AND traffic_in_out_ip = $4 AND traffic_type = 'EGRESS' AND ip_protocol = 'UDP' \
      AND traffic_in_out_port ~ '^[0-9]{5}$' AND traffic_in_out_port >= '32768' \
      AND time_stamp < (SELECT run_on AT TIME ZONE current_setting('TimeZone') AT TIME ZONE 'UTC' \
                        FROM __diesel_schema_migrations WHERE version = '20261231120000')";

/// Addresses that sent UDP to one port of a pod and have a row each, counted
/// for the internet and for private ones that are nobody known. A UDP packet's
/// sender can be made up, so this must have an end. Of the internet, those that
/// come later share one row, as with the mode `summary`. Unknown private ones
/// are not stored; what is a pod, a Service or a node always is.
pub(crate) const UDP_SENDERS_MAX: usize = 200;

/// The ports a UDP flow shares its limit with, and how many of them are kept
/// for one pod and one address. `None` for a port that is always kept.
///
/// Controllers before 1.18 report a UDP server's replies as well, each to
/// whichever port its client happened to use, and later ones the first reply
/// after a long silence. Without a limit a DNS server would leave a row for
/// every question it answers. A port below 1024 is a service's own.
fn udp_limit(port: Option<&str>) -> Option<(std::ops::RangeInclusive<u16>, usize)> {
    match port?.parse::<u16>().ok()? {
        0..=1023 => None,
        1024..=32767 => Some((1024..=32767, 8)),
        EPHEMERAL..=u16::MAX => Some((EPHEMERAL..=u16::MAX, 1)),
    }
}

/// What decides which stored rows a pod's flow is compared with.
#[derive(Debug, Clone, Copy, Default)]
struct Subject {
    /// Older rows are of an earlier pod with this name and address, and
    /// retention deletes them ([`crate::retention`]).
    since: Option<chrono::NaiveDateTime>,
    mode: Mode,
}

/// The pods of a batch, by namespace and name. One without a record is taken for
/// a pod with an address of its own.
fn subjects(
    conn: &mut PgConnection,
    batch: &[PodTraffic],
) -> Result<std::collections::HashMap<(String, String), Subject>, DbError> {
    use schema::pod_details::dsl::*;
    let names: std::collections::BTreeSet<&str> =
        batch.iter().filter_map(|e| e.pod_name.as_deref()).collect();
    type Row = (
        String,
        Option<String>,
        Option<chrono::NaiveDateTime>,
        Option<String>,
    );
    let rows: Vec<Row> = pod_details
        .filter(pod_name.eq_any(names))
        .select((pod_name, pod_namespace, started_at, traffic_mode))
        .load(conn)?;
    Ok(rows
        .into_iter()
        .filter_map(|(name, namespace, started, mode)| {
            let of = Subject {
                since: started.map(|at| at - chrono::Duration::hours(1)),
                mode: Mode::of(mode.as_deref()),
            };
            Some(((namespace?, name), of))
        })
        .collect())
}

/// A row that is there already.
#[derive(Clone, Debug)]
pub(crate) struct StoredRow {
    pub uuid: String,
    pub last_seen: NaiveDateTime,
}

impl StoredRow {
    pub fn of(row: &PodTraffic) -> Self {
        StoredRow {
            uuid: row.uuid.clone(),
            last_seen: row.last_seen.unwrap_or(row.time_stamp),
        }
    }

    /// The row and the time to write, unless that would tell nothing new: an
    /// open connection is reported every ten minutes.
    pub fn seen_again(&self, flow: &PodTraffic) -> Option<(String, NaiveDateTime)> {
        self.last_seen
            .checked_add_signed(chrono::Duration::minutes(30))
            .is_some_and(|at| flow.time_stamp >= at)
            .then(|| (self.uuid.clone(), flow.time_stamp))
    }
}

type Seen = (String, NaiveDateTime);

#[derive(Default)]
struct Repeats {
    /// The rows these flows are seen again on.
    again: Vec<Seen>,
    /// Those that need a row of their own since another peer has the address now.
    new: Vec<PodTraffic>,
    /// See [`Ingested`].
    judge_again: Vec<PodTraffic>,
}

/// Sorts flows that have a row.
fn of_the_same_peer(
    conn: &mut PgConnection,
    repeats: Vec<(PodTraffic, Vec<PodTraffic>)>,
) -> Result<Repeats, DbError> {
    let (mut flows, rows): (Vec<PodTraffic>, Vec<Vec<PodTraffic>>) = repeats.into_iter().unzip();
    crate::peer::resolve_batch(conn, &mut flows)?;
    let mut out = Repeats::default();
    for (flow, rows) in flows.into_iter().zip(rows) {
        if let Some(row) = rows.iter().find(|row| row.has_peer_of(&flow)) {
            let row = StoredRow::of(row);
            if let Some(seen) = row.seen_again(&flow) {
                out.again.push(seen);
                if judged_again(&row.uuid, row.last_seen, flow.time_stamp) {
                    // What is found out about it goes on the row it has.
                    out.judge_again.push(PodTraffic {
                        uuid: row.uuid,
                        ..flow
                    });
                }
            }
        } else if flow.peer_kind.is_none() {
            // Who has it is not known, as after a restart, when flows are here
            // before the pods. It is reported again in an hour.
        } else if rows.iter().any(|row| row.peer_kind.is_some())
            // One nobody was known at may yet get its name: see peer.rs.
            || StoredRow::of(&rows[0]).seen_again(&flow).is_some()
        {
            out.new.push(flow);
        }
    }
    Ok(out)
}

pub(crate) fn mark_seen(
    conn: &mut PgConnection,
    rows: &[(String, NaiveDateTime)],
) -> Result<(), DbError> {
    if rows.is_empty() {
        return Ok(());
    }
    let (ids, times): (Vec<&str>, Vec<NaiveDateTime>) =
        rows.iter().map(|(id, at)| (id.as_str(), *at)).unzip();
    diesel::sql_query(
        "UPDATE pod_traffic t SET last_seen = GREATEST(t.last_seen, v.at) \
         FROM (SELECT uuid, max(at) AS at FROM unnest($1::text[], $2::timestamp[]) AS u(uuid, at) \
               GROUP BY uuid) v WHERE t.uuid = v.uuid",
    )
    .bind::<diesel::sql_types::Array<diesel::sql_types::Text>, _>(ids)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Timestamp>, _>(times)
    .execute(conn)?;
    Ok(())
}

impl PodTraffic {
    /// The stored rows of this pod with this peer. The pod's name is part of
    /// the question: addresses are used again, and what an earlier pod on this
    /// one did says nothing about this pod. Without it a new pod's policy lacks
    /// each flow that its predecessor also had, DNS first of all.
    fn stored_with_peer(&self, of: Subject) -> schema::pod_traffic::BoxedQuery<'_, diesel::pg::Pg> {
        use schema::pod_traffic::dsl::*;
        let mut rows = pod_traffic
            .filter(pod_ip.eq(&self.pod_ip))
            .filter(pod_port.eq(&self.pod_port))
            .filter(traffic_type.eq(&self.traffic_type))
            .filter(traffic_in_out_ip.eq(&self.traffic_in_out_ip))
            .filter(decision.eq(&self.decision))
            .filter(ip_protocol.is_not_distinct_from(&self.ip_protocol))
            .filter(pod_namespace.is_not_distinct_from(&self.pod_namespace))
            .into_boxed();
        // `=` can use the index on the name.
        rows = match &self.pod_name {
            Some(name) => rows.filter(pod_name.eq(name)),
            None => rows.filter(pod_name.is_null()),
        };
        if let Some(since) = of.since {
            rows = rows.filter(time_stamp.ge(since));
        }
        rows
    }

    fn pod(&self) -> Option<(String, String)> {
        self.pod_namespace.clone().zip(self.pod_name.clone())
    }

    fn is_inbound_udp(&self) -> bool {
        self.ip_protocol.as_deref() == Some("UDP")
            && self.traffic_type.as_deref() == Some("INGRESS")
    }

    /// How many addresses nobody is known at have a row for UDP to this port of
    /// this pod: those on the internet, and the others.
    fn stored_senders(
        &self,
        conn: &mut PgConnection,
        of: Subject,
        summary: &crate::traffic_mode::Batch,
    ) -> Result<(usize, usize), DbError> {
        use schema::pod_traffic::dsl::*;
        let mut rows = pod_traffic
            .filter(pod_name.eq(&self.pod_name))
            .filter(pod_namespace.is_not_distinct_from(&self.pod_namespace))
            .filter(pod_port.eq(&self.pod_port))
            .filter(traffic_type.eq("INGRESS"))
            .filter(ip_protocol.eq("UDP"))
            .filter(peer_kind.is_null())
            .into_boxed();
        if let Some(since) = of.since {
            rows = rows.filter(time_stamp.ge(since));
        }
        let of_whom: Vec<PodTraffic> = rows.limit(5_000).load(conn)?;
        let internet = of_whom.iter().filter(|r| summary.is_internet(r)).count();
        Ok((internet, of_whom.len() - internet))
    }

    /// The rows this flow has already, the newest first. More than one where
    /// others had the peer's address before.
    fn stored(&self, conn: &mut PgConnection, of: Subject) -> Result<Vec<PodTraffic>, DbError> {
        use schema::pod_traffic::dsl::*;
        Ok(self
            .stored_with_peer(of)
            .filter(traffic_in_out_port.eq(&self.traffic_in_out_port))
            .order(time_stamp.desc())
            .limit(100)
            .load(conn)?)
    }

    /// Whether both are with the same peer: the pods of a workload are one. A
    /// node's name here is that of some pod on it, so its address has to do.
    fn has_peer_of(&self, other: &PodTraffic) -> bool {
        let of = |t: &PodTraffic| {
            let node = t.peer_kind.as_deref() == Some(crate::peer::PEER_KIND_NODE);
            let name = match &t.peer_workload_name {
                Some(name) => (t.peer_workload_kind.clone(), Some(name.clone())),
                None => (None, t.peer_name.clone()),
            };
            let who = (!node).then(|| (t.peer_namespace.clone(), name));
            (t.peer_kind.clone(), who)
        };
        of(self) == of(other)
    }

    /// How many ports in this range are stored for this pod and peer.
    fn stored_ports(
        &self,
        conn: &mut PgConnection,
        of: Subject,
        range: &std::ops::RangeInclusive<u16>,
    ) -> Result<usize, DbError> {
        use schema::pod_traffic::dsl::*;
        // At most 8 of one range and 1 of the other, and those below 1024
        // that are in use: not worth a cast in SQL, which fails on a port
        // that is not a number.
        let ports: Vec<Option<String>> = self
            .stored_with_peer(of)
            .select(traffic_in_out_port)
            .distinct()
            .limit(2_000)
            .load(conn)?;
        Ok(ports
            .iter()
            .flatten()
            .filter_map(|p| p.parse::<u16>().ok())
            .filter(|p| range.contains(p))
            .count())
    }

    /// What makes it the same flow within a batch.
    fn key(&self) -> TrafficContentKey {
        traffic_content_key(self)
    }
}

#[post(
    "/pod/spec",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_pod_details(
    pool: web::Data<DbPool>,
    agent: Agent,
    body: web::Json<crate::image_inventory::PodSpecIngest>,
) -> Result<HttpResponse, Error> {
    let crate::image_inventory::PodSpecIngest {
        pod,
        containers,
        pod_security,
    } = body.into_inner();
    let held = agent
        .admit(&pool, || {
            About::pods([(pod.pod_namespace.as_deref(), Some(pod.pod_name.as_str()))].into_iter())
                .and_node(&pod.node_name)
        })
        .await?;
    // Image inventory comes from the typed `containers` / `pod_security`
    // fields, never from `pod_obj` — so it is extracted here, before
    // `upsert_pod_details` compacts the manifest, and cannot be lost to
    // that compaction. Pure; the write happens after the pod upsert.
    let inventory = crate::image_inventory::inventory_from_post(
        &pod,
        containers.as_ref(),
        pod_security.as_ref(),
    );
    let form = web::Json(pod);
    // Defense-in-depth: reject empty/whitespace-only pod_name before
    // it reaches the diesel upsert. pod_name is part of the table PK and the
    // CRD validator would never produce an empty value, but the
    // broker accepts external POSTs (future tool, hand-rolled curl,
    // misbehaving controller) and an empty PK row creates a sentinel
    // entry that subsequent /pod/name/ lookups can surface as a
    // fake pod. Mirrors the is_routable_svc_ip guard on /svc/spec.
    let blank = |s: &str| s.trim().is_empty();
    if blank(&form.pod_name) || form.pod_namespace.as_deref().is_none_or(blank) {
        tracing::warn!(
            pod_ip = %form.pod_ip,
            pod_name = %form.pod_name,
            pod_namespace = ?form.pod_namespace,
            "skipping pod_details upsert: a pod needs a namespace and a name"
        );
        return Ok(HttpResponse::Ok().json(form.0));
    }
    let store = move |conn: &mut PgConnection, form| {
        let pod = upsert_pod_details(conn, form)?;
        // Inventory is additive: a failure here is logged and the pod
        // upsert still succeeds, because /pod/spec is on the path every
        // other feature depends on. The next re-post retries it.
        if let Err(e) = crate::image_inventory::upsert_inventory(conn, &inventory) {
            tracing::warn!(pod = %pod.pod_name, error = %e, "image inventory upsert failed");
        }
        Ok::<_, DbError>(pod)
    };
    if let Some(held) = held {
        fn of(p: &PodDetail) -> (Option<&str>, Option<&str>) {
            (p.pod_namespace.as_deref(), Some(&p.pod_name))
        }
        held.retry(pool, vec![form.0], of, move |conn, rows| {
            for pod in rows {
                store(conn, web::Json(pod))?;
            }
            Ok(())
        });
        return Ok(HttpResponse::Accepted().json(()));
    }
    let pods = web::block(move || store(&mut *pool.get()?, form))
        .await?
        .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(pods))
}

/// RBAC over-permission inventory ingest (#1533, rbac dimension). The
/// evaluator posts the roles bound to one ServiceAccount; the broker
/// sanitises and upserts them for the rbac dimension to read. Like
/// `/pod/spec`, an empty ServiceAccount reference is rejected before the
/// write rather than stored as a blank-PK sentinel row.
///
/// 503 without scoped auth: on an open broker any pod could post a clean
/// inventory over a dangerous one.
#[post(
    "/rbac/spec",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_rbac_spec(
    req: actix_web::HttpRequest,
    // A Result, so the 503 comes before a complaint about the body.
    body: Result<web::Json<crate::rbac_inventory::RbacSpecIngest>, Error>,
) -> Result<HttpResponse, Error> {
    let auth = req.app_data::<web::Data<crate::auth::AuthConfig>>();
    if !crate::rbac_inventory::ingest_allowed(auth.map(|a| a.get_ref())) {
        return Ok(crate::rbac_inventory::not_configured());
    }
    let pool = req
        .app_data::<web::Data<DbPool>>()
        .cloned()
        .ok_or_else(|| actix_web::error::ErrorInternalServerError("no database pool"))?;
    let ingest = body?.into_inner();
    let Some(row) =
        crate::rbac_inventory::row_from_post(crate::image_inventory::DEFAULT_CLUSTER_ID, ingest)
    else {
        tracing::warn!("skipping /rbac/spec upsert for empty namespace/serviceAccount");
        return Ok(HttpResponse::Ok().json(serde_json::json!({ "upserted": 0 })));
    };
    let written = web::block(move || {
        let mut conn = pool.get()?;
        crate::rbac_inventory::upsert_rbac(&mut conn, &row)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "upserted": written })))
}

/// Build the `pod_ips` array stored alongside the scalar `pod_ip`.
///
/// `posted` is the optional array the controller sent; `primary` is
/// the already-canonicalised `pod_ip` for the same row. Every entry is
/// canonicalised, duplicates are collapsed, and `primary` is forced to
/// the front so the scalar column and the array can never disagree
/// about which address is the pod's primary. Non-string and blank
/// entries are dropped rather than stored — they could only ever match
/// nothing, and keeping them out means the GIN index holds addresses
/// only.
///
/// A `None` (or non-array) `posted` is the backward-compatibility
/// case, not an error: a controller predating dual-stack support posts
/// `pod_ip` alone, and the broker ships independently of it
/// (RELEASES.md). Such a pod gets `[pod_ip]`, which is exactly what
/// the migration backfilled for rows written before this column
/// existed, so the row is never left in a shape the lookup cannot
/// find.
///
/// Be clear about the cost, because this is NOT a no-op on the update
/// path. `upsert_pod_details` recomputes this column unconditionally
/// and feeds it to `on_conflict((pod_namespace, pod_name)).do_update()`, so an old
/// controller posting without the field does not merely decline to add
/// addresses — it REPLACES an existing `["10.0.0.5","fd00::5"]` with
/// `["10.0.0.5"]`, destroying a second-family address a newer
/// controller already wrote. `/pod/ip/fd00::5` then 404s and that peer
/// degrades back to an ipBlock: precisely the regression this column
/// exists to prevent.
///
/// Accepted rather than fixed, because the blast radius is bounded.
/// `update_pods_details` is driven by each node's own pod watcher, so
/// a given pod's row is only ever written by the controller on its
/// node, and the full list is restored on that controller's next watch
/// event. The window is therefore "pods on not-yet-upgraded nodes are
/// single-stack in the DB during a DaemonSet rollout", and it
/// self-heals as the rollout completes.
///
/// The alternative — treat `None` as "leave the column alone" — trades
/// away the invariant that `pod_ip` is always present in `pod_ips`,
/// which every lookup relies on. That is a design change, not an
/// obvious win, so it is deliberately not made here.
fn canonical_pod_ips(posted: Option<&serde_json::Value>, primary: &str) -> serde_json::Value {
    let mut out: Vec<String> = Vec::new();
    let mut push = |ip: &str| {
        let ip = ip.trim();
        if ip.is_empty() {
            return;
        }
        let canonical = canonical_ip(ip);
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    };
    push(primary);
    if let Some(serde_json::Value::Array(items)) = posted {
        for item in items {
            if let Some(ip) = item.as_str() {
                push(ip);
            }
        }
    }
    serde_json::Value::Array(out.into_iter().map(serde_json::Value::String).collect())
}

/// Reduce a posted `capture_level` to one of the five tier names, or
/// `None`. Trimmed and lower-cased so a chart typo in case does not
/// register as "unknown"; anything else is logged and dropped. `None`
/// is the honest answer for an unrecognised value — capture
/// completeness (which feeds the CR's `CaptureComplete` condition, the
/// export warning and drift) treats it as `low`, never as complete,
/// which is the safe direction. Because `AsChangeset` skips `None`, a
/// dropped value leaves
/// whatever the column already held rather than overwriting it.
fn normalise_capture_level(posted: Option<String>, pod: &str) -> Option<String> {
    let raw = posted?;
    let level = raw.trim().to_ascii_lowercase();
    if level.is_empty() {
        return None;
    }
    if crate::CAPTURE_LEVELS.contains(&level.as_str()) {
        Some(level)
    } else {
        tracing::warn!(
            pod,
            value = %raw,
            "unrecognised capture_level on /pod/spec; storing NULL (treated as low)"
        );
        None
    }
}

/// Resolve the pod's `host_network` flag: the posted value when the
/// controller sent one, else derived from the manifest in `pod_obj`.
///
/// The derivation exists for the release skew in RELEASES.md — a
/// controller predating the field still posts the Pod manifest, and
/// `spec.hostNetwork` is exactly what the policy generator already read out of
/// it. The API server omits the field when false, so a manifest
/// without it is a non-host-network pod (`Some(false)`), not unknown.
/// Only a missing/non-object manifest yields `None`, which
/// `AsChangeset` then skips, leaving whatever the row already holds.
fn resolve_host_network(posted: Option<bool>, pod_obj: Option<&serde_json::Value>) -> Option<bool> {
    if posted.is_some() {
        return posted;
    }
    let obj = pod_obj?.as_object()?;
    Some(
        obj.get("spec")
            .and_then(|s| s.get("hostNetwork"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    )
}

/// Resolve the pod's start time: the posted value when the controller
/// sent one, else `status.startTime` from the manifest in `pod_obj`
/// (RFC3339 from the API server, stored as naive UTC like every other
/// timestamp here). MUST run before `compact_pod_obj`, which strips
/// `status`. `None` when neither is available — `AsChangeset` skips it,
/// so a re-post without a startTime never nulls a stored value.
fn resolve_started_at(
    posted: Option<chrono::NaiveDateTime>,
    pod_obj: Option<&serde_json::Value>,
) -> Option<chrono::NaiveDateTime> {
    if posted.is_some() {
        return posted;
    }
    let raw = pod_obj?.pointer("/status/startTime")?.as_str()?;
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => Some(dt.naive_utc()),
        Err(e) => {
            tracing::warn!(value = raw, error = %e, "unparseable status.startTime on /pod/spec; started_at left unset");
            None
        }
    }
}

pub fn upsert_pod_details(
    conn: &mut PgConnection,
    mut w: web::Json<PodDetail>,
) -> Result<PodDetail, DbError> {
    use schema::pod_details::dsl::*;
    // Capture the start time BEFORE the compaction below drops `status`.
    w.started_at = resolve_started_at(w.started_at, w.pod_obj.as_ref());
    // Slim the Pod manifest before it ever hits storage: consumers read only
    // metadata.labels and spec.hostNetwork, so dropping the rest of
    // spec/status/managedFields here (rather than recompacting on every read)
    // shrinks the row and the serialise cost.
    if let Some(obj) = w.pod_obj.as_mut() {
        crate::get::compact_pod_obj(obj);
    }
    // Canonicalise before storage so the stored spelling is the one
    // pod_ip()/svc_ip() will look up. Order matters: pod_ip has to be
    // canonical before canonical_pod_ips folds it into the array, or
    // the scalar and the array would carry different spellings of the
    // same address and the OR in the lookup would only half-work.
    w.pod_ip = canonical_ip(&w.pod_ip);
    w.pod_ips = Some(canonical_pod_ips(w.pod_ips.as_ref(), &w.pod_ip));
    w.capture_level = normalise_capture_level(w.capture_level.take(), &w.pod_name);
    w.traffic_mode = crate::traffic_mode::normalise(w.traffic_mode.take());
    w.host_network = resolve_host_network(w.host_network, w.pod_obj.as_ref());
    debug!(
        "storing the pod details {:?} into pod_details table",
        w.pod_name,
    );
    diesel::insert_into(pod_details)
        .values(&*w)
        .on_conflict((pod_namespace, pod_name))
        .do_update()
        .set(&*w)
        .execute(conn)?;
    // debug not info — every controller pod-watcher event upserts here
    // (creates, updates, status transitions). On a cluster with rolling
    // deployments this fires at high rate; same INFO-reservation
    // discipline as create_pod_traffic_batch.
    debug!("Success: pod {:?} inserted in pod_details table", w.pod_ip);
    Ok(w.0)
}

/// Mark-dead request body. `pod_name` is required for backward
/// compatibility with controllers that haven't been updated yet;
/// `pod_ip` is preferred when set because it acts as a sanity check
/// against the row's current pod_ip.
///
/// There is one row per namespace and name, but a pod that
/// restarts updates the SAME row with a new pod_ip via on_conflict
/// upsert. If the reconciler holds a stale view of the row
/// (pod_ip=old) and posts mark_dead during the race window between
/// restart and reconciler refresh, the precise (name, ip) filter
/// won't match the broker's current (name, new_ip) row → no
/// mark-dead, the live restarted pod stays alive. Without pod_ip the
/// name-only filter would mark the live row dead, requiring an
/// upsert from the watcher to restore is_dead=false.
#[derive(Debug, serde::Deserialize)]
pub struct MarkDeadRequest {
    pub pod_name: String,
    /// Absent from a Controller before 1.18.0.
    #[serde(default)]
    pub pod_namespace: Option<String>,
    #[serde(default)]
    pub pod_ip: Option<String>,
}

#[post(
    "/pod/mark_dead",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn mark_pod_dead(
    pool: web::Data<DbPool>,
    agent: Agent,
    form: web::Json<MarkDeadRequest>,
) -> Result<HttpResponse, Error> {
    let held = agent
        .admit(&pool, || {
            About::pods([(form.pod_namespace.as_deref(), Some(form.pod_name.trim()))].into_iter())
        })
        .await?;
    if let Some(held) = held {
        fn of(r: &MarkDeadRequest) -> (Option<&str>, Option<&str>) {
            (r.pod_namespace.as_deref(), Some(&r.pod_name))
        }
        held.retry(pool, vec![form.0], of, |conn, rows| {
            for r in rows {
                let (ns, ip) = (r.pod_namespace.as_deref(), r.pod_ip.as_deref());
                mark_pod_as_dead(conn, ns, &r.pod_name, ip)?;
            }
            Ok(())
        });
        return Ok(HttpResponse::Accepted().json(()));
    }
    debug!("Marking pod {} as dead", form.pod_name);
    let MarkDeadRequest {
        pod_name,
        pod_namespace,
        pod_ip,
    } = form.into_inner();
    let result = web::block(move || {
        let mut conn = pool.get()?;
        mark_pod_as_dead(
            &mut conn,
            pod_namespace.as_deref(),
            &pod_name,
            pod_ip.as_deref(),
        )
    })
    .await?
    .map_err(crate::db_error_response)?;

    Ok(HttpResponse::Ok().json(result))
}

/// Marks a pod's row dead. The address is a check that the caller and the row
/// mean the same instance: a pod that restarted under its name has another one,
/// and stays alive. A caller without the namespace (a Controller before 1.18.0)
/// or without the address changes nothing when several pods fit.
pub(crate) fn mark_pod_as_dead(
    conn: &mut PgConnection,
    namespace: Option<&str>,
    pod: &str,
    ip: Option<&str>,
) -> Result<usize, DbError> {
    use schema::pod_details::dsl::*;

    // Symmetric defense for pod_name. A degenerate caller sending
    // `{"pod_name": ""}` or whitespace-only would otherwise issue
    // `WHERE pod_name = ''` and silently match zero rows — the broker
    // logs "Marked pod row(s) as dead, rows=0" giving the caller a
    // false-success signal that diverges from the actual update count.
    // Bail early with a warn log so operators can spot the bad call;
    // return Ok(0) to keep the wire-shape idempotent (controllers
    // retry mark_dead, and a 400 would change their failure-handling
    // behavior — pod stays alive in the DB across the retry budget).
    let pod = pod.trim();
    if pod.is_empty() {
        tracing::warn!("mark_pod_dead called with empty pod_name; no-op");
        return Ok(0);
    }

    // Normalise the pod_ip arg: trim whitespace, then treat empty as
    // None. A degenerate caller (a future tool sending pod_ip="") would
    // otherwise hit the precise-filter path with `WHERE pod_ip = ''`
    // — silently matches no rows, returns 0, gives the caller a
    // false success. Falling back to the legacy name-only path is
    // less precise but visible (it logs the warn) and at least
    // marks the matched-by-name rows dead.
    //
    // Canonicalise once empty is ruled out: the sanity check below is a
    // string comparison against the stored pod_ip, which the upsert
    // path writes in canonical form. An IPv6 pod whose mark_dead call
    // spelled the address differently would fail that comparison,
    // match zero rows, and leave a terminated pod marked alive —
    // resurfacing later as a phantom peer in generated policy.
    let ip = ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_ip);

    let namespace = namespace.map(str::trim).filter(|s| !s.is_empty());
    let mut fits = pod_details.filter(pod_name.eq(pod)).into_boxed();
    if let Some(ns) = namespace {
        fits = fits.filter(pod_namespace.eq(ns));
    }
    if let Some(ip) = &ip {
        fits = fits.filter(pod_ip.eq(ip));
    }
    let fits: Vec<Option<String>> = fits.select(pod_namespace).limit(2).load(conn)?;
    let updated = match fits.as_slice() {
        [ns] => {
            let mut row = diesel::update(pod_details)
                .filter(pod_namespace.eq(ns))
                .filter(pod_name.eq(pod))
                .into_boxed();
            if let Some(ip) = &ip {
                row = row.filter(pod_ip.eq(ip));
            }
            row.set(is_dead.eq(true)).execute(conn)?
        }
        [] => 0,
        _ => {
            tracing::warn!(pod = %pod, "mark_dead without a namespace fits several pods; none is marked");
            0
        }
    };

    info!(pod = %pod, ip = ?ip, rows = updated, "Marked pod row(s) as dead");
    Ok(updated)
}

/// Defense-in-depth predicate matching the controllers
/// is_routable_cluster_ip. Headless services use the literal string
/// "None" for clusterIP, which is API-valid but business-invalid for
/// the brokers svc_ip-keyed table — every headless service would
/// collide on the same PK row. The controller already filters these
/// out at the source; this is the brokers backstop for any other
/// writer (a future tool, a hand-rolled curl, an out-of-band
/// migration script) that bypasses the controller path.
pub(crate) fn is_routable_svc_ip(s: &str) -> bool {
    !s.is_empty() && s != "None"
}

#[post(
    "/svc/spec",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_svc_details(
    pool: web::Data<DbPool>,
    form: web::Json<SvcDetail>,
) -> Result<HttpResponse, Error> {
    // debug not info — fires once per Service event from the
    // controller's watcher. Same INFO-reservation discipline as the
    // pod_traffic / pod_details / svc_details upsert logs below.
    debug!("Insert Service details table");
    if !is_routable_svc_ip(&form.svc_ip) {
        // Log at warn so the case is greppable in broker logs but
        // dont 400 — keeping the response shape preserves caller
        // idempotency. The controller filters these out at source;
        // this branch should be unreachable in normal operation.
        tracing::warn!(
            svc_ip = %form.svc_ip,
            svc_name = ?form.svc_name,
            "skipping svc_details upsert for non-routable cluster IP (headless/ExternalName)"
        );
        return Ok(HttpResponse::Ok().json(form.0));
    }
    let pods = web::block(move || {
        let mut conn = pool.get()?;
        upsert_svc_details(&mut conn, form)
    })
    .await?
    .map_err(crate::db_error_response)?;
    Ok(HttpResponse::Ok().json(pods))
}

/// The cluster IPs of every Service there is.
#[derive(Debug, serde::Deserialize)]
pub struct PresentServices {
    pub svc_ips: Vec<String>,
}

#[post(
    "/svc/present",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_present_services(
    pool: web::Data<DbPool>,
    form: web::Json<PresentServices>,
) -> Result<HttpResponse, Error> {
    // Every cluster has the Service of its API server: an empty list is a fault.
    if form.svc_ips.is_empty() {
        return Ok(HttpResponse::BadRequest().body("svc_ips is empty"));
    }
    if form
        .svc_ips
        .iter()
        .any(|ip| ip.parse::<std::net::IpAddr>().is_err())
    {
        return Ok(HttpResponse::BadRequest().body("svc_ips has something that is no address"));
    }
    let deleted = web::block(move || {
        let mut conn = pool.get()?;
        remove_absent_services(&mut conn, &form.svc_ips)
    })
    .await?
    .map_err(crate::db_error_response)?;
    if deleted > 0 {
        info!(deleted, "removed Services that are gone");
    }
    Ok(HttpResponse::Ok().json(serde_json::json!({ "deleted": deleted })))
}

/// Every node reports, and one can be behind: what was reported in the last
/// five minutes stays.
fn remove_absent_services(conn: &mut PgConnection, present: &[String]) -> Result<usize, DbError> {
    use schema::svc_details::dsl::*;
    let present: Vec<String> = present.iter().map(|ip| canonical_ip(ip)).collect();
    let settled = chrono::Utc::now().naive_utc() - chrono::Duration::minutes(5);
    Ok(diesel::delete(
        svc_details
            .filter(time_stamp.lt(settled))
            .filter(svc_ip.ne_all(present)),
    )
    .execute(conn)?)
}

pub fn upsert_svc_details(
    conn: &mut PgConnection,
    mut w: web::Json<SvcDetail>,
) -> Result<SvcDetail, DbError> {
    use schema::svc_details::dsl::*;
    // Slim the Service manifest before storage: consumers read spec.selector
    // and spec.ports, so keep spec and drop status/managedFields here.
    if let Some(obj) = w.service_spec.as_mut() {
        crate::get::compact_svc_spec(obj);
    }
    // svc_ip is the table PK and svc_ip() matches it as a string, so an
    // IPv6 ClusterIP must be stored in the same canonical form the
    // lookup normalises to. The non-routable guard in the handler above
    // has already rejected the "None" sentinel by this point; anything
    // else that fails to parse is stored verbatim, as before.
    w.svc_ip = canonical_ip(&w.svc_ip);
    debug!(
        "storing the service details {:?} into svc_details table",
        w.svc_ip,
    );
    diesel::insert_into(svc_details)
        .values(&*w)
        .on_conflict(svc_ip)
        .do_update()
        .set(&*w)
        .execute(conn)?;
    // debug not info — same per-event rate concern as the pod_details
    // upsert above. Service watch events drive this on every Service
    // create / update / status change.
    debug!("Success: svc {:?} inserted in svc_details table", w.svc_ip);
    Ok(w.0)
}

#[post(
    "/pod/syscalls",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_pods_syscalls(
    pool: web::Data<DbPool>,
    agent: Agent,
    mut form: web::Json<Vec<PodInputSyscalls>>,
) -> Result<HttpResponse, Error> {
    fn of(p: &PodInputSyscalls) -> (Option<&str>, Option<&str>) {
        (Some(&p.pod_namespace), Some(&p.pod_name))
    }
    let held = agent
        .admit(&pool, || About::pods(form.iter().map(of)))
        .await?;
    if let Some(held) = held {
        let (later, now) = std::mem::take(&mut form.0)
            .into_iter()
            .partition(|p| held.has(of(p).0, of(p).1));
        form.0 = now;
        held.retry(pool.clone(), later, of, |conn, rows| {
            create_pod_syscalls(conn, web::Json(rows))
        });
    }
    debug!("processing /pod/syscalls batch");
    web::block(move || {
        let mut conn = pool.get()?;
        create_pod_syscalls(&mut conn, form)
    })
    .await?
    .map_err(crate::db_error_response)?;

    Ok(HttpResponse::Ok().json(()))
}

/// The namespace of the pod with this name, for a Controller before 1.18.0,
/// which leaves it out of its syscall reports. `None` when no pod has the name,
/// or several that run do.
fn namespace_of(conn: &mut PgConnection, name: &str) -> Result<Option<String>, DbError> {
    use schema::pod_details::dsl::*;
    let found: Vec<(Option<String>, bool)> = pod_details
        .filter(pod_name.eq(name))
        .select((pod_namespace, is_dead))
        .order(is_dead)
        .limit(2)
        .load(conn)?;
    Ok(match found.as_slice() {
        [(ns, _)] | [(ns, false), (_, true)] => ns.clone(),
        _ => None,
    })
}

pub fn create_pod_syscalls(
    conn: &mut PgConnection,
    w: web::Json<Vec<PodInputSyscalls>>,
) -> Result<(), DbError> {
    use schema::pod_syscalls::dsl::*;

    conn.transaction(|conn| {
        // Pods touched by this batch, for the affected workloads' seccomp
        // aggregates after the loop.
        let mut touched = std::collections::BTreeSet::new();
        for pod_syscall in w.iter() {
            // Skip entries with empty/whitespace pod_name — same
            // defense as the /pod/spec guard (commit 66090aed) and
            // the symmetric one in mark_pod_as_dead (7eb9bf00).
            // pod_name is part of the key; an empty value would create
            // a sentinel row that subsequent batches' "is there
            // already a syscall row for X?" lookups could collide
            // with. Skip per-entry rather than failing the whole
            // batch — controllers send these in batches and one bad
            // entry shouldn't lose the rest.
            if pod_syscall.pod_name.trim().is_empty() {
                tracing::warn!(
                    pod_namespace = %pod_syscall.pod_namespace,
                    "skipping syscall entry with empty/whitespace pod_name"
                );
                continue;
            }
            let namespace = match pod_syscall.pod_namespace.trim() {
                "" => namespace_of(conn, &pod_syscall.pod_name)?,
                ns => Some(ns.to_string()),
            };
            let Some(namespace) = namespace else {
                debug!(pod = %pod_syscall.pod_name, "syscalls of a pod that is not known yet, or of one of several");
                continue;
            };
            touched.insert((namespace.clone(), pod_syscall.pod_name.clone()));
            debug!("storing pod_syscalls entry for {:?}", pod_syscall.pod_name);

            // The Controller sends the whole list each time. The time stays that
            // of the first report (`ORPHAN_SYSCALLS_SQL` counts from it).
            let list = pod_syscall.syscalls.join(",");
            diesel::insert_into(pod_syscalls)
                .values(&PodSyscalls {
                    syscalls: list.clone(),
                    pod_name: pod_syscall.pod_name.clone(),
                    pod_namespace: namespace,
                    arch: pod_syscall.arch.clone(),
                    time_stamp: pod_syscall.time_stamp,
                })
                .on_conflict((pod_namespace, pod_name))
                .do_update()
                .set((syscalls.eq(list), arch.eq(&pod_syscall.arch)))
                .execute(conn)?;

            debug!(
                "Success: pod {:?} processed in pod_syscalls table",
                pod_syscall.pod_name
            );
        }

        // Roll the new syscalls up into the per-workload aggregates that
        // seccomp profiles are generated from. Same transaction as the
        // ingest so a reader never sees pod_syscalls updated without the
        // matching workload_syscalls. A pod whose pod_details row has no
        // resolved workload yet contributes to nothing here; its next
        // batch (every ~10s from the controller) will pick it up once
        // attribution lands.
        for (ns, kind, name) in crate::seccomp::affected_workloads(conn, &touched)? {
            crate::seccomp::recompute_workload(conn, &ns, &kind, &name)?;
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- pod_ips (dual-stack) -------------------------------------
    //
    // canonical_pod_ips is the write half of the dual-stack fix; the
    // read half is get::pod_by_ip_query. The invariant tying them
    // together is that pod_ip is always present in pod_ips and both
    // are canonical, so the OR in the lookup can never match one and
    // miss the other.

    fn ips(v: &serde_json::Value) -> Vec<String> {
        v.as_array()
            .expect("pod_ips must be a JSON array")
            .iter()
            .map(|x| x.as_str().expect("entries must be strings").to_string())
            .collect()
    }

    #[test]
    fn pod_ips_absent_falls_back_to_pod_ip() {
        // The backward-compatibility case: a controller predating
        // dual-stack support posts pod_ip alone. It must keep working
        // against this broker, and the row it writes must be
        // indistinguishable from what the migration backfilled.
        let got = canonical_pod_ips(None, "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5"]);
    }

    #[test]
    fn pod_ips_non_array_falls_back_to_pod_ip() {
        // A malformed payload should degrade to the single-stack
        // behaviour rather than store something the lookup can't match.
        for junk in [
            serde_json::Value::Null,
            serde_json::json!("10.42.3.5"),
            serde_json::json!({"v4": "10.42.3.5"}),
        ] {
            let got = canonical_pod_ips(Some(&junk), "10.42.3.5");
            assert_eq!(ips(&got), vec!["10.42.3.5"], "junk payload {junk:?}");
        }
    }

    #[test]
    fn pod_ips_empty_array_falls_back_to_pod_ip() {
        let got = canonical_pod_ips(Some(&serde_json::json!([])), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5"]);
    }

    #[test]
    fn pod_ips_keeps_both_families_for_a_dual_stack_pod() {
        // The case the whole change exists for.
        let posted = serde_json::json!(["10.42.3.5", "fd00::5"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5"]);
    }

    #[test]
    fn pod_ips_canonicalises_every_entry() {
        // Entries arrive as whatever the source rendered. They are
        // matched by JSONB containment against a canonicalised probe,
        // so a non-canonical entry in the array is an entry that can
        // never be found.
        let posted = serde_json::json!(["10.42.3.5", "FD00:0:0:0:0:0:0:5", "2001:0DB8::0:1"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5", "2001:db8::1"]);
    }

    #[test]
    fn pod_ips_always_leads_with_the_primary_address() {
        // pod_ip and pod_ips[0] must agree on the primary, so the two
        // halves of the lookup's OR can't disagree about which pod an
        // address belongs to. Even if the controller orders podIPs
        // differently, or omits the primary entirely.
        let posted = serde_json::json!(["fd00::5", "10.42.3.5"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5"]);

        let posted = serde_json::json!(["fd00::5"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5"]);
    }

    #[test]
    fn pod_ips_collapses_duplicates_including_spelling_variants() {
        // Two spellings of one address are one address; storing both
        // would bloat the GIN index with entries that can never match
        // independently.
        let posted = serde_json::json!(["10.42.3.5", "FD00::5", "fd00:0:0:0:0:0:0:5", "fd00::5"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5"]);
    }

    #[test]
    fn pod_ips_drops_blank_and_non_string_entries() {
        // Keep the index holding addresses only — these could match
        // nothing anyway.
        let posted = serde_json::json!(["", "   ", 42, null, {"ip": "x"}, "fd00::5"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fd00::5"]);
    }

    #[test]
    fn pod_ips_keeps_unparseable_entries_verbatim() {
        // Same passthrough rule as everywhere else: don't error, don't
        // rewrite. An entry that isn't an address just never matches.
        let posted = serde_json::json!(["10.42.3.5", "fe80::1%eth0"]);
        let got = canonical_pod_ips(Some(&posted), "10.42.3.5");
        assert_eq!(ips(&got), vec!["10.42.3.5", "fe80::1%eth0"]);
    }

    #[test]
    fn pod_ips_tolerates_a_blank_primary() {
        // PodDetail::default() and degenerate callers produce an empty
        // pod_ip; it must not become an empty-string array entry.
        let posted = serde_json::json!(["fd00::5"]);
        let got = canonical_pod_ips(Some(&posted), "");
        assert_eq!(ips(&got), vec!["fd00::5"]);
        assert_eq!(ips(&canonical_pod_ips(None, "")), Vec::<String>::new());
    }

    // ---- pod_traffic ingest canonicalisation ----------------------

    fn traffic(pod_ip: &str, peer_ip: &str) -> PodTraffic {
        PodTraffic {
            uuid: "u".to_string(),
            pod_ip: Some(pod_ip.to_string()),
            traffic_in_out_ip: Some(peer_ip.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn traffic_ingest_canonicalises_both_ip_columns() {
        let mut batch = vec![traffic("FD00::1", "FD00:0:0:0:0:0:0:2")];
        canonicalise_traffic_ips(&mut batch);
        assert_eq!(batch[0].pod_ip.as_deref(), Some("fd00::1"));
        assert_eq!(batch[0].traffic_in_out_ip.as_deref(), Some("fd00::2"));
    }

    #[test]
    fn traffic_ingest_leaves_ipv4_and_nulls_alone() {
        let mut batch = vec![
            traffic("10.0.0.1", "10.0.0.2"),
            PodTraffic {
                uuid: "u2".to_string(),
                ..Default::default()
            },
        ];
        canonicalise_traffic_ips(&mut batch);
        assert_eq!(batch[0].pod_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(batch[0].traffic_in_out_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(batch[1].pod_ip, None);
        assert_eq!(batch[1].traffic_in_out_ip, None);
    }

    #[test]
    fn traffic_ingest_makes_ipv6_spelling_variants_dedup_together() {
        // The point of canonicalising BEFORE the dedup: two emits of
        // one flow, spelled differently, must collapse to a single
        // content key — otherwise they double-insert and double-fire
        // the audit evaluator.
        let mut batch = vec![
            traffic("FD00::1", "fd00:0:0:0:0:0:0:2"),
            traffic("fd00:0000:0000:0000:0000:0000:0000:0001", "FD00::2"),
        ];
        assert_ne!(
            traffic_content_key(&batch[0]),
            traffic_content_key(&batch[1]),
            "precondition: raw spellings look like different flows"
        );
        canonicalise_traffic_ips(&mut batch);
        assert_eq!(
            traffic_content_key(&batch[0]),
            traffic_content_key(&batch[1]),
            "after canonicalisation the two emits must be one flow"
        );
    }

    // PodDetail wire compatibility. Broker and controller are released
    // independently (RELEASES.md), so the /pod/spec payload must
    // deserialise with and without the new field.

    #[test]
    fn pod_detail_accepts_payload_without_pod_ips() {
        // Pre-dual-stack controller. Must not 400.
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null}"#;
        let got: PodDetail = serde_json::from_str(json).expect("must parse without pod_ips");
        assert_eq!(got.pod_ip, "10.42.3.5");
        assert!(
            got.pod_ips.is_none(),
            "missing field must deserialise to None"
        );
    }

    #[test]
    fn pod_detail_accepts_payload_with_workload() {
        // Controller new enough to resolve the owning workload.
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
            "workload_kind":"Deployment","workload_name":"web"}"#;
        let got: PodDetail = serde_json::from_str(json).expect("must parse with workload fields");
        assert_eq!(got.workload_kind.as_deref(), Some("Deployment"));
        assert_eq!(got.workload_name.as_deref(), Some("web"));
    }

    #[test]
    fn pod_detail_accepts_payload_without_workload() {
        // Controller predating workload attribution, or a bare pod.
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null}"#;
        let got: PodDetail =
            serde_json::from_str(json).expect("must parse without workload fields");
        assert!(got.workload_kind.is_none() && got.workload_name.is_none());
    }

    #[test]
    fn pod_detail_accepts_payload_with_capture_level() {
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
            "workload_kind":"Deployment","workload_name":"web","capture_level":"high"}"#;
        let got: PodDetail = serde_json::from_str(json).expect("must parse with capture_level");
        assert_eq!(got.capture_level.as_deref(), Some("high"));
    }

    #[test]
    fn pod_detail_capture_level_defaults_to_none_for_older_controllers() {
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null}"#;
        let got: PodDetail = serde_json::from_str(json).unwrap();
        assert!(got.capture_level.is_none());
    }

    #[test]
    fn normalise_capture_level_accepts_the_five_tiers_case_insensitively() {
        for (input, want) in [
            ("full", "full"),
            ("High", "high"),
            (" medium ", "medium"),
            ("LOW", "low"),
            ("custom", "custom"),
        ] {
            assert_eq!(
                normalise_capture_level(Some(input.to_string()), "p").as_deref(),
                Some(want),
                "{input:?}"
            );
        }
    }

    #[test]
    fn normalise_capture_level_drops_unknown_and_blank() {
        assert!(normalise_capture_level(None, "p").is_none());
        assert!(normalise_capture_level(Some("".into()), "p").is_none());
        assert!(normalise_capture_level(Some("   ".into()), "p").is_none());
        assert!(normalise_capture_level(Some("ultra".into()), "p").is_none());
        assert!(normalise_capture_level(Some("full;drop".into()), "p").is_none());
    }

    #[test]
    fn pod_detail_accepts_payload_with_host_network() {
        for (literal, want) in [("true", true), ("false", false)] {
            let json = format!(
                r#"{{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
                "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
                "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
                "workload_kind":"DaemonSet","workload_name":"node-exporter",
                "capture_level":"full","host_network":{literal}}}"#
            );
            let got: PodDetail = serde_json::from_str(&json).expect("must parse with host_network");
            assert_eq!(got.host_network, Some(want), "{literal}");
        }
    }

    #[test]
    fn pod_detail_host_network_defaults_to_none_for_older_controllers() {
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
            "capture_level":"full"}"#;
        let got: PodDetail = serde_json::from_str(json).unwrap();
        assert!(got.host_network.is_none());
    }

    #[test]
    fn pod_detail_serialises_host_network_as_bool_or_null() {
        // The read endpoints return PodDetail verbatim, so this IS the
        // wire shape the generators consume: a JSON boolean, or `null`
        // when unknown — never an absent key.
        let mut pod = PodDetail {
            pod_name: "web-1".into(),
            pod_ip: "10.42.3.5".into(),
            node_name: "node-a".into(),
            ..Default::default()
        };
        let v = serde_json::to_value(&pod).unwrap();
        assert_eq!(v["host_network"], serde_json::Value::Null);
        pod.host_network = Some(true);
        let v = serde_json::to_value(&pod).unwrap();
        assert_eq!(v["host_network"], serde_json::Value::Bool(true));
        pod.host_network = Some(false);
        let v = serde_json::to_value(&pod).unwrap();
        assert_eq!(v["host_network"], serde_json::Value::Bool(false));
    }

    #[test]
    fn resolve_host_network_prefers_the_posted_value() {
        let manifest = serde_json::json!({"spec": {"hostNetwork": true}});
        assert_eq!(
            resolve_host_network(Some(false), Some(&manifest)),
            Some(false)
        );
        assert_eq!(resolve_host_network(Some(true), None), Some(true));
    }

    #[test]
    fn resolve_host_network_derives_from_the_manifest_for_older_controllers() {
        // A Pod manifest carries spec.hostNetwork only when true.
        let hn = serde_json::json!({"metadata": {"labels": {}}, "spec": {"hostNetwork": true}});
        assert_eq!(resolve_host_network(None, Some(&hn)), Some(true));
        let plain = serde_json::json!({"metadata": {"labels": {}}, "spec": {"containers": []}});
        assert_eq!(resolve_host_network(None, Some(&plain)), Some(false));
        let compacted = serde_json::json!({"metadata": {"labels": {}}});
        assert_eq!(resolve_host_network(None, Some(&compacted)), Some(false));
        let explicit_false = serde_json::json!({"spec": {"hostNetwork": false}});
        assert_eq!(
            resolve_host_network(None, Some(&explicit_false)),
            Some(false)
        );
    }

    #[test]
    fn resolve_host_network_is_unknown_without_a_manifest() {
        assert_eq!(resolve_host_network(None, None), None);
        assert_eq!(
            resolve_host_network(None, Some(&serde_json::Value::Null)),
            None
        );
        assert_eq!(
            resolve_host_network(None, Some(&serde_json::json!("not a manifest"))),
            None
        );
        // A non-boolean hostNetwork is not trusted as true.
        assert_eq!(
            resolve_host_network(
                None,
                Some(&serde_json::json!({"spec": {"hostNetwork": "yes"}}))
            ),
            Some(false)
        );
    }

    #[test]
    fn pod_detail_accepts_payload_with_pod_ips() {
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
            "pod_ips":["10.42.3.5","fd00::5"]}"#;
        let got: PodDetail = serde_json::from_str(json).expect("must parse with pod_ips");
        assert_eq!(
            ips(&got.pod_ips.expect("pod_ips present")),
            vec!["10.42.3.5", "fd00::5"]
        );
    }

    #[test]
    fn pod_detail_accepts_explicit_null_pod_ips() {
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":null,
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null,
            "pod_ips":null}"#;
        let got: PodDetail = serde_json::from_str(json).expect("must parse with null pod_ips");
        assert!(got.pod_ips.is_none());
    }

    // MarkDeadRequest deserialization is the wire-format contract
    // between the controllers reconciler and the brokers
    // /pod/mark_dead endpoint. Pin both shapes — pre-fix
    // (pod_name only) and post-fix (pod_name + pod_ip) — so a future
    // refactor that renames the field, or changes the pod_ip flag
    // from optional to required, shows up as a test failure rather
    // than a silent regression on a fleet of mixed-version controllers.

    #[test]
    fn mark_dead_request_legacy_shape_pod_name_only() {
        // Pre-fix wire: controllers running an old version send only
        // pod_name. Must still deserialise cleanly.
        let json = r#"{"pod_name":"web-1"}"#;
        let got: MarkDeadRequest = serde_json::from_str(json).expect("decode");
        assert_eq!(got.pod_name, "web-1");
        assert_eq!(got.pod_ip, None);
    }

    #[test]
    fn mark_dead_request_new_shape_with_pod_ip() {
        // Post-fix wire: controllers post-iteration-66 include pod_ip.
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5"}"#;
        let got: MarkDeadRequest = serde_json::from_str(json).expect("decode");
        assert_eq!(got.pod_name, "web-1");
        assert_eq!(got.pod_ip.as_deref(), Some("10.42.3.5"));
    }

    #[test]
    fn mark_dead_request_pod_ip_explicit_null_treated_as_none() {
        // A JSON `null` for pod_ip should also produce None.
        // serde's Option<String> with default handles both
        // missing and explicit null this way.
        let json = r#"{"pod_name":"web-1","pod_ip":null}"#;
        let got: MarkDeadRequest = serde_json::from_str(json).expect("decode");
        assert_eq!(got.pod_ip, None);
    }

    #[test]
    fn mark_dead_request_rejects_missing_pod_name() {
        // pod_name is REQUIRED — without it the broker has nothing
        // to filter on at all (neither the precise path nor the
        // legacy fallback can run). Must reject at parse time.
        let json = r#"{"pod_ip":"10.42.3.5"}"#;
        let got: Result<MarkDeadRequest, _> = serde_json::from_str(json);
        assert!(
            got.is_err(),
            "missing pod_name must fail to decode, got {:?}",
            got
        );
    }

    // is_routable_svc_ip mirrors the controllers
    // is_routable_cluster_ip — defence-in-depth at the broker for any
    // writer that bypasses the controller path. Mirroring the test
    // shape too so a future divergence between the two predicates
    // shows up loudly.

    #[test]
    fn routable_svc_ip_accepts_real_ips() {
        assert!(is_routable_svc_ip("10.96.0.1"));
        assert!(is_routable_svc_ip("192.168.1.100"));
        assert!(is_routable_svc_ip("172.20.0.10"));
        assert!(is_routable_svc_ip("fd00::1"));
    }

    #[test]
    fn routable_svc_ip_rejects_headless_sentinel() {
        // The bug case: headless services use the literal string
        // "None" for clusterIP. Without this filter every headless
        // service would collide on svc_ip="None" in svc_details.
        assert!(!is_routable_svc_ip("None"));
    }

    #[test]
    fn routable_svc_ip_rejects_empty() {
        // ExternalName services + pre-allocation state.
        assert!(!is_routable_svc_ip(""));
    }

    #[test]
    fn routable_svc_ip_is_case_sensitive_on_none() {
        // Lowercase variants are malformed input, not the headless
        // sentinel — let them through here so subsequent validation
        // (e.g. an inet parse on the postgres side) can flag them.
        assert!(is_routable_svc_ip("none"));
        assert!(is_routable_svc_ip("NONE"));
    }

    // traffic_content_key drives the in-batch dedup in
    // create_pod_traffic_batch. The DB path itself needs a live
    // PostgreSQL (not available in unit tests), but the key is the part
    // most prone to regression: include the wrong column and the dedup
    // either over-merges distinct flows or fails to collapse repeats.
    fn sample_traffic(uuid: &str) -> PodTraffic {
        PodTraffic {
            uuid: uuid.to_string(),
            pod_name: Some("web-1".to_string()),
            pod_namespace: Some("prod".to_string()),
            pod_ip: Some("10.0.0.1".to_string()),
            pod_port: Some("8080".to_string()),
            ip_protocol: Some("TCP".to_string()),
            traffic_type: Some("EGRESS".to_string()),
            traffic_in_out_ip: Some("10.0.0.2".to_string()),
            traffic_in_out_port: Some("443".to_string()),
            decision: Some("ALLOW".to_string()),
            time_stamp: chrono::NaiveDate::from_ymd_opt(2026, 1, 1)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn content_key_ignores_uuid_and_timestamp() {
        // eBPF re-emits the same flow every cycle with a fresh uuid and
        // timestamp; those repeats must share a content key so the
        // in-batch dedup collapses them to one insert + one audit eval.
        let a = sample_traffic("uuid-a");
        let mut b = sample_traffic("uuid-b");
        b.time_stamp = chrono::NaiveDate::from_ymd_opt(2026, 6, 30)
            .unwrap()
            .and_hms_opt(12, 34, 56)
            .unwrap();
        assert_eq!(traffic_content_key(&a), traffic_content_key(&b));
    }

    #[test]
    fn content_key_distinguishes_real_flow_differences() {
        // A different peer port is a genuinely distinct flow and must
        // NOT be collapsed — guards against an over-broad key.
        let a = sample_traffic("x");
        let mut b = sample_traffic("y");
        b.traffic_in_out_port = Some("8443".to_string());
        assert_ne!(traffic_content_key(&a), traffic_content_key(&b));
    }

    #[test]
    fn content_key_tells_pods_on_one_address_apart() {
        let a = sample_traffic("x");
        let mut b = sample_traffic("y");
        b.pod_name = Some("web-2".to_string());
        assert_ne!(traffic_content_key(&a), traffic_content_key(&b));
        let mut c = sample_traffic("z");
        c.pod_namespace = Some("test".to_string());
        assert_ne!(traffic_content_key(&a), traffic_content_key(&c));
    }

    #[test]
    fn a_services_own_udp_port_has_no_limit() {
        assert_eq!(udp_limit(Some("53")), None);
        assert_eq!(udp_limit(Some("1023")), None);
        assert_eq!(udp_limit(Some("1024")).unwrap().1, 8);
        assert_eq!(udp_limit(Some("32767")).unwrap().1, 8);
        assert_eq!(udp_limit(Some("32768")).unwrap().1, 1);
        assert_eq!(udp_limit(Some("65535")).unwrap().1, 1);
        for not_a_port in [None, Some(""), Some("dns"), Some("65536")] {
            assert_eq!(udp_limit(not_a_port), None);
        }
    }

    /// Stored rows of one pod, as "protocol port", sorted.
    fn stored(conn: &mut PgConnection, name: &str) -> Vec<String> {
        use schema::pod_traffic::dsl::*;
        let mut rows: Vec<String> = pod_traffic
            .filter(pod_name.eq(name))
            .select((ip_protocol, traffic_in_out_port))
            .load::<(Option<String>, Option<String>)>(conn)
            .unwrap()
            .into_iter()
            .map(|(a, b)| format!("{} {}", a.unwrap(), b.unwrap()))
            .collect();
        rows.sort();
        rows
    }

    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_a_pod_keeps_its_own_flows_on_a_reused_address() {
        use diesel_migrations::MigrationHarness;
        const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
            diesel_migrations::embed_migrations!("./db/migrations");
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).expect("connect");
        conn.run_pending_migrations(MIGRATIONS)
            .expect("apply the shipped migrations");
        let send = |conn: &mut PgConnection, name: &str, flows: &[(&str, u16)]| {
            let batch = flows
                .iter()
                .map(|(proto, port)| PodTraffic {
                    uuid: uuid::Uuid::new_v4().to_string(),
                    pod_name: Some(name.to_string()),
                    pod_namespace: Some("dedup-live".to_string()),
                    pod_ip: Some("10.99.7.1".to_string()),
                    pod_port: Some("0".to_string()),
                    ip_protocol: Some(proto.to_string()),
                    traffic_type: Some("EGRESS".to_string()),
                    traffic_in_out_ip: Some("10.99.7.2".to_string()),
                    traffic_in_out_port: Some(port.to_string()),
                    decision: Some("ALLOW".to_string()),
                    time_stamp: chrono::Utc::now().naive_utc(),
                    ..Default::default()
                })
                .collect();
            create_pod_traffic_batch(conn, web::Json(batch))
                .unwrap()
                .len()
        };
        conn.test_transaction::<_, DbError, _>(|conn| {
            // The first pod on the address, then the one that gets it next.
            assert_eq!(send(conn, "old", &[("UDP", 53), ("TCP", 443)]), 2);
            assert_eq!(send(conn, "new", &[("UDP", 53), ("TCP", 443)]), 2);
            assert_eq!(stored(conn, "new"), ["TCP 443", "UDP 53"]);
            // Said again, nothing is added.
            assert_eq!(send(conn, "new", &[("UDP", 53), ("TCP", 443)]), 0);

            // One address, two protocols, one port; and other known ports.
            assert_eq!(
                send(conn, "new", &[("TCP", 53), ("UDP", 443), ("UDP", 123)]),
                3
            );

            // A server's replies to the ports its client used: one is enough,
            // in one batch and in the next.
            assert_eq!(
                send(
                    conn,
                    "dns",
                    &[("UDP", 40001), ("UDP", 40002), ("UDP", 40003)]
                ),
                1
            );
            assert_eq!(send(conn, "dns", &[("UDP", 50001)]), 0);
            assert_eq!(send(conn, "dns", &[("TCP", 50001)]), 1);

            // Ports a service may well have: eight, over two batches.
            let ports = |from: u16| (from..from + 6).map(|p| ("UDP", p)).collect::<Vec<_>>();
            assert_eq!(send(conn, "game", &ports(27000)), 6);
            assert_eq!(send(conn, "game", &ports(28000)), 2);
            assert_eq!(send(conn, "game", &[("UDP", 53)]), 1);

            // Two pods on the node's network have one address, and each its flows.
            let pod = |conn: &mut PgConnection, name: &str, host: bool, started: &str| {
                diesel::sql_query(format!(
                    "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, is_dead, time_stamp, \
                         node_name, host_network, started_at) \
                     VALUES ('{name}', '10.99.7.1', 'dedup-live', false, now(), 'n1', {host}, \
                         timezone('UTC', now()) + interval '{started}') \
                     ON CONFLICT (pod_namespace, pod_name) DO UPDATE SET started_at = EXCLUDED.started_at"
                ))
                .execute(conn)
                .unwrap();
            };
            pod(conn, "agent-a", true, "0");
            pod(conn, "agent-b", true, "0");
            assert_eq!(send(conn, "agent-a", &[("TCP", 9100)]), 1);
            assert_eq!(send(conn, "agent-b", &[("TCP", 9100), ("TCP", 9101)]), 2);
            assert_eq!(send(conn, "agent-b", &[("TCP", 9100)]), 0);

            // The record is of a pod elsewhere with the same name: it says
            // nothing about this one.
            assert_eq!(send(conn, "agent-c", &[("TCP", 9102)]), 1);
            pod(conn, "agent-d", true, "0");
            diesel::sql_query(
                "UPDATE pod_details SET pod_namespace = 'elsewhere' WHERE pod_name = 'agent-d'",
            )
            .execute(conn)
            .unwrap();
            assert_eq!(send(conn, "agent-d", &[("TCP", 9102)]), 1);

            // A StatefulSet's pod comes back with its name and address. The old
            // rows go before the new pod does, so it has its own.
            pod(conn, "db-0", false, "0");
            assert_eq!(send(conn, "db-0", &[("UDP", 53)]), 1);
            assert_eq!(send(conn, "db-0", &[("UDP", 53)]), 0);
            pod(conn, "db-0", false, "2 hours");
            assert_eq!(send(conn, "db-0", &[("UDP", 53)]), 1);
            Ok(())
        });
    }

    #[test]
    fn a_flow_seen_every_hour_is_judged_four_times_a_day() {
        let start = chrono::DateTime::from_timestamp(1_800_000_000, 0)
            .unwrap()
            .naive_utc();
        let at = |h: i64| start + chrono::Duration::hours(h);
        let mut first = std::collections::HashSet::new();
        for _ in 0..50 {
            let row = ::uuid::Uuid::new_v4().to_string();
            let due: Vec<i64> = (0..24)
                .filter(|h| judged_again(&row, at(*h), at(h + 1)))
                .collect();
            assert_eq!(due.len(), 4, "{due:?}");
            first.insert(due[0]);
        }
        assert!(first.len() > 1, "not all at once");
    }

    /// A row says when its flow was seen first and last, and what looks at a
    /// window goes by the last.
    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_a_flow_that_goes_on_is_seen_again() {
        use crate::supplychain_read::network_exposure_for;
        use chrono::Duration;
        use diesel_migrations::MigrationHarness;
        const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
            diesel_migrations::embed_migrations!("./db/migrations");
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).expect("connect");
        conn.run_pending_migrations(MIGRATIONS)
            .expect("apply the shipped migrations");
        let now = chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0)
            .unwrap()
            .naive_utc();
        conn.test_transaction::<_, DbError, _>(|conn| {
            for (name, mode) in [("api-1", "full"), ("dl-1", "summary")] {
                diesel::sql_query(format!(
                    "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, is_dead, time_stamp, \
                         node_name, traffic_mode) \
                     VALUES ('{name}', '10.99.6.1', 'again', false, now(), 'n1', '{mode}')"
                ))
                .execute(conn)?;
            }
            // From an address on the internet, `ago` before now.
            let flow = |pod: &str, from: &str, ago: Duration| PodTraffic {
                uuid: uuid::Uuid::new_v4().to_string(),
                pod_name: Some(pod.into()),
                pod_namespace: Some("again".into()),
                pod_ip: Some("10.99.6.1".into()),
                pod_port: Some("8443".into()),
                ip_protocol: Some("TCP".into()),
                traffic_type: Some("INGRESS".into()),
                traffic_in_out_ip: Some(from.into()),
                traffic_in_out_port: Some("0".into()),
                decision: Some("ALLOW".into()),
                time_stamp: now - ago,
                // Not for a client to say.
                last_seen: Some(now + Duration::days(9)),
                ..Default::default()
            };
            let add = |conn: &mut PgConnection, flows: Vec<PodTraffic>| {
                create_pod_traffic_batch(conn, web::Json(flows)).unwrap().len()
            };
            let times = |conn: &mut PgConnection, pod: &str| {
                use crate::schema::pod_traffic::dsl::*;
                let mut rows: Vec<(NaiveDateTime, Option<NaiveDateTime>)> = pod_traffic
                    .filter(pod_name.eq(pod))
                    .select((time_stamp, last_seen))
                    .load(conn)
                    .unwrap();
                assert_eq!(rows.len(), 1);
                let (first, last) = rows.remove(0);
                ((now - first).num_minutes(), (now - last.unwrap()).num_minutes())
            };
            let exposed = |conn: &mut PgConnection| {
                let key = ("again".into(), "Pod".into(), "api-1".into());
                network_exposure_for(conn, &[key], 7 * 24).unwrap()[0].exposed
            };
            let (month, day) = (Duration::days(30), Duration::days(1));
            let m = Duration::minutes;
            for pod in ["api-1", "dl-1"] {
                // Two addresses are one row where the internet is summarised.
                let other = if pod == "dl-1" { "203.0.113.2" } else { "203.0.113.1" };
                assert_eq!(add(conn, vec![flow(pod, "203.0.113.1", month)]), 1);
                assert_eq!(times(conn, pod), (30 * 1440, 30 * 1440));
                if pod == "api-1" {
                    assert_ne!(exposed(conn), Some(true), "nothing for a month");
                }
                add(conn, vec![flow(pod, other, day), flow(pod, "203.0.113.1", day)]);
                assert_eq!(times(conn, pod), (30 * 1440, 1440));
                // One that waited in the Controller does not set it back, and one
                // that comes soon after is not worth a write.
                add(conn, vec![flow(pod, other, day + day)]);
                add(conn, vec![flow(pod, other, day - m(29))]);
                assert_eq!(times(conn, pod), (30 * 1440, 1440));
                add(conn, vec![flow(pod, other, day - m(31))]);
                assert_eq!(times(conn, pod), (30 * 1440, 1440 - 31));
            }
            assert_eq!(exposed(conn), Some(true));

            // Its address goes to one pod and then to another.
            let holder = |conn: &mut PgConnection, name: &str, of: &str| {
                diesel::sql_query("DELETE FROM pod_details WHERE pod_ip = '10.99.6.7'")
                    .execute(conn)
                    .unwrap();
                if name.is_empty() {
                    return;
                }
                diesel::sql_query(format!(
                    "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, is_dead, time_stamp, \
                         node_name, workload_kind, workload_name, started_at) \
                     VALUES ('{name}', '10.99.6.7', 'again', false, now(), 'n1', 'Deployment', '{of}', \
                         timezone('UTC', now()) - interval '2 days')"
                ))
                .execute(conn)
                .unwrap();
            };
            let callers = |conn: &mut PgConnection| {
                use crate::schema::pod_traffic::dsl::*;
                pod_traffic
                    .filter(pod_name.eq("db-1"))
                    .order(time_stamp)
                    .select((peer_workload_name, time_stamp, last_seen.assume_not_null()))
                    .load::<(Option<String>, NaiveDateTime, NaiveDateTime)>(conn)
                    .unwrap()
                    .into_iter()
                    .map(|(who, first, last)| {
                        let ago = |t: NaiveDateTime| (now - t).num_minutes();
                        (who.unwrap_or_default(), ago(first), ago(last))
                    })
                    .collect::<Vec<_>>()
            };
            let call = |conn: &mut PgConnection, ago| add(conn, vec![flow("db-1", "10.99.6.7", m(ago))]);
            let is = |who: &str, first, last| (who.to_string(), first, last);
            holder(conn, "a-1", "a");
            assert_eq!(call(conn, 600), 1);
            holder(conn, "b-1", "b");
            assert_eq!(call(conn, 590), 1, "at once, for it is another's");
            assert_eq!(callers(conn), [is("a", 600, 600), is("b", 590, 590)]);
            // Another pod of the same workload is the same caller.
            holder(conn, "b-2", "b");
            assert_eq!(call(conn, 500), 0);
            holder(conn, "a-2", "a");
            assert_eq!(call(conn, 400), 0);
            // Nobody known there: it is not taken for either.
            holder(conn, "", "");
            assert_eq!(call(conn, 300), 0);
            assert_eq!(callers(conn), [is("a", 600, 400), is("b", 590, 500)]);

            // A flow that goes on is judged again, but not each time.
            let (mut judged, mut said) = (0, 0);
            for hour in (0..24).rev() {
                let got = ingest_pod_traffic(
                    conn,
                    web::Json(vec![flow("db-1", "10.99.6.7", m(hour * 60))]),
                )
                .unwrap();
                said += got.new.len();
                judged += got.judge_again.len();
            }
            assert_eq!((said, judged), (0, 0), "nobody is known there");
            holder(conn, "a-3", "a");
            for minute in [0, -60 * 6] {
                let later = web::Json(vec![flow("db-1", "10.99.6.7", m(minute))]);
                let again = ingest_pod_traffic(conn, later).unwrap().judge_again;
                for flow in &again {
                    let row = crate::schema::pod_traffic::table.find(&flow.uuid);
                    let who: Option<String> = row
                        .select(crate::schema::pod_traffic::peer_workload_name)
                        .first(conn)
                        .unwrap();
                    assert_eq!(who.as_deref(), Some("a"));
                }
                judged += again.len();
            }
            assert_eq!(judged, 1);

            // The limit counts the rows of the namespace asked for.
            for (ns, n) in [("again", 2), ("no-such", 0)] {
                let rows = crate::get::pod_traffic(conn, Some(ns), 2).unwrap().unwrap();
                assert_eq!(rows.len(), n);
                assert!(rows.iter().all(|r| r.pod_namespace.as_deref() == Some(ns)));
            }

            // Neither the row nor a time to come is for a client to choose.
            let theirs: String = crate::schema::pod_traffic::table
                .filter(crate::schema::pod_traffic::pod_name.eq("api-1"))
                .select(crate::schema::pod_traffic::uuid)
                .first(conn)?;
            let of_another = PodTraffic {
                uuid: theirs,
                ..flow("dl-2", "203.0.113.9", -Duration::days(9))
            };
            assert_eq!(add(conn, vec![of_another]), 1);
            let (first, last) = times(conn, "dl-2");
            assert_eq!(first, last);
            assert!((-2..=0).contains(&first), "{first}");
            assert_eq!(times(conn, "api-1"), (30 * 1440, 1440 - 31));
            Ok(())
        });
    }

    #[test]
    #[ignore = "requires a live postgres (set KG_TEST_DATABASE_URL)"]
    fn live_udp_that_arrives_stored_and_replies_are_forgotten() {
        use diesel_migrations::MigrationHarness;
        const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
            diesel_migrations::embed_migrations!("./db/migrations");
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).expect("connect");
        conn.run_pending_migrations(MIGRATIONS)
            .expect("apply the shipped migrations");
        let flow = |inbound: bool, peer: &str, port: u16| {
            let (own, theirs) = if inbound { (port, 0) } else { (0, port) };
            PodTraffic {
                uuid: uuid::Uuid::new_v4().to_string(),
                pod_name: Some("dns-in".into()),
                pod_namespace: Some("udp-live".into()),
                pod_ip: Some("10.99.8.1".into()),
                pod_port: Some(own.to_string()),
                ip_protocol: Some("UDP".into()),
                traffic_type: Some(if inbound { "INGRESS" } else { "EGRESS" }.into()),
                traffic_in_out_ip: Some(peer.into()),
                traffic_in_out_port: Some(theirs.to_string()),
                decision: Some("ALLOW".into()),
                time_stamp: chrono::Utc::now().naive_utc(),
                ..Default::default()
            }
        };
        let add = |conn: &mut PgConnection, flows: Vec<PodTraffic>| {
            create_pod_traffic_batch(conn, web::Json(flows))
                .unwrap()
                .len()
        };
        let (a, b) = ("10.99.8.2", "10.99.8.3");
        conn.test_transaction::<_, DbError, _>(|conn| {
            // From before: replies to two clients and to one on the internet,
            // and a server of its own.
            let outside = "203.0.113.200";
            let old = [
                flow(false, a, 40001),
                flow(false, b, 40002),
                flow(false, outside, 40009),
                flow(false, a, 53),
                flow(false, a, 5353),
            ]
            .map(|mut f| {
                f.time_stamp -= chrono::Duration::days(400);
                f
            });
            assert_eq!(add(conn, old.to_vec()), 5);
            // One of now is kept, whoever calls.
            assert_eq!(add(conn, vec![flow(false, "10.99.8.4", 40004)]), 1);
            assert_eq!(add(conn, vec![flow(true, "10.99.8.4", 53)]), 1);
            assert_eq!(add(conn, vec![flow(true, outside, 53)]), 1);
            assert_eq!(stored(conn, "dns-in").len(), 8);
            assert_eq!(add(conn, vec![flow(true, a, 53)]), 1);
            // The other client has not been seen to call.
            assert_eq!(
                stored(conn, "dns-in"),
                [
                    "UDP 0",
                    "UDP 0",
                    "UDP 0",
                    "UDP 40002",
                    "UDP 40004",
                    "UDP 40009",
                    "UDP 53",
                    "UDP 5353"
                ]
            );
            assert_eq!(add(conn, vec![flow(true, a, 53)]), 0);
            // An answer after a long silence is a send of its own.
            assert_eq!(add(conn, vec![flow(false, a, 40003)]), 1);

            // Senders on the internet: so many each have a row, the rest one.
            let peer = |i: usize| format!("203.0.{}.{}", 113 + i / 256, i % 256);
            let many = |range: std::ops::Range<usize>| {
                range
                    .map(|i| flow(true, &peer(i), 6881))
                    .collect::<Vec<_>>()
            };
            let max = UDP_SENDERS_MAX;
            assert_eq!(add(conn, many(0..150)), 150);
            // Those left over are one row more, and one flow for the audit.
            assert_eq!(add(conn, many(100..max + 60)), max - 150 + 1);
            assert_eq!(add(conn, many(0..max + 90)), 0);
            // Another port has its own, and an address in the cluster always has.
            assert_eq!(add(conn, vec![flow(true, &peer(0), 6882)]), 1);
            assert_eq!(add(conn, vec![flow(true, "10.99.8.77", 6881)]), 1);
            // Private ones that are nobody: so many, and those that are somebody.
            let unknown = |range: std::ops::Range<usize>| {
                range
                    .map(|i| flow(true, &format!("10.98.{}.{}", i / 256, i % 256), 6881))
                    .collect::<Vec<_>>()
            };
            assert_eq!(add(conn, unknown(0..max + 50)), max - 1);
            diesel::sql_query(
                "INSERT INTO pod_details (pod_name, pod_ip, pod_namespace, is_dead, time_stamp, \
                     node_name, started_at) \
                 VALUES ('late', '10.98.77.1', 'udp-live', false, now(), 'n1', \
                     timezone('UTC', now()) - interval '1 hour')",
            )
            .execute(conn)?;
            let mut last = unknown(max + 50..max + 60);
            last.push(flow(true, "10.98.77.1", 6881));
            assert_eq!(add(conn, last), 1);
            use schema::pod_traffic::dsl::*;
            let shared: Vec<(Option<String>, Option<String>)> = pod_traffic
                .filter(pod_name.eq("dns-in"))
                .filter(peer_kind.eq("internet"))
                .select((pod_port, traffic_in_out_ip))
                .load(conn)?;
            assert_eq!(shared, [(Some("6881".into()), Some("0.0.0.0/0".into()))]);
            Ok(())
        });
    }

    // ---- peer identity (v4) ---------------------------------------

    #[test]
    fn content_key_ignores_peer_identity_columns() {
        // The dedup must not see the stamped identity: the same flow
        // re-emitted after its peer pod was replaced (new name, new
        // uid, same IP) is still the same flow, and a legacy NULL-peer
        // row must still dedup against a newly resolved emit.
        let a = sample_traffic("x");
        let mut b = sample_traffic("y");
        b.peer_kind = Some("pod".to_string());
        b.peer_namespace = Some("prod".to_string());
        b.peer_name = Some("api-2".to_string());
        b.peer_uid = Some("uid-2".to_string());
        b.peer_workload_kind = Some("Deployment".to_string());
        b.peer_workload_name = Some("api".to_string());
        b.peer_resolved_at = Some(a.time_stamp);
        assert_eq!(traffic_content_key(&a), traffic_content_key(&b));
    }

    #[test]
    fn pod_traffic_accepts_controller_payload_without_peer_fields() {
        // The controller never sends peer_*; the batch must deserialise
        // and every peer field must be None before resolution.
        let json = r#"[{"uuid":"u1","pod_name":"web-1","pod_namespace":"prod",
            "pod_ip":"10.0.0.1","pod_port":"8080","ip_protocol":"TCP",
            "traffic_type":"INGRESS","traffic_in_out_ip":"10.0.0.2",
            "traffic_in_out_port":"51234","decision":"ALLOW",
            "time_stamp":"2026-09-03T05:00:00.123456"}]"#;
        let got: Vec<PodTraffic> = serde_json::from_str(json).expect("must parse");
        assert_eq!(got.len(), 1);
        assert!(got[0].peer_kind.is_none());
        assert!(got[0].peer_resolved_at.is_none());
    }

    #[test]
    fn pod_traffic_serialises_peer_fields_as_null_or_values() {
        // This IS the wire shape GET /pod/traffic/{name} returns: every
        // peer key present, null when unresolved, values when stamped.
        let row = sample_traffic("u");
        let v = serde_json::to_value(&row).unwrap();
        for k in [
            "peer_kind",
            "peer_namespace",
            "peer_name",
            "peer_uid",
            "peer_workload_kind",
            "peer_workload_name",
            "peer_resolved_at",
        ] {
            assert!(v.get(k).is_some(), "{k} must be present");
            assert!(v[k].is_null(), "{k} must be null when unresolved");
        }
        let mut row = sample_traffic("u");
        row.peer_kind = Some("pod".to_string());
        row.peer_namespace = Some("game-servers".to_string());
        row.peer_name = Some("cmangos-backup-29271840-x7k2p".to_string());
        row.peer_uid = Some("0d1e2f3a".to_string());
        row.peer_workload_kind = Some("CronJob".to_string());
        row.peer_workload_name = Some("cmangos-backup".to_string());
        row.peer_resolved_at = Some(
            "2026-09-03T05:00:00.201118"
                .parse::<chrono::NaiveDateTime>()
                .unwrap(),
        );
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["peer_kind"], "pod");
        assert_eq!(v["peer_workload_kind"], "CronJob");
        assert_eq!(v["peer_resolved_at"], "2026-09-03T05:00:00.201118");
        // Round-trips through the same struct (consumers may echo rows).
        let back: PodTraffic = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.peer_name.as_deref(),
            Some("cmangos-backup-29271840-x7k2p")
        );
    }

    // ---- started_at (v4) ------------------------------------------

    fn ts(s: &str) -> chrono::NaiveDateTime {
        s.parse().unwrap()
    }

    #[test]
    fn started_at_is_derived_from_status_start_time() {
        let manifest = serde_json::json!({
            "metadata": {"uid": "abc"},
            "status": {"startTime": "2026-08-04T09:12:41Z", "phase": "Running"}
        });
        assert_eq!(
            resolve_started_at(None, Some(&manifest)),
            Some(ts("2026-08-04T09:12:41"))
        );
        // Offsets are normalised to UTC like every stored timestamp.
        let manifest = serde_json::json!({"status": {"startTime": "2026-08-04T11:12:41+02:00"}});
        assert_eq!(
            resolve_started_at(None, Some(&manifest)),
            Some(ts("2026-08-04T09:12:41"))
        );
    }

    #[test]
    fn started_at_prefers_a_posted_value_and_tolerates_absence() {
        let manifest = serde_json::json!({"status": {"startTime": "2026-08-04T09:12:41Z"}});
        assert_eq!(
            resolve_started_at(Some(ts("2026-01-01T00:00:00")), Some(&manifest)),
            Some(ts("2026-01-01T00:00:00"))
        );
        assert_eq!(resolve_started_at(None, None), None);
        // Pending pod: status without startTime yet.
        let pending = serde_json::json!({"status": {"phase": "Pending"}});
        assert_eq!(resolve_started_at(None, Some(&pending)), None);
        // Already-compacted manifest (no status at all).
        let compacted = serde_json::json!({"metadata": {"labels": {}}});
        assert_eq!(resolve_started_at(None, Some(&compacted)), None);
        // Garbage is dropped, never a 500.
        let bad = serde_json::json!({"status": {"startTime": "last tuesday"}});
        assert_eq!(resolve_started_at(None, Some(&bad)), None);
    }

    #[test]
    fn pod_detail_accepts_payload_without_started_at_and_serialises_it() {
        // Old controller: key absent ⇒ None, no 400.
        let json = r#"{"pod_name":"web-1","pod_ip":"10.42.3.5","pod_namespace":"prod",
            "pod_obj":null,"time_stamp":"2026-08-31T00:00:00","node_name":"node-a",
            "is_dead":false,"pod_identity":null,"workload_selector_labels":null}"#;
        let got: PodDetail = serde_json::from_str(json).unwrap();
        assert!(got.started_at.is_none());
        // On the wire it is always present: null or naive UTC.
        let v = serde_json::to_value(&got).unwrap();
        assert!(v["started_at"].is_null());
        let mut pod = got;
        pod.started_at = Some(ts("2026-08-04T09:12:41"));
        let v = serde_json::to_value(&pod).unwrap();
        assert_eq!(v["started_at"], "2026-08-04T09:12:41");
    }
}

/// Upsert one node's coarse environment facts (see NodeFact). Called by
/// the controller at startup and every half hour; the telemetry check-in aggregates the
/// table. Light validation only — the version service re-whitelists
/// every value before anything is recorded upstream.
#[post(
    "/node/facts",
    wrap = "::actix_web::middleware::from_fn(crate::auth::authorize)"
)]
pub async fn add_node_facts(
    pool: web::Data<DbPool>,
    agent: Agent,
    form: web::Json<crate::NodeFact>,
) -> Result<HttpResponse, Error> {
    let fact = form.into_inner();
    if fact.node_name.trim().is_empty() {
        return Ok(HttpResponse::BadRequest().body("node_name must not be empty"));
    }
    // Enum fields are short fixed strings; anything oversized is junk
    // (the broker API is in-cluster but unauthenticated by default).
    let fields = [
        &fact.node_name,
        &fact.provider,
        &fact.distro,
        &fact.cni,
        &fact.ip_family,
        &fact.node_os,
    ];
    if fields.iter().any(|f| f.len() > 253) {
        return Ok(HttpResponse::BadRequest().body("field too long"));
    }
    // Same guard for the optional enforcement enum. Not in `fields`
    // above only because it is an Option; the read path clamps it to a
    // whitelist regardless, but rejecting junk at ingest keeps the
    // stored row honest.
    if [&fact.policy_enforcement, &fact.policy_agent]
        .into_iter()
        .flatten()
        .any(|v| v.len() > 253)
    {
        return Ok(HttpResponse::BadRequest().body("field too long"));
    }
    agent.admit(&pool, || About::node(&fact.node_name)).await?;
    web::block(move || -> Result<(), DbError> {
        use schema::node_facts::dsl::*;
        let mut conn = pool.get()?;
        diesel::insert_into(node_facts)
            .values(&fact)
            .on_conflict(node_name)
            .do_update()
            .set(&fact)
            .execute(&mut conn)?;
        Ok(())
    })
    .await?
    .map_err(crate::db_error_response)?;
    debug!("node facts upserted");
    Ok(HttpResponse::Ok().json(()))
}

#[cfg(test)]
mod present_services_tests {
    use super::*;

    #[test]
    #[ignore = "needs KG_TEST_DATABASE_URL"]
    fn live_database_a_deleted_service_goes() {
        use diesel::connection::SimpleConnection;
        use diesel_migrations::MigrationHarness;
        const MIGRATIONS: diesel_migrations::EmbeddedMigrations =
            diesel_migrations::embed_migrations!("db/migrations");
        let url = std::env::var("KG_TEST_DATABASE_URL").expect("set KG_TEST_DATABASE_URL");
        let mut conn = PgConnection::establish(&url).expect("connect");
        conn.run_pending_migrations(MIGRATIONS).expect("migrations");
        conn.test_transaction::<_, DbError, _>(|conn| {
            conn.batch_execute(
                "DELETE FROM svc_details; \
                 INSERT INTO svc_details (svc_ip, svc_name, svc_namespace, time_stamp) VALUES \
                 ('10.96.7.1', 'stays', 'a', timezone('UTC', now()) - interval '1 day'), \
                 ('fd00::7', 'stays', 'a', timezone('UTC', now()) - interval '1 day'), \
                 ('10.96.7.2', 'gone', 'a', timezone('UTC', now()) - interval '1 day'), \
                 ('10.96.7.3', 'new', 'a', timezone('UTC', now()) - interval '4 minutes')",
            )?;
            let present = ["10.96.7.1".to_string(), "fd00:0::7".to_string()];
            assert_eq!(remove_absent_services(conn, &present)?, 1);
            use schema::svc_details::dsl as d;
            let left: Vec<String> = d::svc_details
                .select(d::svc_ip)
                .order(d::svc_ip)
                .load(conn)?;
            assert_eq!(left, ["10.96.7.1", "10.96.7.3", "fd00::7"]);
            Ok(())
        });
    }
}
