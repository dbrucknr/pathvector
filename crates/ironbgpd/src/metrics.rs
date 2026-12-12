// crates/ironbgpd/src/metrics.rs — Prometheus instrumentation.
//
// Metrics exposed at `GET /metrics` on `[daemon] metrics_address:metrics_port`
// (loopback unless configured; see `metrics_endpoint`):
//
//   Gauges
//     ironbgpd_bgp_session_up{peer}                              — 1 while established
//     ironbgpd_bgp_session_established_timestamp_seconds{peer}   — Unix timestamp of last establishment
//     ironbgpd_bgp_adj_rib_in_prefixes{peer}                     — routes received from peer
//     ironbgpd_bgp_adj_rib_out_prefixes{peer}                    — routes advertised to peer
//     ironbgpd_bgp_loc_rib_prefixes{afi}                         — best-path routes in Loc-RIB
//     ironbgpd_bgp_originated_routes{afi}                        — self-originated routes present in Loc-RIB
//     ironbgpd_bgp_fib_routes_installed{afi}                     — routes currently installed in the kernel FIB
//     ironbgpd_bgp_fib_routes_uninstalled{afi}                   — selected routes the kernel does not hold
//     ironbgpd_bgp_fib_routes_blocked{afi}                       — of those, ones another source's route stands in the way of
//     ironbgpd_bgp_fib_journal_failing                           — 1 while the route journal cannot be written
//     ironbgpd_sessions_held                                     — 1 while BGP sessions are held for the controller's replay
//                                                                      (no series when `replay_timeout` is off)
//     ironbgpd_replay_incomplete                                 — 1 from the start of the hold until `CompleteReplay`: while
//                                                                      it is 1, End-of-RIB is withheld (ADR-062). With
//                                                                      sessions_held 0, the replay timeout started the sessions
//                                                                      and the daemon is still waiting (no series when
//                                                                      `replay_timeout` is off)
//     ironbgpd_replay_incomplete_seconds                         — how long it has waited for `CompleteReplay`, from the start
//                                                                      of the hold; 0 once it came. Refreshed each heartbeat
//     ironbgpd_bgp_ipv6_next_hop_missing{peer}                    — 1 while the session is established with IPv6 unicast and
//                                                                      this daemon has no IPv6 next hop to give the peer
//                                                                      (ADR-076): IPv6 routes that need one are not sent to it
//     ironbgpd_rpki_answer_records                               — the most records one answer from the RTR cache has
//                                                                      staged since the daemon started (ADR-077): completed
//                                                                      answers, and an unfinished one when it crossed three
//                                                                      quarters of the limit or was refused. Refreshed each
//                                                                      heartbeat; no series without `[daemon.rpki]`
//     ironbgpd_rpki_answer_records_limit                         — `[daemon.rpki] max_answer_records`, the most one answer
//                                                                      may carry. Alert on answer_records / limit >= 0.75
//     ironbgpd_bgp_outbound_pending_prefixes{peer, afi}           — prefixes owed to the Established session, not yet
//                                                                      handed to its UPDATE queue (#281)
//     ironbgpd_bgp_outbound_oldest_pending_seconds{peer, afi}     — how long the oldest of them has waited (0 if none);
//                                                                      refreshed at each pump and heartbeat
//     ironbgpd_watch_routes_pending_prefixes                     — prefixes changed and not yet sent to `WatchRoutes`
//                                                                      subscribers, summed over them (ADR-083): the backlog
//                                                                      of slow watch clients. Each is bounded by twice the
//                                                                      table, however fast it changes
//     ironbgpd_bgp_outbound_walk_prefixes_walked{peer, afi}       — prefixes the session's current pass over the table
//                                                                      (initial update, refresh, re-evaluation) has visited
//     ironbgpd_bgp_outbound_walk_prefixes_remaining{peer, afi}    — about how many it has left (table size now less
//                                                                      visited); both 0 while no pass is under way
//
//   Histograms (control-plane stall instrumentation — PRODUCTION_READINESS.md PR-1)
//     ironbgpd_state_lock_wait_seconds{kind}                     — time queued for the DaemonState lock
//     ironbgpd_state_lock_hold_seconds{kind}                     — time the guard was held; kind names the call site
//                                                                      (event_batch|rpki_reeval|rpki_install|fib_change|fib_recompute|gr_deadline|
//                                                                       selection_deferral|max_prefix_idle|mrai|outbound_pump|
//                                                                       outbound_heartbeat|grpc_* writes|grpc_read_* reads);
//                                                                      buckets from 50 µs to 30 s, finer around a few ms.
//                                                                      A management batch is one sample per hold
//                                                                      (grpc_originate_batch, grpc_withdraw_batch, and
//                                                                      grpc_originate_batch_check reads; ADR-064), so the
//                                                                      count is its holds and each sample one hold's time
//     ironbgpd_originated_store_journal_wait_seconds{kind}       — with the originated-route store on, how long a single
//                                                                      change waited for the store's journal before it was
//                                                                      written (kind: grpc_originate|grpc_withdraw). A batch
//                                                                      holds the journal one hold at a time, so this is at
//                                                                      most one batch hold and its store write (#523)
//     ironbgpd_event_loop_batch_events                           — events coalesced under one `event_batch` lock hold
//     ironbgp_session_event_send_blocked_seconds{peer}           — how long a session's events waited for room in its full
//                                                                      event channel. The task is not parked: it holds the events,
//                                                                      stops reading the peer and keeps its timers (KEEPALIVEs
//                                                                      continue). One sample per episode (count = times blocked;
//                                                                      absent while never blocked)
//     ironbgp_session_keepalive_lateness_seconds{peer}           — how long past due the keepalive timer was serviced
//     ironbgpd_bgp_initial_export_seconds{peer, afi}              — Established to End-of-RIB sent: the initial dump
//                                                                      (RFC 4724 §2), deferral included (§4.1)
//
//   Health (see `supervision`)
//     ironbgpd_health_ready                       — gauge, 1 while `/readyz` would pass
//     ironbgpd_health_degraded{reason}            — gauge, 1 while that optional impairment holds
//     ironbgpd_health_unmet_requirement{reason}   — gauge, 1 while that requirement is unmet (not ready)
//     ironbgpd_task_failures_total{task}          — counter, long-lived tasks lost
//     ironbgpd_task_restarts_total{task}          — counter, lost tasks replaced (only peer_session: ADR-032)
//
//   Counters
//     ironbgpd_bgp_sessions_established_total{peer}
//     ironbgpd_bgp_sessions_terminated_total{peer, reason}       — reason: unclean|notification|notification_sent|
//                                                                      operator_stop|send_hold_timer_expired
//                                                                      (`termination_reason_label`)
//     ironbgpd_bgp_updates_received_total{peer}
//     ironbgpd_bgp_updates_sent_total{peer}                       — UPDATEs handed to the session, End-of-RIB excluded:
//                                                                      the send progress of a dump
//     ironbgpd_bgp_outbound_queue_full_total{peer}                — times work was left waiting for room in the session's
//                                                                      UPDATE queue (back-pressure, not an error)
//     ironbgpd_bgp_fib_write_failures_total{afi, op}             — op: install|blackhole|withdraw|withdraw_blackhole
//     ironbgpd_bgp_import_policy_rejected_total{peer}            — routes rejected by import policy (excludes RFC 7999 BLACKHOLE)
//     ironbgpd_bgp_unnegotiated_family_discarded_total{peer, family, kind}
//                                                                    — parts of received UPDATEs discarded because their
//                                                                      address family was not negotiated (ADR-057): one per
//                                                                      NLRI/Withdrawn Routes field, MP_REACH_NLRI,
//                                                                      MP_UNREACH_NLRI or End-of-RIB. family: ipv4_unicast|
//                                                                      ipv6_unicast|ipv4_multicast|ipv6_multicast|other;
//                                                                      kind: announcement|withdrawal|end_of_rib
//     ironbgpd_bgp_gr_stale_routes_removed_total{peer, family, reason}
//                                                                    — Graceful Restart stale routes deleted because the peer
//                                                                      did not refresh them: reason end_of_rib (RFC 4724 §4.2,
//                                                                      still stale at the family's End-of-RIB) or stale_timer
//                                                                      (RFC 8538 §4.1). family: ipv4_unicast|ipv6_unicast.
//                                                                      No series until a route is removed
//     ironbgpd_sidecar_write_failures_total                      — AddPeer/RemovePeer changes that were not saved
//     ironbgpd_single_change_waited_past_one_hold_total{kind}    — single changes that waited for the originated-route
//                                                                      store's journal through more than one hold of a batch,
//                                                                      which the design rules out (#523); each is also logged
//                                                                      at WARN. No series until one does
//     ironbgpd_grpc_requests_too_large_total{method}             — management requests refused, before the method ran,
//                                                                      for being over the 4 MiB request limit
//                                                                      (`grpc::MAX_REQUEST_BYTES`, ADR-061); method is the
//                                                                      RPC's path, e.g. /ironbgp.v1.OriginationService/
//                                                                      OriginateRoutes. No series until one is refused
//     ironbgpd_watch_lagged_total{stream}                        — watch streams ended with DATA_LOSS for falling behind;
//                                                                      stream: peers (`WatchPeers`, 1024 events). `WatchRoutes`
//                                                                      does not lag (ADR-083). No series until one does
//     ironbgpd_replay_timeouts_total                             — replay holds ended by `replay_timeout` rather than
//                                                                      `CompleteReplay`: sessions started, End-of-RIB withheld
//     ironbgp_session_event_backlog_resets_total{peer}           — sessions reset (Cease / Out of Resources) because their
//                                                                      events were not being consumed (64 held)
//     ironbgp_session_send_hold_expired_total{peer}              — sessions closed by the RFC 9687 SendHoldTimer
//     ironbgp_session_open_refused_total{peer, reason}           — peer OPENs refused with an OPEN Message Error; reason:
//                                                                      the subcode, e.g. role_mismatch (RFC 9234 §4.2)
//     ironbgp_session_close_drain_expired_total{peer}            — retired sessions whose peer had not ended the connection
//                                                                      by the close deadline (ADR-058)
//     ironbgp_session_automatic_restarts_stopped_total{peer}     — sessions left down by the RFC 4486 §4 bound on automatic
//                                                                      restarts (ADR-023)
//
// Cardinality note: series are keyed by peer IP and are never removed, only
// zeroed, when a peer is deconfigured (RemovePeer). For a static peer set
// (the common case — transit/blackhole upstreams rarely change) this is a
// non-issue. For deployments that add/remove peers frequently via the
// dynamic-peer gRPC API, this means the Prometheus registry accumulates one
// stale zeroed series per removed peer for the lifetime of the process. See
// TODO.md for the tracked follow-up (prune series on RemovePeer).
//
// Registration note: every gauge/counter above is created lazily — the first
// time a peer's label value is used. A peer that is *configured* but never
// reaches Established therefore has no series at all (not even
// `session_up=0`), which is indistinguishable from an unconfigured peer on a
// dashboard. `register_peer` (below) pre-creates the peer-state gauges at
// zero so a configured-but-never-established peer is still visible.

use std::net::{IpAddr, SocketAddr};

use ironbgp_session::transport::TerminationReason;
use metrics_exporter_prometheus::{
    BuildError, ExporterFuture, Matcher, PrometheusBuilder, PrometheusRecorder,
};

use crate::metrics_endpoint::MetricsEndpoint;
use crate::supervision::{
    Task,
    health::{Condition, Reason, Report},
};

/// Bucket upper bounds (seconds) for every `*_seconds` histogram.
const LATENCY_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Bucket upper bounds (seconds) for the state lock's hold and wait times:
/// finer than [`LATENCY_BUCKETS`] around the few milliseconds a pump may hold
/// it (#281, `outbound_queue::HOLD_TIME`), so a bound can be read off them.
const LOCK_BUCKETS: &[f64] = &[
    0.000_05, 0.0001, 0.000_25, 0.0005, 0.001, 0.002, 0.003, 0.004, 0.005, 0.0075, 0.01, 0.015,
    0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Bucket upper bounds (seconds) for the time to send an initial table: from
/// an empty table to millions of routes to a slow peer.
const EXPORT_BUCKETS: &[f64] = &[
    0.01, 0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0, 3600.0,
];

/// Bucket upper bounds for the event-loop batch-size histogram (events
/// coalesced under one write-lock hold). The channel into the loop holds 256.
const BATCH_BUCKETS: &[f64] = &[
    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0,
];

/// Install the Prometheus recorder and bind the HTTP scrape listener, which
/// serves once the returned future is polled. The caller spawns it and watches
/// it: `PrometheusBuilder::install` would spawn it with no handle.
///
/// Must be called from within a Tokio runtime. A failure here degrades the
/// daemon rather than crashing it: BGP session management and route
/// propagation do not depend on metrics being available.
///
/// # Errors
///
/// Returns an error if the recorder has already been installed (only one
/// recorder may be installed per process) or if binding to the endpoint's
/// address fails (e.g. already in use, or insufficient privilege for a low
/// port number).
pub(crate) fn install(endpoint: MetricsEndpoint) -> Result<ExporterFuture, BuildError> {
    let (recorder, exporter) = build(endpoint.bind())?;
    metrics::set_global_recorder(recorder)?;
    endpoint.announce();
    Ok(exporter)
}

fn build(bind: SocketAddr) -> Result<(PrometheusRecorder, ExporterFuture), BuildError> {
    PrometheusBuilder::new()
        .with_http_listener(bind)
        // Without explicit buckets the exporter renders histograms as
        // summaries (client-side quantiles), which cannot be aggregated across
        // peers or scrapes. The PR-1 latency histograms need real buckets so
        // `histogram_quantile()` works; the range spans 100 µs (an idle lock
        // hold) to 30 s (far past any BGP hold time).
        .set_buckets_for_metric(Matcher::Suffix("_seconds".to_string()), LATENCY_BUCKETS)?
        .set_buckets_for_metric(
            Matcher::Full("ironbgpd_event_loop_batch_events".to_string()),
            BATCH_BUCKETS,
        )?
        // A full match wins over the `_seconds` suffix above.
        .set_buckets_for_metric(
            Matcher::Full("ironbgpd_bgp_initial_export_seconds".to_string()),
            EXPORT_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("ironbgpd_state_lock_hold_seconds".to_string()),
            LOCK_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("ironbgpd_state_lock_wait_seconds".to_string()),
            LOCK_BUCKETS,
        )?
        .build()
}

/// Creates the task-failure counters at zero, so an alert on an increase sees
/// the first failure.
pub fn init_task_failures() {
    for task in Task::ALL {
        metrics::counter!("ironbgpd_task_failures_total", "task" => task.label()).increment(0);
    }
    metrics::counter!("ironbgpd_task_restarts_total", "task" => Task::PeerSession.label())
        .increment(0);
}

/// Counts the loss of a long-lived task.
pub fn on_task_failure(task: Task) {
    metrics::counter!("ironbgpd_task_failures_total", "task" => task.label()).increment(1);
}

/// Counts the replacement of a lost task.
pub fn on_task_restart(task: Task) {
    metrics::counter!("ironbgpd_task_restarts_total", "task" => task.label()).increment(1);
}

/// Sets the health gauges from `report`.
pub fn publish_health(report: &Report) {
    metrics::gauge!("ironbgpd_health_ready").set(f64::from(u8::from(report.ready)));
    for condition in Condition::ALL {
        let reason = condition.code();
        let holds =
            |reasons: &[Reason]| f64::from(u8::from(reasons.iter().any(|r| r.reason == reason)));
        metrics::gauge!("ironbgpd_health_degraded", "reason" => reason)
            .set(holds(&report.degraded));
        metrics::gauge!("ironbgpd_health_unmet_requirement", "reason" => reason)
            .set(holds(&report.not_ready));
    }
}

/// Pre-creates the peer-state gauges at zero so a configured peer that never
/// reaches Established is still visible on a dashboard (as "down"), rather
/// than having no series at all until its first Established/Terminated
/// event. Call once per peer, after `install` — at daemon startup for every
/// statically-configured peer, and from the dynamic-peer `AddPeer` handler,
/// before that peer's session task is spawned (so there is no session yet
/// that could have already set `session_up` to a nonzero value).
pub fn register_peer(peer: IpAddr) {
    let p = peer.to_string();
    metrics::gauge!("ironbgpd_bgp_session_up", "peer" => p.clone()).set(0.0_f64);
    metrics::gauge!("ironbgpd_bgp_adj_rib_in_prefixes", "peer" => p.clone()).set(0.0_f64);
    metrics::gauge!("ironbgpd_bgp_adj_rib_out_prefixes", "peer" => p).set(0.0_f64);
}

/// Whether BGP sessions are being held until the controller has replayed
/// (`[daemon] replay_timeout`). No series when that is off.
pub fn set_sessions_held(held: bool) {
    metrics::gauge!("ironbgpd_sessions_held").set(if held { 1.0_f64 } else { 0.0 });
}

/// Whether the daemon is waiting for `CompleteReplay`, and for how long
/// (`None` once it came). While it waits, End-of-RIB is withheld (ADR-062).
pub fn set_replay_incomplete(waited: Option<std::time::Duration>) {
    metrics::gauge!("ironbgpd_replay_incomplete").set(if waited.is_some() { 1.0_f64 } else { 0.0 });
    metrics::gauge!("ironbgpd_replay_incomplete_seconds")
        .set(waited.map_or(0.0, |d| d.as_secs_f64()));
}

/// The most records one answer from the RTR cache has staged, and the bound
/// on one (ADR-077). Published by the heartbeat from the client's status.
#[allow(clippy::cast_precision_loss)]
pub fn set_rpki_answer_records(largest: usize, limit: usize) {
    metrics::gauge!("ironbgpd_rpki_answer_records").set(largest as f64);
    metrics::gauge!("ironbgpd_rpki_answer_records_limit").set(limit as f64);
}

/// Publishes the replay-timeout counter before it has anything to count.
pub fn register_replay_timeouts() {
    metrics::counter!("ironbgpd_replay_timeouts_total").increment(0);
}

/// Held sessions were started because no `CompleteReplay` came in time. Their
/// End-of-RIB still waits for it.
pub fn on_replay_timeout() {
    metrics::counter!("ironbgpd_replay_timeouts_total").increment(1);
}

/// A management request was refused before its method ran, for being larger
/// than the daemon takes. `method` is the RPC's path.
pub fn on_grpc_request_too_large(method: &str) {
    metrics::counter!("ironbgpd_grpc_requests_too_large_total", "method" => method.to_owned())
        .increment(1);
}

/// A dynamic-peer change is in effect but could not be saved.
pub fn on_sidecar_write_failure() {
    metrics::counter!("ironbgpd_sidecar_write_failures_total").increment(1);
}

pub fn on_update_sent(peer: IpAddr) {
    metrics::counter!("ironbgpd_bgp_updates_sent_total", "peer" => peer.to_string()).increment(1);
}

/// A `WatchRoutes` subscriber's pending prefixes went from `before` to
/// `after` (ADR-083).
#[allow(clippy::cast_precision_loss)]
pub fn add_watch_routes_pending(before: usize, after: usize) {
    if before == after {
        return;
    }
    let gauge = metrics::gauge!("ironbgpd_watch_routes_pending_prefixes");
    if after > before {
        gauge.increment((after - before) as f64);
    } else {
        gauge.decrement((before - after) as f64);
    }
}

/// A watch stream ended with `DATA_LOSS` for falling behind.
pub fn on_watch_lagged(stream: &'static str) {
    metrics::counter!("ironbgpd_watch_lagged_total", "stream" => stream).increment(1);
}

/// What `peer`'s session is still owed in `afi`: `pending` prefixes, the
/// oldest of them marked `oldest_seconds` ago.
#[allow(clippy::cast_precision_loss)]
pub fn set_outbound_pending(peer: IpAddr, afi: &'static str, pending: usize, oldest_seconds: f64) {
    let p = peer.to_string();
    metrics::gauge!("ironbgpd_bgp_outbound_pending_prefixes", "peer" => p.clone(), "afi" => afi)
        .set(pending as f64);
    metrics::gauge!("ironbgpd_bgp_outbound_oldest_pending_seconds", "peer" => p, "afi" => afi)
        .set(oldest_seconds);
}

/// Where `peer`'s session's pass over the `afi` table is (#281): `walked`
/// prefixes visited, about `remaining` left (the table's size now, less what
/// was visited). Both 0 while no pass is under way.
#[allow(clippy::cast_precision_loss)]
pub fn set_outbound_walk(peer: IpAddr, afi: &'static str, walked: usize, remaining: usize) {
    let p = peer.to_string();
    metrics::gauge!("ironbgpd_bgp_outbound_walk_prefixes_walked", "peer" => p.clone(), "afi" => afi)
        .set(walked as f64);
    metrics::gauge!("ironbgpd_bgp_outbound_walk_prefixes_remaining", "peer" => p, "afi" => afi)
        .set(remaining as f64);
}

/// `peer`'s session owes nothing: it has ended, or has just begun.
pub fn clear_outbound(peer: IpAddr) {
    for afi in ["ipv4", "ipv6"] {
        set_outbound_pending(peer, afi, 0, 0.0);
        set_outbound_walk(peer, afi, 0, 0);
    }
}

/// Work for `peer` was left waiting for room in its session's UPDATE queue.
pub fn on_outbound_queue_full(peer: IpAddr) {
    metrics::counter!("ironbgpd_bgp_outbound_queue_full_total", "peer" => peer.to_string())
        .increment(1);
}

/// `peer`'s session was sent End-of-RIB for `afi`, `elapsed` after it was
/// Established.
pub fn on_initial_export_complete(peer: IpAddr, afi: &'static str, elapsed: std::time::Duration) {
    metrics::histogram!(
        "ironbgpd_bgp_initial_export_seconds",
        "peer" => peer.to_string(),
        "afi" => afi
    )
    .record(elapsed.as_secs_f64());
}

pub fn on_session_established(peer: IpAddr) {
    let p = peer.to_string();
    metrics::counter!("ironbgpd_bgp_sessions_established_total", "peer" => p.clone()).increment(1);
    metrics::gauge!("ironbgpd_bgp_session_up", "peer" => p.clone()).set(1.0_f64);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    metrics::gauge!(
        "ironbgpd_bgp_session_established_timestamp_seconds",
        "peer" => p
    )
    .set(ts);
}

/// Whether `peer`'s established session negotiated IPv6 unicast without an
/// IPv6 next hop of ours to send it (ADR-076).
pub fn set_ipv6_next_hop_missing(peer: IpAddr, missing: bool) {
    metrics::gauge!("ironbgpd_bgp_ipv6_next_hop_missing", "peer" => peer.to_string())
        .set(if missing { 1.0_f64 } else { 0.0 });
}

/// The `reason` label of `ironbgpd_bgp_sessions_terminated_total`, which
/// logs that report a session's end also use.
#[must_use]
pub fn termination_reason_label(reason: &TerminationReason) -> &'static str {
    match reason {
        TerminationReason::Unclean => "unclean",
        TerminationReason::Notification(_) => "notification",
        TerminationReason::NotificationSent(_) => "notification_sent",
        TerminationReason::OperatorStop => "operator_stop",
        // RFC 9687 §7: report the reason in operational state.
        TerminationReason::SendHoldTimerExpired => "send_hold_timer_expired",
    }
}

pub fn on_session_terminated(peer: IpAddr, reason: &TerminationReason) {
    let p = peer.to_string();
    let reason_label = termination_reason_label(reason);
    metrics::counter!(
        "ironbgpd_bgp_sessions_terminated_total",
        "peer" => p.clone(),
        "reason" => reason_label
    )
    .increment(1);
    metrics::gauge!("ironbgpd_bgp_session_up", "peer" => p.clone()).set(0.0_f64);
    // Zero out per-peer RIB gauges so they don't show stale values.
    metrics::gauge!("ironbgpd_bgp_adj_rib_in_prefixes", "peer" => p.clone()).set(0.0_f64);
    metrics::gauge!("ironbgpd_bgp_adj_rib_out_prefixes", "peer" => p).set(0.0_f64);
    set_ipv6_next_hop_missing(peer, false);
}

pub fn on_route_update(peer: IpAddr) {
    metrics::counter!("ironbgpd_bgp_updates_received_total", "peer" => peer.to_string())
        .increment(1);
}

// Route/prefix counts are RIB sizes (well under 2^52), so the usize -> f64
// casts below never lose precision; Prometheus gauges are f64 by wire format.
//
// The RIB size gauges are set where the state they report changes, not by the
// code paths that happen to change it: those include the event loop, its
// timers, the outbound pump and every management call, and a path that forgot
// to refresh a gauge left it stale (#459).

/// A configured peer's Adj-RIB-In and Adj-RIB-Out gauges, kept by
/// `DaemonState` from the peer's first count until it is removed (#522).
///
/// `sync_received` and `sync_advertised` set these on every change, for every
/// peer a propagation pass looks at (#459). Looking a gauge up by name for
/// each set formats the peer's address and searches the registry: about 3 %
/// of the daemon's CPU taking in eight full tables. A handle's set is one
/// atomic store.
///
/// A handle writes to the recorder installed when it was made, so one is made
/// at the peer's first count, which comes after the recorder is installed at
/// startup, and dropped when the peer is removed: a peer added again gets new
/// ones.
pub struct PeerRibGauges {
    adj_rib_in: metrics::Gauge,
    adj_rib_out: metrics::Gauge,
}

impl PeerRibGauges {
    pub fn new(peer: IpAddr) -> Self {
        let p = peer.to_string();
        Self {
            adj_rib_in: metrics::gauge!("ironbgpd_bgp_adj_rib_in_prefixes", "peer" => p.clone()),
            adj_rib_out: metrics::gauge!("ironbgpd_bgp_adj_rib_out_prefixes", "peer" => p),
        }
    }

    /// As [`set_adj_rib_in`].
    #[allow(clippy::cast_precision_loss)]
    pub fn set_adj_rib_in(&self, prefixes: usize) {
        self.adj_rib_in.set(prefixes as f64);
    }

    /// As [`set_adj_rib_out`].
    #[allow(clippy::cast_precision_loss)]
    pub fn set_adj_rib_out(&self, prefixes: usize) {
        self.adj_rib_out.set(prefixes as f64);
    }
}

/// Sets `peer`'s Adj-RIB-In gauge. Called only from
/// `DaemonState::sync_received`, the one place the per-peer count the
/// management API reports is derived, so the two cannot disagree: through the
/// peer's [`PeerRibGauges`], or here for an address that is not a configured
/// peer.
#[allow(clippy::cast_precision_loss)]
pub fn set_adj_rib_in(peer: IpAddr, prefixes: usize) {
    metrics::gauge!("ironbgpd_bgp_adj_rib_in_prefixes", "peer" => peer.to_string())
        .set(prefixes as f64);
}

/// Sets `peer`'s Adj-RIB-Out gauge. Called only from
/// `DaemonState::sync_advertised`, as [`set_adj_rib_in`].
#[allow(clippy::cast_precision_loss)]
pub fn set_adj_rib_out(peer: IpAddr, prefixes: usize) {
    metrics::gauge!("ironbgpd_bgp_adj_rib_out_prefixes", "peer" => peer.to_string())
        .set(prefixes as f64);
}

/// Sets the Loc-RIB size gauges. Called from `DaemonState::flush_pending`,
/// which every write that can change the Loc-RIB ends with, and once at
/// startup.
#[allow(clippy::cast_precision_loss)]
pub fn set_loc_rib_sizes(loc_rib_v4: usize, loc_rib_v6: usize) {
    metrics::gauge!("ironbgpd_bgp_loc_rib_prefixes", "afi" => "ipv4").set(loc_rib_v4 as f64);
    metrics::gauge!("ironbgpd_bgp_loc_rib_prefixes", "afi" => "ipv6").set(loc_rib_v6 as f64);
}

/// Update the self-originated route count after an origination or withdrawal
/// batch. Call with the current `.len()` of `rib.originated_routes` /
/// `rib.originated_routes_v6` — always an absolute `set()`, not a delta, since
/// the exact count is already known at every call site in
/// `daemon/origination.rs`. Also pre-set to `(0, 0)` at daemon startup
/// (alongside `set_loc_rib_sizes(0, 0)`) so a daemon that has
/// originated nothing shows a real `0`, not a missing series.
#[allow(clippy::cast_precision_loss)]
pub fn update_originated_routes(originated_v4: usize, originated_v6: usize) {
    metrics::gauge!("ironbgpd_bgp_originated_routes", "afi" => "ipv4").set(originated_v4 as f64);
    metrics::gauge!("ironbgpd_bgp_originated_routes", "afi" => "ipv6").set(originated_v6 as f64);
}

/// Kernel FIB write operation, used only to label
/// `ironbgpd_bgp_fib_write_failures_total` and to select the sign of the
/// `ironbgpd_bgp_fib_routes_installed` adjustment in `on_fib_write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FibOp {
    Install,
    /// An install over a route the writer already has in the kernel.
    Replace,
    Blackhole,
    Withdraw,
    /// A withdrawal that makes sure no route is left where the writer had
    /// none installed.
    Clear,
    WithdrawBlackhole,
}

impl FibOp {
    fn label(self) -> &'static str {
        match self {
            FibOp::Install | FibOp::Replace => "install",
            FibOp::Blackhole => "blackhole",
            FibOp::Withdraw | FibOp::Clear => "withdraw",
            FibOp::WithdrawBlackhole => "withdraw_blackhole",
        }
    }

    /// +1 for routes that add a kernel FIB entry, -1 for routes that remove one.
    fn gauge_delta(self) -> f64 {
        match self {
            FibOp::Install | FibOp::Blackhole => 1.0,
            FibOp::Withdraw | FibOp::WithdrawBlackhole => -1.0,
            FibOp::Replace | FibOp::Clear => 0.0,
        }
    }
}

/// Pre-set `ironbgpd_bgp_fib_routes_installed{afi}` to `0` at daemon
/// startup, matching `set_loc_rib_sizes`/`update_originated_routes`'s "always a
/// real zero, never a missing series" convention — otherwise the gauge stays
/// entirely absent until the first successful `on_fib_write` call, which is
/// indistinguishable on a dashboard from "never checked."
///
/// This reflects only *this process's* FIB bookkeeping since startup; it does
/// not reconcile against any kernel FIB state a prior ironbgpd process may
/// have left behind (see TODO.md's documented external-reconciliation gap).
pub fn init_fib_routes_installed() {
    metrics::gauge!("ironbgpd_bgp_fib_routes_installed", "afi" => "ipv4").set(0.0);
    metrics::gauge!("ironbgpd_bgp_fib_routes_installed", "afi" => "ipv6").set(0.0);
    set_fib_routes_uninstalled("ipv4", 0);
    set_fib_routes_uninstalled("ipv6", 0);
    set_fib_routes_blocked("ipv4", 0);
    set_fib_routes_blocked("ipv6", 0);
    set_fib_journal_failing(false);
}

/// Set `ironbgpd_bgp_fib_journal_failing`: 1 while kernel routes are not
/// being changed because the change cannot be recorded.
pub fn set_fib_journal_failing(failing: bool) {
    metrics::gauge!("ironbgpd_bgp_fib_journal_failing").set(f64::from(u8::from(failing)));
}

/// Set `ironbgpd_bgp_fib_routes_blocked{afi}`: routes not installed because
/// another route holds their prefix at `fib_metric`.
#[allow(clippy::cast_precision_loss)]
pub fn set_fib_routes_blocked(afi: &'static str, count: usize) {
    metrics::gauge!("ironbgpd_bgp_fib_routes_blocked", "afi" => afi).set(count as f64);
}

/// Set `ironbgpd_bgp_fib_routes_uninstalled{afi}`: unicast routes the
/// decision process selected that the kernel does not hold, because their
/// `NEXT_HOP` did not resolve or the kernel refused them.
#[allow(clippy::cast_precision_loss)]
pub fn set_fib_routes_uninstalled(afi: &'static str, count: usize) {
    metrics::gauge!("ironbgpd_bgp_fib_routes_uninstalled", "afi" => afi).set(count as f64);
}

/// Records the outcome of one kernel FIB write from `fib::process_batch`.
///
/// On success, adjusts `ironbgpd_bgp_fib_routes_installed{afi}` by +1
/// (install/blackhole) or -1 (withdraw/withdraw_blackhole) — this gauge
/// tracks actual kernel FIB state, as opposed to `loc_rib_prefixes`, which
/// tracks intended state; persistent divergence between the two is itself a
/// meaningful signal (the kernel is not converging with Loc-RIB). On failure,
/// increments `ironbgpd_bgp_fib_write_failures_total{afi, op}` and leaves
/// the gauge untouched — nothing actually changed in the kernel.
#[allow(clippy::cast_precision_loss)]
pub fn on_fib_write(afi: &'static str, op: FibOp, success: bool) {
    if success {
        let delta = op.gauge_delta();
        if delta != 0.0 {
            metrics::gauge!("ironbgpd_bgp_fib_routes_installed", "afi" => afi).increment(delta);
        }
    } else {
        metrics::counter!(
            "ironbgpd_bgp_fib_write_failures_total",
            "afi" => afi,
            "op" => op.label()
        )
        .increment(1);
    }
}

/// Increment `ironbgpd_bgp_import_policy_rejected_total{peer}` by `count`
/// routes rejected by import policy (`Decision::Reject`/`Decision::Next`) in
/// one batch.
///
/// Deliberately excludes: RFC 7999 BLACKHOLE-community routes (bypass policy
/// entirely by design), RFC 4271 transport-level drops, and export-side
/// policy rejects (not yet instrumented — see TODO.md). This metric answers
/// "is my import policy rejecting routes I expect to accept," not "how many
/// routes total did I not use."
///
/// `count` is a batch total (matches the granularity of the existing
/// `tracing::debug!(accepted, rejected, ...)` line these call sites already
/// compute) and combines v4+v6 into one series, matching
/// `adj_rib_in_prefixes{peer}`'s convention. A `count` of `0` is a no-op — it
/// does not create a zero-delta series, matching `on_update_sent`'s "only
/// call when something real happened" granularity.
pub fn on_import_reject(peer: IpAddr, count: usize) {
    if count == 0 {
        return;
    }
    metrics::counter!("ironbgpd_bgp_import_policy_rejected_total", "peer" => peer.to_string())
        .increment(count as u64);
}

/// Increment `ironbgpd_bgp_unnegotiated_family_discarded_total` for one
/// discarded part of an UPDATE (ADR-057). `family` and `kind` come from closed
/// sets (`family_gate::FamilyLabel`, `family_gate::Kind`), so a peer cannot
/// create a series per AFI/SAFI pair.
pub fn on_unnegotiated_discard(peer: IpAddr, family: &'static str, kind: &'static str) {
    metrics::counter!(
        "ironbgpd_bgp_unnegotiated_family_discarded_total",
        "peer" => peer.to_string(),
        "family" => family,
        "kind" => kind
    )
    .increment(1);
}

/// Add `count` to `ironbgpd_bgp_gr_stale_routes_removed_total`: Graceful
/// Restart stale routes of `peer` deleted because the peer did not refresh
/// them. `family` and `reason` come from closed sets (`ipv4_unicast` /
/// `ipv6_unicast`; `end_of_rib` / `stale_timer`). A `count` of `0` is a no-op.
pub fn on_gr_stale_removed(peer: IpAddr, family: &'static str, reason: &'static str, count: usize) {
    if count == 0 {
        return;
    }
    metrics::counter!(
        "ironbgpd_bgp_gr_stale_routes_removed_total",
        "peer" => peer.to_string(),
        "family" => family,
        "reason" => reason
    )
    .increment(count as u64);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    fn peer(n: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, n))
    }

    /// Runs `f` against a fresh, isolated recorder and returns every emitted
    /// metric as `(metric_name, sorted_labels) -> DebugValue`.
    fn capture(f: impl FnOnce()) -> HashMap<(String, Vec<(String, String)>), DebugValue> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, f);
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(composite_key, _unit, _desc, value)| {
                let key = composite_key.key();
                let mut labels: Vec<(String, String)> = key
                    .labels()
                    .map(|l| (l.key().to_string(), l.value().to_string()))
                    .collect();
                labels.sort();
                ((key.name().to_string(), labels), value)
            })
            .collect()
    }

    #[test]
    fn established_sets_session_up_and_increments_counter() {
        let snap = capture(|| on_session_established(peer(1)));

        let labels = vec![("peer".to_string(), "10.0.0.1".to_string())];
        assert_eq!(
            snap.get(&("ironbgpd_bgp_session_up".to_string(), labels.clone())),
            Some(&DebugValue::Gauge(1.0.into()))
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_sessions_established_total".to_string(),
                labels.clone()
            )),
            Some(&DebugValue::Counter(1))
        );
        assert!(snap.contains_key(&(
            "ironbgpd_bgp_session_established_timestamp_seconds".to_string(),
            labels
        )));
    }

    #[test]
    fn terminated_clears_session_up_and_rib_gauges() {
        let snap = capture(|| {
            on_session_established(peer(1));
            set_adj_rib_in(peer(1), 4);
            set_adj_rib_out(peer(1), 4);
            on_session_terminated(peer(1), &TerminationReason::Unclean);
        });

        let labels = vec![("peer".to_string(), "10.0.0.1".to_string())];
        assert_eq!(
            snap.get(&("ironbgpd_bgp_session_up".to_string(), labels.clone())),
            Some(&DebugValue::Gauge(0.0.into())),
            "session_up must be reset to 0 on termination"
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_adj_rib_in_prefixes".to_string(),
                labels.clone()
            )),
            Some(&DebugValue::Gauge(0.0.into())),
            "adj_rib_in must be zeroed so stale route counts don't linger"
        );
        assert_eq!(
            snap.get(&("ironbgpd_bgp_adj_rib_out_prefixes".to_string(), labels)),
            Some(&DebugValue::Gauge(0.0.into())),
            "adj_rib_out must be zeroed so stale route counts don't linger"
        );
    }

    #[test]
    fn terminated_reason_is_labeled_correctly() {
        use ironbgp_session::message::{NotificationError, NotificationMessage};

        for (reason, expected_label) in [
            (TerminationReason::Unclean, "unclean"),
            (TerminationReason::OperatorStop, "operator_stop"),
            (
                TerminationReason::NotificationSent(NotificationMessage {
                    error: NotificationError::HoldTimerExpired,
                    data: vec![],
                }),
                "notification_sent",
            ),
            (
                TerminationReason::SendHoldTimerExpired,
                "send_hold_timer_expired",
            ),
        ] {
            let snap = capture(|| on_session_terminated(peer(1), &reason));
            let labels = vec![
                ("peer".to_string(), "10.0.0.1".to_string()),
                ("reason".to_string(), expected_label.to_string()),
            ];
            assert_eq!(
                snap.get(&("ironbgpd_bgp_sessions_terminated_total".to_string(), labels)),
                Some(&DebugValue::Counter(1)),
                "reason={expected_label}"
            );
        }
    }

    #[test]
    fn route_update_increments_counter_and_adj_rib_in_gauge_takes_latest() {
        let snap = capture(|| {
            on_route_update(peer(2));
            set_adj_rib_in(peer(2), 3);
            on_route_update(peer(2));
            set_adj_rib_in(peer(2), 5);
        });

        let labels = vec![("peer".to_string(), "10.0.0.2".to_string())];
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_updates_received_total".to_string(),
                labels.clone()
            )),
            Some(&DebugValue::Counter(2)),
            "counter increments once per call"
        );
        assert_eq!(
            snap.get(&("ironbgpd_bgp_adj_rib_in_prefixes".to_string(), labels)),
            Some(&DebugValue::Gauge(5.0.into())),
            "gauge reflects the most recent value, not a sum"
        );
    }

    #[test]
    fn rib_size_setters_set_loc_rib_and_per_peer_adj_rib_out() {
        let snap = capture(|| {
            set_loc_rib_sizes(10, 2);
            set_adj_rib_out(peer(1), 7);
            set_adj_rib_out(peer(2), 0);
        });

        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_loc_rib_prefixes".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(10.0.into()))
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_loc_rib_prefixes".to_string(),
                vec![("afi".to_string(), "ipv6".to_string())]
            )),
            Some(&DebugValue::Gauge(2.0.into()))
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_adj_rib_out_prefixes".to_string(),
                vec![("peer".to_string(), "10.0.0.1".to_string())]
            )),
            Some(&DebugValue::Gauge(7.0.into()))
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_adj_rib_out_prefixes".to_string(),
                vec![("peer".to_string(), "10.0.0.2".to_string())]
            )),
            Some(&DebugValue::Gauge(0.0.into())),
            "a peer with zero advertised routes still gets an explicit 0 gauge, \
             not a missing metric"
        );
    }

    #[test]
    fn register_peer_creates_zeroed_gauges_for_a_peer_with_no_prior_events() {
        let snap = capture(|| register_peer(peer(3)));

        let labels = vec![("peer".to_string(), "10.0.0.3".to_string())];
        assert_eq!(
            snap.get(&("ironbgpd_bgp_session_up".to_string(), labels.clone())),
            Some(&DebugValue::Gauge(0.0.into())),
            "a configured-but-never-established peer must show as down, not be absent"
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_adj_rib_in_prefixes".to_string(),
                labels.clone()
            )),
            Some(&DebugValue::Gauge(0.0.into()))
        );
        assert_eq!(
            snap.get(&("ironbgpd_bgp_adj_rib_out_prefixes".to_string(), labels)),
            Some(&DebugValue::Gauge(0.0.into()))
        );
    }

    #[test]
    fn on_update_sent_increments_counter_once_per_call() {
        let snap = capture(|| {
            on_update_sent(peer(4));
            on_update_sent(peer(4));
            on_update_sent(peer(4));
        });

        let labels = vec![("peer".to_string(), "10.0.0.4".to_string())];
        assert_eq!(
            snap.get(&("ironbgpd_bgp_updates_sent_total".to_string(), labels)),
            Some(&DebugValue::Counter(3))
        );
    }

    #[test]
    fn update_originated_routes_sets_both_afi_gauges() {
        let snap = capture(|| update_originated_routes(3, 1));

        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_originated_routes".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(3.0.into()))
        );
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_originated_routes".to_string(),
                vec![("afi".to_string(), "ipv6".to_string())]
            )),
            Some(&DebugValue::Gauge(1.0.into()))
        );
    }

    #[test]
    fn update_originated_routes_reflects_latest_value_not_a_sum() {
        let snap = capture(|| {
            update_originated_routes(5, 5);
            update_originated_routes(2, 0);
        });
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_originated_routes".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(2.0.into())),
            "gauge must reflect the most recent set(), not accumulate"
        );
    }

    #[test]
    fn init_fib_routes_installed_sets_both_afi_gauges_to_zero() {
        let snap = capture(init_fib_routes_installed);
        for afi in ["ipv4", "ipv6"] {
            assert_eq!(
                snap.get(&(
                    "ironbgpd_bgp_fib_routes_installed".to_string(),
                    vec![("afi".to_string(), afi.to_string())]
                )),
                Some(&DebugValue::Gauge(0.0.into())),
                "afi={afi} must read a real 0 after init, not be missing"
            );
        }
    }

    #[test]
    fn init_fib_routes_installed_then_on_fib_write_increments_from_zero() {
        let snap = capture(|| {
            init_fib_routes_installed();
            on_fib_write("ipv4", FibOp::Install, true);
        });
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_routes_installed".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(1.0.into())),
            "a startup set(0.0) followed by increment(+1.0) must read 1, not accumulate incorrectly"
        );
    }

    #[test]
    fn on_fib_write_success_increments_routes_installed_gauge() {
        let snap = capture(|| on_fib_write("ipv4", FibOp::Install, true));
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_routes_installed".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(1.0.into()))
        );
        assert!(
            !snap.contains_key(&(
                "ironbgpd_bgp_fib_write_failures_total".to_string(),
                vec![
                    ("afi".to_string(), "ipv4".to_string()),
                    ("op".to_string(), "install".to_string())
                ]
            )),
            "a success must not create a failure-counter series"
        );
    }

    #[test]
    fn on_fib_write_failure_increments_failure_counter_not_gauge() {
        let snap = capture(|| on_fib_write("ipv6", FibOp::Withdraw, false));
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_write_failures_total".to_string(),
                vec![
                    ("afi".to_string(), "ipv6".to_string()),
                    ("op".to_string(), "withdraw".to_string())
                ]
            )),
            Some(&DebugValue::Counter(1))
        );
        assert!(
            !snap.contains_key(&(
                "ironbgpd_bgp_fib_routes_installed".to_string(),
                vec![("afi".to_string(), "ipv6".to_string())]
            )),
            "a failure must not move the routes-installed gauge — nothing changed in the kernel"
        );
    }

    #[test]
    fn on_fib_write_withdraw_success_decrements_routes_installed_gauge() {
        let snap = capture(|| {
            on_fib_write("ipv4", FibOp::Install, true);
            on_fib_write("ipv4", FibOp::Install, true);
            on_fib_write("ipv4", FibOp::Withdraw, true);
        });
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_routes_installed".to_string(),
                vec![("afi".to_string(), "ipv4".to_string())]
            )),
            Some(&DebugValue::Gauge(1.0.into())),
            "2 installs then 1 withdraw must net to 1"
        );
    }

    #[test]
    fn on_fib_write_blackhole_ops_use_the_blackhole_label() {
        let snap = capture(|| on_fib_write("ipv4", FibOp::Blackhole, false));
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_write_failures_total".to_string(),
                vec![
                    ("afi".to_string(), "ipv4".to_string()),
                    ("op".to_string(), "blackhole".to_string())
                ]
            )),
            Some(&DebugValue::Counter(1))
        );
    }

    #[test]
    fn on_fib_write_withdraw_blackhole_ops_use_the_withdraw_blackhole_label() {
        let snap = capture(|| on_fib_write("ipv6", FibOp::WithdrawBlackhole, false));
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_fib_write_failures_total".to_string(),
                vec![
                    ("afi".to_string(), "ipv6".to_string()),
                    ("op".to_string(), "withdraw_blackhole".to_string())
                ]
            )),
            Some(&DebugValue::Counter(1))
        );
    }

    #[test]
    fn on_import_reject_increments_counter_by_count() {
        let snap = capture(|| on_import_reject(peer(1), 3));
        let labels = vec![("peer".to_string(), "10.0.0.1".to_string())];
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_import_policy_rejected_total".to_string(),
                labels
            )),
            Some(&DebugValue::Counter(3))
        );
    }

    #[test]
    fn on_import_reject_accumulates_across_calls() {
        let snap = capture(|| {
            on_import_reject(peer(1), 2);
            on_import_reject(peer(1), 5);
        });
        let labels = vec![("peer".to_string(), "10.0.0.1".to_string())];
        assert_eq!(
            snap.get(&(
                "ironbgpd_bgp_import_policy_rejected_total".to_string(),
                labels
            )),
            Some(&DebugValue::Counter(7)),
            "counter accumulates, unlike a gauge"
        );
    }

    #[test]
    fn on_import_reject_zero_count_does_not_create_a_series() {
        let snap = capture(|| on_import_reject(peer(1), 0));
        let labels = vec![("peer".to_string(), "10.0.0.1".to_string())];
        assert!(
            !snap.contains_key(&(
                "ironbgpd_bgp_import_policy_rejected_total".to_string(),
                labels
            )),
            "a batch that rejected nothing must not create a zero-delta series"
        );
    }
}
