//! #281, ADR-064: an `OriginateRoutes` or `WithdrawOriginatedRoutes` batch is
//! applied in bounded holds of the state lock, and what that may and may not
//! change for a caller.
//!
//! The expectations come from the invariants, not from the code:
//!
//! - **Latency.** A single change made while a batch is being applied waits
//!   for at most one hold of the batch, and a hold does at most `HOLD_TIME`
//!   (2 ms) of work plus one step; so what it waits for does not grow with the
//!   batch, up to the largest request the daemon takes (`MAX_REQUEST_BYTES`).
//! - **Order.** The state after a batch with single changes between its holds
//!   is the state after applying, one at a time and in that order, the
//!   batch's entries up to each hold and the single changes. A model map is
//!   the oracle. With no single change it is the state after the batch
//!   applied in one hold.
//! - **Stopping.** A shutdown that begins part way stops the batch, and the
//!   error names how many entries were applied, which are exactly the first
//!   ones in request order; a caller that goes away leaves exactly the first
//!   entries applied, and nothing more is applied later.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use prost::Message as _;
use tokio::sync::{RwLock, mpsc};
use tonic::{Code, Request};

use super::*;
use crate::daemon::HoldLimits;
use crate::lock_timing::trace::{self, Hold};
use crate::shutdown::coordinator::Management as _;

fn state() -> Arc<RwLock<DaemonState>> {
    let cfg: crate::config::Config = toml::from_str(
        "[daemon]\nlocal_as = 65001\nbgp_id = \"10.0.0.1\"\n\
         [[peers]]\naddress = \"10.0.0.2\"\nremote_as = 65002\n",
    )
    .unwrap();
    let senders = cfg
        .peers
        .iter()
        .map(|p| (p.address, mpsc::channel(64).0))
        .collect();
    Arc::new(RwLock::new(DaemonState::new(
        65001,
        cfg.daemon.bgp_id,
        None,
        None,
        None,
        &cfg.peers,
        senders,
        vec![],
    )))
}

fn service(state: &Arc<RwLock<DaemonState>>, holds: batch::Holds) -> OriginationServiceImpl {
    OriginationServiceImpl {
        state: Arc::clone(state),
        holds,
        store: None,
    }
}

fn limits(prefixes: usize) -> HoldLimits {
    HoldLimits {
        prefixes,
        time: Duration::from_secs(3600),
    }
}

/// The `i`th distinct /32 from 10.0.0.0.
fn entry(i: u32) -> OriginateRouteRequest {
    OriginateRouteRequest {
        prefix: format!("{}/32", Ipv4Addr::from(0x0a00_0000 + i)),
        next_hop: "192.0.2.1".to_owned(),
        ..OriginateRouteRequest::default()
    }
}

/// The largest batch of [`entry`]s whose request is at most `bytes` encoded.
fn batch_of(bytes: usize) -> Vec<OriginateRouteRequest> {
    let mut routes = Vec::new();
    let mut size = 0;
    for i in 0.. {
        let next = entry(i);
        let field = prost::encoding::message::encoded_len(1, &next);
        if size + field > bytes {
            break;
        }
        size += field;
        routes.push(next);
    }
    let request = OriginateRoutesRequest { routes };
    assert!(request.encoded_len() <= bytes);
    request.routes
}

/// Every originated route, `page_size` 0.
async fn listing(state: &Arc<RwLock<DaemonState>>) -> Vec<proto::Route> {
    OriginationServiceImpl::new(Arc::clone(state))
        .list_originated_routes(Request::new(ListOriginatedRoutesRequest {
            page_size: 0,
            page_token: String::new(),
        }))
        .await
        .unwrap()
        .into_inner()
        .routes
}

// ── Latency: a single change waits for one bounded hold ─────────────────────

/// How far past `HOLD_TIME` a batch hold's work (CPU time) may run here: a
/// hold reads the clock after each step of 64 entries, and an unoptimised
/// test build applies an entry in some 20–50 µs, so one step can take a few
/// ms. No hold grows a table of the table's size any more: the RIB tables
/// grow a segment at a time (ADR-071). It was 40 ms while they did, which a
/// whole batch of a quarter of the largest size, in one hold, no longer
/// exceeds in a release build (some 11 ms): the negative control below
/// would pass a batch applied in one hold.
const HOLD_TOLERANCE: Duration = Duration::from_millis(10);

/// What [`singles_during`] recorded.
struct Run {
    routes: usize,
    holds: Vec<Hold>,
    /// Each single change, end to end (wall-clock).
    singles: Vec<Duration>,
}

/// How much work a hold did: its thread's CPU time in it.
fn work(hold: &Hold) -> Duration {
    hold.cpu
        .expect("the batch runs on the test's one thread: a hold ends where it began")
}

/// Applies `routes` as one batch with `limits`, on this thread, while another
/// thread makes one single change after another (1 ms apart) through the same
/// handlers, as gRPC would on the daemon's multi-threaded runtime. Every hold
/// of the state lock is traced.
async fn singles_during(routes: Vec<OriginateRouteRequest>, limits: HoldLimits) -> Run {
    let state = state();
    let tracing = trace::start(&state);
    let n = routes.len();
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let singles = {
        let (state, stop, started) = (Arc::clone(&state), Arc::clone(&stop), Arc::clone(&started));
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let service = OriginationServiceImpl::new(state);
                let mut took = Vec::new();
                let mut i = 0_u32;
                while !stop.load(Ordering::SeqCst) {
                    let start = Instant::now();
                    service
                        .originate_route(Request::new(OriginateRouteRequest {
                            // 198.51.100.0 and up: outside the batch's range.
                            prefix: format!("{}/32", Ipv4Addr::from(0xc633_6400 + i)),
                            next_hop: "192.0.2.1".to_owned(),
                            ..OriginateRouteRequest::default()
                        }))
                        .await
                        .unwrap();
                    took.push(start.elapsed());
                    started.store(true, Ordering::SeqCst);
                    i += 1;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                took
            })
        })
    };
    while !started.load(Ordering::SeqCst) {
        tokio::task::yield_now().await;
    }
    let batch = service(
        &state,
        batch::Holds {
            limits,
            ..batch::Holds::default()
        },
    );
    let response = batch
        .originate_routes(Request::new(OriginateRoutesRequest { routes }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.count as usize, n);
    stop.store(true, Ordering::SeqCst);
    let singles = singles.join().unwrap();
    let holds = tracing.holds();
    let originated = state.read().await.rib.originated_routes.len();
    assert_eq!(originated, n + singles.len(), "everything was applied");
    Run {
        routes: n,
        holds,
        singles,
    }
}

/// The batch holds a queued single change waited for: those that were still
/// held once it was in the lock's queue, and were granted before it. Read
/// from the trace's one order of lock events (`trace::sequence`), not from
/// clocks: a thread descheduled at any point cannot reorder them.
fn waited_for<'a>(single: &Hold, batch: &[&'a Hold]) -> Vec<&'a Hold> {
    let Some(enqueued) = single.enqueued else {
        return Vec::new();
    };
    batch
        .iter()
        .copied()
        .filter(|h| h.released > enqueued && h.granted < single.granted)
        .collect()
}

/// The traced batch holds of `run`.
fn batch_holds(run: &Run) -> Vec<&Hold> {
    run.holds
        .iter()
        .filter(|h| h.kind == "grpc_originate_batch")
        .collect()
}

/// What is wrong with `run`, against the bound. Empty if nothing is.
///
/// - **Order** (counted): tokio's `RwLock` is first in, first out, so a
///   single change in the queue gets the lock before any batch hold asked for
///   after it. The batch asks for its next hold only after it releases the
///   last, so a single change waits for at most one batch hold: the one under
///   way when it queued, or one already queued ahead of it.
/// - **Work** (CPU time, which a loaded machine does not inflate): no batch
///   hold, and so none a single change waits for, does more than `HOLD_TIME`
///   + [`HOLD_TOLERANCE`].
fn violations(run: &Run) -> Vec<String> {
    let bound = crate::daemon::HoldLimits::DAEMON.time + HOLD_TOLERANCE;
    let batch = batch_holds(run);
    let mut wrong: Vec<String> = batch
        .iter()
        .filter(|h| work(h) > bound)
        .map(|h| format!("a batch hold did {:?} of work, over {bound:?}", work(h)))
        .collect();
    for single in run.holds.iter().filter(|h| h.kind == "grpc_originate") {
        let waited = waited_for(single, &batch);
        if waited.len() > 1 {
            wrong.push(format!(
                "a single change waited for {} batch holds after it queued",
                waited.len()
            ));
        }
        if let Some(h) = waited.iter().find(|h| work(h) > bound) {
            wrong.push(format!(
                "a single change waited for a batch hold that did {:?} of work",
                work(h)
            ));
        }
    }
    wrong
}

/// Prints what a run measured: the batch's holds and their work, and the
/// single changes' end-to-end latency (wall-clock, so for the record only).
fn report(run: &Run) {
    let batch: Vec<&Hold> = run
        .holds
        .iter()
        .filter(|h| h.kind == "grpc_originate_batch")
        .collect();
    let mut singles = run.singles.clone();
    singles.sort();
    let p99 = singles
        .get(singles.len().saturating_sub(1) * 99 / 100)
        .copied()
        .unwrap_or_default();
    eprintln!(
        "{} routes: {} batch holds, most work in one {:?}, longest wall-clock {:?}; {} single \
         changes, p99 {p99:?}, max {:?}",
        run.routes,
        batch.len(),
        batch.iter().map(|h| work(h)).max(),
        batch.iter().map(|h| h.wall).max(),
        singles.len(),
        singles.last(),
    );
}

/// #281: while a batch of the largest size the daemon takes (just under
/// `MAX_REQUEST_BYTES`, some 144,000 routes) is applied, and while one a
/// quarter of that size is, a single change waits for at most one batch hold,
/// and no batch hold does more than its bound of work. Both hold at either
/// size: what a single change waits for does not grow with the batch.
#[tokio::test]
async fn a_single_change_waits_for_one_bounded_hold_of_a_batch_of_any_size() {
    for bytes in [MAX_REQUEST_BYTES, MAX_REQUEST_BYTES / 4] {
        let routes = batch_of(bytes);
        let n = routes.len();
        let run = singles_during(routes, HoldLimits::DAEMON).await;
        report(&run);
        let batch = batch_holds(&run);
        assert!(
            batch.len() >= n.div_ceil(crate::daemon::HoldLimits::DAEMON.prefixes),
            "precondition: {n} routes in {} holds, at most 4,096 each",
            batch.len()
        );
        assert!(
            run.holds
                .iter()
                .filter(|h| h.kind == "grpc_originate")
                .any(|h| !waited_for(h, &batch).is_empty()),
            "precondition: a single change queued behind a batch hold"
        );
        let wrong = violations(&run);
        assert!(wrong.is_empty(), "{n} routes: {wrong:?}");
    }
}

/// Negative control: a batch applied in one hold, as before #281, fails the
/// same check, at the largest size (some 40 ms of work in a release build,
/// four times the tolerance).
#[tokio::test]
async fn the_check_fails_for_a_batch_in_one_hold() {
    let run = singles_during(batch_of(MAX_REQUEST_BYTES), limits(usize::MAX)).await;
    report(&run);
    let wrong = violations(&run);
    assert!(
        wrong
            .iter()
            .any(|w| w.starts_with("a single change waited for a batch hold that did")),
        "the check missed a single change waiting for a whole batch: {wrong:?}"
    );
}

/// Negative control for the order count, from sequence numbers alone: a
/// single change granted after two batch holds that were both held once it
/// queued is caught; one that waited only for the hold under way is not; and
/// the wall clock plays no part.
#[test]
fn the_order_count_catches_a_wait_through_two_holds() {
    let hold = |kind, enqueued, granted, released| Hold {
        kind,
        enqueued,
        granted,
        released,
        acquired: Instant::now(),
        wall: Duration::ZERO,
        cpu: Some(Duration::from_millis(1)),
        blocked: None,
        usage: None,
    };
    let run = |holds| Run {
        routes: 0,
        holds,
        singles: Vec::new(),
    };
    // Batch hold granted 0, single queued 1, batch released 2, single
    // granted 3: it waited for the hold under way only.
    let one = run(vec![
        hold("grpc_originate_batch", None, 0, 2),
        hold("grpc_originate", Some(1), 3, 4),
        hold("grpc_originate_batch", Some(5), 6, 7),
    ]);
    assert!(violations(&one).is_empty());
    // The batch took the lock again (granted 3) before the single change
    // queued at 1 had it (granted 5): overtaken.
    let two = run(vec![
        hold("grpc_originate_batch", None, 0, 2),
        hold("grpc_originate_batch", None, 3, 4),
        hold("grpc_originate", Some(1), 5, 6),
    ]);
    assert_eq!(
        violations(&two),
        ["a single change waited for 2 batch holds after it queued"]
    );
}

// ── Order: the state is that of the holds applied one at a time ─────────────

/// The prefixes the property draws from: few, so that single changes and
/// batch entries often name the same one.
fn prefix(i: u8) -> String {
    if i % 4 == 3 {
        format!(
            "{}/64",
            Ipv6Addr::new(0x2001, 0xdb8, 0, u16::from(i), 0, 0, 0, 0)
        )
    } else {
        format!("{}/24", Ipv4Addr::new(10, 1, i, 0))
    }
}

fn route(i: u8, med: u32) -> OriginateRouteRequest {
    let v6 = i % 4 == 3;
    OriginateRouteRequest {
        prefix: prefix(i),
        next_hop: if v6 { "2001:db8::1" } else { "192.0.2.1" }.to_owned(),
        med: Some(med),
        ..OriginateRouteRequest::default()
    }
}

/// A single change between two holds.
#[derive(Debug, Clone)]
enum Single {
    Originate(u8, u32),
    Withdraw(u8),
}

/// The model: prefix to MED of every originated route.
type Model = BTreeMap<String, u32>;

/// What the daemon lists, as the model has it.
async fn as_model(state: &Arc<RwLock<DaemonState>>) -> Model {
    listing(state)
        .await
        .into_iter()
        .map(|r| (r.prefix, r.med.expect("every route has a MED here")))
        .collect()
}

/// Applies `entries` of a batch (originate or withdraw) to the model.
fn model_batch(model: &mut Model, originate: bool, entries: &[(u8, u32)]) {
    for &(i, med) in entries {
        if originate {
            model.insert(prefix(i), med);
        } else {
            model.remove(&prefix(i));
        }
    }
}

/// Runs one case: `initial` originated first, then a batch of `entries`
/// (originated, or withdrawn if `originate` is false) with at most
/// `per_hold` per hold, and `singles[k]` made after the batch's `k`th hold.
/// After each hold the daemon's listing must be the model's; at the end too.
/// With no single change, the end state must equal that of the same batch
/// applied in one hold.
async fn order_case(
    initial: Vec<(u8, u32)>,
    originate: bool,
    entries: Vec<(u8, u32)>,
    per_hold: usize,
    singles: Vec<Vec<Single>>,
) {
    let state = state();
    let plain = OriginationServiceImpl::new(Arc::clone(&state));
    let mut model = Model::new();
    for &(i, med) in &initial {
        plain
            .originate_route(Request::new(route(i, med)))
            .await
            .unwrap();
    }
    model_batch(&mut model, true, &initial);
    assert_eq!(as_model(&state).await, model, "initial");

    let (between, mut paused) = mpsc::channel(1);
    let batched = service(
        &state,
        batch::Holds {
            limits: limits(per_hold),
            between: Some(between),
            ..batch::Holds::default()
        },
    );
    // Owns the service, so that the pause channel closes when the call ends.
    let entries_ = &entries;
    let call = async move {
        let entries = entries_;
        if originate {
            batched
                .originate_routes(Request::new(OriginateRoutesRequest {
                    routes: entries.iter().map(|&(i, med)| route(i, med)).collect(),
                }))
                .await
                .map(|r| r.into_inner().count)
        } else {
            batched
                .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                    prefixes: entries.iter().map(|&(i, _)| prefix(i)).collect(),
                }))
                .await
                .map(|r| r.into_inner().count)
        }
    };
    let drive = async {
        let mut applied = 0;
        let mut hold = 0;
        while let Some(pause) = paused.recv().await {
            let pause: batch::Between = pause;
            assert!(
                pause.applied > applied && pause.applied - applied <= per_hold,
                "a hold applied {} entries; at most {per_hold}",
                pause.applied - applied
            );
            model_batch(&mut model, originate, &entries[applied..pause.applied]);
            applied = pause.applied;
            assert_eq!(as_model(&state).await, model, "after hold {hold}");
            for single in singles.get(hold).into_iter().flatten() {
                match *single {
                    Single::Originate(i, med) => {
                        plain
                            .originate_route(Request::new(route(i, med)))
                            .await
                            .unwrap();
                        model.insert(prefix(i), med);
                    }
                    Single::Withdraw(i) => {
                        plain
                            .withdraw_originated_route(Request::new(
                                WithdrawOriginatedRouteRequest { prefix: prefix(i) },
                            ))
                            .await
                            .unwrap();
                        model.remove(&prefix(i));
                    }
                }
            }
            hold += 1;
            pause.resume.send(()).unwrap();
        }
        (applied, model)
    };
    let (count, (applied, mut model)) = tokio::join!(call, drive);
    assert_eq!(count.unwrap() as usize, entries.len());
    model_batch(&mut model, originate, &entries[applied..]);
    let end = as_model(&state).await;
    assert_eq!(end, model, "at the end");

    if singles.iter().all(Vec::is_empty) {
        // The same batch in one hold, on a daemon in the same initial state.
        let atomic = state_with(&initial).await;
        let one = service(
            &atomic,
            batch::Holds {
                limits: limits(usize::MAX),
                ..batch::Holds::default()
            },
        );
        if originate {
            one.originate_routes(Request::new(OriginateRoutesRequest {
                routes: entries.iter().map(|&(i, med)| route(i, med)).collect(),
            }))
            .await
            .unwrap();
        } else {
            one.withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                prefixes: entries.iter().map(|&(i, _)| prefix(i)).collect(),
            }))
            .await
            .unwrap();
        }
        assert_eq!(
            listing(&state).await,
            listing(&atomic).await,
            "in holds and in one hold, the same routes"
        );
    }
}

async fn state_with(initial: &[(u8, u32)]) -> Arc<RwLock<DaemonState>> {
    let state = state();
    let plain = OriginationServiceImpl::new(Arc::clone(&state));
    for &(i, med) in initial {
        plain
            .originate_route(Request::new(route(i, med)))
            .await
            .unwrap();
    }
    state
}

/// A batch's entries: no two for one prefix with different MEDs (the daemon
/// refuses that, ADR-018), and identical ones now and then.
fn entries() -> impl Strategy<Value = Vec<(u8, u32)>> {
    prop::collection::vec((0_u8..24, 0_u32..4), 0..40).prop_map(|drawn| {
        let mut first: BTreeMap<u8, u32> = BTreeMap::new();
        drawn
            .into_iter()
            .map(|(i, med)| (i, *first.entry(i).or_insert(med)))
            .collect()
    })
}

fn single() -> impl Strategy<Value = Single> {
    prop_oneof![
        (0_u8..24, 10_u32..14).prop_map(|(i, med)| Single::Originate(i, med)),
        (0_u8..24).prop_map(Single::Withdraw),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// #281: whatever the hold limit (driven down to one entry a hold, many
    /// times below the batch), and whatever single changes land between
    /// holds, each prefix ends as the last write to it left it, in the order
    /// the lock took them; a reader between two holds sees exactly the first
    /// entries applied; and with nothing between the holds the result is the
    /// batch applied in one hold.
    #[test]
    fn a_batch_in_holds_is_its_entries_in_order_with_singles_between(
        initial in prop::collection::vec((0_u8..24, 20_u32..22), 0..12),
        originate in any::<bool>(),
        entries in entries(),
        per_hold in 1_usize..6,
        singles in prop::collection::vec(prop::collection::vec(single(), 0..3), 0..8),
    ) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(order_case(initial, originate, entries, per_hold, singles));
    }
}

/// Last writer wins, both ways round, for one prefix: a single change made
/// before the batch's hold for that prefix is replaced by the batch's entry;
/// one made after it replaces it.
#[tokio::test]
async fn the_later_of_a_batch_entry_and_a_single_change_stays() {
    // Six entries, two a hold: prefix 4 is applied in the third hold and
    // prefix 0 in the first. After the first hold, prefix 4 is changed (the
    // batch's later entry replaces it); after the second, prefix 0 (it
    // replaces the batch's earlier entry).
    let entries: Vec<(u8, u32)> = (0..6).map(|i| (i, 1)).collect();
    let state = state();
    let (between, mut paused) = mpsc::channel(1);
    let batched = service(
        &state,
        batch::Holds {
            limits: limits(2),
            between: Some(between),
            ..batch::Holds::default()
        },
    );
    let plain = OriginationServiceImpl::new(Arc::clone(&state));
    let request = Request::new(OriginateRoutesRequest {
        routes: entries.iter().map(|&(i, med)| route(i, med)).collect(),
    });
    // Owns the service, so that the pause channel closes when the call ends.
    let call = async move { batched.originate_routes(request).await };
    let drive = async {
        let mut k = 0;
        while let Some(pause) = paused.recv().await {
            let pause: batch::Between = pause;
            match k {
                0 => {
                    plain
                        .originate_route(Request::new(route(4, 99)))
                        .await
                        .unwrap();
                }
                1 => {
                    plain
                        .originate_route(Request::new(route(0, 77)))
                        .await
                        .unwrap();
                }
                _ => {}
            }
            k += 1;
            pause.resume.send(()).unwrap();
        }
    };
    let (response, ()) = tokio::join!(call, drive);
    response.unwrap();
    let end = as_model(&state).await;
    assert_eq!(
        end.get(&prefix(4)),
        Some(&1),
        "the batch's entry came later"
    );
    assert_eq!(
        end.get(&prefix(0)),
        Some(&77),
        "the single change came later"
    );
}

// ── Stopping part way ───────────────────────────────────────────────────────

/// A shutdown that begins between two holds stops the batch: the error is
/// `UNAVAILABLE`, says how many entries were applied, and those are exactly
/// the first ones in request order. Nothing more is applied.
#[tokio::test]
async fn a_shutdown_part_way_stops_the_batch_and_says_how_much_was_applied() {
    for withdraw in [false, true] {
        let state = state();
        let lifecycle = crate::management::Lifecycle::default();
        let (between, mut paused) = mpsc::channel(1);
        let batched = service(
            &state,
            batch::Holds {
                limits: limits(3),
                lifecycle: lifecycle.clone(),
                between: Some(between),
                written: None,
            },
        );
        let routes: Vec<_> = (0..20).map(entry).collect();
        if withdraw {
            OriginationServiceImpl::new(Arc::clone(&state))
                .originate_routes(Request::new(OriginateRoutesRequest {
                    routes: routes.clone(),
                }))
                .await
                .unwrap();
        }
        // Owns the service, so that the pause channel closes when the call
        // ends.
        let routes_ = &routes;
        let call = async move {
            let routes = routes_;
            if withdraw {
                batched
                    .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                        prefixes: routes.iter().map(|r| r.prefix.clone()).collect(),
                    }))
                    .await
                    .map(drop)
            } else {
                batched
                    .originate_routes(Request::new(OriginateRoutesRequest {
                        routes: routes.clone(),
                    }))
                    .await
                    .map(drop)
            }
        };
        let drive = async {
            let mut seen = Vec::new();
            while let Some(pause) = paused.recv().await {
                let pause: batch::Between = pause;
                seen.push(pause.applied);
                if pause.applied >= 6 {
                    lifecycle.refuse_mutations();
                }
                pause.resume.send(()).unwrap();
            }
            seen
        };
        let (status, seen) = tokio::join!(call, drive);
        let status = status.expect_err("stopped part way");
        assert_eq!(seen, [3, 6], "no hold after the shutdown began");
        assert_eq!(status.code(), Code::Unavailable, "{status:?}");
        assert!(
            status
                .message()
                .contains("the first 6 of the 20 entries, in request order, were applied"),
            "{status:?}"
        );
        let listed: Vec<String> = listing(&state)
            .await
            .into_iter()
            .map(|r| r.prefix)
            .collect();
        let expected: Vec<String> = if withdraw {
            routes[6..].iter().map(|r| r.prefix.clone()).collect()
        } else {
            routes[..6].iter().map(|r| r.prefix.clone()).collect()
        };
        assert_eq!(listed, expected, "withdraw: {withdraw}");
    }
}

/// A shutdown that began before the batch's first hold applies none of it.
#[tokio::test]
async fn a_shutdown_before_the_first_hold_applies_nothing() {
    let state = state();
    let lifecycle = crate::management::Lifecycle::default();
    lifecycle.refuse_mutations();
    let batched = service(
        &state,
        batch::Holds {
            lifecycle,
            ..batch::Holds::default()
        },
    );
    let status = batched
        .originate_routes(Request::new(OriginateRoutesRequest {
            routes: (0..5).map(entry).collect(),
        }))
        .await
        .expect_err("refused");
    assert_eq!(status.code(), Code::Unavailable);
    assert!(
        status.message().contains("none of the 5 entries"),
        "{status:?}"
    );
    assert!(listing(&state).await.is_empty());
}

/// A caller that goes away between two holds (the handler is dropped) leaves
/// exactly the first entries applied, and nothing more is applied after.
#[tokio::test]
async fn a_cancelled_batch_leaves_exactly_its_first_entries() {
    let state = state();
    let (between, mut paused) = mpsc::channel(1);
    let batched = service(
        &state,
        batch::Holds {
            limits: limits(4),
            between: Some(between),
            ..batch::Holds::default()
        },
    );
    let routes: Vec<_> = (0..20).map(entry).collect();
    let mut call = Box::pin(
        batched.originate_routes(Request::new(OriginateRoutesRequest {
            routes: routes.clone(),
        })),
    );
    let mut pauses = 0;
    let applied = loop {
        tokio::select! {
            _ = &mut call => panic!("the batch finished"),
            pause = paused.recv() => {
                let pause: batch::Between = pause.unwrap();
                pauses += 1;
                if pauses == 2 {
                    // Not resumed: the caller goes away here.
                    break pause.applied;
                }
                pause.resume.send(()).unwrap();
            }
        }
    };
    drop(call);
    assert_eq!(applied, 8);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let listed: Vec<String> = listing(&state)
        .await
        .into_iter()
        .map(|r| r.prefix)
        .collect();
    let expected: Vec<String> = routes[..applied].iter().map(|r| r.prefix.clone()).collect();
    assert_eq!(listed, expected);
}

// ── A refusal's message fits in its trailer ─────────────────────────────────

/// A list of problems is described by its count, then as many of the first as
/// fit, then how many are not shown, in at most `MESSAGE_BYTES`; a few short
/// problems are all shown; a first problem too long to fit is shown in part;
/// multi-byte characters are never split.
#[test]
fn a_refusal_lists_the_count_and_the_first_problems_within_the_budget() {
    let few: Vec<String> = (0..3).map(|i| format!("problem {i}")).collect();
    assert_eq!(
        batch::bounded_list(&few, "nothing was originated"),
        "3 problem(s), nothing was originated: problem 0; problem 1; problem 2"
    );

    let many: Vec<String> = (0..100_000)
        .map(|i| format!("routes[{i}] is wrong"))
        .collect();
    let message = batch::bounded_list(&many, "nothing was originated");
    assert!(message.len() <= batch::MESSAGE_BYTES, "{}", message.len());
    assert!(message.starts_with("100000 problem(s), nothing was originated: routes[0] is wrong;"));
    let shown = message.matches(" is wrong").count();
    assert!(shown > 10, "{message}");
    assert!(
        message.ends_with(&format!("; and {} more not shown", 100_000 - shown)),
        "{message}"
    );

    let huge = vec!["é".repeat(10_000), "next".to_owned()];
    let message = batch::bounded_list(&huge, "nothing was originated");
    assert!(message.len() <= batch::MESSAGE_BYTES, "{}", message.len());
    assert!(message.ends_with("…; and 1 more not shown"), "{message}");

    let echoed = batch::bounded(tonic::Status::invalid_argument("x".repeat(4 << 20)));
    assert_eq!(echoed.code(), Code::InvalidArgument);
    assert!(echoed.message().len() <= batch::MESSAGE_BYTES);
    assert!(
        echoed
            .message()
            .ends_with(&format!("({} bytes, cut)", 4 << 20))
    );
}

/// ADR-073: the originated-route store must never lack a route the RIB still
/// originates, or a later start claims preserved state that was not. A
/// withdrawal cut off before it is applied (its caller went away while it
/// waited for the state lock) must leave the route in the store, single and
/// batch alike. Codex review of #481.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_cut_off_before_it_is_applied_leaves_the_route_in_the_store() {
    use crate::originated_store::{Opened, OriginatedStore};
    for batch in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let (store, _) = OriginatedStore::open(&path, Arc::new(|_| {}));
        // Confirmed, as by sessions whose first OPEN cleared F (#501), so
        // that the next start may believe it.
        store.as_ref().unwrap().confirm().await;
        let state = state();
        let svc = OriginationServiceImpl {
            state: Arc::clone(&state),
            holds: batch::Holds::default(),
            store: store.clone(),
        };
        svc.originate_route(Request::new(entry(0))).await.unwrap();
        let prefix = entry(0).prefix;
        let held = state.write().await;
        let withdrawal = async {
            if batch {
                svc.withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                    prefixes: vec![prefix.clone()],
                }))
                .await
                .map(drop)
            } else {
                svc.withdraw_originated_route(Request::new(WithdrawOriginatedRouteRequest {
                    prefix: prefix.clone(),
                }))
                .await
                .map(drop)
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(500), withdrawal)
                .await
                .is_err(),
            "the withdrawal should wait for the state lock"
        );
        drop(held);
        assert_eq!(
            state.read().await.rib.originated_routes.len(),
            1,
            "the route is still originated"
        );
        drop(svc);
        drop(store);
        let (_, opened) = OriginatedStore::open(&path, Arc::new(|_| {}));
        let Opened::Intact(contents) = opened else {
            panic!("batch {batch}: {opened:?}");
        };
        assert_eq!(
            (contents.originations, contents.withdrawals),
            (1, 0),
            "batch {batch}: the store dropped a route the RIB still originates"
        );
    }
}

// ── With the originated-route store: one hold, and the store's order ───────
//
// #523. With `forwarding_state_after_crash`, every change is also written to
// the originated-route store under its journal (ADR-073). The expectations,
// from ADR-064 and ADR-073 rather than from the code:
//
// - **Latency (ADR-064 decision 1).** A single change waits for at most one
//   hold of a batch, store or no store. Counted, not timed: the store records
//   how many batch holds finished under the journal while a single change was
//   queued for it (`Waited::batch_holds`).
// - **Crash survival (ADR-073 decision 2).** The store is never short of the
//   RIB, and replaying it gives the state the RIB was left in: whenever no
//   change is part way, the store's records, folded in file order by the
//   test's own reading of the format, are exactly the originated routes the
//   daemon lists, and the model's.

use crate::originated_store::{Opened, OriginatedStore, Waited};

/// A new store at `dir`/store.
fn new_store(dir: &tempfile::TempDir) -> (std::path::PathBuf, OriginatedStore) {
    let path = dir.path().join("store");
    let (store, _) = OriginatedStore::open(&path, Arc::new(|_| {}));
    (path, store.expect("a new store"))
}

fn stored(
    state: &Arc<RwLock<DaemonState>>,
    store: &OriginatedStore,
    holds: batch::Holds,
) -> OriginationServiceImpl {
    OriginationServiceImpl {
        state: Arc::clone(state),
        holds,
        store: Some(store.clone()),
    }
}

/// What the store at `path` replays to: the prefix and MED of each route, by
/// the test's own reading of the format (ADR-073, "Records"): records in file
/// order, the last for a prefix wins, a withdrawal removes it, a mark changes
/// nothing here. Every record's checksum is checked.
fn replayed(path: &std::path::Path) -> Model {
    let bytes = std::fs::read(path).unwrap();
    let mut at = crate::originated_store::HEADER_LEN;
    let mut model = Model::new();
    while at < bytes.len() {
        let (kind, family, len) = (bytes[at], bytes[at + 1], bytes[at + 2]);
        let addr = match (kind, family) {
            (3, 0) => 0,
            (_, 4) => 4,
            (_, 6) => 16,
            other => panic!("unexpected record head {other:?} at {at}"),
        };
        let a = &bytes[at + 3..at + 3 + addr];
        let p = at + 3 + addr;
        let n = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
        let payload = &bytes[p + 4..p + 4 + n];
        let end = p + 4 + n + 4;
        let crc = u32::from_le_bytes(bytes[end - 4..end].try_into().unwrap());
        assert_eq!(crc, crc32fast::hash(&bytes[at..end - 4]), "record at {at}");
        let key = match family {
            4 => format!("{}/{len}", Ipv4Addr::new(a[0], a[1], a[2], a[3])),
            6 => format!("{}/{len}", Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap())),
            _ => String::new(),
        };
        match kind {
            1 => {
                let route = proto::Route::decode(payload).unwrap();
                assert_eq!(route.prefix, key, "an origination's payload names its key");
                // `entry` sets no MED: 0 here, as in [`rib_routes`].
                model.insert(key, route.med.unwrap_or(0));
            }
            2 => {
                model.remove(&key);
            }
            _ => {}
        }
        at = end;
    }
    model
}

/// The daemon's originated routes, as [`replayed`] has them.
async fn rib_routes(state: &Arc<RwLock<DaemonState>>) -> Model {
    listing(state)
        .await
        .into_iter()
        .map(|r| (r.prefix, r.med.unwrap_or(0)))
        .collect()
}

/// How the store replayed differs from the daemon's routes, if it does:
/// prefixes the RIB holds and the store lacks (what ADR-073 forbids), then
/// prefixes both hold with different attributes, then prefixes only the store
/// holds.
fn store_vs_rib(store: &Model, rib: &Model) -> Option<String> {
    let lacks: Vec<_> = rib.keys().filter(|p| !store.contains_key(*p)).collect();
    let differ: Vec<_> = rib
        .iter()
        .filter(|(p, m)| store.get(*p).is_some_and(|s| s != *m))
        .collect();
    let extra: Vec<_> = store.keys().filter(|p| !rib.contains_key(*p)).collect();
    if !lacks.is_empty() {
        Some(format!(
            "the store lacks routes the RIB holds: {lacks:?} (and differs on {differ:?}, has \
             extra {extra:?})"
        ))
    } else if !differ.is_empty() {
        Some(format!(
            "the store has other attributes than the RIB (prefix, RIB's MED): {differ:?} (and \
             has extra {extra:?})"
        ))
    } else if !extra.is_empty() {
        Some(format!("the store has routes the RIB does not: {extra:?}"))
    } else {
        None
    }
}

/// #523 regression: a batch paused between two holds (one entry a hold) does
/// not hold the store's journal, so a single change made then is applied, and
/// written, without the batch going on. On `main` before the fix it waited
/// for the whole batch. Originate and withdraw batches alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_a_store_a_single_change_between_two_holds_does_not_wait_for_the_batch() {
    let mut failures = Vec::new();
    for withdraw in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (path, store) = new_store(&dir);
        let state = state();
        let plain = stored(&state, &store, batch::Holds::default());
        let routes: Vec<_> = (0..4).map(entry).collect();
        if withdraw {
            plain
                .originate_routes(Request::new(OriginateRoutesRequest {
                    routes: routes.clone(),
                }))
                .await
                .unwrap();
        }
        let (between, mut paused) = mpsc::channel(1);
        let batched = stored(
            &state,
            &store,
            batch::Holds {
                limits: limits(1),
                between: Some(between),
                ..batch::Holds::default()
            },
        );
        let batch = tokio::spawn(async move {
            if withdraw {
                batched
                    .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                        prefixes: routes.iter().map(|r| r.prefix.clone()).collect(),
                    }))
                    .await
                    .map(drop)
            } else {
                batched
                    .originate_routes(Request::new(OriginateRoutesRequest { routes }))
                    .await
                    .map(drop)
            }
        });
        let pause = paused.recv().await.expect("the batch pauses after a hold");
        assert_eq!(
            pause.applied, 1,
            "precondition: paused after its first hold"
        );
        let single = {
            let plain = stored(&state, &store, batch::Holds::default());
            tokio::spawn(async move {
                plain
                    .originate_route(Request::new(OriginateRouteRequest {
                        prefix: "198.51.100.1/32".to_owned(),
                        next_hop: "192.0.2.1".to_owned(),
                        med: Some(5),
                        ..OriginateRouteRequest::default()
                    }))
                    .await
                    .unwrap();
            })
        };
        // The batch stays paused until the single change is done, or until
        // this generous liveness bound shows it is waiting for the batch.
        let mut single = single;
        let done = match tokio::time::timeout(Duration::from_secs(10), &mut single).await {
            Ok(joined) => {
                joined.unwrap();
                true
            }
            Err(_) => false,
        };
        if done {
            let rib = rib_routes(&state).await;
            assert_eq!(rib.get("198.51.100.1/32"), Some(&5));
            // Written before it was applied, and the batch's first hold
            // after it was applied: the store is the RIB.
            assert_eq!(
                store_vs_rib(&replayed(&path), &rib),
                None,
                "withdraw {withdraw}"
            );
            let waits = store.single_waits.lock().unwrap().clone();
            assert_eq!(
                waits.last().map(|w| w.batch_holds),
                Some(0),
                "the single change waited for no batch hold"
            );
        } else {
            failures.push(format!(
                "withdraw {withdraw}: a single change made between two holds of a batch was \
                 not applied while the batch was paused: it waited for the batch"
            ));
        }
        drop(pause.resume);
        while let Some(p) = paused.recv().await {
            drop(p.resume);
        }
        batch.await.unwrap().unwrap();
        if !done {
            single.await.unwrap();
        }
        assert_eq!(
            store_vs_rib(&replayed(&path), &rib_routes(&state).await),
            None,
            "withdraw {withdraw}: at the end"
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// What [`singles_with_store`] recorded.
struct StoreRun {
    batch_holds: usize,
    holds: Vec<Hold>,
    waits: Vec<Waited>,
}

/// [`singles_during`] with the originated-route store on for the batch and
/// the single changes alike, and for a withdraw batch too: `routes` applied
/// (or, if `withdraw`, originated first and then withdrawn) as one batch with
/// the daemon's hold limits, on this thread, while another thread makes one
/// single change after another, 1 ms apart.
async fn singles_with_store(routes: Vec<OriginateRouteRequest>, withdraw: bool) -> StoreRun {
    let dir = tempfile::tempdir().unwrap();
    let (path, store) = new_store(&dir);
    let state = state();
    let n = routes.len();
    if withdraw {
        stored(&state, &store, batch::Holds::default())
            .originate_routes(Request::new(OriginateRoutesRequest {
                routes: routes.clone(),
            }))
            .await
            .unwrap();
    }
    let tracing = trace::start(&state);
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let singles = {
        let (state, stop, started, store) = (
            Arc::clone(&state),
            Arc::clone(&stop),
            Arc::clone(&started),
            store.clone(),
        );
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let service = stored(&state, &store, batch::Holds::default());
                let mut i = 0_u32;
                while !stop.load(Ordering::SeqCst) {
                    service
                        .originate_route(Request::new(OriginateRouteRequest {
                            // 198.51.100.0 and up: outside the batch's range.
                            prefix: format!("{}/32", Ipv4Addr::from(0xc633_6400 + i)),
                            next_hop: "192.0.2.1".to_owned(),
                            med: Some(1),
                            ..OriginateRouteRequest::default()
                        }))
                        .await
                        .unwrap();
                    started.store(true, Ordering::SeqCst);
                    i += 1;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
        })
    };
    while !started.load(Ordering::SeqCst) {
        tokio::task::yield_now().await;
    }
    store.single_waits.lock().unwrap().clear();
    let batch = stored(
        &state,
        &store,
        batch::Holds {
            limits: HoldLimits::DAEMON,
            ..batch::Holds::default()
        },
    );
    let count = if withdraw {
        batch
            .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                prefixes: routes.iter().map(|r| r.prefix.clone()).collect(),
            }))
            .await
            .unwrap()
            .into_inner()
            .count
    } else {
        batch
            .originate_routes(Request::new(OriginateRoutesRequest { routes }))
            .await
            .unwrap()
            .into_inner()
            .count
    };
    assert_eq!(count as usize, n);
    stop.store(true, Ordering::SeqCst);
    singles.join().unwrap();
    let holds = tracing.holds();
    let kind = if withdraw {
        "grpc_withdraw_batch"
    } else {
        "grpc_originate_batch"
    };
    let batch_holds = holds.iter().filter(|h| h.kind == kind).count();
    // Everything applied was written: the store replays to the RIB.
    assert_eq!(
        store_vs_rib(&replayed(&path), &rib_routes(&state).await),
        None,
        "the store replays to the RIB"
    );
    let waits = store.single_waits.lock().unwrap().clone();
    StoreRun {
        batch_holds,
        holds,
        waits,
    }
}

/// The batch holds of `kind` a single change waited through for the
/// journal, from the state lock's trace: those still held once it was in the
/// journal's queue and granted before it held the journal. From the one
/// order of lock events, as [`waited_for`], not from clocks, and not from the
/// store's own count.
fn journal_waited_for(wait: &Waited, holds: &[Hold], kind: &str) -> usize {
    let Some(queued) = wait.queued else {
        return 0;
    };
    holds
        .iter()
        .filter(|h| h.kind == kind && h.released > queued && h.granted < wait.granted)
        .count()
}

/// What is wrong with `run` against ADR-064's bound, store on: a single
/// change waited for more than one batch hold, or a batch hold did more than
/// the work bound of [`violations`]; or the store's own count, which the
/// daemon reports, over one or off the trace by more than one. Empty if
/// nothing is.
fn store_violations(run: &StoreRun, kind: &str) -> Vec<String> {
    let bound = HoldLimits::DAEMON.time + HOLD_TOLERANCE;
    let mut wrong: Vec<String> = run
        .holds
        .iter()
        .filter(|h| h.kind == kind && work(h) > bound)
        .map(|h| format!("a batch hold did {:?} of work, over {bound:?}", work(h)))
        .collect();
    let traced: Vec<usize> = run
        .waits
        .iter()
        .map(|w| journal_waited_for(w, &run.holds, kind))
        .collect();
    if let Some((w, n)) = run.waits.iter().zip(&traced).max_by_key(|(_, n)| **n)
        && *n > 1
    {
        wrong.push(format!(
            "a single change waited for {n} batch holds ({:?})",
            w.time
        ));
    }
    // The daemon's own count (the metric and the log) must not report a
    // wait the trace does not have. It reads a counter the batch bumps after
    // each hold, so it can differ from the trace by a hold that ended while
    // the change was joining the queue: within one either way.
    for (w, n) in run.waits.iter().zip(&traced) {
        if w.batch_holds > 1 || w.batch_holds.abs_diff(*n as u64) > 1 {
            wrong.push(format!(
                "the store counted {} batch holds where the trace has {n}",
                w.batch_holds
            ));
            break;
        }
    }
    wrong
}

/// #523, ADR-064 decision 1 with the store on: while a batch of a quarter of
/// the largest size is originated, and while one is withdrawn, every single
/// change waits for at most one batch hold, and no batch hold does more than
/// its bound of work. Before the fix a single change waited for every hold.
#[tokio::test]
async fn with_a_store_a_single_change_waits_for_at_most_one_batch_hold() {
    for withdraw in [false, true] {
        let routes = batch_of(MAX_REQUEST_BYTES / 4);
        let n = routes.len();
        let run = singles_with_store(routes, withdraw).await;
        let kind = if withdraw {
            "grpc_withdraw_batch"
        } else {
            "grpc_originate_batch"
        };
        let most = run.waits.iter().map(|w| w.batch_holds).max();
        eprintln!(
            "withdraw {withdraw}: {n} routes in {} holds; {} single changes, most batch holds \
             waited {most:?}, longest wait {:?}",
            run.batch_holds,
            run.waits.len(),
            run.waits.iter().map(|w| w.time).max(),
        );
        assert!(
            run.batch_holds >= n.div_ceil(HoldLimits::DAEMON.prefixes),
            "precondition: {n} routes in {} holds",
            run.batch_holds
        );
        let wrong = store_violations(&run, kind);
        assert!(wrong.is_empty(), "withdraw {withdraw}: {wrong:?}");
        assert!(
            run.waits
                .iter()
                .any(|w| journal_waited_for(w, &run.holds, kind) == 1),
            "precondition: a single change queued behind a batch hold"
        );
    }
}

/// Negative control: the journal held across the whole batch, as before
/// #523 (`Mutant::BatchHoldsJournal`), fails the same check.
#[tokio::test]
async fn the_store_latency_check_fails_when_the_batch_holds_the_journal() {
    let _mutant =
        crate::daemon::mutants::activate(crate::daemon::mutants::Mutant::BatchHoldsJournal);
    let run = singles_with_store(batch_of(MAX_REQUEST_BYTES / 4), false).await;
    let wrong = store_violations(&run, "grpc_originate_batch");
    eprintln!("journal held across the batch: {wrong:?}");
    assert!(
        wrong
            .iter()
            .any(|w| w.starts_with("a single change waited for")),
        "the check missed a single change waiting for the whole batch: {wrong:?}"
    );
}

/// One case of the store's order: as [`order_case`], with the store on for
/// the batch and the single changes, and `cancel` the hold after which the
/// caller goes away (`None`: never). Returns every difference between the
/// store replayed and the RIB: after each hold (once the single changes made
/// there are done) and at the end. The RIB is also checked against the
/// model, as in [`order_case`].
async fn store_order_case(
    initial: Vec<(u8, u32)>,
    originate: bool,
    entries: Vec<(u8, u32)>,
    per_hold: usize,
    singles: Vec<Vec<Single>>,
    cancel: Option<usize>,
) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let (path, store) = new_store(&dir);
    let state = state();
    let plain = stored(&state, &store, batch::Holds::default());
    let mut model = Model::new();
    for &(i, med) in &initial {
        plain
            .originate_route(Request::new(route(i, med)))
            .await
            .unwrap();
    }
    model_batch(&mut model, true, &initial);
    let mut wrong = Vec::new();
    let compare = |wrong: &mut Vec<String>, when: String, rib: &Model| {
        if let Some(diff) = store_vs_rib(&replayed(&path), rib) {
            wrong.push(format!("{when}: {diff}"));
        }
    };

    let (between, mut paused) = mpsc::channel(1);
    let batched = stored(
        &state,
        &store,
        batch::Holds {
            limits: limits(per_hold),
            between: Some(between),
            ..batch::Holds::default()
        },
    );
    let call = {
        let entries = entries.clone();
        async move {
            if originate {
                batched
                    .originate_routes(Request::new(OriginateRoutesRequest {
                        routes: entries.iter().map(|&(i, med)| route(i, med)).collect(),
                    }))
                    .await
                    .map(drop)
            } else {
                batched
                    .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                        prefixes: entries.iter().map(|&(i, _)| prefix(i)).collect(),
                    }))
                    .await
                    .map(drop)
            }
        }
    };
    let mut call = Box::pin(call);
    let mut applied = 0;
    let mut hold = 0;
    let mut finished = false;
    loop {
        tokio::select! {
            biased;
            result = &mut call => {
                result.unwrap();
                finished = true;
                break;
            }
            pause = paused.recv() => {
                let Some(pause) = pause else { continue };
                let pause: batch::Between = pause;
                model_batch(&mut model, originate, &entries[applied..pause.applied]);
                applied = pause.applied;
                // Each single change must finish while the batch is paused
                // (ADR-064); a generous liveness bound turns a wait for the
                // batch into a finding instead of a hang.
                let mut stuck = false;
                for single in singles.get(hold).into_iter().flatten() {
                    let change = async {
                        match *single {
                            Single::Originate(i, med) => {
                                plain.originate_route(Request::new(route(i, med))).await.map(drop)
                            }
                            Single::Withdraw(i) => plain
                                .withdraw_originated_route(Request::new(
                                    WithdrawOriginatedRouteRequest { prefix: prefix(i) },
                                ))
                                .await
                                .map(drop),
                        }
                    };
                    if tokio::time::timeout(Duration::from_secs(10), change).await.is_err() {
                        wrong.push(format!(
                            "after hold {hold}: a single change did not finish while the batch \
                             was paused: it waited for the batch"
                        ));
                        stuck = true;
                        break;
                    }
                    match *single {
                        Single::Originate(i, med) => {
                            model.insert(prefix(i), med);
                        }
                        Single::Withdraw(i) => {
                            model.remove(&prefix(i));
                        }
                    }
                }
                let rib = rib_routes(&state).await;
                assert_eq!(rib, model, "the RIB after hold {hold}");
                compare(&mut wrong, format!("after hold {hold}"), &rib);
                if stuck || cancel == Some(hold) {
                    break;
                }
                hold += 1;
                pause.resume.send(()).unwrap();
            }
        }
    }
    drop(call);
    if finished {
        model_batch(&mut model, originate, &entries[applied..]);
    }
    let rib = rib_routes(&state).await;
    assert_eq!(rib, model, "the RIB at the end");
    compare(&mut wrong, "at the end".to_owned(), &rib);
    drop(plain);
    drop(store);
    // A start reads the file whole: no record is damaged or torn.
    let (_, opened) = OriginatedStore::open(&path, Arc::new(|_| {}));
    assert!(
        matches!(opened, Opened::Unconfirmed(c) if !c.torn),
        "the store reads back whole: {opened:?}"
    );
    wrong
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// #523, ADR-073 with ADR-064: whatever the hold limit, whatever single
    /// changes (often to the batch's own prefixes) land between holds, and
    /// wherever the caller goes away, the store replays to exactly the routes
    /// the RIB holds, after every hold and at the end. So its order is the
    /// order the changes were applied in, prefix by prefix, and it is never
    /// short of the RIB.
    #[test]
    fn with_a_store_the_store_replays_to_the_rib_whatever_the_interleaving(
        initial in prop::collection::vec((0_u8..24, 20_u32..22), 0..12),
        originate in any::<bool>(),
        entries in entries(),
        per_hold in 1_usize..6,
        singles in prop::collection::vec(prop::collection::vec(single(), 0..3), 0..8),
        cancel in prop::option::weighted(0.25, 0_usize..8),
    ) {
        let wrong = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(store_order_case(initial, originate, entries, per_hold, singles, cancel));
        prop_assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// Negative control for the property: a batch that takes the journal per
/// hold but writes all its records at once (`Mutant::BatchWrittenWhole`,
/// #523's rejected alternative) leaves the store short of the RIB. Each
/// direction, with the interleaving that breaks it:
///
/// - withdrawals written after the last hold: prefix 1 is withdrawn in the
///   first hold, a single change originates it again, and the batch's
///   withdrawal record lands after the single change's origination;
/// - originations written before the first hold: prefix 2 is withdrawn by a
///   single change after the first hold, and then originated by the batch's
///   later hold, with nothing written for it.
#[tokio::test]
async fn the_store_order_check_fails_when_a_batch_is_written_whole() {
    let _mutant =
        crate::daemon::mutants::activate(crate::daemon::mutants::Mutant::BatchWrittenWhole);
    let withdrawn = store_order_case(
        vec![(0, 20), (1, 20), (2, 20)],
        false,
        vec![(1, 0), (0, 0)],
        1,
        vec![vec![Single::Originate(1, 11)]],
        None,
    )
    .await;
    eprintln!("withdrawals written whole: {withdrawn:#?}");
    assert!(
        withdrawn
            .iter()
            .any(|w| w.starts_with("at the end: the store lacks routes the RIB holds")),
        "{withdrawn:#?}"
    );
    let originated = store_order_case(
        vec![],
        true,
        vec![(0, 1), (2, 1)],
        1,
        vec![vec![Single::Withdraw(2)]],
        None,
    )
    .await;
    eprintln!("originations written whole: {originated:#?}");
    assert!(
        originated
            .iter()
            .any(|w| w.starts_with("at the end: the store lacks routes the RIB holds")),
        "{originated:#?}"
    );
}

/// The same two interleavings without the mutant: the store is the RIB.
#[tokio::test]
async fn the_interleavings_the_control_breaks_keep_the_store_the_rib() {
    let withdrawn = store_order_case(
        vec![(0, 20), (1, 20), (2, 20)],
        false,
        vec![(1, 0), (0, 0)],
        1,
        vec![vec![Single::Originate(1, 11)]],
        None,
    )
    .await;
    assert!(withdrawn.is_empty(), "{withdrawn:#?}");
    let originated = store_order_case(
        vec![],
        true,
        vec![(0, 1), (2, 1)],
        1,
        vec![vec![Single::Withdraw(2)]],
        None,
    )
    .await;
    assert!(originated.is_empty(), "{originated:#?}");
}

/// A shutdown between two holds of a batch, store on: the batch stops, and
/// what it wrote is exactly what it applied (the next hold's originations are
/// not written once the daemon is stopping). Originate and withdraw alike.
#[tokio::test]
async fn with_a_store_a_batch_stopped_by_a_shutdown_leaves_the_store_the_rib() {
    for withdraw in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (path, store) = new_store(&dir);
        let state = state();
        let routes: Vec<_> = (0..20).map(entry).collect();
        if withdraw {
            stored(&state, &store, batch::Holds::default())
                .originate_routes(Request::new(OriginateRoutesRequest {
                    routes: routes.clone(),
                }))
                .await
                .unwrap();
        }
        let lifecycle = crate::management::Lifecycle::default();
        let (between, mut paused) = mpsc::channel(1);
        let batched = stored(
            &state,
            &store,
            batch::Holds {
                limits: limits(3),
                lifecycle: lifecycle.clone(),
                between: Some(between),
                written: None,
            },
        );
        let routes_ = routes.clone();
        let call = async move {
            if withdraw {
                batched
                    .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                        prefixes: routes_.iter().map(|r| r.prefix.clone()).collect(),
                    }))
                    .await
                    .map(drop)
            } else {
                batched
                    .originate_routes(Request::new(OriginateRoutesRequest { routes: routes_ }))
                    .await
                    .map(drop)
            }
        };
        let drive = async {
            while let Some(pause) = paused.recv().await {
                let pause: batch::Between = pause;
                if pause.applied >= 6 {
                    lifecycle.refuse_mutations();
                }
                pause.resume.send(()).unwrap();
            }
        };
        let (status, ()) = tokio::join!(call, drive);
        let status = status.expect_err("stopped part way");
        assert_eq!(status.code(), Code::Unavailable, "{status:?}");
        assert!(
            status.message().contains("the first 6 of the 20"),
            "{status:?}"
        );
        let rib = rib_routes(&state).await;
        assert_eq!(rib.len(), if withdraw { 14 } else { 6 });
        assert_eq!(
            store_vs_rib(&replayed(&path), &rib),
            None,
            "withdraw {withdraw}"
        );
    }
}

/// A batch whose caller goes away after a hold's originations are written and
/// before they are applied (it waits for the state lock): the store holds
/// routes the RIB does not, which ADR-073 allows, never the reverse. The
/// next changes to those prefixes are written in order after them, and the
/// store is the RIB again.
///
/// The cut is made at an observed point (TESTING_LESSONS entry 7): the batch
/// says, through `Holds::written`, that its first run is written and flushed
/// and that it is about to ask for the state lock, which the test holds. Its
/// write has returned by then, so no append is under way when the test reads
/// the file. The timeout is a liveness guard only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_a_store_a_batch_cut_off_after_writing_leaves_the_store_a_superset() {
    let dir = tempfile::tempdir().unwrap();
    let (path, store) = new_store(&dir);
    let state = state();
    let (written, mut wrote) = mpsc::channel(1);
    let batched = stored(
        &state,
        &store,
        batch::Holds {
            limits: limits(2),
            written: Some(written),
            ..batch::Holds::default()
        },
    );
    let routes: Vec<_> = (0..4).map(|i| route(i, 1)).collect();
    let held = state.write().await;
    let mut call =
        Box::pin(batched.originate_routes(Request::new(OriginateRoutesRequest { routes })));
    let end = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            biased;
            end = wrote.recv() => end.expect("the batch reports its first run written"),
            result = &mut call => panic!("the batch ended with the state lock held: {result:?}"),
        }
    })
    .await
    .expect("liveness: the batch wrote its first run");
    assert_eq!(end, 2, "the first run is the first hold's two entries");
    // The caller goes away here, before the batch has the state lock.
    drop(call);
    drop(held);
    let rib = rib_routes(&state).await;
    assert!(rib.is_empty(), "nothing was applied");
    let replay = replayed(&path);
    assert_eq!(
        replay.keys().cloned().collect::<Vec<_>>(),
        vec![prefix(0), prefix(1)],
        "the first hold's originations were written before it was applied"
    );
    // Later single changes to those prefixes are written after them.
    let plain = stored(&state, &store, batch::Holds::default());
    plain
        .withdraw_originated_route(Request::new(WithdrawOriginatedRouteRequest {
            prefix: prefix(0),
        }))
        .await
        .unwrap();
    plain
        .originate_route(Request::new(route(1, 7)))
        .await
        .unwrap();
    let rib = rib_routes(&state).await;
    assert_eq!(store_vs_rib(&replayed(&path), &rib), None);
}

/// [`batch::next_run`]: the next run is what a hold managed in time when the
/// clock ended it, grows by at most double when it did not, and never leaves
/// 1..=the count limit.
#[test]
fn the_next_run_follows_the_time_limit() {
    let l = HoldLimits {
        prefixes: 4096,
        time: Duration::from_millis(2),
    };
    // Over time after 300 of 500 entries: 300.
    assert_eq!(
        batch::next_run(500, Some(300), Duration::from_millis(3), l),
        300
    );
    // Half the time used: doubled.
    assert_eq!(batch::next_run(100, None, Duration::from_millis(1), l), 200);
    // A quarter used: at most doubled, not quadrupled.
    assert_eq!(
        batch::next_run(100, None, Duration::from_micros(500), l),
        200
    );
    // Three quarters used: what fits, 133.
    assert_eq!(
        batch::next_run(100, None, Duration::from_micros(1500), l),
        133
    );
    // No time read: doubled; never past the count limit; never 0.
    assert_eq!(batch::next_run(3000, None, Duration::ZERO, l), 4096);
    assert_eq!(batch::next_run(0, Some(0), Duration::ZERO, l), 1);
}

/// #523, observability: a single change's wait for the store's journal is
/// recorded in `ironbgpd_originated_store_journal_wait_seconds{kind}`; one
/// that waited through more than one batch hold, which the design rules out,
/// is also counted in `ironbgpd_single_change_waited_past_one_hold_total` and
/// logged at WARN with the number of holds. Driven directly: the test holds
/// the journal as a batch would, queues a single change behind it (observed:
/// its first poll is pending), and finishes batch holds before letting it
/// go. A change that got the journal at once, and one behind one hold of each
/// of two batches, record their wait and nothing else.
#[test]
fn a_single_change_that_waited_past_one_batch_hold_is_counted_and_logged() {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use std::future::Future as _;
    use std::task::Poll;

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let (captured, _log) = crate::log_capture::capture(tracing_subscriber::EnvFilter::new("warn"));
    let dir = tempfile::tempdir().unwrap();
    metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let (_path, store) = new_store(&dir);
                let state = state();
                let plain = stored(&state, &store, batch::Holds::default());
                // At once: no batch in the way.
                plain
                    .originate_route(Request::new(route(0, 1)))
                    .await
                    .unwrap();
                // Two batches under way (Codex review of #536): each takes
                // one turn ahead of a queued change. One hold of each is
                // within the bound, and is not counted.
                let (a, b) = (store.batch_turns(), store.batch_turns());
                let journal = store.journal().await;
                let mut single = std::pin::pin!(plain.originate_route(Request::new(route(1, 1))));
                let first = std::future::poll_fn(|cx| Poll::Ready(single.as_mut().poll(cx))).await;
                assert!(first.is_pending(), "precondition: queued for the journal");
                a.hold_applied();
                b.hold_applied();
                drop(journal);
                single.await.unwrap();
                // Two holds of one batch are past the bound.
                let journal = store.journal().await;
                let mut single = std::pin::pin!(plain.withdraw_originated_route(Request::new(
                    WithdrawOriginatedRouteRequest { prefix: prefix(0) }
                )));
                let first = std::future::poll_fn(|cx| Poll::Ready(single.as_mut().poll(cx))).await;
                assert!(first.is_pending(), "precondition: queued for the journal");
                a.hold_applied();
                a.hold_applied();
                b.hold_applied();
                drop(journal);
                single.await.unwrap();
            });
    });
    let snapshot = snapshotter.snapshot().into_vec();
    let find = |name: &str, kind: &str| {
        snapshot
            .iter()
            .find(|(k, _, _, _)| {
                k.key().name() == name
                    && k.key()
                        .labels()
                        .any(|l| l.key() == "kind" && l.value() == kind)
            })
            .map(|(_, _, _, v)| v)
    };
    for (kind, n) in [("grpc_originate", 2), ("grpc_withdraw", 1)] {
        match find("ironbgpd_originated_store_journal_wait_seconds", kind) {
            Some(DebugValue::Histogram(v)) => assert_eq!(v.len(), n, "{kind}"),
            other => panic!("{kind}: {other:?}"),
        }
    }
    assert!(
        find(
            "ironbgpd_single_change_waited_past_one_hold_total",
            "grpc_originate"
        )
        .is_none(),
        "neither the change that got the journal at once nor the one behind one hold of each \
         of two batches is counted"
    );
    assert!(matches!(
        find(
            "ironbgpd_single_change_waited_past_one_hold_total",
            "grpc_withdraw"
        ),
        Some(&DebugValue::Counter(1))
    ));
    let warned = captured.one(
        "a single change waited for the originated-route store through more than one hold of \
         a batch; it should wait for at most one (ADR-064)",
    );
    assert_eq!(warned.field("batch_holds"), Some("2"));
    assert_eq!(warned.field("kind"), Some("grpc_withdraw"));
}
