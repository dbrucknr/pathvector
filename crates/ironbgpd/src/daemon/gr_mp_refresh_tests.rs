// daemon/gr_mp_refresh_tests.rs — a Graceful Restart stale route refreshed in
// MP_REACH_NLRI survives the peer's End-of-RIB.
//
// RFC 4724 §4.2: "The Receiving Speaker MUST replace the stale routes by the
// routing updates received from the peer. Once the End-of-RIB marker for an
// address family is received from the peer, it MUST immediately remove any
// routes from the peer that are still marked as stale for that address
// family."
//
// RFC 4724 §3: routes "may be explicitly associated with a particular AFI and
// SAFI using the encoding of [BGP-MP]", so an IPv4 unicast route may arrive in
// MP_REACH_NLRI (AFI 1, SAFI 1) as well as in the NLRI field (RFC 4760 §1).
// Which encoding carried the refresh does not matter: the route is replaced
// and is no longer stale. RFC 8538 does not amend this clause; it makes the
// stale timer mandatory (§4.1), the bound used when End-of-RIB never comes.
//
// Before the fix, End-of-RIB removed every IPv4 route held at re-establishment
// except those refreshed in the NLRI field, so a route refreshed in
// MP_REACH_NLRI was deleted from the Adj-RIB-In, the Loc-RIB and the FIB, and
// withdrawn from every peer.
//
// Expected results come from the clause above, not from the code: after a
// family's End-of-RIB, the peer's routes of that family are exactly those it
// announced since re-establishing and has not withdrawn since; before it, the
// unrefreshed ones are still held, stale.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ironbgp_rib::BestPathChange;
use ironbgp_session::message::{MpReachNlri, MpUnreachNlri, PathAttribute, Prefix, UpdateMessage};
use ironbgp_types::{AfiSafi, AsPath, Asn, NextHop, Nlri, Origin};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use proptest::prelude::*;
use tokio::time::Instant;

use super::DaemonState;
use super::issue_81_82_tests::support::{
    a, drop_a, eor_v4, eor_v6, established_gr, p4, p6, reestablish_a, v4_update, v4_withdraw,
    v6_update, v6_withdraw,
};
use super::last_feasible_tests::{AS_A, PEER_B, RESOLVABLE_V4, drain, sent_to};
use super::mutants::{Mutant, activate};

const KEPT_V4: &str = "198.51.100.0/24";
const DROPPED_V4: &str = "203.0.113.0/24";
const KEPT_V6: &str = "2001:db8:1::/48";
const DROPPED_V6: &str = "2001:db8:2::/48";

/// RFC 8538 §4.1's suggested default, which the fixture's peers use.
const STALE_TIME: Duration = Duration::from_secs(180);

const METRIC: &str = "ironbgpd_bgp_gr_stale_routes_removed_total";

/// An IPv4 unicast announcement of `prefixes` from A in MP_REACH_NLRI.
fn v4_mp_update(prefixes: &[&str]) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(AS_A)])),
            PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi: AfiSafi::IPV4_UNICAST,
                next_hop: NextHop::V4(RESOLVABLE_V4),
                prefixes: prefixes.iter().map(|p| Prefix::V4(p4(p))).collect(),
            }),
        ],
        announced: vec![],
    }
}

/// An IPv4 unicast withdrawal of `prefix` from A in MP_UNREACH_NLRI.
fn v4_mp_withdraw(prefix: &str) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
            afi_safi: AfiSafi::IPV4_UNICAST,
            prefixes: vec![Prefix::V4(p4(prefix))],
        })],
        announced: vec![],
    }
}

/// A's route for `prefix` in the Adj-RIB-In: `None` if absent, else whether
/// it is stale.
fn held_v4(state: &DaemonState, prefix: Nlri<Ipv4Addr>) -> Option<bool> {
    state.adj_ribs_in[&a()]
        .get(&prefix)
        .map(|r| r.staleness.is_stale())
}

fn held_v6(state: &DaemonState, prefix: Nlri<Ipv6Addr>) -> Option<bool> {
    state.adj_ribs_in_v6[&a()]
        .get(&prefix)
        .map(|r| r.staleness.is_stale())
}

/// Whether `msgs` withdraw the IPv4 `prefix`, in either encoding.
fn withdraws_v4(msgs: &[UpdateMessage], prefix: &str) -> bool {
    let n = p4(prefix);
    msgs.iter().any(|m| {
        m.withdrawn.contains(&n)
            || m.attributes.iter().any(|at| {
                matches!(at, PathAttribute::MpUnreachNlri(u) if u.prefixes.contains(&Prefix::V4(n)))
            })
    })
}

fn withdraws_v6(msgs: &[UpdateMessage], prefix: &str) -> bool {
    let n = Prefix::V6(p6(prefix));
    msgs.iter()
        .flat_map(|m| &m.attributes)
        .any(|at| matches!(at, PathAttribute::MpUnreachNlri(u) if u.prefixes.contains(&n)))
}

/// Runs `f` with a fresh recorder on this thread and returns its result and
/// `ironbgpd_bgp_gr_stale_routes_removed_total` by `(family, reason)`, for
/// peer A. No entry means no series.
fn with_removals<T>(f: impl FnOnce() -> T) -> (T, HashMap<(String, String), u64>) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let out = metrics::with_local_recorder(&recorder, f);
    let mut counts = HashMap::new();
    for (key, _, _, value) in snapshotter.snapshot().into_vec() {
        let key = key.key();
        if key.name() != METRIC {
            continue;
        }
        let label = |name: &str| {
            key.labels()
                .find(|l| l.key() == name)
                .map(|l| l.value().to_owned())
                .unwrap_or_default()
        };
        assert_eq!(label("peer"), a().to_string(), "only A's routes are stale");
        let DebugValue::Counter(n) = value else {
            panic!("{METRIC} is a counter");
        };
        counts.insert((label("family"), label("reason")), n);
    }
    (out, counts)
}

fn count(counts: &HashMap<(String, String), u64>, family: &str, reason: &str) -> u64 {
    counts
        .get(&(family.to_owned(), reason.to_owned()))
        .copied()
        .unwrap_or(0)
}

// ── Regression: one refresh per encoding ─────────────────────────────────────

/// How the scenario announces the two IPv4 routes first, and how it refreshes
/// one of them after the restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Nlri,
    MpReach,
}

fn announce_v4(state: &mut DaemonState, encoding: Encoding, prefix: &str) {
    let msg = match encoding {
        Encoding::Nlri => v4_update(prefix, &[]),
        Encoding::MpReach => v4_mp_update(&[prefix]),
    };
    state.on_route_update(a(), msg);
}

/// A announces `KEPT_V4` and `DROPPED_V4` in `first`, restarts, refreshes
/// only `KEPT_V4` in `refresh`, and sends the IPv4 End-of-RIB. Returns what B
/// was sent from the End-of-RIB on, and the removal counts.
fn refresh_one_v4(
    first: Encoding,
    refresh: Encoding,
) -> (Vec<UpdateMessage>, HashMap<(String, String), u64>) {
    let (mut state, mut receivers, fib) = established_gr();
    announce_v4(&mut state, first, KEPT_V4);
    announce_v4(&mut state, first, DROPPED_V4);
    drop_a(&mut state);
    reestablish_a(&mut state);
    drain(&mut state, &mut receivers);
    assert_eq!(
        held_v4(&state, p4(KEPT_V4)),
        Some(true),
        "stale after restart"
    );

    announce_v4(&mut state, refresh, KEPT_V4);
    assert_eq!(
        held_v4(&state, p4(KEPT_V4)),
        Some(false),
        "RFC 4724 §4.2: the refresh replaces the stale route"
    );
    sent_to(&mut state, &mut receivers, PEER_B);
    fib.v4.lock().unwrap().clear();

    let ((), counts) = with_removals(|| {
        let _ = state.on_route_update(a(), eor_v4());
    });
    let to_b = sent_to(&mut state, &mut receivers, PEER_B);

    let case = format!("first {first:?}, refreshed {refresh:?}");
    assert_eq!(
        held_v4(&state, p4(KEPT_V4)),
        Some(false),
        "{case}: Adj-RIB-In"
    );
    assert!(
        state.rib.loc_rib.best(&p4(KEPT_V4)).is_some(),
        "{case}: Loc-RIB"
    );
    assert!(
        !fib.v4
            .lock()
            .unwrap()
            .iter()
            .any(|c| matches!(c, BestPathChange::Withdrawn(n) if *n == p4(KEPT_V4))),
        "{case}: the refreshed route stays in the FIB"
    );
    assert!(
        !withdraws_v4(&to_b, KEPT_V4),
        "{case}: B keeps it: {to_b:?}"
    );

    assert_eq!(
        held_v4(&state, p4(DROPPED_V4)),
        None,
        "{case}: still stale, removed"
    );
    assert!(state.rib.loc_rib.best(&p4(DROPPED_V4)).is_none(), "{case}");
    assert!(withdraws_v4(&to_b, DROPPED_V4), "{case}: B told: {to_b:?}");
    (to_b, counts)
}

/// The defect as found: an IPv4 route sent and refreshed in MP_REACH_NLRI.
#[test]
fn ipv4_route_refreshed_in_mp_reach_survives_end_of_rib() {
    let (_, counts) = refresh_one_v4(Encoding::MpReach, Encoding::MpReach);
    assert_eq!(
        count(&counts, "ipv4_unicast", "end_of_rib"),
        1,
        "{counts:?}"
    );
}

/// The encoding may change across the restart: the route, not its encoding,
/// is what is replaced.
#[test]
fn ipv4_refresh_counts_in_either_encoding() {
    for (first, refresh) in [
        (Encoding::Nlri, Encoding::MpReach),
        (Encoding::MpReach, Encoding::Nlri),
        (Encoding::Nlri, Encoding::Nlri),
    ] {
        let (_, counts) = refresh_one_v4(first, refresh);
        assert_eq!(
            count(&counts, "ipv4_unicast", "end_of_rib"),
            1,
            "{counts:?}"
        );
    }
}

/// IPv6 unicast routes always travel in MP_REACH_NLRI. This case passed before
/// the fix too; it guards the shared End-of-RIB rule for IPv6.
#[test]
fn ipv6_route_refreshed_in_mp_reach_survives_end_of_rib() {
    let (mut state, mut receivers, fib) = established_gr();
    state.on_route_update(a(), v6_update(KEPT_V6, &[]));
    state.on_route_update(a(), v6_update(DROPPED_V6, &[]));
    drop_a(&mut state);
    reestablish_a(&mut state);
    state.on_route_update(a(), v6_update(KEPT_V6, &[]));
    sent_to(&mut state, &mut receivers, PEER_B);
    fib.v6.lock().unwrap().clear();

    let ((), counts) = with_removals(|| {
        let _ = state.on_route_update(a(), eor_v6());
    });
    let to_b = sent_to(&mut state, &mut receivers, PEER_B);

    assert_eq!(held_v6(&state, p6(KEPT_V6)), Some(false));
    assert!(state.rib.loc_rib_v6.best(&p6(KEPT_V6)).is_some());
    assert!(!withdraws_v6(&to_b, KEPT_V6), "{to_b:?}");
    assert!(
        !fib.v6
            .lock()
            .unwrap()
            .iter()
            .any(|c| matches!(c, BestPathChange::Withdrawn(n) if *n == p6(KEPT_V6)))
    );
    assert_eq!(held_v6(&state, p6(DROPPED_V6)), None);
    assert!(withdraws_v6(&to_b, DROPPED_V6), "{to_b:?}");
    assert_eq!(
        count(&counts, "ipv6_unicast", "end_of_rib"),
        1,
        "{counts:?}"
    );
    assert_eq!(
        count(&counts, "ipv4_unicast", "end_of_rib"),
        0,
        "{counts:?}"
    );
}

/// End-of-RIB is per address family: the IPv4 one removes nothing of IPv6.
#[test]
fn ipv4_end_of_rib_leaves_ipv6_stale_routes() {
    let (mut state, mut receivers, _fib) = established_gr();
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4]));
    state.on_route_update(a(), v6_update(DROPPED_V6, &[]));
    drop_a(&mut state);
    reestablish_a(&mut state);
    drain(&mut state, &mut receivers);
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4]));
    state.on_route_update(a(), eor_v4());
    assert_eq!(held_v4(&state, p4(KEPT_V4)), Some(false));
    assert_eq!(
        held_v6(&state, p6(DROPPED_V6)),
        Some(true),
        "awaits its own End-of-RIB"
    );
    state.on_route_update(a(), eor_v6());
    assert_eq!(held_v6(&state, p6(DROPPED_V6)), None);
}

// ── Failure path: End-of-RIB never arrives ───────────────────────────────────

/// The peer comes back, refreshes one route per family in MP_REACH_NLRI, and
/// never sends End-of-RIB. RFC 8538 §4.1's stale timer then bounds the wait:
/// it removes the routes still stale and leaves the refreshed ones, which are
/// no longer stale. An End-of-RIB arriving after that removes nothing more.
#[test]
fn without_end_of_rib_the_stale_timer_removes_only_unrefreshed_routes() {
    let (mut state, mut receivers, _fib) = established_gr();
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4, DROPPED_V4]));
    state.on_route_update(a(), v6_update(KEPT_V6, &[]));
    state.on_route_update(a(), v6_update(DROPPED_V6, &[]));
    drop_a(&mut state);
    let lost = Instant::now();
    reestablish_a(&mut state);
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4]));
    state.on_route_update(a(), v6_update(KEPT_V6, &[]));
    sent_to(&mut state, &mut receivers, PEER_B);

    let ((), counts) = with_removals(|| state.on_stale_timer(lost + STALE_TIME));
    let to_b = sent_to(&mut state, &mut receivers, PEER_B);

    assert_eq!(held_v4(&state, p4(KEPT_V4)), Some(false));
    assert_eq!(held_v6(&state, p6(KEPT_V6)), Some(false));
    assert_eq!(held_v4(&state, p4(DROPPED_V4)), None);
    assert_eq!(held_v6(&state, p6(DROPPED_V6)), None);
    assert!(withdraws_v4(&to_b, DROPPED_V4), "{to_b:?}");
    assert!(withdraws_v6(&to_b, DROPPED_V6), "{to_b:?}");
    assert!(!withdraws_v4(&to_b, KEPT_V4), "{to_b:?}");
    assert!(!withdraws_v6(&to_b, KEPT_V6), "{to_b:?}");
    assert_eq!(
        count(&counts, "ipv4_unicast", "stale_timer"),
        1,
        "{counts:?}"
    );
    assert_eq!(
        count(&counts, "ipv6_unicast", "stale_timer"),
        1,
        "{counts:?}"
    );

    // The late End-of-RIB finds nothing stale.
    let ((), late) = with_removals(|| {
        state.on_route_update(a(), eor_v4());
        state.on_route_update(a(), eor_v6());
    });
    assert!(late.is_empty(), "{late:?}");
    assert_eq!(held_v4(&state, p4(KEPT_V4)), Some(false));
    assert_eq!(held_v6(&state, p6(KEPT_V6)), Some(false));
}

/// A refreshed route the peer withdraws again before End-of-RIB is gone by
/// the withdrawal, not by End-of-RIB, and is not counted as stale.
#[test]
fn a_refresh_withdrawn_before_end_of_rib_is_not_counted_stale() {
    let (mut state, _receivers, _fib) = established_gr();
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4]));
    drop_a(&mut state);
    reestablish_a(&mut state);
    state.on_route_update(a(), v4_mp_update(&[KEPT_V4]));
    state.on_route_update(a(), v4_mp_withdraw(KEPT_V4));
    let ((), counts) = with_removals(|| {
        let _ = state.on_route_update(a(), eor_v4());
    });
    assert_eq!(held_v4(&state, p4(KEPT_V4)), None);
    assert!(counts.is_empty(), "{counts:?}");
}

// ── Negative controls ────────────────────────────────────────────────────────

/// With End-of-RIB removing every route held at re-establishment (the defect),
/// the regression check fails on the refreshed route.
#[test]
fn control_end_of_rib_ignoring_refresh_is_caught() {
    for encoding in [Encoding::MpReach, Encoding::Nlri] {
        let caught = std::panic::catch_unwind(|| {
            let _m = activate(Mutant::EndOfRibIgnoresRefresh);
            refresh_one_v4(encoding, encoding);
        });
        let message = caught.expect_err("the defect must fail the check");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.contains("Adj-RIB-In"),
            "failed elsewhere: {message}"
        );
    }
}

/// With removals uncounted, the counter assertions fail.
#[test]
fn control_uncounted_removal_is_caught() {
    let _m = activate(Mutant::StaleRemovalUncounted);
    let (_, counts) = refresh_one_v4(Encoding::MpReach, Encoding::MpReach);
    assert_eq!(
        count(&counts, "ipv4_unicast", "end_of_rib"),
        0,
        "{counts:?}"
    );
}

// ── Property: exactly the unrefreshed routes go, per family ──────────────────

const POOL_V4: [&str; 6] = [
    "198.51.100.0/26",
    "198.51.100.64/26",
    "198.51.100.128/26",
    "198.51.100.192/26",
    "203.0.113.0/25",
    "203.0.113.128/25",
];
const POOL_V6: [&str; 6] = [
    "2001:db8:10::/48",
    "2001:db8:11::/48",
    "2001:db8:12::/48",
    "2001:db8:13::/48",
    "2001:db8:14::/48",
    "2001:db8:15::/48",
];

/// What A does with one prefix after re-establishing.
#[derive(Debug, Clone, Copy)]
enum After {
    Nothing,
    Announce(Encoding),
    Withdraw(Encoding),
}

#[derive(Debug, Clone, Copy)]
struct Plan {
    /// How A first announced it, if it did (IPv6 ignores the encoding).
    before: Option<Encoding>,
    after: After,
}

fn encoding() -> impl Strategy<Value = Encoding> {
    prop_oneof![Just(Encoding::Nlri), Just(Encoding::MpReach)]
}

fn plan() -> impl Strategy<Value = Plan> {
    (
        proptest::option::weighted(0.75, encoding()),
        prop_oneof![
            2 => Just(After::Nothing),
            2 => encoding().prop_map(After::Announce),
            1 => encoding().prop_map(After::Withdraw),
        ],
    )
        .prop_map(|(before, after)| Plan { before, after })
}

/// The RFC 4724 §4.2 oracle for one prefix: `None` absent, `Some(stale)`.
fn expected(plan: Plan, end_of_rib: bool) -> Option<bool> {
    match (plan.before, plan.after) {
        (_, After::Announce(_)) => Some(false),
        (_, After::Withdraw(_)) | (None, After::Nothing) => None,
        (Some(_), After::Nothing) => (!end_of_rib).then_some(true),
    }
}

fn apply_v4(state: &mut DaemonState, prefix: &str, plan: Plan) {
    if let After::Announce(e) = plan.after {
        announce_v4(state, e, prefix);
    }
    if let After::Withdraw(e) = plan.after {
        let msg = match e {
            Encoding::Nlri => v4_withdraw(prefix),
            Encoding::MpReach => v4_mp_withdraw(prefix),
        };
        state.on_route_update(a(), msg);
    }
}

fn apply_v6(state: &mut DaemonState, prefix: &str, plan: Plan) {
    match plan.after {
        After::Announce(_) => state.on_route_update(a(), v6_update(prefix, &[])),
        After::Withdraw(_) => state.on_route_update(a(), v6_withdraw(prefix)),
        After::Nothing => None,
    };
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// For random routes, encodings, refreshes, withdrawals and End-of-RIB
    /// families: after a family's End-of-RIB, A's routes of that family are
    /// exactly those announced since re-establishment and not withdrawn;
    /// without it, the unrefreshed ones are still held stale. The counter
    /// counts exactly the removed stale ones.
    #[test]
    fn prop_end_of_rib_removes_exactly_the_unrefreshed_routes(
        v4 in proptest::collection::vec(plan(), POOL_V4.len()),
        v6 in proptest::collection::vec(plan(), POOL_V6.len()),
        eor_4 in any::<bool>(),
        eor_6 in any::<bool>(),
        v6_end_first in any::<bool>(),
    ) {
        let (mut state, _receivers, _fib) = established_gr();
        for (prefix, p) in POOL_V4.iter().zip(&v4) {
            if let Some(e) = p.before {
                announce_v4(&mut state, e, prefix);
            }
        }
        for (prefix, p) in POOL_V6.iter().zip(&v6) {
            if p.before.is_some() {
                state.on_route_update(a(), v6_update(prefix, &[]));
            }
        }
        drop_a(&mut state);
        reestablish_a(&mut state);

        let ((), counts) = with_removals(|| {
            // IPv6 may finish before IPv4 starts: End-of-RIB is per family.
            if v6_end_first {
                for (prefix, p) in POOL_V6.iter().zip(&v6) {
                    apply_v6(&mut state, prefix, *p);
                }
                if eor_6 {
                    state.on_route_update(a(), eor_v6());
                }
            }
            for (prefix, p) in POOL_V4.iter().zip(&v4) {
                apply_v4(&mut state, prefix, *p);
            }
            if eor_4 {
                state.on_route_update(a(), eor_v4());
            }
            if !v6_end_first {
                for (prefix, p) in POOL_V6.iter().zip(&v6) {
                    apply_v6(&mut state, prefix, *p);
                }
                if eor_6 {
                    state.on_route_update(a(), eor_v6());
                }
            }
        });

        for (prefix, p) in POOL_V4.iter().zip(&v4) {
            let want = expected(*p, eor_4);
            prop_assert_eq!(held_v4(&state, p4(prefix)), want, "{} {:?}", prefix, p);
            prop_assert_eq!(state.rib.loc_rib.best(&p4(prefix)).is_some(), want.is_some());
        }
        for (prefix, p) in POOL_V6.iter().zip(&v6) {
            let want = expected(*p, eor_6);
            prop_assert_eq!(held_v6(&state, p6(prefix)), want, "{} {:?}", prefix, p);
            prop_assert_eq!(state.rib.loc_rib_v6.best(&p6(prefix)).is_some(), want.is_some());
        }
        let unrefreshed = |plans: &[Plan], end: bool| -> u64 {
            if !end {
                return 0;
            }
            plans
                .iter()
                .filter(|p| p.before.is_some() && matches!(p.after, After::Nothing))
                .count() as u64
        };
        prop_assert_eq!(count(&counts, "ipv4_unicast", "end_of_rib"), unrefreshed(&v4, eor_4));
        prop_assert_eq!(count(&counts, "ipv6_unicast", "end_of_rib"), unrefreshed(&v6, eor_6));
    }
}
