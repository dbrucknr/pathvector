//! `LocRib::reresolve` and `recompute_owed` (#421): after a change in how next
//! hops resolve, selection runs again for the prefixes it can affect, and only
//! those.
//!
//! The expected outcomes come from RFC 4271, not from the implementation:
//!
//! - §9.1.2: "If the `NEXT_HOP` attribute of a BGP route depicts an address
//!   that is not resolvable, or if it would become unresolvable if the route
//!   was installed in the routing table, the BGP route MUST be excluded from
//!   the Phase 2 decision function." and "Unresolvable routes SHALL be
//!   removed from the Loc-RIB".
//! - §9.1.2: "If either the immediate next-hop or the IGP cost to the
//!   `NEXT_HOP` (where the `NEXT_HOP` is resolved through an IGP route) changes,
//!   Phase 2 Route Selection MUST be performed again."
//! - §9.1.2.1: a route is resolvable if the Routing Table holds a route that
//!   matches its next hop "and is not recursively resolved (directly or
//!   indirectly) through Rte1. If multiple matching routes are available,
//!   only the longest matching route SHOULD be considered."
//!
//! [`Kernel`] models the routing table with exactly those rules: the longest
//! route covering a next hop resolves it, a reject route makes it
//! unresolvable, and a BGP route more specific than that resolving route which
//! covers its own next hop would resolve through itself. It counts the
//! resolvability questions asked per destination, which is how a test sees
//! which prefixes were re-run.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

use ironbgp_types::{AsPath, NextHop, Nlri, Origin};

use crate::{
    BestPathChange, LocRib, PeerId, RouteBuilder,
    mutants::{Mutant, activate},
    oracle::{NextHopOracle, ResolutionToken},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Forward { metric: u32 },
    Reject,
}

/// A routing table next hops resolve against.
struct Kernel {
    routes: RefCell<Vec<(Ipv4Addr, u8, Kind)>>,
    generation: Cell<u64>,
    /// Without a generation: an oracle that cannot say what changed.
    tracked: bool,
    asked: RefCell<BTreeMap<IpAddr, usize>>,
    /// A change to make in the middle of a `LocRib` call; see [`Kernel::arm`].
    armed: RefCell<Option<Armed>>,
}

/// A change the kernel makes at a chosen moment inside a `LocRib` call.
struct Armed {
    /// Still waiting for a token read before counting generation reads.
    after_token: bool,
    /// Generation reads to let through, then the change is made at the
    /// start of the next one (before it is answered).
    skip: u32,
    change: Box<dyn FnOnce(&Kernel)>,
}

fn covers(net: Ipv4Addr, len: u8, addr: Ipv4Addr) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(net) & mask == u32::from(addr) & mask
}

impl Kernel {
    fn new(routes: &[(&str, Kind)]) -> Self {
        let kernel = Self {
            routes: RefCell::new(Vec::new()),
            generation: Cell::new(0),
            tracked: true,
            asked: RefCell::new(BTreeMap::new()),
            armed: RefCell::new(None),
        };
        for (prefix, kind) in routes {
            kernel.add(prefix, *kind);
        }
        kernel
    }

    fn untracked(routes: &[(&str, Kind)]) -> Self {
        Self {
            tracked: false,
            ..Self::new(routes)
        }
    }

    fn parse(prefix: &str) -> (Ipv4Addr, u8) {
        let (net, len) = prefix.split_once('/').unwrap();
        (net.parse().unwrap(), len.parse().unwrap())
    }

    fn add(&self, prefix: &str, kind: Kind) {
        let (net, len) = Self::parse(prefix);
        self.routes.borrow_mut().push((net, len, kind));
        self.generation.set(self.generation.get() + 1);
    }

    fn remove(&self, prefix: &str) {
        let (net, len) = Self::parse(prefix);
        self.routes
            .borrow_mut()
            .retain(|r| (r.0, r.1) != (net, len));
        self.generation.set(self.generation.get() + 1);
    }

    /// The longest route covering `addr`.
    fn matching(&self, addr: Ipv4Addr) -> Option<(Ipv4Addr, u8, Kind)> {
        self.routes
            .borrow()
            .iter()
            .filter(|(net, len, _)| covers(*net, *len, addr))
            .max_by_key(|(_, len, _)| *len)
            .copied()
    }

    fn v4(next_hop: &NextHop) -> Ipv4Addr {
        match next_hop {
            NextHop::V4(a) => *a,
            _ => panic!("IPv4 only"),
        }
    }

    /// Makes `change` at the start of a later `generation()` read: after
    /// `skip` reads have been answered, counted from the next token read if
    /// `after_token`, or from now.
    fn arm(&self, after_token: bool, skip: u32, change: impl FnOnce(&Kernel) + 'static) {
        *self.armed.borrow_mut() = Some(Armed {
            after_token,
            skip,
            change: Box::new(change),
        });
    }

    fn fire_if_due(&self) {
        let due = {
            let mut armed = self.armed.borrow_mut();
            match armed.as_mut() {
                Some(a) if !a.after_token && a.skip == 0 => armed.take(),
                Some(a) if !a.after_token => {
                    a.skip -= 1;
                    None
                }
                _ => None,
            }
        };
        if let Some(a) = due {
            (a.change)(self);
        }
    }

    fn is_armed(&self) -> bool {
        self.armed.borrow().is_some()
    }

    fn asked(&self, destination: &str) -> usize {
        let nlri: Nlri<Ipv4Addr> = destination.parse().unwrap();
        let dest = IpAddr::V4(nlri.prefix().ip());
        self.asked.borrow().get(&dest).copied().unwrap_or(0)
    }

    fn asked_total(&self) -> usize {
        self.asked.borrow().values().sum()
    }

    fn forget_asked(&self) {
        self.asked.borrow_mut().clear();
    }
}

impl NextHopOracle for Kernel {
    fn is_reachable(&self, next_hop: &NextHop) -> bool {
        matches!(
            self.matching(Self::v4(next_hop)),
            Some((_, _, Kind::Forward { .. }))
        )
    }

    fn is_resolvable_for(&self, next_hop: &NextHop, destination: IpAddr, prefix_len: u8) -> bool {
        *self.asked.borrow_mut().entry(destination).or_default() += 1;
        let addr = Self::v4(next_hop);
        let Some((_, matched, Kind::Forward { .. })) = self.matching(addr) else {
            return false;
        };
        let IpAddr::V4(dest) = destination else {
            panic!("IPv4 only")
        };
        // Installed, the route would be the longest match for its own next
        // hop: it would resolve through itself.
        !(covers(dest, prefix_len, addr) && prefix_len > matched)
    }

    fn igp_metric(&self, next_hop: &NextHop) -> Option<u32> {
        match self.matching(Self::v4(next_hop)) {
            Some((_, _, Kind::Forward { metric })) => Some(metric),
            _ => None,
        }
    }

    fn generation(&self) -> Option<u64> {
        self.fire_if_due();
        self.tracked.then(|| self.generation.get())
    }

    fn resolution_token(&self, next_hop: &NextHop) -> Option<ResolutionToken> {
        let token = self
            .tracked
            .then(|| ResolutionToken::new(self.matching(Self::v4(next_hop))));
        if let Some(a) = self.armed.borrow_mut().as_mut() {
            a.after_token = false;
        }
        token
    }
}

const X: &str = "10.1.1.1";
const Y: &str = "172.16.1.1";
const FWD: Kind = Kind::Forward { metric: 10 };

fn peer(n: u8) -> PeerId {
    PeerId::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
}

fn nlri(s: &str) -> Nlri<Ipv4Addr> {
    s.parse().unwrap()
}

fn insert(rib: &mut LocRib<Ipv4Addr>, from: u8, prefix: &str, next_hop: &str, k: &Kernel) {
    let route = RouteBuilder::new(nlri(prefix), Origin::Igp, AsPath::new())
        .next_hop(NextHop::V4(next_hop.parse().unwrap()))
        .build();
    let _ = rib.insert(peer(from), route, k);
}

/// 198.18.i.0/24 through X and 198.19.i.0/24 through Y, for i < n.
fn two_groups(k: &Kernel, n: u8) -> LocRib<Ipv4Addr> {
    let mut rib = LocRib::new();
    for i in 0..n {
        insert(&mut rib, 1, &format!("198.18.{i}.0/24"), X, k);
        insert(&mut rib, 1, &format!("198.19.{i}.0/24"), Y, k);
    }
    rib
}

/// The change has been seen: everything owed is run.
fn settle(rib: &mut LocRib<Ipv4Addr>, k: &Kernel) -> Vec<BestPathChange<Ipv4Addr>> {
    rib.reresolve(k);
    rib.recompute_owed(k, &mut || true)
}

fn withdrawn(changes: &[BestPathChange<Ipv4Addr>]) -> Vec<Nlri<Ipv4Addr>> {
    let mut out: Vec<_> = changes
        .iter()
        .filter_map(|c| match c {
            BestPathChange::Withdrawn(n) => Some(*n),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

fn announced(changes: &[BestPathChange<Ipv4Addr>]) -> Vec<Nlri<Ipv4Addr>> {
    let mut out: Vec<_> = changes
        .iter()
        .filter_map(|c| match c {
            BestPathChange::Announced(n, _) => Some(*n),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

fn group(base: &str, n: u8) -> Vec<Nlri<Ipv4Addr>> {
    let mut out: Vec<_> = (0..n).map(|i| nlri(&format!("{base}.{i}.0/24"))).collect();
    out.sort();
    out
}

#[test]
fn a_change_to_one_next_hops_resolution_reruns_only_its_dependents() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = two_groups(&k, 20);
    k.forget_asked();

    // X now resolves through a more specific route, at another cost.
    k.add("10.1.0.0/16", Kind::Forward { metric: 5 });
    let changes = settle(&mut rib, &k);

    assert!(changes.is_empty(), "both groups stay selected: {changes:?}");
    for i in 0..20 {
        assert_eq!(k.asked(&format!("198.18.{i}.0/24")), 1, "X's dependent {i}");
        assert_eq!(k.asked(&format!("198.19.{i}.0/24")), 0, "Y's dependent {i}");
    }
    assert!(!rib.owes_recompute());
}

#[test]
fn a_change_no_next_hop_resolves_through_reruns_nothing() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = two_groups(&k, 20);
    k.forget_asked();

    k.add("192.168.0.0/16", FWD);
    k.remove("192.168.0.0/16");
    k.add("203.0.113.0/24", Kind::Reject);
    let changes = settle(&mut rib, &k);

    assert!(changes.is_empty());
    assert_eq!(k.asked_total(), 0);
    assert_eq!(rib.best_len(), 40);
}

#[test]
fn a_more_specific_reject_route_withdraws_only_the_routes_it_captures() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = two_groups(&k, 20);

    k.add("10.1.1.0/24", Kind::Reject);
    let changes = settle(&mut rib, &k);

    assert_eq!(withdrawn(&changes), group("198.18", 20));
    assert!(announced(&changes).is_empty());
    assert_eq!(rib.best_len(), 20);
    assert!(rib.best(&nlri("198.19.3.0/24")).is_some());
}

#[test]
fn removing_the_covering_route_withdraws_and_restoring_it_reannounces() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = two_groups(&k, 20);

    k.remove("10.0.0.0/8");
    let changes = settle(&mut rib, &k);
    assert_eq!(withdrawn(&changes), group("198.18", 20));
    assert!(announced(&changes).is_empty());

    k.add("10.0.0.0/8", FWD);
    let changes = settle(&mut rib, &k);
    assert_eq!(announced(&changes), group("198.18", 20));
    assert!(withdrawn(&changes).is_empty());
    assert_eq!(rib.best_len(), 40);
}

/// §9.1.2.1: 10.1.1.0/25 through 10.1.1.1 resolves through itself while
/// 10.0.0.0/8 is the longest match for 10.1.1.1, and not once a /26 is.
#[test]
fn a_new_more_specific_route_decides_whether_a_route_resolves_through_itself() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    insert(&mut rib, 1, "10.1.1.0/25", X, &k);
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    assert!(
        rib.best(&nlri("10.1.1.0/25")).is_none(),
        "resolves through itself"
    );
    assert!(rib.best(&nlri("198.18.0.0/24")).is_some());

    k.add("10.1.1.0/26", FWD);
    let changes = settle(&mut rib, &k);
    assert_eq!(announced(&changes), vec![nlri("10.1.1.0/25")]);
    assert!(withdrawn(&changes).is_empty());

    k.remove("10.1.1.0/26");
    let changes = settle(&mut rib, &k);
    assert_eq!(withdrawn(&changes), vec![nlri("10.1.1.0/25")]);
    assert!(rib.best(&nlri("198.18.0.0/24")).is_some());
}

/// A route selected between a change and the `reresolve` that follows it, when
/// the change is undone before then: the next hop's token is as it was, but
/// the route was selected against the table in between.
fn check_change_undone_before_reresolve() -> Result<(), String> {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    let _ = settle(&mut rib, &k);

    k.remove("10.0.0.0/8");
    insert(&mut rib, 1, "198.18.1.0/24", X, &k);
    if rib.best(&nlri("198.18.1.0/24")).is_some() {
        return Err("selected while X was unresolvable".into());
    }
    k.add("10.0.0.0/8", FWD);
    let changes = settle(&mut rib, &k);
    if announced(&changes) != vec![nlri("198.18.1.0/24")] {
        return Err(format!("expected 198.18.1.0/24 announced, got {changes:?}"));
    }
    Ok(())
}

#[test]
fn a_route_selected_while_a_change_was_undone_is_run_again() {
    check_change_undone_before_reresolve().unwrap();
}

#[test]
fn negative_control_the_undone_change_check_fails_without_dirty_marking() {
    let _on = activate(Mutant::NoDirtyMarking);
    assert!(check_change_undone_before_reresolve().is_err());
}

/// The first route through X, in a fresh Loc-RIB: the route that resolves X
/// goes at a chosen moment after X's first token is read (`skip` generation
/// reads later), comes back before the change is seen, and the change is then
/// seen. §9.1.2: X is resolvable again, so the route MUST be selected.
///
/// `skip` 0 is the ordering Codex found on #427: the token was read before
/// anything read the generation, and the first evaluation took the
/// generation after the change as the one the token was read at.
fn check_change_around_the_first_token_read(skip: u32) -> Result<(), String> {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    k.arm(true, skip, |k| k.remove("10.0.0.0/8"));
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    if k.is_armed() {
        return Err(format!("skip {skip}: the change was never made"));
    }
    k.add("10.0.0.0/8", FWD);
    let _ = settle(&mut rib, &k);
    if rib.best(&nlri("198.18.0.0/24")).is_none() {
        return Err(format!(
            "skip {skip}: 198.18.0.0/24 is not selected, though X resolves"
        ));
    }
    Ok(())
}

#[test]
fn a_change_undone_around_a_next_hops_first_token_read_is_seen() {
    for skip in 0..3 {
        check_change_around_the_first_token_read(skip).unwrap();
    }
}

#[test]
fn negative_control_the_first_token_check_fails_when_the_read_is_not_bracketed() {
    let _on = activate(Mutant::TokenReadOutsideGenerationCheck);
    let err = check_change_around_the_first_token_read(0).unwrap_err();
    assert!(err.contains("is not selected"), "{err}");
}

/// The same, when X's dependents all went and a route through X comes back:
/// its token is read afresh, after the cache was synced.
fn check_change_around_a_relink(skip: u32) -> Result<(), String> {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    insert(&mut rib, 1, "198.18.0.0/24", Y, &k);
    insert(&mut rib, 2, "198.18.1.0/24", X, &k);
    let _ = settle(&mut rib, &k);
    let _ = rib.withdraw(&peer(2), &nlri("198.18.1.0/24"), &k);
    k.arm(true, skip, |k| k.remove("10.0.0.0/8"));
    // Replacing peer 1's route through Y with one through X.
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    // Fewer generation reads than `skip`: the change comes after the call.
    if let Some(a) = k.armed.borrow_mut().take() {
        (a.change)(&k);
    }
    k.add("10.0.0.0/8", FWD);
    let _ = settle(&mut rib, &k);
    if rib.best(&nlri("198.18.0.0/24")).is_none() {
        return Err(format!("skip {skip}: 198.18.0.0/24 is not selected"));
    }
    Ok(())
}

#[test]
fn a_change_undone_around_a_relinked_next_hops_token_read_is_seen() {
    for skip in 0..3 {
        check_change_around_a_relink(skip).unwrap();
    }
}

/// One step of [`incremental_selection_matches_a_full_recompute`].
#[derive(Debug, Clone)]
enum Op {
    Insert {
        peer: u8,
        prefix: usize,
        next_hop: usize,
    },
    Withdraw {
        peer: u8,
        prefix: usize,
    },
    /// Add or remove kernel route `route`, now.
    Toggle {
        route: usize,
    },
    /// Add or remove kernel route `route` at the start of a generation read
    /// inside the next `Insert` or `Withdraw`.
    ToggleDuring {
        route: usize,
        skip: u32,
        after_token: bool,
    },
    /// The change is seen; at most `steps` owed prefixes are run.
    Reresolve {
        steps: usize,
    },
}

const PREFIXES: [&str; 6] = [
    "198.18.0.0/24",
    "198.18.1.0/24",
    "198.19.0.0/24",
    "10.1.1.0/26",
    "10.1.1.0/25",
    "172.16.1.0/28",
];
const NEXT_HOPS: [&str; 3] = [X, Y, "10.1.1.9"];
const KERNEL_ROUTES: [(&str, Kind); 6] = [
    ("10.0.0.0/8", Kind::Forward { metric: 50 }),
    ("10.1.0.0/16", FWD),
    ("10.1.1.0/24", Kind::Reject),
    ("172.16.0.0/12", FWD),
    ("172.16.1.0/24", Kind::Forward { metric: 5 }),
    ("10.1.1.0/27", Kind::Forward { metric: 7 }),
];

fn toggle(k: &Kernel, route: usize) {
    let (prefix, kind) = KERNEL_ROUTES[route];
    let (net, len) = Kernel::parse(prefix);
    let present = k.routes.borrow().iter().any(|r| (r.0, r.1) == (net, len));
    if present {
        k.remove(prefix);
    } else {
        k.add(prefix, kind);
    }
}

fn op() -> impl proptest::strategy::Strategy<Value = Op> {
    use proptest::prelude::*;
    prop_oneof![
        3 => (1u8..4, 0..PREFIXES.len(), 0..NEXT_HOPS.len())
            .prop_map(|(peer, prefix, next_hop)| Op::Insert { peer, prefix, next_hop }),
        1 => (1u8..4, 0..PREFIXES.len()).prop_map(|(peer, prefix)| Op::Withdraw { peer, prefix }),
        2 => (0..KERNEL_ROUTES.len()).prop_map(|route| Op::Toggle { route }),
        2 => (0..KERNEL_ROUTES.len(), 0u32..4, any::<bool>())
            .prop_map(|(route, skip, after_token)| Op::ToggleDuring { route, skip, after_token }),
        1 => (0usize..4).prop_map(|steps| Op::Reresolve { steps }),
    ]
}

/// Op sequences, half of them starting with a kernel change armed for the
/// first insert into the fresh Loc-RIB: the first evaluation is where the
/// cache's generation is set, and a random sequence seldom puts a change
/// there.
fn ops() -> impl proptest::strategy::Strategy<Value = Vec<Op>> {
    use proptest::prelude::*;
    let armed_first = (0..KERNEL_ROUTES.len(), 0u32..4).prop_map(|(route, skip)| {
        vec![Op::ToggleDuring {
            route,
            skip,
            after_token: true,
        }]
    });
    (
        prop_oneof![Just(Vec::new()), armed_first],
        proptest::collection::vec(op(), 0..40),
    )
        .prop_map(|(mut head, tail)| {
            head.extend(tail);
            head
        })
}

/// After any interleaving of route changes, kernel changes (some made in the
/// middle of an insert or withdrawal) and partly run re-resolutions, one more
/// re-resolution run to the end leaves the Loc-RIB as selection from scratch
/// against the kernel as it is: the oracle for the whole of ADR-034.
fn check_incremental_matches_full(ops: &[Op]) -> Result<(), String> {
    let k = Kernel::new(&[KERNEL_ROUTES[0], KERNEL_ROUTES[3]]);
    let mut rib = LocRib::new();
    for op in ops {
        match *op {
            Op::Insert {
                peer: p,
                prefix,
                next_hop,
            } => {
                insert(&mut rib, p, PREFIXES[prefix], NEXT_HOPS[next_hop], &k);
            }
            Op::Withdraw { peer: p, prefix } => {
                let _ = rib.withdraw(&peer(p), &nlri(PREFIXES[prefix]), &k);
            }
            Op::Toggle { route } => toggle(&k, route),
            Op::ToggleDuring {
                route,
                skip,
                after_token,
            } => {
                k.arm(after_token, skip, move |k| toggle(k, route));
            }
            Op::Reresolve { steps } => {
                rib.reresolve(&k);
                let mut left = steps;
                let _ = rib.recompute_owed(&k, &mut || {
                    let go = left > 0;
                    left = left.saturating_sub(1);
                    go
                });
            }
        }
    }
    // A change still armed is made now, as a plain change.
    if let Some(a) = k.armed.borrow_mut().take() {
        (a.change)(&k);
    }
    let _ = settle(&mut rib, &k);
    let mut fresh = rib.clone();
    let _ = fresh.recompute_all(&k);
    let got: Vec<_> = rib.best_routes().map(|(n, r)| (n, r.clone())).collect();
    let want: Vec<_> = fresh.best_routes().map(|(n, r)| (n, r.clone())).collect();
    if got != want {
        return Err(format!("incremental {got:?}\nfrom scratch {want:?}"));
    }
    Ok(())
}

fn run_incremental_property(cases: u32) -> Result<(), String> {
    use proptest::test_runner::{Config, TestCaseError, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        proptest::test_runner::TestRng::deterministic_rng(
            proptest::test_runner::RngAlgorithm::ChaCha,
        ),
    );
    runner
        .run(&ops(), |ops| {
            check_incremental_matches_full(&ops).map_err(TestCaseError::fail)
        })
        .map_err(|e| e.to_string())
}

#[test]
fn incremental_selection_matches_a_full_recompute() {
    run_incremental_property(2_000).unwrap();
}

#[test]
fn negative_control_the_full_recompute_property_fails_without_the_bracketed_read() {
    let _on = activate(Mutant::TokenReadOutsideGenerationCheck);
    assert!(run_incremental_property(2_000).is_err());
}

#[test]
fn negative_control_the_full_recompute_property_fails_without_dirty_marking() {
    let _on = activate(Mutant::NoDirtyMarking);
    assert!(run_incremental_property(2_000).is_err());
}

/// Two changes to X; the second comes when half of X's dependents have been
/// run for the first.
fn check_change_during_walk() -> Result<(), String> {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    for i in 0..10 {
        insert(&mut rib, 1, &format!("198.18.{i}.0/24"), X, &k);
    }
    k.add("10.1.0.0/16", Kind::Forward { metric: 5 });
    rib.reresolve(&k);
    let mut budget = 5;
    let first = rib.recompute_owed(&k, &mut || {
        budget -= 1;
        budget >= 0
    });
    if !first.is_empty() || !rib.owes_recompute() {
        return Err(format!("first change: {first:?}"));
    }
    k.add("10.1.1.0/24", Kind::Reject);
    let changes = settle(&mut rib, &k);
    if withdrawn(&changes) != group("198.18", 10) {
        return Err(format!("expected all ten withdrawn, got {changes:?}"));
    }
    Ok(())
}

#[test]
fn a_change_during_a_walk_runs_the_walk_again_from_the_start() {
    check_change_during_walk().unwrap();
}

#[test]
fn negative_control_the_walk_restart_check_fails_when_the_cursor_is_kept() {
    let _on = activate(Mutant::ChangeDuringWalkKeepsCursor);
    assert!(check_change_during_walk().is_err());
}

#[test]
fn an_oracle_that_cannot_tell_what_changed_reruns_every_prefix_with_a_next_hop() {
    let k = Kernel::untracked(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = two_groups(&k, 5);
    let no_next_hop = RouteBuilder::new(nlri("203.0.113.0/24"), Origin::Igp, AsPath::new()).build();
    let _ = rib.insert(peer(1), no_next_hop, &k);
    k.forget_asked();

    k.add("192.168.0.0/16", FWD);
    let _ = settle(&mut rib, &k);
    assert_eq!(k.asked_total(), 10, "every route with a next hop, once");
}

#[test]
fn a_replaced_or_withdrawn_route_no_longer_depends_on_its_old_next_hop() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = LocRib::new();
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    insert(&mut rib, 1, "198.18.0.0/24", Y, &k);
    let x = NextHop::V4(X.parse().unwrap());
    let y = NextHop::V4(Y.parse().unwrap());
    assert_eq!((rib.dependents_of(&x), rib.dependents_of(&y)), (0, 1));

    k.add("10.1.1.0/24", Kind::Reject);
    assert!(settle(&mut rib, &k).is_empty());
    assert_eq!(
        rib.best_len(),
        1,
        "X's change does not touch a route through Y"
    );

    k.add("172.16.1.0/24", Kind::Reject);
    assert_eq!(
        withdrawn(&settle(&mut rib, &k)),
        vec![nlri("198.18.0.0/24")]
    );

    let _ = rib.withdraw(&peer(1), &nlri("198.18.0.0/24"), &k);
    assert_eq!(rib.dependents_of(&y), 0);
    k.forget_asked();
    k.remove("172.16.1.0/24");
    assert!(settle(&mut rib, &k).is_empty());
    assert_eq!(k.asked_total(), 0);
}

#[test]
fn two_candidates_through_one_next_hop_keep_the_prefix_dependent_until_both_go() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    insert(&mut rib, 2, "198.18.0.0/24", X, &k);
    let x = NextHop::V4(X.parse().unwrap());
    let _ = rib.withdraw(&peer(1), &nlri("198.18.0.0/24"), &k);
    assert_eq!(rib.dependents_of(&x), 1);

    k.remove("10.0.0.0/8");
    assert_eq!(
        withdrawn(&settle(&mut rib, &k)),
        vec![nlri("198.18.0.0/24")]
    );
}

#[test]
fn owed_work_is_run_a_prefix_at_a_time_and_resumes() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    for i in 0..50 {
        insert(&mut rib, 1, &format!("198.18.{i}.0/24"), X, &k);
    }
    k.remove("10.0.0.0/8");
    rib.reresolve(&k);
    let mut all = Vec::new();
    let mut steps = 0;
    while rib.owes_recompute() {
        let mut budget = 7;
        let step = rib.recompute_owed(&k, &mut || {
            budget -= 1;
            budget >= 0
        });
        assert!(step.len() <= 7);
        all.extend(step);
        steps += 1;
    }
    assert_eq!(steps, 8);
    assert_eq!(withdrawn(&all), group("198.18", 50));
}

// The dependency index against a model (#522). `LocRib::insert` links a
// prefix to a next hop only when none of its candidates already uses it, and
// unlinks it when the last one stops. The model is the definition in the
// module contract: a prefix depends on a next hop exactly while one of its
// current candidates uses it. RFC 4271 §9.1.2 then needs a change to a next
// hop's resolution to re-run selection for every such prefix, and the index
// exists so that nothing else is re-run.

/// One step of the dependency property.
#[derive(Debug, Clone)]
enum DepOp {
    /// `peer` announces `prefix`, through `NEXT_HOPS[next_hop]` or with no
    /// next hop; a repeat replaces the peer's candidate.
    Announce {
        peer: u8,
        prefix: usize,
        next_hop: Option<usize>,
    },
    Withdraw {
        peer: u8,
        prefix: usize,
    },
    /// The peer's session ends: all its candidates go.
    PeerDown {
        peer: u8,
    },
    /// Add or remove kernel route `route`, then re-resolve to the end.
    Fib {
        route: usize,
    },
}

/// Distinct addresses: the kernel counts questions per destination address.
const DEP_PREFIXES: [&str; 6] = [
    "198.18.0.0/24",
    "198.18.1.0/24",
    "198.19.0.0/24",
    "10.1.1.0/26",
    "172.16.1.0/28",
    "203.0.113.0/24",
];

fn dep_op() -> impl proptest::strategy::Strategy<Value = DepOp> {
    use proptest::prelude::*;
    prop_oneof![
        6 => (1u8..5, 0..DEP_PREFIXES.len(), proptest::option::weighted(0.9, 0..NEXT_HOPS.len()))
            .prop_map(|(peer, prefix, next_hop)| DepOp::Announce { peer, prefix, next_hop }),
        2 => (1u8..5, 0..DEP_PREFIXES.len()).prop_map(|(peer, prefix)| DepOp::Withdraw { peer, prefix }),
        1 => (1u8..5).prop_map(|peer| DepOp::PeerDown { peer }),
        2 => (0..KERNEL_ROUTES.len()).prop_map(|route| DepOp::Fib { route }),
    ]
}

/// The model: for each next hop, the prefixes with a candidate through it.
fn model_dependents(
    candidates: &BTreeMap<(u8, usize), Option<usize>>,
) -> BTreeMap<String, std::collections::BTreeSet<Nlri<Ipv4Addr>>> {
    let mut out: BTreeMap<String, std::collections::BTreeSet<Nlri<Ipv4Addr>>> = BTreeMap::new();
    for ((_, prefix), next_hop) in candidates {
        if let Some(nh) = next_hop {
            out.entry(NEXT_HOPS[*nh].to_owned())
                .or_default()
                .insert(nlri(DEP_PREFIXES[*prefix]));
        }
    }
    out
}

/// After every step the index equals the model, and a kernel change re-runs
/// selection for exactly the model's dependents of the next hops whose
/// longest match it changed (the resolution token, independently of the
/// index).
fn check_dependents_match_model(ops: &[DepOp]) -> Result<(), String> {
    let k = Kernel::new(&[KERNEL_ROUTES[0], KERNEL_ROUTES[3]]);
    let mut rib = LocRib::new();
    let mut model: BTreeMap<(u8, usize), Option<usize>> = BTreeMap::new();
    for (step, op) in ops.iter().enumerate() {
        match *op {
            DepOp::Announce {
                peer: p,
                prefix,
                next_hop,
            } => {
                let mut route =
                    RouteBuilder::new(nlri(DEP_PREFIXES[prefix]), Origin::Igp, AsPath::new());
                if let Some(nh) = next_hop {
                    route = route.next_hop(NextHop::V4(NEXT_HOPS[nh].parse().unwrap()));
                }
                let _ = rib.insert(peer(p), route.build(), &k);
                model.insert((p, prefix), next_hop);
            }
            DepOp::Withdraw { peer: p, prefix } => {
                let _ = rib.withdraw(&peer(p), &nlri(DEP_PREFIXES[prefix]), &k);
                model.remove(&(p, prefix));
            }
            DepOp::PeerDown { peer: p } => {
                let _ = rib.withdraw_peer(&peer(p), &k);
                model.retain(|(q, _), _| *q != p);
            }
            DepOp::Fib { route } => {
                let matches = || -> Vec<_> {
                    NEXT_HOPS
                        .iter()
                        .map(|nh| k.matching(nh.parse().unwrap()))
                        .collect()
                };
                let before = matches();
                toggle(&k, route);
                let after = matches();
                let want = model_dependents(&model);
                let rerun: std::collections::BTreeSet<Nlri<Ipv4Addr>> = NEXT_HOPS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| before[*i] != after[*i])
                    .flat_map(|(_, nh)| want.get(*nh).cloned().unwrap_or_default())
                    .collect();
                k.forget_asked();
                let _ = settle(&mut rib, &k);
                let asked: std::collections::BTreeSet<Nlri<Ipv4Addr>> = DEP_PREFIXES
                    .iter()
                    .filter(|p| k.asked(p) > 0)
                    .map(|p| nlri(p))
                    .collect();
                if asked != rerun {
                    return Err(format!(
                        "step {step} {op:?}: re-ran {asked:?}, the model's dependents of the changed next hops are {rerun:?}"
                    ));
                }
            }
        }
        let got = rib.watched();
        let want = model_dependents(&model);
        if got != want {
            return Err(format!("step {step} {op:?}: index {got:?}\nmodel {want:?}"));
        }
    }
    Ok(())
}

fn run_dependents_property(cases: u32) -> Result<(), String> {
    use proptest::test_runner::{Config, TestCaseError, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        proptest::test_runner::TestRng::deterministic_rng(
            proptest::test_runner::RngAlgorithm::ChaCha,
        ),
    );
    runner
        .run(&proptest::collection::vec(dep_op(), 0..60), |ops| {
            check_dependents_match_model(&ops).map_err(TestCaseError::fail)
        })
        .map_err(|e| e.to_string())
}

#[test]
fn the_dependency_index_matches_the_candidates_and_a_change_reruns_exactly_them() {
    run_dependents_property(2_000).unwrap();
}

#[test]
fn negative_control_the_dependency_property_fails_when_a_new_next_hop_is_not_linked() {
    let _on = activate(Mutant::LinkCheckSeesNewCandidate);
    assert!(run_dependents_property(2_000).is_err());
}

#[test]
fn negative_control_the_dependency_property_fails_when_a_replaced_next_hop_stays_linked() {
    let _on = activate(Mutant::ReplaceKeepsOldNextHopLink);
    assert!(run_dependents_property(2_000).is_err());
}

/// The case the change is for: a second peer announcing a prefix through the
/// next hop the first one uses, and a peer re-announcing through the same
/// next hop, leave the prefix linked once; a change to that next hop still
/// re-runs it, and a re-announcement through another next hop moves it.
#[test]
fn a_reannouncement_through_a_next_hop_already_used_keeps_the_prefix_dependent() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD), ("172.16.0.0/12", FWD)]);
    let mut rib = LocRib::new();
    let x = NextHop::V4(X.parse().unwrap());
    let y = NextHop::V4(Y.parse().unwrap());
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    insert(&mut rib, 2, "198.18.0.0/24", X, &k);
    insert(&mut rib, 1, "198.18.0.0/24", X, &k);
    assert_eq!((rib.dependents_of(&x), rib.dependents_of(&y)), (1, 0));

    k.forget_asked();
    k.add("10.1.0.0/16", Kind::Forward { metric: 5 });
    let _ = settle(&mut rib, &k);
    assert!(
        k.asked("198.18.0.0/24") > 0,
        "X changed: its dependent re-runs"
    );

    insert(&mut rib, 1, "198.18.0.0/24", Y, &k);
    assert_eq!((rib.dependents_of(&x), rib.dependents_of(&y)), (1, 1));
    insert(&mut rib, 2, "198.18.0.0/24", Y, &k);
    assert_eq!((rib.dependents_of(&x), rib.dependents_of(&y)), (0, 1));
}

/// The saving itself (#522): eight peers announcing one prefix through the
/// same next hop, then each re-announcing it, link it once. Before the
/// change every announcement linked it, sixteen times.
#[test]
fn a_prefix_is_linked_to_a_next_hop_once_however_many_candidates_use_it() {
    let k = Kernel::new(&[("10.0.0.0/8", FWD)]);
    let mut rib = LocRib::new();
    for _ in 0..2 {
        for p in 1..=8 {
            insert(&mut rib, p, "198.18.0.0/24", X, &k);
        }
    }
    assert_eq!(rib.watch_links(), 1);
    assert_eq!(rib.dependents_of(&NextHop::V4(X.parse().unwrap())), 1);
}
