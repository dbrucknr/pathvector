//! The per-peer Adj-RIB gauges through cached handles (#522).
//!
//! `sync_received` and `sync_advertised` set each peer's gauges through
//! handles `DaemonState` keeps from the peer's first count until it is
//! removed. What the gauges must read is unchanged from #459: after every
//! change, `ironbgpd_bgp_adj_rib_in_prefixes{peer}` is the number of prefixes
//! the peer has announced and not withdrawn, and
//! `ironbgpd_bgp_adj_rib_out_prefixes{peer}` the number it has been sent and
//! not had withdrawn. Both are computed here without the daemon: the first
//! from the operations, the second from the UPDATEs the peer's queue
//! received, and also from RFC 4271 (below).

use std::collections::{BTreeMap, BTreeSet};

use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use proptest::prelude::*;

use super::*;
use crate::daemon::mutants::{Mutant, activate};

const LOCAL_AS: u32 = 64496;
/// Three eBGP peers, `PEERS[i]` in AS 64497 + i.
const PEERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv4Addr::new(192, 0, 2, 2),
    Ipv4Addr::new(192, 0, 2, 3),
];
const PREFIXES: [&str; 6] = [
    "198.51.100.0/26",
    "198.51.100.64/26",
    "198.51.100.128/26",
    "198.51.100.192/26",
    "203.0.113.0/25",
    "203.0.113.128/25",
];

fn peer_as(i: usize) -> u32 {
    LOCAL_AS + 1 + u32::try_from(i).unwrap()
}

fn peer_ip(i: usize) -> IpAddr {
    IpAddr::V4(PEERS[i])
}

/// Peer `i`'s announcement of `prefix`: an AS_PATH of `i + 1` copies of its
/// AS, so a lower-numbered peer's route is always preferred (RFC 4271
/// §9.1.2.2 (a): the shorter AS_PATH).
fn announce(i: usize, prefix: &str) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(peer_as(i)); i + 1])),
            PathAttribute::NextHop(PEERS[i]),
        ],
        announced: vec![nlri(prefix)],
    }
}

fn withdraw(prefix: &str) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![nlri(prefix)],
        attributes: vec![],
        announced: vec![],
    }
}

fn peer_config(i: usize) -> config::PeerConfig {
    config::PeerConfig {
        ebgp_multihop: None,
        ttl_security_hops: None,
        address: peer_ip(i),
        port: 179,
        remote_as: peer_as(i),
        import_default: Some(config::ImportDefault::Accept),
        export_default: Some(config::ExportDefault::Accept),
        import_default_v6: None,
        md5_password: None,
        is_rr_client: false,
        next_hop_self: false,
        originated_next_hop_v4: Default::default(),
        originated_next_hop_v6: Default::default(),
        hold_time: None,
        shutdown_message: None,
        connect_retry_time: None,
        max_prefixes_v4: None,
        max_prefixes_v6: None,
        max_prefixes_restart: None,
        idle_hold_time: None,
        max_idle_hold_time: None,
        automatic_retry_limit: None,
        role: None,
        confederation_member: false,
        stale_route_time: Default::default(),
        blackhole_authorized_prefixes: None,
    }
}

fn establish(state: &mut DaemonState, i: usize) {
    state.on_established(
        peer_ip(i),
        PEERS[i],
        PeerType::External,
        peer_as(i),
        90,
        &[Capability::FourByteAsn(peer_as(i))],
        None,
    );
}

/// `peer`'s value of gauge `name`, if the recorder has one.
fn gauge_of(snapshotter: &Snapshotter, name: &str, peer: IpAddr) -> Option<f64> {
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .find(|(key, ..)| {
            let key = key.key();
            key.name() == name
                && key
                    .labels()
                    .any(|l| l.key() == "peer" && l.value() == peer.to_string())
        })
        .map(|(.., value)| match value {
            DebugValue::Gauge(v) => v.into_inner(),
            other => panic!("{name} is not a gauge: {other:?}"),
        })
}

#[derive(Debug, Clone)]
enum Op {
    Announce {
        peer: usize,
        prefix: usize,
    },
    Withdraw {
        peer: usize,
        prefix: usize,
    },
    /// The session ends and the peer is removed, as `RemovePeer` does.
    Remove {
        peer: usize,
    },
    /// A removed peer is added again (`AddPeer`) and its session comes up.
    AddAgain {
        peer: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0..PEERS.len(), 0..PREFIXES.len()).prop_map(|(peer, prefix)| Op::Announce { peer, prefix }),
        3 => (0..PEERS.len(), 0..PREFIXES.len()).prop_map(|(peer, prefix)| Op::Withdraw { peer, prefix }),
        1 => (0..PEERS.len()).prop_map(|peer| Op::Remove { peer }),
        1 => (0..PEERS.len()).prop_map(|peer| Op::AddAgain { peer }),
    ]
}

/// What the test knows without the daemon.
struct Model {
    /// The peers configured now.
    present: BTreeSet<usize>,
    /// What each peer has announced and not withdrawn.
    received: BTreeMap<usize, BTreeSet<usize>>,
    /// What each peer's queue has been sent and not had withdrawn: the
    /// UPDATEs read back off the queue.
    sent: BTreeMap<usize, BTreeSet<Nlri<Ipv4Addr>>>,
}

impl Model {
    /// What RFC 4271 has each peer sent: every prefix with a route, from the
    /// best route, which is the lowest-numbered announcing peer's (§9.1.2.2
    /// (a)); not to that peer, whose own AS is in the path (§9.1.2: a route
    /// whose AS_PATH holds the receiver's AS would be dropped by it, and the
    /// speaker does not send it).
    fn rfc_sent(&self, to: usize) -> usize {
        (0..PREFIXES.len())
            .filter(|p| {
                self.present
                    .iter()
                    .find(|i| self.received[i].contains(p))
                    .is_some_and(|best| *best != to)
            })
            .count()
    }
}

/// Runs `ops`, checking every present peer's gauges after each one.
fn check_gauges(ops: &[Op]) -> Result<(), String> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();

    let peers: Vec<(IpAddr, u32)> = (0..PEERS.len()).map(|i| (peer_ip(i), peer_as(i))).collect();
    let (mut state, mut rxs) = make_state(LOCAL_AS, &peers);
    let mut model = Model {
        present: (0..PEERS.len()).collect(),
        received: (0..PEERS.len()).map(|i| (i, BTreeSet::new())).collect(),
        sent: (0..PEERS.len()).map(|i| (i, BTreeSet::new())).collect(),
    };
    for i in 0..PEERS.len() {
        establish(&mut state, i);
    }

    for (step, op) in ops.iter().enumerate() {
        match *op {
            Op::Announce { peer, prefix } if model.present.contains(&peer) => {
                state.on_route_update(peer_ip(peer), announce(peer, PREFIXES[prefix]));
                model.received.get_mut(&peer).unwrap().insert(prefix);
            }
            Op::Withdraw { peer, prefix } if model.present.contains(&peer) => {
                state.on_route_update(peer_ip(peer), withdraw(PREFIXES[prefix]));
                model.received.get_mut(&peer).unwrap().remove(&prefix);
            }
            Op::Remove { peer } if model.present.contains(&peer) => {
                // As the event loop's `Terminated` and `Retired` arms do.
                crate::metrics::on_session_terminated(
                    peer_ip(peer),
                    &TerminationReason::OperatorStop,
                );
                state.on_terminated(peer_ip(peer), TerminationReason::OperatorStop, false);
                if !state.remove_peer(peer_ip(peer)) {
                    return Err(format!("step {step}: peer {peer} was not removed"));
                }
                model.present.remove(&peer);
                model.received.get_mut(&peer).unwrap().clear();
                model.sent.get_mut(&peer).unwrap().clear();
                rxs.remove(&peer_ip(peer));
            }
            Op::AddAgain { peer } if !model.present.contains(&peer) => {
                // As the `AddPeer` handler does.
                let (tx, rx) = mpsc::channel(256);
                state.add_defined_peer(&peer_config(peer), tx);
                crate::metrics::register_peer(peer_ip(peer));
                rxs.insert(peer_ip(peer), rx);
                establish(&mut state, peer);
                model.present.insert(peer);
            }
            _ => continue,
        }
        state.flush_pending();
        // First as the change left it, announcements MRAI holds back
        // included (they reach neither the queue nor the Adj-RIB-Out); then
        // once the interval has passed and the MRAI timer has run, when what
        // each peer was sent must also be what RFC 4271 says.
        drain_and_check(&mut model, &mut rxs, &snapshotter, step, op, false)?;
        state.mrai.clear_last_sent();
        state.flush_mrai_pending();
        state.flush_pending();
        drain_and_check(&mut model, &mut rxs, &snapshotter, step, op, true)?;
        // Handles are kept for configured peers only: a removed peer's go.
        let kept: BTreeSet<IpAddr> = state.rib_gauges.keys().copied().collect();
        let configured: BTreeSet<IpAddr> = model.present.iter().map(|&i| peer_ip(i)).collect();
        if !kept.is_subset(&configured) {
            return Err(format!(
                "step {step} {op:?}: handles kept for {kept:?}, configured {configured:?}"
            ));
        }
    }
    Ok(())
}

/// Reads what each present peer's queue was sent into the model, then
/// checks its gauges against the model, and, with `rfc`, what it was sent
/// against [`Model::rfc_sent`].
fn drain_and_check(
    model: &mut Model,
    rxs: &mut HashMap<IpAddr, mpsc::Receiver<UpdateMessage>>,
    snapshotter: &Snapshotter,
    step: usize,
    op: &Op,
    rfc: bool,
) -> Result<(), String> {
    for &i in &model.present {
        let rx = rxs.get_mut(&peer_ip(i)).unwrap();
        let sent = model.sent.get_mut(&i).unwrap();
        while let Ok(update) = rx.try_recv() {
            for n in &update.withdrawn {
                sent.remove(n);
            }
            sent.extend(update.announced.iter().copied());
        }
    }
    for &i in &model.present {
        let ip = peer_ip(i);
        let got_in = gauge_of(snapshotter, "ironbgpd_bgp_adj_rib_in_prefixes", ip);
        let got_out = gauge_of(snapshotter, "ironbgpd_bgp_adj_rib_out_prefixes", ip);
        #[allow(clippy::cast_precision_loss)]
        let want_in = model.received[&i].len() as f64;
        #[allow(clippy::cast_precision_loss)]
        let want_out = model.sent[&i].len() as f64;
        if rfc && model.sent[&i].len() != model.rfc_sent(i) {
            return Err(format!(
                "step {step} {op:?}: peer {i} was sent {:?}, RFC 4271 says {} prefixes",
                model.sent[&i],
                model.rfc_sent(i)
            ));
        }
        if got_in != Some(want_in) || got_out != Some(want_out) {
            return Err(format!(
                "step {step} {op:?}: peer {i} gauges in {got_in:?} out {got_out:?}, \
                 want {want_in} and {want_out}"
            ));
        }
    }
    Ok(())
}

fn run_gauge_property(cases: u32) -> Result<(), String> {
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
        .run(&proptest::collection::vec(op(), 0..40), |ops| {
            check_gauges(&ops).map_err(TestCaseError::fail)
        })
        .map_err(|e| e.to_string())
}

#[test]
fn per_peer_gauges_equal_what_each_peer_announced_and_was_sent() {
    run_gauge_property(256).unwrap();
}

#[test]
fn negative_control_the_gauge_property_fails_when_a_removed_peers_handles_are_kept() {
    let _on = activate(Mutant::RibGaugesKeptOnRemoval);
    assert!(run_gauge_property(256).is_err());
}

/// A peer removed and added again writes through new handles: here the
/// recorder its old handles wrote to is gone by then, as a test's is, so a
/// handle kept from before writes nowhere that can be read.
fn check_added_again_under_a_new_recorder() -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let peers = [(peer_ip(0), peer_as(0)), (peer_ip(1), peer_as(1))];
    let (mut state, _rxs) = make_state(LOCAL_AS, &peers);

    let first = DebuggingRecorder::new();
    metrics::with_local_recorder(&first, || {
        establish(&mut state, 0);
        establish(&mut state, 1);
        state.on_route_update(peer_ip(0), announce(0, PREFIXES[0]));
        state.on_route_update(peer_ip(0), announce(0, PREFIXES[1]));
        state.flush_pending();
        crate::metrics::on_session_terminated(peer_ip(0), &TerminationReason::OperatorStop);
        state.on_terminated(peer_ip(0), TerminationReason::OperatorStop, false);
        assert!(state.remove_peer(peer_ip(0)));
    });
    if gauge_of(
        &first.snapshotter(),
        "ironbgpd_bgp_adj_rib_in_prefixes",
        peer_ip(0),
    ) != Some(0.0)
    {
        return Err("the first recorder's gauge was not zeroed at the session's end".into());
    }

    let second = DebuggingRecorder::new();
    metrics::with_local_recorder(&second, || {
        let (tx, _rx) = mpsc::channel(64);
        state.add_defined_peer(&peer_config(0), tx);
        crate::metrics::register_peer(peer_ip(0));
        establish(&mut state, 0);
        for prefix in &PREFIXES[..3] {
            state.on_route_update(peer_ip(0), announce(0, prefix));
        }
        state.flush_pending();
    });
    let got = gauge_of(
        &second.snapshotter(),
        "ironbgpd_bgp_adj_rib_in_prefixes",
        peer_ip(0),
    );
    if got != Some(3.0) {
        return Err(format!("added again: Adj-RIB-In gauge {got:?}, want 3"));
    }
    Ok(())
}

#[test]
fn a_peer_added_again_gets_new_gauge_handles() {
    check_added_again_under_a_new_recorder().unwrap();
}

#[test]
fn negative_control_the_added_again_check_fails_when_handles_are_kept() {
    let _on = activate(Mutant::RibGaugesKeptOnRemoval);
    assert!(check_added_again_under_a_new_recorder().is_err());
}

/// A count for an address that is not a configured peer still sets its
/// gauge, as before, and keeps no handle: the handles stay bounded by the
/// peers.
#[test]
fn a_count_for_an_unknown_address_sets_the_gauge_and_keeps_no_handle() {
    let (mut state, _rxs) = make_state(LOCAL_AS, &[(peer_ip(0), peer_as(0))]);
    let stranger = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let recorder = DebuggingRecorder::new();
    metrics::with_local_recorder(&recorder, || {
        state.sync_received(stranger);
        state.sync_received(peer_ip(0));
    });
    assert_eq!(
        gauge_of(
            &recorder.snapshotter(),
            "ironbgpd_bgp_adj_rib_in_prefixes",
            stranger
        ),
        Some(0.0)
    );
    let kept: Vec<_> = state.rib_gauges.keys().copied().collect();
    assert_eq!(kept, vec![peer_ip(0)]);
}
