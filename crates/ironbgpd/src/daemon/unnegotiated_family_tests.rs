// daemon/unnegotiated_family_tests.rs — ADR-057: routes, withdrawals and
// End-of-RIB markers of an address family the session did not negotiate are
// discarded and counted.
//
// Expected behaviour, from the RFC text (rfc-editor.org), not from the code:
//
// - RFC 4760 §8: "To have a bi-directional exchange of routing information for
//   a particular <AFI, SAFI> between a pair of BGP speakers, each such speaker
//   MUST advertise to the other (via the Capability Advertisement mechanism)
//   the capability to support that particular <AFI, SAFI> route."
// - RFC 5492 §3: "a given capability can be used on a peering if that
//   capability has been advertised by both peers. If either peer has not
//   advertised it, the capability cannot be used."
// - RFC 4724 §3: routes are "implicitly associated with <AFI=IPv4,
//   SAFI=Unicast> if using the encoding of [BGP-4]": the base UPDATE fields
//   carry <1, 1> routes. An OPEN with no Multiprotocol capability at all is a
//   base BGP-4 speaker's, whose family <1, 1> is (ADR-055).
// - RFC 4724 §2: "For the IPv4 unicast address family, the End-of-RIB marker
//   is an UPDATE message with the minimum length [BGP-4]. For any other
//   address family, it is an UPDATE message that contains only the
//   MP_UNREACH_NLRI attribute [BGP-MP] with no withdrawn routes for that
//   <AFI, SAFI>."
// - No RFC prescribes a reset or treat-as-withdraw for a *well-formed* route
//   of a family that was not negotiated. RFC 7606 governs malformed UPDATEs
//   and keeps its own requirements, which these tests check still hold:
//   §3(g) duplicate MP_REACH_NLRI / MP_UNREACH_NLRI is "Malformed Attribute
//   List"; §5.3 and §7.11 make an MP attribute with a bad NLRI or next-hop
//   length a session reset ("AFI/SAFI disable" being the alternative), §3(j);
//   §3(d) a missing well-known mandatory attribute is treat-as-withdraw; §5.2
//   an attribute error on an UPDATE with "path attributes other than
//   MP_UNREACH_NLRI" and no reachable NLRI is a session reset. Its §5.4
//   discard is for unrecognized NLRI types within an advertised family.
// - RFC 4271 §9 processes an UPDATE route by route, and RFC 4760 §7 scopes
//   even an *incorrect* MP attribute's consequences to "routes ... whose
//   AFI/SAFI is the same": nothing asks that the other families of an UPDATE
//   be dropped, so the negotiated part of a mixed UPDATE is applied.
//
// Every UPDATE here is written out in octets from RFC 4271 §4.3 and RFC 4760
// §3/§4 and decoded by `BgpMessage::decode`, so the tests do not depend on
// the encoder or on how `UpdateMessage` is built.
//
// Negative controls: `negative_controls_fail_their_checks` switches on each
// `Mutant` the gate has (IPv4 gate off, IPv6 gate off, End-of-RIB gate off,
// whole mixed UPDATE dropped, counter suppressed) and shows the scenario that
// guards it then breaks its check. On `main` before ADR-057 the gate does not
// exist, and every test asserting a discard fails there (see the PR).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironbgp_session::message::{
    BgpMessage, Capability, NotificationError, NotificationMessage, UpdateMessage, UpdateMsgError,
};
use ironbgp_session::transport::TerminationReason;
use ironbgp_types::{AfiSafi, Nlri, PeerType};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::DaemonState;
use super::handle_session_terminated;
use super::last_feasible_tests::{
    AS_A, AS_B, FixedOracle, LOCAL_AS, PEER_A, PEER_B, RESOLVABLE_V4, RESOLVABLE_V6, Receivers,
    drain, expire_mrai, sent_to,
};
use super::mutants::{Mutant, activate};
use super::tests::{make_state, with_recording_fib};

// ── Octets ───────────────────────────────────────────────────────────────

const V4_PREFIX: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 51, 100, 0), 24);
const V4_OTHER: (Ipv4Addr, u8) = (Ipv4Addr::new(203, 0, 113, 0), 24);
const V6_PREFIX: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0, 0, 0, 0, 0), 48);
const V6_OTHER: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2001, 0xdb8, 0x2, 0, 0, 0, 0, 0), 48);

fn v4_nlri() -> Nlri<Ipv4Addr> {
    Nlri::new(V4_PREFIX.0, V4_PREFIX.1).unwrap()
}
fn v6_nlri() -> Nlri<Ipv6Addr> {
    Nlri::new(V6_PREFIX.0, V6_PREFIX.1).unwrap()
}

/// RFC 4271 §4.3: a prefix is its length in bits, then the fewest octets that
/// hold it.
fn prefix(octets: &[u8], len: u8) -> Vec<u8> {
    let mut v = vec![len];
    v.extend_from_slice(&octets[..usize::from(len).div_ceil(8)]);
    v
}
fn p4(p: (Ipv4Addr, u8)) -> Vec<u8> {
    prefix(&p.0.octets(), p.1)
}
fn p6(p: (Ipv6Addr, u8)) -> Vec<u8> {
    prefix(&p.0.octets(), p.1)
}

/// RFC 4271 §4.3: flags, type code, one-octet length, value.
fn attr(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![flags, type_code, u8::try_from(value.len()).unwrap()];
    v.extend_from_slice(value);
    v
}
/// ORIGIN IGP: well-known transitive (0x40), type 1.
fn origin() -> Vec<u8> {
    attr(0x40, 1, &[0])
}
/// AS_PATH: one AS_SEQUENCE (type 2) of `AS_A`, four-octet ASNs (RFC 6793).
fn as_path() -> Vec<u8> {
    let mut v = vec![2, 1];
    v.extend_from_slice(&AS_A.to_be_bytes());
    attr(0x40, 2, &v)
}
/// NEXT_HOP: well-known transitive, type 3.
fn next_hop() -> Vec<u8> {
    attr(0x40, 3, &RESOLVABLE_V4.octets())
}
/// MULTI_EXIT_DISC: optional non-transitive (0x80), type 4.
fn med() -> Vec<u8> {
    attr(0x80, 4, &7u32.to_be_bytes())
}
/// RFC 4760 §3: MP_REACH_NLRI, optional non-transitive, type 14: AFI, SAFI,
/// next-hop length and next hop, Reserved, NLRI.
fn mp_reach(afi: u16, safi: u8, nh: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut v = afi.to_be_bytes().to_vec();
    v.push(safi);
    v.push(u8::try_from(nh.len()).unwrap());
    v.extend_from_slice(nh);
    v.push(0);
    v.extend_from_slice(nlri);
    attr(0x80, 14, &v)
}
/// RFC 4760 §4: MP_UNREACH_NLRI, optional non-transitive, type 15: AFI, SAFI,
/// withdrawn routes.
fn mp_unreach(afi: u16, safi: u8, withdrawn: &[u8]) -> Vec<u8> {
    let mut v = afi.to_be_bytes().to_vec();
    v.push(safi);
    v.extend_from_slice(withdrawn);
    attr(0x80, 15, &v)
}
fn v6_reach(p: (Ipv6Addr, u8)) -> Vec<u8> {
    mp_reach(2, 1, &RESOLVABLE_V6.octets(), &p6(p))
}
fn v4_reach(p: (Ipv4Addr, u8)) -> Vec<u8> {
    mp_reach(1, 1, &RESOLVABLE_V4.octets(), &p4(p))
}

/// RFC 4271 §4.1, §4.3: marker, length, type 2, Withdrawn Routes Length,
/// Withdrawn Routes, Total Path Attribute Length, attributes, NLRI.
fn wire(withdrawn: &[u8], attrs: &[Vec<u8>], nlri: &[u8]) -> Vec<u8> {
    let attrs: Vec<u8> = attrs.concat();
    let mut body = u16::try_from(withdrawn.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(withdrawn);
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(nlri);
    let mut msg = vec![0xff; 16];
    msg.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    msg.push(2);
    msg.extend_from_slice(&body);
    msg
}

/// A well-formed UPDATE, as the session hands it to the daemon.
fn update(withdrawn: &[u8], attrs: &[Vec<u8>], nlri: &[u8]) -> UpdateMessage {
    match BgpMessage::decode(&wire(withdrawn, attrs, nlri)) {
        Ok(BgpMessage::Update(u)) => u,
        other => panic!("not a clean UPDATE: {other:?}"),
    }
}

/// Classic IPv4 announcement of `p` (RFC 4271).
fn classic_announce(p: (Ipv4Addr, u8)) -> UpdateMessage {
    update(&[], &[origin(), as_path(), next_hop()], &p4(p))
}
/// IPv6 unicast announcement of `p` (RFC 4760).
fn mp_announce_v6(p: (Ipv6Addr, u8)) -> UpdateMessage {
    update(&[], &[origin(), as_path(), v6_reach(p)], &[])
}

// ── Sessions ─────────────────────────────────────────────────────────────

fn mp(f: AfiSafi) -> Capability {
    Capability::MultiProtocol(f)
}
fn ipv6_only() -> Vec<Capability> {
    vec![mp(AfiSafi::IPV6_UNICAST)]
}
fn ipv4_only() -> Vec<Capability> {
    vec![mp(AfiSafi::IPV4_UNICAST)]
}
fn both() -> Vec<Capability> {
    vec![mp(AfiSafi::IPV4_UNICAST), mp(AfiSafi::IPV6_UNICAST)]
}
/// A base BGP-4 speaker: no Multiprotocol capability (ADR-055).
fn no_mp() -> Vec<Capability> {
    vec![Capability::RouteRefresh]
}

const A: IpAddr = IpAddr::V4(PEER_A);

/// A (the sender, established with `caps`) and B (the observer, both
/// families), and a recording FIB.
struct Fixture {
    state: DaemonState,
    rx: Receivers,
    fib: std::sync::Arc<super::tests::RecordingFib>,
}

fn fixture(caps: &[Capability]) -> Fixture {
    let (mut state, mut rx) = make_state(LOCAL_AS, &[(A, AS_A), (IpAddr::V4(PEER_B), AS_B)]);
    state.set_oracles(FixedOracle, FixedOracle);
    std::sync::Arc::make_mut(&mut state.rib).local_ipv6 = Some("2001:db8::ff".parse().unwrap());
    let fib = with_recording_fib(&mut state);
    establish(&mut state, PEER_B, AS_B, &both());
    establish(&mut state, PEER_A, AS_A, caps);
    drain(&mut state, &mut rx);
    Fixture { state, rx, fib }
}

fn establish(state: &mut DaemonState, peer: Ipv4Addr, asn: u32, caps: &[Capability]) {
    state.on_established(
        IpAddr::V4(peer),
        peer,
        PeerType::External,
        asn,
        90,
        caps,
        None,
    );
}

/// What A's UPDATEs did to everything a route can reach.
#[allow(clippy::struct_excessive_bools)] // one flag per place a route can reach
#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    v4_in_adj_rib_in: bool,
    v4_in_loc_rib: bool,
    v6_in_adj_rib_in: bool,
    v6_in_loc_rib: bool,
    v4_to_fib: bool,
    v6_to_fib: bool,
    v4_to_b: bool,
    v6_to_b: bool,
    watch_events: usize,
    notification: Option<NotificationMessage>,
    /// `(family, kind) -> count` of the discard counter for A.
    counted: Vec<((String, String), u64)>,
}

impl Seen {
    fn count(&self, family: &str, kind: &str) -> u64 {
        self.counted
            .iter()
            .find(|((f, k), _)| f == family && k == kind)
            .map_or(0, |(_, n)| *n)
    }
}

/// Sends `msgs` from A and observes the outcome.
fn send(fx: &mut Fixture, msgs: Vec<UpdateMessage>) -> Seen {
    let events = fx.state.route_watchers.subscribe_synced(&fx.state.rib);
    let mut notification = None;
    let snap = capture(|| {
        for m in msgs {
            if let Some(n) = fx.state.on_route_update(A, m) {
                notification = Some(n);
            }
        }
    });
    expire_mrai(&mut fx.state);
    let to_b = sent_to(&mut fx.state, &mut fx.rx, PEER_B);
    let watch_events = events.drain(&fx.state.rib).len();
    Seen {
        v4_in_adj_rib_in: fx.state.adj_ribs_in.get(&A).is_some_and(|r| !r.is_empty()),
        v4_in_loc_rib: fx.state.rib.loc_rib.best(&v4_nlri()).is_some(),
        v6_in_adj_rib_in: fx
            .state
            .adj_ribs_in_v6
            .get(&A)
            .is_some_and(|r| !r.is_empty()),
        v6_in_loc_rib: fx.state.rib.loc_rib_v6.best(&v6_nlri()).is_some(),
        v4_to_fib: !fx.fib.v4.lock().unwrap().is_empty(),
        v6_to_fib: !fx.fib.v6.lock().unwrap().is_empty(),
        v4_to_b: to_b
            .iter()
            .any(|m| !m.announced.is_empty() || !m.withdrawn.is_empty()),
        v6_to_b: to_b.iter().any(|m| {
            m.attributes.iter().any(|a| {
                matches!(a,
                    ironbgp_session::message::PathAttribute::MpReachNlri(r)
                        if r.afi_safi == AfiSafi::IPV6_UNICAST)
            })
        }),
        watch_events,
        notification,
        counted: counted(&snap, A),
    }
}

type Snapshot = std::collections::HashMap<(String, Vec<(String, String)>), DebugValue>;

fn capture(f: impl FnOnce()) -> Snapshot {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, f);
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(key, _, _, value)| {
            let key = key.key();
            let mut labels: Vec<(String, String)> = key
                .labels()
                .map(|l| (l.key().to_string(), l.value().to_string()))
                .collect();
            labels.sort();
            ((key.name().to_string(), labels), value)
        })
        .collect()
}

const METRIC: &str = "ironbgpd_bgp_unnegotiated_family_discarded_total";

fn counted(snap: &Snapshot, peer: IpAddr) -> Vec<((String, String), u64)> {
    let peer = peer.to_string();
    let mut out: Vec<_> = snap
        .iter()
        .filter(|((name, labels), _)| {
            name == METRIC && labels.iter().any(|(k, v)| k == "peer" && *v == peer)
        })
        .map(|((_, labels), value)| {
            let get = |key: &str| {
                labels
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap()
            };
            let DebugValue::Counter(n) = value else {
                panic!("{METRIC} is a counter")
            };
            ((get("family"), get("kind")), *n)
        })
        .collect();
    out.sort();
    out
}

// ── Scenarios, each also run under its mutants ───────────────────────────

/// Case (b): classic IPv4 NLRI on an IPv6-only session.
fn classic_ipv4_on_ipv6_only_session() -> Seen {
    let mut fx = fixture(&ipv6_only());
    send(&mut fx, vec![classic_announce(V4_PREFIX)])
}

/// Case (a): an `MP_REACH_NLRI` for IPv6 unicast on an IPv4-only session.
fn mp_ipv6_on_ipv4_only_session() -> Seen {
    let mut fx = fixture(&ipv4_only());
    send(&mut fx, vec![mp_announce_v6(V6_PREFIX)])
}

/// Case (c): the IPv4 End-of-RIB (the minimum-length UPDATE) on an IPv6-only
/// session, and the IPv6 End-of-RIB (only an empty `MP_UNREACH_NLRI` for
/// <2, 1>) on an IPv4-only session. Each session has a stale set of the
/// marker's family (RFC 4724 §4.2), seeded directly, that the marker must
/// not prune. Returns `(eor recorded, stale set intact, seen)` per family.
fn end_of_rib_for_unnegotiated_family() -> [(bool, bool, Seen); 2] {
    let mut fx = fixture(&ipv6_only());
    fx.state.gr.stale_nlri.insert(A, HashSet::from([v4_nlri()]));
    let seen = send(&mut fx, vec![update(&[], &[], &[])]);
    let v4 = (
        fx.state.rib.eor_received.contains(&A),
        fx.state
            .gr
            .stale_nlri
            .get(&A)
            .is_some_and(|s| !s.is_empty()),
        seen,
    );

    let mut fx = fixture(&ipv4_only());
    fx.state
        .gr
        .stale_nlri_v6
        .insert(A, HashSet::from([v6_nlri()]));
    let seen = send(&mut fx, vec![update(&[], &[mp_unreach(2, 1, &[])], &[])]);
    let v6 = (
        fx.state.rib.eor_received_v6.contains(&A),
        fx.state
            .gr
            .stale_nlri_v6
            .get(&A)
            .is_some_and(|s| !s.is_empty()),
        seen,
    );
    [v4, v6]
}

/// A mixed UPDATE on an IPv4-only session: classic IPv4 NLRI with its
/// attributes, plus an `MP_REACH_NLRI` for IPv6 unicast.
fn mixed_on_ipv4_only_session() -> Seen {
    let mut fx = fixture(&ipv4_only());
    let msg = update(
        &[],
        &[origin(), as_path(), next_hop(), v6_reach(V6_PREFIX)],
        &p4(V4_PREFIX),
    );
    send(&mut fx, vec![msg])
}

/// Families whose next-hop and NLRI encodings `ironbgp-session` does not
/// implement, each with a next hop and NLRI well formed for that family
/// (audit 2026-12-12 F1, issue #525): name, AFI, SAFI, next hop, NLRI.
/// Name, AFI, SAFI, next hop, NLRI.
type FamilyCase = (&'static str, u16, u8, Vec<u8>, Vec<u8>);

fn unimplemented_families() -> Vec<FamilyCase> {
    // RFC 7432 §7.3: EVPN route type 3, RD 0:64496:1, Ethernet Tag 0,
    // originating router 192.0.2.1.
    let mut evpn = vec![3, 17, 0, 0, 0xFB, 0xF0, 0, 0, 0, 1];
    evpn.extend_from_slice(&[0, 0, 0, 0, 32, 192, 0, 2, 1]);
    // RFC 4364 §4.3.4 / RFC 8277 §2: 112 bits = label, RD, 203.0.113.0/24.
    let mut vpn = vec![112, 0, 0x01, 0x01, 0, 0, 0xFB, 0xF0, 0, 0, 0, 1];
    vpn.extend_from_slice(&[203, 0, 113]);
    let mut rd_nh = vec![0; 8]; // RFC 4364 §4.3.2: RD 0, then the address
    rd_nh.extend_from_slice(&RESOLVABLE_V4.octets());
    vec![
        ("L2VPN EVPN", 25, 70, RESOLVABLE_V4.octets().to_vec(), evpn),
        ("VPN-IPv4", 1, 128, rd_nh, vpn),
        // RFC 8277 §2: label then 203.0.113.0/24, 48 bits.
        (
            "labelled IPv4",
            1,
            4,
            RESOLVABLE_V4.octets().to_vec(),
            vec![48, 0, 0x01, 0x01, 203, 0, 113],
        ),
    ]
}

/// RFC 4760 §7 scopes even an incorrect MP attribute's consequences to its
/// own AFI/SAFI; ADR-057: an MP attribute of a family not negotiated "changes
/// nothing and is counted; the negotiated part of a mixed UPDATE is applied".
/// A family this speaker does not implement is never negotiated. So beside
/// classic IPv4 NLRI on an IPv4 session, the IPv4 route is installed and
/// propagated, the other family is counted under `other`, and nothing resets.
/// Before the fix the UPDATE did not even decode clean: it was
/// treat-as-withdraw, and the IPv4 route was withdrawn.
#[test]
fn an_unimplemented_family_beside_classic_ipv4_keeps_the_ipv4_route_and_is_counted() {
    for (name, afi, safi, nh, nlri) in unimplemented_families() {
        let mut fx = fixture(&ipv4_only());
        let msg = update(
            &[],
            &[
                origin(),
                as_path(),
                next_hop(),
                mp_reach(afi, safi, &nh, &nlri),
            ],
            &p4(V4_PREFIX),
        );
        let seen = send(&mut fx, vec![msg]);
        assert!(
            seen.v4_in_adj_rib_in && seen.v4_in_loc_rib && seen.v4_to_fib && seen.v4_to_b,
            "{name}: {seen:?}"
        );
        assert_eq!(seen.notification, None, "{name}");
        assert_eq!(seen.count("other", "announcement"), 1, "{name}: {seen:?}");
        assert_eq!(seen.counted.len(), 1, "{name}: {seen:?}");
    }
}

/// The usual shape: the MP attribute with ORIGIN and AS_PATH and nothing
/// else. No path attribute error, so RFC 7606 §5.2 does not apply: no
/// NOTIFICATION, nothing installed, one discard counted.
#[test]
fn an_unimplemented_family_alone_is_discarded_and_counted() {
    for (name, afi, safi, nh, nlri) in unimplemented_families() {
        let mut fx = fixture(&ipv4_only());
        let msg = update(
            &[],
            &[origin(), as_path(), mp_reach(afi, safi, &nh, &nlri)],
            &[],
        );
        let seen = send(&mut fx, vec![msg]);
        assert_eq!(seen.notification, None, "{name}");
        assert!(
            !seen.v4_in_loc_rib && !seen.v4_to_b && !seen.v4_to_fib,
            "{name}: {seen:?}"
        );
        assert_eq!(seen.watch_events, 0, "{name}");
        assert_eq!(seen.count("other", "announcement"), 1, "{name}: {seen:?}");
    }
}

/// RFC 7606 §3(d) / §5.2: ORIGIN missing beside such an attribute. Its NLRI
/// are on the wire, so the UPDATE does "encode reachable NLRI" and §5.2's
/// reset does not apply: §3(d) is treat-as-withdraw, which has nothing of
/// this family to withdraw (and §3(j) allows "AFI/SAFI disable" for NLRI
/// that cannot be parsed). The attribute is still counted.
#[test]
fn an_unimplemented_family_with_origin_missing_is_not_a_reset() {
    for (name, afi, safi, nh, nlri) in unimplemented_families() {
        let mut fx = fixture(&ipv4_only());
        let msg = update(&[], &[as_path(), mp_reach(afi, safi, &nh, &nlri)], &[]);
        let seen = send(&mut fx, vec![msg]);
        assert_eq!(seen.notification, None, "{name}");
        assert_eq!(seen.count("other", "announcement"), 1, "{name}: {seen:?}");
    }
}

/// `MP_UNREACH_NLRI` of such a family, beside a classic announcement: the
/// IPv4 route is applied, the withdrawal is counted, nothing resets. (The
/// NLRI of VPN-IPv4 is 112 bits, which on `main` was read as an IPv4 prefix
/// and judged malformed.)
#[test]
fn an_unimplemented_family_withdrawal_is_discarded_and_counted() {
    for (name, afi, safi, _, nlri) in unimplemented_families() {
        let mut fx = fixture(&ipv4_only());
        let msg = update(
            &[],
            &[
                mp_unreach(afi, safi, &nlri),
                origin(),
                as_path(),
                next_hop(),
            ],
            &p4(V4_PREFIX),
        );
        let seen = send(&mut fx, vec![msg]);
        assert!(seen.v4_in_loc_rib && seen.v4_to_b, "{name}: {seen:?}");
        assert_eq!(seen.notification, None, "{name}");
        assert_eq!(seen.count("other", "withdrawal"), 1, "{name}: {seen:?}");
    }
}

// ── Case (b): classic IPv4 fields without IPv4 unicast ───────────────────

/// An IPv6-only session's classic IPv4 announcement reaches no Adj-RIB-In,
/// Loc-RIB, FIB, peer or `WatchRoutes` subscriber, resets nothing, and is
/// counted.
#[test]
fn classic_ipv4_announcement_on_ipv6_only_session_is_discarded_and_counted() {
    let seen = classic_ipv4_on_ipv6_only_session();
    assert!(!seen.v4_in_adj_rib_in && !seen.v4_in_loc_rib, "{seen:?}");
    assert!(!seen.v4_to_fib && !seen.v4_to_b, "{seen:?}");
    assert_eq!(seen.watch_events, 0, "{seen:?}");
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv4_unicast", "announcement"), 1, "{seen:?}");
}

/// Classic Withdrawn Routes on an IPv6-only session: counted, no watch event
/// (before ADR-057 each withdrawn prefix produced one), no reset.
#[test]
fn classic_ipv4_withdrawal_on_ipv6_only_session_is_discarded_and_counted() {
    let mut fx = fixture(&ipv6_only());
    let seen = send(&mut fx, vec![update(&p4(V4_PREFIX), &[], &[])]);
    assert_eq!(seen.watch_events, 0, "{seen:?}");
    assert_eq!(seen.notification, None);
    assert!(!seen.v4_to_b);
    assert_eq!(seen.count("ipv4_unicast", "withdrawal"), 1, "{seen:?}");
}

/// RFC 4724 §3 associates MP-encoded <1, 1> routes with the same family:
/// an `MP_REACH_NLRI` for IPv4 unicast on an IPv6-only session is discarded
/// like the classic field.
#[test]
fn mp_ipv4_announcement_on_ipv6_only_session_is_discarded_and_counted() {
    let mut fx = fixture(&ipv6_only());
    let seen = send(
        &mut fx,
        vec![update(
            &[],
            &[origin(), as_path(), v4_reach(V4_PREFIX)],
            &[],
        )],
    );
    assert!(!seen.v4_in_adj_rib_in && !seen.v4_in_loc_rib && !seen.v4_to_fib);
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv4_unicast", "announcement"), 1, "{seen:?}");
}

// ── Case (a): MP attributes for a family that was not negotiated ─────────

#[test]
fn mp_ipv6_announcement_on_ipv4_only_session_is_discarded_and_counted() {
    let seen = mp_ipv6_on_ipv4_only_session();
    assert!(!seen.v6_in_adj_rib_in && !seen.v6_in_loc_rib, "{seen:?}");
    assert!(!seen.v6_to_fib && !seen.v6_to_b, "{seen:?}");
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv6_unicast", "announcement"), 1, "{seen:?}");
}

#[test]
fn mp_ipv6_withdrawal_on_ipv4_only_session_is_discarded_and_counted() {
    let mut fx = fixture(&ipv4_only());
    let seen = send(
        &mut fx,
        vec![update(&[], &[mp_unreach(2, 1, &p6(V6_PREFIX))], &[])],
    );
    assert_eq!(seen.notification, None);
    assert!(!seen.v6_to_b);
    assert_eq!(seen.count("ipv6_unicast", "withdrawal"), 1, "{seen:?}");
}

/// A base BGP-4 speaker (no Multiprotocol capability) has IPv4 unicast
/// (ADR-055) and nothing else: its classic route is applied (the IPv4 gate's
/// positive control), its IPv6 route is discarded.
#[test]
fn session_without_multiprotocol_keeps_ipv4_and_discards_ipv6() {
    let mut fx = fixture(&no_mp());
    let seen = send(
        &mut fx,
        vec![classic_announce(V4_PREFIX), mp_announce_v6(V6_PREFIX)],
    );
    assert!(
        seen.v4_in_loc_rib && seen.v4_to_fib && seen.v4_to_b,
        "{seen:?}"
    );
    assert!(!seen.v6_in_adj_rib_in && !seen.v6_in_loc_rib && !seen.v6_to_b);
    assert_eq!(seen.count("ipv6_unicast", "announcement"), 1, "{seen:?}");
    assert_eq!(seen.count("ipv4_unicast", "announcement"), 0, "{seen:?}");
}

/// Positive control for both gates: a session that negotiated both families
/// gets both applied and nothing counted.
#[test]
fn session_with_both_families_applies_both_and_counts_nothing() {
    let mut fx = fixture(&both());
    let seen = send(
        &mut fx,
        vec![classic_announce(V4_PREFIX), mp_announce_v6(V6_PREFIX)],
    );
    assert!(
        seen.v4_in_loc_rib && seen.v4_to_fib && seen.v4_to_b,
        "{seen:?}"
    );
    assert!(
        seen.v6_in_loc_rib && seen.v6_to_fib && seen.v6_to_b,
        "{seen:?}"
    );
    assert!(seen.counted.is_empty(), "{seen:?}");
}

// ── Case (c): End-of-RIB for a family that was not negotiated ────────────

/// Neither marker records an End-of-RIB, prunes the stale set, or resets the
/// session; each is counted as an End-of-RIB of its family.
#[test]
fn end_of_rib_for_unnegotiated_family_changes_no_state_and_is_counted() {
    let [v4, v6] = end_of_rib_for_unnegotiated_family();
    let (eor, stale_kept, seen) = v4;
    assert!(!eor, "IPv4 End-of-RIB recorded on an IPv6-only session");
    assert!(
        stale_kept,
        "IPv4 stale routes pruned by an un-negotiated End-of-RIB"
    );
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv4_unicast", "end_of_rib"), 1, "{seen:?}");
    let (eor, stale_kept, seen) = v6;
    assert!(!eor, "IPv6 End-of-RIB recorded on an IPv4-only session");
    assert!(
        stale_kept,
        "IPv6 stale routes pruned by an un-negotiated End-of-RIB"
    );
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv6_unicast", "end_of_rib"), 1, "{seen:?}");
}

/// Positive control: the same markers on sessions that negotiated the family
/// are recorded and prune the stale set (RFC 4724 §4.2).
#[test]
fn end_of_rib_for_negotiated_family_is_acted_on() {
    let mut fx = fixture(&ipv4_only());
    fx.state.gr.stale_nlri.insert(A, HashSet::from([v4_nlri()]));
    let seen = send(&mut fx, vec![update(&[], &[], &[])]);
    assert!(fx.state.rib.eor_received.contains(&A));
    assert!(!fx.state.gr.stale_nlri.contains_key(&A));
    assert!(seen.counted.is_empty());

    let mut fx = fixture(&ipv6_only());
    fx.state
        .gr
        .stale_nlri_v6
        .insert(A, HashSet::from([v6_nlri()]));
    let seen = send(&mut fx, vec![update(&[], &[mp_unreach(2, 1, &[])], &[])]);
    assert!(fx.state.rib.eor_received_v6.contains(&A));
    assert!(!fx.state.gr.stale_nlri_v6.contains_key(&A));
    assert!(seen.counted.is_empty());
}

/// An UPDATE emptied by the discard is not an End-of-RIB: classic IPv4
/// withdrawals on an IPv6-only session leave `eor_received` alone.
#[test]
fn an_update_emptied_by_the_discard_is_not_an_end_of_rib() {
    let mut fx = fixture(&ipv6_only());
    send(&mut fx, vec![update(&p4(V4_PREFIX), &[], &[])]);
    assert!(!fx.state.rib.eor_received.contains(&A));
    assert!(!fx.state.rib.eor_received_v6.contains(&A));
}

/// RFC 4724 §2: "For the IPv4 unicast address family, the End-of-RIB marker
/// is an UPDATE message with the minimum length [BGP-4]. For any other
/// address family, it is an UPDATE message that contains only the
/// MP_UNREACH_NLRI attribute [BGP-MP] with no withdrawn routes for that
/// <AFI, SAFI>." An empty `MP_UNREACH_NLRI` for <1, 1> is therefore not the
/// IPv4 End-of-RIB (it withdraws nothing).
///
/// A session that negotiated IPv4 unicast and Graceful Restart for it, under
/// selection deferral (RFC 4724 §4.1), with A's IPv4 route held stale
/// (§4.2). Returns, after the empty `MP_UNREACH_NLRI` <1, 1> and then after
/// the minimum-length UPDATE: (`eor_received` holds A, the stale route is
/// still selected, IPv4 still deferred).
fn mp_unreach_ipv4_then_minimum_length_update() -> [(bool, bool, bool); 2] {
    let (mut state, _rx) = make_state(LOCAL_AS, &[(A, AS_A), (IpAddr::V4(PEER_B), AS_B)]);
    state.set_oracles(FixedOracle, FixedOracle);
    state.selection_deferral =
        super::deferral::SelectionDeferral::new(std::time::Instant::now(), 120);
    establish(&mut state, PEER_B, AS_B, &both());
    establish(
        &mut state,
        PEER_A,
        AS_A,
        &[
            mp(AfiSafi::IPV4_UNICAST),
            Capability::GracefulRestart {
                restart_flags: 0,
                restart_time: 120,
                families: vec![ironbgp_session::message::GracefulRestartFamily {
                    afi_safi: AfiSafi::IPV4_UNICAST,
                    forwarding_preserved: true,
                }],
            },
        ],
    );
    assert!(
        state
            .on_route_update(A, classic_announce(V4_PREFIX))
            .is_none()
    );
    state.gr.stale_nlri.insert(A, HashSet::from([v4_nlri()]));
    assert!(state.selection_deferral.v4_deferred(), "precondition");

    let observe = |state: &DaemonState| {
        (
            state.rib.eor_received.contains(&A),
            state.rib.loc_rib.best(&v4_nlri()).is_some(),
            state.selection_deferral.v4_deferred(),
        )
    };
    let mp_form = update(&[], &[mp_unreach(1, 1, &[])], &[]);
    assert!(state.on_route_update(A, mp_form).is_none());
    let after_mp = observe(&state);
    assert!(state.on_route_update(A, update(&[], &[], &[])).is_none());
    [after_mp, observe(&state)]
}

#[test]
fn empty_mp_unreach_for_ipv4_unicast_is_not_the_ipv4_end_of_rib() {
    let [after_mp, after_eor] = mp_unreach_ipv4_then_minimum_length_update();
    assert_eq!(
        after_mp,
        (false, true, true),
        "empty MP_UNREACH_NLRI <1, 1>: no EOR recorded, stale route kept, still deferred"
    );
    assert_eq!(
        after_eor,
        (true, false, false),
        "minimum-length UPDATE: EOR recorded, stale route pruned, deferral released"
    );
}

// ── Mixed UPDATE ─────────────────────────────────────────────────────────

/// The negotiated IPv4 part is applied and propagated; the IPv6 part is
/// discarded and counted.
#[test]
fn mixed_update_applies_the_negotiated_part_only() {
    let seen = mixed_on_ipv4_only_session();
    assert!(seen.v4_in_adj_rib_in && seen.v4_in_loc_rib, "{seen:?}");
    assert!(seen.v4_to_fib && seen.v4_to_b, "{seen:?}");
    assert!(!seen.v6_in_adj_rib_in && !seen.v6_in_loc_rib, "{seen:?}");
    assert!(!seen.v6_to_fib && !seen.v6_to_b, "{seen:?}");
    assert_eq!(seen.notification, None);
    assert_eq!(seen.count("ipv6_unicast", "announcement"), 1, "{seen:?}");
}

/// The mirror image on an IPv6-only session: the IPv6 part is applied, the
/// classic IPv4 part discarded.
#[test]
fn mixed_update_on_ipv6_only_session_applies_ipv6_only() {
    let mut fx = fixture(&ipv6_only());
    let msg = update(
        &[],
        &[origin(), as_path(), next_hop(), v6_reach(V6_PREFIX)],
        &p4(V4_PREFIX),
    );
    let seen = send(&mut fx, vec![msg]);
    assert!(
        seen.v6_in_loc_rib && seen.v6_to_fib && seen.v6_to_b,
        "{seen:?}"
    );
    assert!(!seen.v4_in_adj_rib_in && !seen.v4_in_loc_rib && !seen.v4_to_b);
    assert_eq!(seen.count("ipv4_unicast", "announcement"), 1, "{seen:?}");
}

// ── Reconnect with different capabilities ────────────────────────────────

/// What the session negotiated decides, and no permission survives it: IPv6
/// accepted on a dual-family session, discarded on the next (IPv4-only)
/// session, accepted again on a dual-family one.
#[test]
fn reconnect_uses_only_the_new_sessions_families() {
    let mut fx = fixture(&both());
    assert!(send(&mut fx, vec![mp_announce_v6(V6_PREFIX)]).v6_in_loc_rib);

    for reason in [TerminationReason::Unclean, TerminationReason::OperatorStop] {
        handle_session_terminated(&mut fx.state, A, reason.clone());
        drain(&mut fx.state, &mut fx.rx);
        establish(&mut fx.state, PEER_A, AS_A, &ipv4_only());
        let seen = send(&mut fx, vec![mp_announce_v6(V6_OTHER)]);
        let other = Nlri::new(V6_OTHER.0, V6_OTHER.1).unwrap();
        assert!(
            fx.state.rib.loc_rib_v6.best(&other).is_none(),
            "{reason:?}: IPv6 accepted after reconnecting IPv4-only"
        );
        assert_eq!(seen.count("ipv6_unicast", "announcement"), 1, "{reason:?}");

        handle_session_terminated(&mut fx.state, A, reason.clone());
        drain(&mut fx.state, &mut fx.rx);
        establish(&mut fx.state, PEER_A, AS_A, &both());
        send(&mut fx, vec![mp_announce_v6(V6_OTHER)]);
        assert!(
            fx.state.rib.loc_rib_v6.best(&other).is_some(),
            "{reason:?}: IPv6 refused after reconnecting with both families"
        );
        // Classic IPv4 after a reconnect with IPv6 only.
        handle_session_terminated(&mut fx.state, A, reason.clone());
        drain(&mut fx.state, &mut fx.rx);
        establish(&mut fx.state, PEER_A, AS_A, &ipv6_only());
        send(&mut fx, vec![classic_announce(V4_OTHER)]);
        let other4 = Nlri::new(V4_OTHER.0, V4_OTHER.1).unwrap();
        assert!(fx.state.rib.loc_rib.best(&other4).is_none(), "{reason:?}");
        handle_session_terminated(&mut fx.state, A, reason);
        drain(&mut fx.state, &mut fx.rx);
        establish(&mut fx.state, PEER_A, AS_A, &both());
    }
}

// ── Sustained input: bounded counters and log state ──────────────────────

/// Thousands of UPDATEs naming every AFI and many SAFIs: every discard is
/// counted, the counter has at most 5 family x 3 kind series for the peer,
/// and the log's rate-limit state holds at most one entry per family label.
#[test]
fn sustained_unnegotiated_input_keeps_series_and_log_state_bounded() {
    let mut fx = fixture(&ipv4_only());
    let mut msgs = Vec::new();
    for afi in (0..=u16::MAX).step_by(7) {
        let safi = u8::try_from(afi % 251).unwrap();
        // An End-of-RIB-shaped MP_UNREACH_NLRI for an arbitrary family.
        msgs.push(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![ironbgp_session::message::PathAttribute::MpUnreachNlri(
                ironbgp_session::message::MpUnreachNlri {
                    afi_safi: AfiSafi::new(
                        ironbgp_types::Afi::new(afi),
                        ironbgp_types::Safi::new(safi),
                    ),
                    prefixes: vec![],
                },
            )],
            announced: vec![],
        });
    }
    let sent = msgs.len() as u64;
    for _ in 0..200 {
        msgs.push(mp_announce_v6(V6_PREFIX));
    }
    let seen = send(&mut fx, msgs);
    assert_eq!(seen.notification, None);
    assert!(seen.counted.len() <= 15, "{:?}", seen.counted);
    let total: u64 = seen.counted.iter().map(|(_, n)| n).sum();
    // AFI 1 and 2 are not among the multiples of 7, so none is negotiated.
    assert_eq!(total, sent + 200, "{:?}", seen.counted);
    assert_eq!(seen.count("ipv6_unicast", "announcement"), 200);
    assert!(fx.state.unnegotiated_log.len() <= 5);
    assert!(!seen.v6_in_loc_rib);
}

// ── Malformed input keeps its RFC 7606 / RFC 4760 handling ───────────────

fn decode_malformed(bytes: &[u8]) -> ironbgp_session::message::MalformedUpdate {
    match BgpMessage::decode(bytes) {
        Ok(BgpMessage::MalformedUpdate(m)) => m,
        other => panic!("expected a malformed UPDATE: {other:?}"),
    }
}

/// The session decides these before the daemon sees the UPDATE, with no
/// knowledge of what was negotiated, so the family gate cannot mask them.
/// Each is an IPv6 attribute, the family an IPv4-only session did not
/// negotiate. Characterises existing behaviour against the clauses cited.
#[test]
fn malformed_unnegotiated_mp_attributes_still_reset_the_session() {
    let cases: [(&str, Vec<u8>); 4] = [
        // RFC 7606 §3(g): "If the MP_REACH_NLRI attribute or the
        // MP_UNREACH_NLRI [RFC4760] attribute appears more than once in the
        // UPDATE message, then a NOTIFICATION message MUST be sent".
        (
            "duplicate MP_REACH_NLRI",
            wire(
                &[],
                &[origin(), as_path(), v6_reach(V6_PREFIX), v6_reach(V6_OTHER)],
                &[],
            ),
        ),
        // RFC 7606 §7.11: an unexpected next-hop length; "the 'session
        // reset' or 'AFI/SAFI disable' approach MUST be used".
        (
            "next-hop length 5",
            wire(
                &[],
                &[origin(), as_path(), mp_reach(2, 1, &[0; 5], &p6(V6_PREFIX))],
                &[],
            ),
        ),
        // RFC 7606 §5.3: "an IPv6 NLRI has a length greater than 128";
        // §3(j): treat-as-withdraw is then impossible.
        (
            "IPv6 prefix length 129",
            wire(
                &[],
                &[
                    origin(),
                    as_path(),
                    mp_reach(2, 1, &RESOLVABLE_V6.octets(), &[129; 18]),
                ],
                &[],
            ),
        ),
        // RFC 7606 §5.3: "The length of the MP_UNREACH_NLRI attribute is
        // less than 3".
        (
            "MP_UNREACH_NLRI of 2 octets",
            wire(&[], &[attr(0x80, 15, &[0, 2])], &[]),
        ),
    ];
    for (what, bytes) in cases {
        let m = decode_malformed(&bytes);
        assert!(m.session_reset, "{what}: {m:?}");
    }
}

/// RFC 7606 §5.2: an UPDATE with "path attributes other than MP_UNREACH_NLRI"
/// and no reachable NLRI, with an attribute error (ORIGIN missing, §3(d)),
/// is a session reset. Here the only such attribute is an empty
/// `MP_REACH_NLRI` of the un-negotiated family: discarding it must not hide
/// the reset (it would, were RFC 7606 judged after the discard).
#[test]
fn discard_does_not_mask_the_section_5_2_session_reset() {
    let mut fx = fixture(&ipv4_only());
    let seen = send(
        &mut fx,
        vec![update(
            &[],
            &[mp_reach(2, 1, &RESOLVABLE_V6.octets(), &[])],
            &[],
        )],
    );
    assert_eq!(
        seen.notification,
        Some(NotificationMessage {
            error: NotificationError::UpdateMessage(UpdateMsgError::MissingWellKnownAttribute),
            data: vec![1],
        })
    );
}

/// The converse: an un-negotiated family's reachable NLRI with ORIGIN
/// missing is treat-as-withdraw (§3(d)), never a reset, since the UPDATE as
/// received does encode reachable NLRI. Judging §5.2 after the discard would
/// see none and reset the session.
#[test]
fn discard_does_not_turn_treat_as_withdraw_into_a_reset() {
    let mut fx = fixture(&ipv4_only());
    let seen = send(
        &mut fx,
        vec![update(&[], &[med(), as_path(), v6_reach(V6_PREFIX)], &[])],
    );
    assert_eq!(seen.notification, None, "{seen:?}");
    assert!(!seen.v6_in_loc_rib);
}

/// RFC 7606 §3(d) treat-as-withdraw applies to the UPDATE: classic NLRI
/// without NEXT_HOP withdraws every route it carries, the negotiated IPv6 one
/// included, even when the classic NLRI is itself of an un-negotiated
/// family. Characterises existing behaviour (main also withdraws).
#[test]
fn missing_next_hop_for_discarded_classic_nlri_still_withdraws_the_update() {
    let mut fx = fixture(&ipv6_only());
    let seen = send(
        &mut fx,
        vec![update(
            &[],
            &[origin(), as_path(), v6_reach(V6_PREFIX)],
            &p4(V4_PREFIX),
        )],
    );
    assert_eq!(seen.notification, None);
    assert!(!seen.v6_in_loc_rib, "{seen:?}");
    assert!(!seen.v4_in_loc_rib);
}

// ── Negative controls ────────────────────────────────────────────────────

/// Each mutant makes the check guarding it fail.
#[test]
fn negative_controls_fail_their_checks() {
    {
        let _m = activate(Mutant::Ipv4GateOff);
        let seen = classic_ipv4_on_ipv6_only_session();
        assert!(seen.v4_in_loc_rib, "IPv4 gate off: route applied: {seen:?}");
        assert_eq!(seen.count("ipv4_unicast", "announcement"), 0);
    }
    {
        let _m = activate(Mutant::Ipv6GateOff);
        let seen = mp_ipv6_on_ipv4_only_session();
        assert!(seen.v6_in_loc_rib, "IPv6 gate off: route applied: {seen:?}");
    }
    {
        let _m = activate(Mutant::EndOfRibGateOff);
        let [(v4_eor, v4_stale_kept, _), (v6_eor, v6_stale_kept, _)] =
            end_of_rib_for_unnegotiated_family();
        assert!(
            v4_eor && !v4_stale_kept,
            "End-of-RIB gate off: IPv4 marker acted on"
        );
        assert!(
            v6_eor && !v6_stale_kept,
            "End-of-RIB gate off: IPv6 marker acted on"
        );
    }
    {
        let _m = activate(Mutant::MixedUpdateDropped);
        let seen = mixed_on_ipv4_only_session();
        assert!(!seen.v4_in_loc_rib, "whole mixed UPDATE dropped: {seen:?}");
    }
    {
        let _m = activate(Mutant::MpIpv4EndOfRib);
        let [after_mp, _] = mp_unreach_ipv4_then_minimum_length_update();
        assert_eq!(
            after_mp,
            (true, false, false),
            "MP form taken for the IPv4 End-of-RIB: recorded, pruned, released"
        );
    }
    {
        let _m = activate(Mutant::DiscardUncounted);
        let seen = mp_ipv6_on_ipv4_only_session();
        assert!(!seen.v6_in_loc_rib);
        assert_eq!(seen.count("ipv6_unicast", "announcement"), 0);
        // The count of an unimplemented family (#525) rests on the same line.
        let (_, afi, safi, nh, nlri) = unimplemented_families().remove(0);
        let mut fx = fixture(&ipv4_only());
        let msg = update(
            &[],
            &[origin(), as_path(), mp_reach(afi, safi, &nh, &nlri)],
            &[],
        );
        assert_eq!(send(&mut fx, vec![msg]).count("other", "announcement"), 0);
    }
    {
        // A whole mixed UPDATE dropped takes the IPv4 route beside an
        // unimplemented family with it.
        let _m = activate(Mutant::MixedUpdateDropped);
        let (_, afi, safi, nh, nlri) = unimplemented_families().remove(0);
        let mut fx = fixture(&ipv4_only());
        let msg = update(
            &[],
            &[
                origin(),
                as_path(),
                next_hop(),
                mp_reach(afi, safi, &nh, &nlri),
            ],
            &p4(V4_PREFIX),
        );
        assert!(!send(&mut fx, vec![msg]).v4_in_loc_rib);
    }
}
