//! RFC 9234 OTC in an RFC 5065 confederation, and the counters for routes the
//! OTC rules drop.
//!
//! Expectations from the RFC text:
//!
//! - RFC 9234 §5, egress 1: an OTC added toward a Customer, Peer or RS-Client
//!   has "a value equal to the AS number of the local AS".
//! - RFC 9234 §5: "If an OTC Attribute is added on egress from the AS
//!   Confederation, its value MUST equal the AS Confederation Identifier.
//!   Also, on egress from the AS Confederation, an UPDATE MUST NOT contain an
//!   OTC Attribute with a value corresponding to any Member-AS Number other
//!   than the AS Confederation Identifier." And: "Once the OTC Attribute has
//!   been set, it MUST be preserved unchanged (this also applies to an AS
//!   Confederation)", so such a route is not sent rather than rewritten.
//! - RFC 5065 §4: a member uses "its AS Confederation Identifier in all
//!   transactions with peers that are not members of its confederation" and
//!   "its Member-AS Number in all transactions with peers that are members".
//!   So the local AS toward a member is the Member-AS Number, and a member's
//!   AS is its Member-AS Number for ingress rule 2.
//! - RFC 9234 §5, ingress 1 and 2: a route with an OTC from a Customer or
//!   RS-Client, or from a Peer with an OTC other than the Peer's AS, is a leak.
//!
//! The ASNs are documentation ASNs (RFC 5398).

use ironbgp_types::AsPathSegment;

use super::*;

/// The AS Confederation Identifier: what peers outside the confederation see.
const CONFED_ID: u32 = 64496;
/// Our Member-AS Number.
const MEMBER: u32 = 64500;
/// Another member of the confederation.
const OTHER_MEMBER: u32 = 64501;
/// External ASes.
const EXT_PROVIDER: u32 = 64509;
const EXT_CUSTOMER: u32 = 64510;
const EXT_LATERAL: u32 = 64511;
const EXT_PLAIN: u32 = 64508;

const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
const CUSTOMER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const LATERAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
const MEMBER_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const PLAIN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));

struct Peer {
    address: IpAddr,
    remote_as: u32,
    role: Option<config::PeerRole>,
    member: bool,
    /// RFC 7999 BLACKHOLE scope, if the session agreed to honor BLACKHOLE.
    blackhole: Option<&'static [&'static str]>,
}

fn external(address: IpAddr, remote_as: u32, role: Option<config::PeerRole>) -> Peer {
    Peer {
        address,
        remote_as,
        role,
        member: false,
        blackhole: None,
    }
}

fn member(role: Option<config::PeerRole>) -> Peer {
    Peer {
        address: MEMBER_PEER,
        remote_as: OTHER_MEMBER,
        role,
        member: true,
        blackhole: None,
    }
}

fn peer_config(p: &Peer) -> config::PeerConfig {
    config::PeerConfig {
        ebgp_multihop: None,
        ttl_security_hops: None,
        address: p.address,
        port: 179,
        remote_as: p.remote_as,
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
        role: p.role,
        confederation_member: p.member,
        stale_route_time: Default::default(),
        blackhole_authorized_prefixes: p
            .blackhole
            .map(|scope| crate::blackhole::BlackholeScope::new(scope).unwrap()),
    }
}

type Receivers = HashMap<IpAddr, mpsc::Receiver<UpdateMessage>>;

/// A daemon with Member-AS [`MEMBER`] in confederation `confederation`, every
/// peer Established with IPv4 and IPv6 unicast.
fn confederation(confederation: Option<u32>, peers: &[Peer]) -> (DaemonState, Receivers) {
    let mut senders = HashMap::new();
    let mut receivers = HashMap::new();
    for p in peers {
        let (tx, rx) = mpsc::channel(64);
        senders.insert(p.address, tx);
        receivers.insert(p.address, rx);
    }
    let configs: Vec<_> = peers.iter().map(peer_config).collect();
    let mut state = DaemonState::new(
        MEMBER,
        Ipv4Addr::new(192, 0, 2, 100),
        None,
        None,
        confederation,
        &configs,
        senders,
        vec![],
    );
    Arc::make_mut(&mut state.rib).local_ipv6 = Some("2001:db8::100".parse().unwrap());
    let caps = [
        Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
        Capability::MultiProtocol(AfiSafi::IPV6_UNICAST),
    ];
    for p in peers {
        let IpAddr::V4(id) = p.address else {
            unreachable!()
        };
        let peer_type = if p.member {
            PeerType::ConfedMember
        } else {
            PeerType::External
        };
        state.on_established(p.address, id, peer_type, p.remote_as, 90, &caps, None);
    }
    drain_all(&mut receivers);
    (state, receivers)
}

/// An announcement of `prefix` (IPv4 or IPv6) from a peer, with `path` and
/// `otc`.
fn announce(prefix: &str, path: AsPath, otc: Option<u32>) -> UpdateMessage {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(path),
    ];
    if let Some(asn) = otc {
        attributes.push(PathAttribute::OnlyToCustomer(Asn::new(asn)));
    }
    if prefix.contains(':') {
        attributes.push(PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            next_hop: NextHop::V6("2001:db8::8".parse().unwrap()),
            prefixes: vec![Prefix::V6(prefix.parse().unwrap())],
        }));
        UpdateMessage {
            withdrawn: vec![],
            attributes,
            announced: vec![],
        }
    } else {
        attributes.push(PathAttribute::NextHop("192.0.2.8".parse().unwrap()));
        UpdateMessage {
            withdrawn: vec![],
            attributes,
            announced: vec![nlri(prefix)],
        }
    }
}

/// The path of a route a member learned from `origin`, as that member sends
/// it to us: its Member-AS Number in an `AS_CONFED_SEQUENCE` (RFC 5065 §4.1 b).
fn via_member(origin: u32) -> AsPath {
    AsPath::from_segments(vec![
        AsPathSegment::ConfedSequence(vec![Asn::new(OTHER_MEMBER)]),
        AsPathSegment::Sequence(vec![Asn::new(origin)]),
    ])
}

fn external_path(origin: u32) -> AsPath {
    AsPath::from_sequence(vec![Asn::new(origin)])
}

/// Every OTC value `peer` was sent, one per announcing UPDATE, and whether it
/// was sent anything at all.
fn sent_otc(receivers: &mut Receivers, peer: IpAddr) -> Vec<Option<u32>> {
    let rx = receivers.get_mut(&peer).unwrap();
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        let announces = !msg.announced.is_empty()
            || msg
                .attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri(_)));
        if !announces {
            continue;
        }
        out.push(msg.attributes.iter().find_map(|a| match a {
            PathAttribute::OnlyToCustomer(asn) => Some(asn.as_u32()),
            _ => None,
        }));
    }
    out
}

fn counter(snap: &MetricsSnapshot, name: &str, labels: &[(&str, &str)]) -> Option<u64> {
    let mut labels: Vec<(String, String)> = labels
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    labels.sort();
    match snap.get(&(name.to_string(), labels)) {
        Some(DebugValue::Counter(n)) => Some(*n),
        Some(other) => panic!("{name} is not a counter: {other:?}"),
        None => None,
    }
}

// ── Egress: the value of an OTC we add ───────────────────────────────────────

/// The audit's case: we are the Provider of an external customer. The OTC we
/// add on the way out of the confederation is its identifier, not our
/// Member-AS Number. Both families.
#[test]
fn otc_added_toward_an_external_customer_is_the_confederation_identifier() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            external(SOURCE, EXT_PLAIN, None),
            external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider)),
        ],
    );
    state.on_route_update(
        SOURCE,
        announce("198.51.100.0/24", external_path(EXT_PLAIN), None),
    );
    state.on_route_update(
        SOURCE,
        announce("2001:db8:1::/48", external_path(EXT_PLAIN), None),
    );
    state.flush_pending();
    assert_eq!(
        sent_otc(&mut rx, CUSTOMER),
        vec![Some(CONFED_ID), Some(CONFED_ID)],
        "RFC 9234 §5: an OTC added on egress from the confederation is its identifier"
    );
}

/// A lateral Peer outside the confederation checks ingress rule 2 against our
/// AS as it sees it, the identifier. Both families.
#[test]
fn otc_added_toward_an_external_peer_is_the_confederation_identifier() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            external(SOURCE, EXT_PLAIN, None),
            external(LATERAL, EXT_LATERAL, Some(config::PeerRole::Peer)),
        ],
    );
    state.on_route_update(
        SOURCE,
        announce("198.51.100.0/24", external_path(EXT_PLAIN), None),
    );
    state.on_route_update(
        SOURCE,
        announce("2001:db8:1::/48", external_path(EXT_PLAIN), None),
    );
    state.flush_pending();
    assert_eq!(
        sent_otc(&mut rx, LATERAL),
        vec![Some(CONFED_ID), Some(CONFED_ID)]
    );
}

/// Toward a member, the local AS is our Member-AS Number (RFC 5065 §4). Roles
/// between members are NOT RECOMMENDED but allowed.
#[test]
fn otc_added_toward_a_member_is_the_member_as() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            external(SOURCE, EXT_PLAIN, None),
            member(Some(config::PeerRole::Provider)),
        ],
    );
    state.on_route_update(
        SOURCE,
        announce("198.51.100.0/24", external_path(EXT_PLAIN), None),
    );
    state.flush_pending();
    assert_eq!(sent_otc(&mut rx, MEMBER_PEER), vec![Some(MEMBER)]);
}

/// Without a confederation the local AS is the only AS.
#[test]
fn otc_added_without_a_confederation_is_the_local_as() {
    let (mut state, mut rx) = confederation(
        None,
        &[
            external(SOURCE, EXT_PLAIN, None),
            external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider)),
        ],
    );
    state.on_route_update(
        SOURCE,
        announce("198.51.100.0/24", external_path(EXT_PLAIN), None),
    );
    state.flush_pending();
    assert_eq!(sent_otc(&mut rx, CUSTOMER), vec![Some(MEMBER)]);
}

/// The same value for a peer added at run time (`AddPeer`).
#[test]
fn otc_toward_an_added_external_customer_is_the_confederation_identifier() {
    let (mut state, mut rx) = confederation(Some(CONFED_ID), &[external(SOURCE, EXT_PLAIN, None)]);
    let customer = external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider));
    let (tx, crx) = mpsc::channel(64);
    assert!(state.add_peer(&peer_config(&customer), tx));
    rx.insert(CUSTOMER, crx);
    let IpAddr::V4(id) = CUSTOMER else {
        unreachable!()
    };
    state.on_established(
        CUSTOMER,
        id,
        PeerType::External,
        EXT_CUSTOMER,
        90,
        &[Capability::MultiProtocol(AfiSafi::IPV4_UNICAST)],
        None,
    );
    drain_all(&mut rx);
    state.on_route_update(
        SOURCE,
        announce("198.51.100.0/24", external_path(EXT_PLAIN), None),
    );
    state.flush_pending();
    assert_eq!(sent_otc(&mut rx, CUSTOMER), vec![Some(CONFED_ID)]);
}

// ── Egress: a Member-AS OTC does not leave the confederation ─────────────────

/// A route a member marked with its own Member-AS Number leaves neither to an
/// external Customer (OTC may go to customers) nor to an external peer with no
/// Role, and each refusal is counted for that peer and family.
#[test]
fn a_route_with_a_member_otc_does_not_leave_the_confederation() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            member(None),
            external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider)),
            external(PLAIN, EXT_PLAIN, None),
        ],
    );
    let snap = capture(|| {
        for (prefix, otc) in [
            ("198.51.100.0/24", OTHER_MEMBER),
            // Our own Member-AS Number is a Member-AS Number too.
            ("203.0.113.0/24", MEMBER),
            ("2001:db8:1::/48", OTHER_MEMBER),
        ] {
            state.on_route_update(
                MEMBER_PEER,
                announce(prefix, via_member(EXT_PROVIDER), Some(otc)),
            );
        }
        state.flush_pending();
    });
    assert_eq!(sent_otc(&mut rx, CUSTOMER), vec![]);
    assert_eq!(sent_otc(&mut rx, PLAIN), vec![]);
    let blocked = "ironbgpd_bgp_otc_egress_blocked_total";
    for peer in ["192.0.2.10", "192.0.2.12"] {
        assert_eq!(
            counter(
                &snap,
                blocked,
                &[("peer", peer), ("afi", "ipv4"), ("reason", "member_as")]
            ),
            Some(2),
            "{peer}"
        );
        assert_eq!(
            counter(
                &snap,
                blocked,
                &[("peer", peer), ("afi", "ipv6"), ("reason", "member_as")]
            ),
            Some(1),
            "{peer}"
        );
    }
}

/// Our own ingress rule 3 toward a member that is our Provider adds that
/// member's Member-AS Number; the route then stays inside the confederation.
#[test]
fn an_otc_we_add_from_a_member_does_not_leave_the_confederation() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            member(Some(config::PeerRole::Customer)),
            external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider)),
        ],
    );
    state.on_route_update(
        MEMBER_PEER,
        announce("198.51.100.0/24", via_member(EXT_PROVIDER), None),
    );
    state.flush_pending();
    let best = state.rib.loc_rib.best(&nlri("198.51.100.0/24")).unwrap();
    assert_eq!(best.otc(), Some(Asn::new(OTHER_MEMBER)), "ingress rule 3");
    assert_eq!(sent_otc(&mut rx, CUSTOMER), vec![]);
}

/// Control: an OTC that is the identifier, or an external AS, leaves the
/// confederation unchanged ("MUST be preserved unchanged").
#[test]
fn a_route_with_the_identifier_or_an_external_otc_leaves_unchanged() {
    let (mut state, mut rx) = confederation(
        Some(CONFED_ID),
        &[
            member(None),
            external(CUSTOMER, EXT_CUSTOMER, Some(config::PeerRole::Provider)),
        ],
    );
    let snap = capture(|| {
        state.on_route_update(
            MEMBER_PEER,
            announce("198.51.100.0/24", via_member(EXT_PROVIDER), Some(CONFED_ID)),
        );
        state.on_route_update(
            MEMBER_PEER,
            announce(
                "203.0.113.0/24",
                via_member(EXT_PROVIDER),
                Some(EXT_PROVIDER),
            ),
        );
        state.flush_pending();
    });
    let mut sent = sent_otc(&mut rx, CUSTOMER);
    sent.sort_unstable();
    assert_eq!(sent, vec![Some(CONFED_ID), Some(EXT_PROVIDER)]);
    assert!(
        !snap
            .keys()
            .any(|(name, _)| name == "ironbgpd_bgp_otc_egress_blocked_total"),
        "nothing blocked"
    );
}

/// Inside the confederation the rule does not apply: a member's OTC goes to
/// another member.
#[test]
fn a_member_otc_still_reaches_another_member() {
    let other = Peer {
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        remote_as: 64502,
        role: None,
        member: true,
        blackhole: None,
    };
    let (mut state, mut rx) = confederation(Some(CONFED_ID), &[member(None), other]);
    state.on_route_update(
        MEMBER_PEER,
        announce(
            "198.51.100.0/24",
            via_member(EXT_PROVIDER),
            Some(OTHER_MEMBER),
        ),
    );
    state.flush_pending();
    assert_eq!(
        sent_otc(&mut rx, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        vec![Some(OTHER_MEMBER)]
    );
}

// ── Ingress: leak detection for external and member peers ───────────────────

fn in_loc_rib(state: &DaemonState, prefix: &str) -> bool {
    if prefix.contains(':') {
        state.rib.loc_rib_v6.best(&nlri_v6(prefix)).is_some()
    } else {
        state.rib.loc_rib.best(&nlri(prefix)).is_some()
    }
}

/// Ingress rule 2 from an external lateral Peer: its own AS passes, anything
/// else is a leak, counted per peer and family.
#[test]
fn an_external_peer_otc_other_than_its_as_is_a_counted_leak() {
    let (mut state, _rx) = confederation(
        Some(CONFED_ID),
        &[external(LATERAL, EXT_LATERAL, Some(config::PeerRole::Peer))],
    );
    let path = || external_path(EXT_LATERAL);
    let snap = capture(|| {
        state.on_route_update(
            LATERAL,
            announce("198.51.100.0/24", path(), Some(EXT_LATERAL)),
        );
        state.on_route_update(LATERAL, announce("203.0.113.0/24", path(), Some(CONFED_ID)));
        state.on_route_update(LATERAL, announce("2001:db8:1::/48", path(), Some(MEMBER)));
    });
    assert!(in_loc_rib(&state, "198.51.100.0/24"));
    assert!(!in_loc_rib(&state, "203.0.113.0/24"));
    assert!(!in_loc_rib(&state, "2001:db8:1::/48"));
    let leaks = "ironbgpd_bgp_otc_leak_rejected_total";
    assert_eq!(
        counter(&snap, leaks, &[("peer", "192.0.2.11"), ("afi", "ipv4")]),
        Some(1)
    );
    assert_eq!(
        counter(&snap, leaks, &[("peer", "192.0.2.11"), ("afi", "ipv6")]),
        Some(1)
    );
}

/// Ingress rule 2 from a member in the Peer Role: its AS is its Member-AS
/// Number (RFC 5065 §4), so that passes and the identifier does not.
#[test]
fn a_member_peer_otc_is_checked_against_its_member_as() {
    let (mut state, _rx) = confederation(Some(CONFED_ID), &[member(Some(config::PeerRole::Peer))]);
    let snap = capture(|| {
        state.on_route_update(
            MEMBER_PEER,
            announce(
                "198.51.100.0/24",
                via_member(EXT_PROVIDER),
                Some(OTHER_MEMBER),
            ),
        );
        state.on_route_update(
            MEMBER_PEER,
            announce("203.0.113.0/24", via_member(EXT_PROVIDER), Some(CONFED_ID)),
        );
    });
    assert!(in_loc_rib(&state, "198.51.100.0/24"));
    assert!(!in_loc_rib(&state, "203.0.113.0/24"));
    assert_eq!(
        counter(
            &snap,
            "ironbgpd_bgp_otc_leak_rejected_total",
            &[("peer", "192.0.2.1"), ("afi", "ipv4")]
        ),
        Some(1)
    );
}

/// Ingress rule 1: any OTC from an external Customer is a leak.
#[test]
fn any_otc_from_an_external_customer_is_a_counted_leak() {
    let (mut state, _rx) = confederation(
        Some(CONFED_ID),
        &[external(
            CUSTOMER,
            EXT_CUSTOMER,
            Some(config::PeerRole::Provider),
        )],
    );
    let snap = capture(|| {
        state.on_route_update(
            CUSTOMER,
            announce(
                "198.51.100.0/24",
                external_path(EXT_CUSTOMER),
                Some(EXT_CUSTOMER),
            ),
        );
        state.on_route_update(
            CUSTOMER,
            announce("203.0.113.0/24", external_path(EXT_CUSTOMER), None),
        );
    });
    assert!(!in_loc_rib(&state, "198.51.100.0/24"));
    assert!(in_loc_rib(&state, "203.0.113.0/24"));
    assert_eq!(
        counter(
            &snap,
            "ironbgpd_bgp_otc_leak_rejected_total",
            &[("peer", "192.0.2.10"), ("afi", "ipv4")]
        ),
        Some(1)
    );
}

/// A BLACKHOLE request is classified by the session's RFC 7999 agreement
/// instead of the import policy, but RFC 9234 §5 still makes a leak
/// ineligible (`BlackholeDenied::RouteLeak`). That refusal is counted and
/// logged like the import policy's: ingress rule 2 from an external Peer.
#[test]
fn a_leaked_blackhole_request_is_a_counted_leak() {
    let mut lateral = external(LATERAL, EXT_LATERAL, Some(config::PeerRole::Peer));
    lateral.blackhole = Some(&["198.51.100.0/24", "2001:db8:1::/48"]);
    let (mut state, _rx) = confederation(Some(CONFED_ID), &[lateral]);
    let blackhole = |prefix: &str, otc: u32| {
        let mut update = announce(prefix, external_path(EXT_LATERAL), Some(otc));
        update.attributes.push(PathAttribute::Communities(vec![
            ironbgp_types::Community::BLACKHOLE,
        ]));
        update
    };
    let snap = capture(|| {
        // Leaks: the OTC is not the Peer's AS.
        state.on_route_update(LATERAL, blackhole("198.51.100.1/32", MEMBER));
        state.on_route_update(LATERAL, blackhole("2001:db8:1::1/128", CONFED_ID));
        // Not a leak: the Peer's own AS.
        state.on_route_update(LATERAL, blackhole("198.51.100.2/32", EXT_LATERAL));
    });
    let leaks = "ironbgpd_bgp_otc_leak_rejected_total";
    assert_eq!(
        counter(&snap, leaks, &[("peer", "192.0.2.11"), ("afi", "ipv4")]),
        Some(1)
    );
    assert_eq!(
        counter(&snap, leaks, &[("peer", "192.0.2.11"), ("afi", "ipv6")]),
        Some(1)
    );
}
