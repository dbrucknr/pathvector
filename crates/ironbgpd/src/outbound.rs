//! Outbound BGP UPDATE pipeline.
//!
//! Functions for building path attributes, computing per-peer prefix decisions,
//! and flushing batched UPDATE messages for both IPv4 and IPv6.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironbgp_policy::{BgpRoute, Decision, Policy};
use ironbgp_rib::{
    AdjRibOut, InsertOutcome, LocRib, PeerId, RibView, Route,
    next_hop::NextHopTreatment,
    outbound::{is_export_suppressed, prepare_outbound, prepare_outbound_v6},
};
use ironbgp_session::message::{
    AsnWidth, BgpMessage, MpReachNlri, MpUnreachNlri, PathAttribute, Prefix, UpdateMessage,
    encode_attributes, nlri_encoded_len, nlri_v6_encoded_len,
};
use ironbgp_types::{
    AfiSafi, Aggregator, As4Path, Asn, IpAddress, NextHop, Nlri, PeerType, UnknownAttribute,
};
#[cfg(test)]
use tokio::sync::mpsc;

use crate::egress;

/// BGP UPDATE wire overhead: 19-byte header + 2-byte withdrawn-len + 2-byte
/// attr-len field.
pub(crate) const UPDATE_FIXED_OVERHEAD: usize = 19 + 2 + 2;

/// Builds the path-attribute list for an outbound route.
///
/// `peer_type` controls attribute stripping:
/// - ORIGINATOR_ID and CLUSTER_LIST are route-reflector metadata (RFC 4456
///   §8) and MUST be stripped before sending to genuinely external peers —
///   `ConfedMember` peers are included in this strip too: RR clusters are
///   scoped to a single AS's internal topology, and RFC 5065 is silent on
///   the interaction, so letting cluster metadata cross a Member-AS
///   boundary risks cluster-ID collisions between independently
///   administered Member-ASes without serving RR's loop-prevention
///   purpose. This is a deliberate choice, not an oversight.
/// - MED SHOULD NOT be sent to eBGP peers (RFC 4271 §5.1.4) — but RFC 5065
///   §5.2 removes this restriction for `ConfedMember` peers.
///
/// `peer_four_byte` indicates whether the peer negotiated RFC 6793
/// `FourByteAsn` capability. When `false`, any 4-byte ASN in AS_PATH is
/// replaced by AS_TRANS (23456) on the wire and the original path is included
/// as AS4_PATH so 4-byte-capable speakers on the other side can reconstruct it.
pub(crate) fn route_to_attributes(
    route: &Route<Ipv4Addr>,
    peer_type: PeerType,
    peer_four_byte: bool,
) -> Vec<PathAttribute> {
    let strip_med = peer_type == PeerType::External;
    let strip_rr_metadata = matches!(peer_type, PeerType::External | PeerType::ConfedMember);
    let (wire_as_path, as4_path) = if peer_four_byte {
        ((*route.as_path).clone(), None)
    } else {
        route.as_path.downgrade_for_two_byte_peer()
    };
    let mut attrs = vec![
        PathAttribute::Origin(route.origin),
        PathAttribute::AsPath(wire_as_path),
    ];
    if let Some(NextHop::V4(nh)) = route.next_hop {
        attrs.push(PathAttribute::NextHop(nh));
    }
    if let Some(lp) = route.local_pref {
        attrs.push(PathAttribute::LocalPref(lp.as_u32()));
    }
    if !strip_med {
        // RFC 4271 §5.1.4 / RFC 5065 §5.2: MED SHOULD NOT be sent to eBGP
        // peers, but this restriction is removed for ConfedMember peers.
        if let Some(m) = route.med {
            attrs.push(PathAttribute::Med(m.as_u32()));
        }
    }
    let rare = route.rare_or_default();
    let aggregator = egress::advertisable_aggregator(rare.aggregator);
    if !rare.communities.is_empty() {
        attrs.push(PathAttribute::Communities(rare.communities.clone()));
    }
    if !rare.large_communities.is_empty() {
        attrs.push(PathAttribute::LargeCommunities(
            rare.large_communities.clone(),
        ));
    }
    if !rare.extended_communities.is_empty() {
        attrs.push(PathAttribute::ExtendedCommunities(
            rare.extended_communities.clone(),
        ));
    }
    if rare.atomic_aggregate {
        attrs.push(PathAttribute::AtomicAggregate);
    }
    if let Some(agg) = aggregator {
        attrs.push(PathAttribute::Aggregator(agg));
    }
    if !strip_rr_metadata {
        // RFC 4456 §8: ORIGINATOR_ID and CLUSTER_LIST MUST be stripped for eBGP.
        if let Some(id) = rare.originator_id {
            attrs.push(PathAttribute::OriginatorId(id));
        }
        if !rare.cluster_list.is_empty() {
            attrs.push(PathAttribute::ClusterList(rare.cluster_list.clone()));
        }
    }
    // RFC 9234 §3: ONLY_TO_CUSTOMER is optional+transitive — forward it
    // unconditionally once set, regardless of peer type.
    if let Some(asn) = rare.otc {
        attrs.push(PathAttribute::OnlyToCustomer(asn));
    }
    // RFC 4271 §5: unrecognized transitive optional attributes are
    // forwarded unconditionally, regardless of peer type (like OTC above)
    // — only unrecognized *non-transitive* attributes get peer-type-scoped
    // treatment, and those are never stored in `rare.unknown` in the first
    // place (RareAttrs::unknown's own doc comment). ironbgp-session's
    // encoder sets the Partial bit for exactly this Optional|Transitive
    // flag combination.
    attrs.extend(unknown_attrs_to_path_attributes(&rare.unknown));
    // RFC 6793 §4: when the peer is 2-byte-only, include AS4_PATH so that
    // 4-byte-capable routers further along the path can reconstruct the full
    // AS path. Only emitted when downgrade actually substituted AS_TRANS above.
    //
    push_as4_side_channel(&mut attrs, peer_four_byte, as4_path, aggregator.as_ref());
    attrs
}

/// RFC 6793 §4.2.2 side-channel attributes for a two-byte-only peer: the
/// `AS4_PATH` carrying the true four-octet path and, for a non-mappable
/// aggregating AS, the `AS4_AGGREGATOR` that accompanies an
/// `AGGREGATOR` whose AS the wire codec writes as `AS_TRANS`.
///
/// - Whether an `AS4_PATH` is sent, and what it may contain (no confederation
///   segments, even though the two-octet `AS_PATH` keeps them), is decided by
///   [`As4Path`]'s constructor.
/// - `AS4_AGGREGATOR` "MUST NOT be sent" when the AS number is mappable.
///
/// ironbgp-session's encoder would generate the same attributes itself
/// when absent; building them here keeps the size estimate used for
/// UPDATE packing (`encode_attributes`) an upper bound on the wire size.
fn push_as4_side_channel(
    attrs: &mut Vec<PathAttribute>,
    peer_four_byte: bool,
    as4_path: Option<As4Path>,
    aggregator: Option<&Aggregator>,
) {
    // RFC 6793 §4.1: neither attribute is carried between two NEW speakers.
    if peer_four_byte {
        return;
    }
    if let Some(as4) = as4_path {
        attrs.push(PathAttribute::As4Path(as4.into_path()));
    }
    if let Some(agg) = aggregator
        && agg.asn.is_four_byte()
    {
        attrs.push(PathAttribute::As4Aggregator {
            asn: agg.asn.as_u32(),
            bgp_id: agg.ip,
        });
    }
}

/// RFC 4271 §5: converts stored unrecognized transitive optional attributes
/// back into wire-level `PathAttribute::Unknown` for re-forwarding. Optional
/// (0x80) and Transitive (0x40) flags are always set — the only combination
/// ever stored in `RareAttrs::unknown` — so `ironbgp-session`'s encoder
/// unconditionally sets the Partial bit when re-encoding these.
fn unknown_attrs_to_path_attributes(
    unknown: &[UnknownAttribute],
) -> impl Iterator<Item = PathAttribute> + '_ {
    const FLAGS_OPTIONAL_TRANSITIVE: u8 = 0x80 | 0x40;
    unknown.iter().map(|attr| PathAttribute::Unknown {
        flags: FLAGS_OPTIONAL_TRANSITIVE,
        type_code: attr.type_code,
        value: attr.value.clone(),
    })
}

/// Whether `route`, as transformed for `peer`, may be advertised at all
/// ([`egress`]). A refusal is logged: it means something other than a peer put
/// a prohibited route in the Loc-RIB or the export policy created one.
fn permitted_on_wire<A: IpAddress>(route: &Route<A>, peer: PeerId) -> bool {
    match egress::check_as_path(&route.as_path) {
        None => true,
        Some(block) => {
            tracing::warn!(
                peer = %peer,
                prefix = %route.nlri,
                as_path = %route.as_path,
                "not advertising route: {}",
                block.describe()
            );
            false
        }
    }
}

/// Keeps a peer's own address out of the `NEXT_HOP` of a route this speaker
/// originated and is sending it ([`egress::originated_next_hop`]), using `own`
/// in its place. Any other route is left unchanged.
///
/// Returns `false` if the route must not be advertised: there is no address to
/// use instead.
fn keep_peer_out_of_next_hop<A: IpAddress>(
    route: &mut Route<A>,
    own: Option<NextHop>,
    peer: PeerId,
) -> bool {
    if route.peer_type != PeerType::Local {
        return true;
    }
    let Some(chosen) = route.next_hop else {
        return true;
    };
    let Some(next_hop) = egress::originated_next_hop(chosen, own, peer.ip()) else {
        tracing::warn!(
            peer = %peer,
            prefix = %route.nlri,
            "not advertising route: its NEXT_HOP is the peer's own address (RFC 4271 \
             section 5.1.3) and there is no local address, other than the peer's, to use \
             instead"
        );
        return false;
    };
    if next_hop != chosen {
        tracing::debug!(
            peer = %peer,
            prefix = %route.nlri,
            "sending our own address as NEXT_HOP: the originated one is the peer's \
             (RFC 4271 section 5.1.3)"
        );
        route.next_hop = Some(next_hop);
    }
    true
}

/// Why a route is not advertised to a peer, short of a route-reflection or
/// Adj-RIB-Out rule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum NotSent {
    /// The export policy rejected it, or a well-known community forbids it, or
    /// it may not go on the wire at all.
    Policy,
    /// RFC 4271 §5.1.3: its `NEXT_HOP` is the peer's own address and there is
    /// no other address of ours to use.
    PeersOwnAddress,
    /// It was originated with a required next hop (see
    /// [`Route::next_hop_required`]), and the peer would be sent `instead`.
    NextHopRequired { instead: Option<NextHop> },
    /// An IPv6 route with no next hop to send.
    NoNextHop,
    /// RFC 9234 §5: "on egress from the AS Confederation, an UPDATE MUST NOT
    /// contain an OTC Attribute with a value corresponding to any Member-AS
    /// Number other than the AS Confederation Identifier", and the OTC may not
    /// be changed once set. The route's OTC is `otc`, a Member-AS Number.
    OtcMemberAs { otc: Asn },
}

/// What a peer is to be sent for one route.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Export<A: IpAddress> {
    Send(Route<A>),
    NotSent(NotSent),
}

/// The rest of the outbound pipeline for `best`, once transformed for a
/// peer: what [`prepare_outbound`] and the export policy make of it, and the
/// rules that no peer or policy may override. Shared by the send path
/// ([`propagate_prefix`], [`propagate_prefix_v6`]) and by the check an
/// `EXACT` origination makes before committing, so the two cannot disagree
/// about what a peer would be sent.
///
/// `own` is the address of ours to use where the originated next hop is the
/// peer's ([`keep_peer_out_of_next_hop`]). `needs_next_hop` is set for IPv6,
/// whose `MP_REACH_NLRI` must not carry `::` in place of one (RFC 4271 §6.3).
///
/// `confederation` is `Some((local_as, confederation_id))` when the peer is
/// outside the confederation we are a member of: the route then leaves the
/// confederation, and an OTC that is a Member-AS Number keeps it back
/// ([`member_as_otc`]).
#[allow(clippy::too_many_arguments)]
fn finish_export<A: IpAddress>(
    best: &Route<A>,
    mut route: Route<A>,
    export_policy: &Policy<Route<A>>,
    peer_type: PeerType,
    own: Option<NextHop>,
    peer: PeerId,
    needs_next_hop: bool,
    confederation: Option<(u32, u32)>,
) -> Export<A> {
    match export_policy.evaluate(&mut route) {
        // RFC 1997: a well-known community (NO_ADVERTISE/NO_EXPORT/
        // NO_EXPORT_SUBCONFED) can forbid advertising to this peer
        // regardless of what the export policy decided.
        Decision::Accept
            if !is_export_suppressed(&route.rare_or_default().communities, peer_type)
                && permitted_on_wire(&route, peer) => {}
        Decision::Accept | Decision::Reject | Decision::Next => {
            return Export::NotSent(NotSent::Policy);
        }
    }
    if let Some(otc) =
        confederation.and_then(|(member, id)| member_as_otc(best, &route, member, id))
    {
        return Export::NotSent(NotSent::OtcMemberAs { otc });
    }
    if needs_next_hop && route.next_hop.is_none() {
        return Export::NotSent(NotSent::NoNextHop);
    }
    if !keep_peer_out_of_next_hop(&mut route, own, peer) {
        return Export::NotSent(NotSent::PeersOwnAddress);
    }
    if best.next_hop_required() && route.next_hop != best.next_hop {
        // Logged where the verdict is applied (`apply_verdict`), not here:
        // reads (the EXACT check, export readback) ask this too.
        return Export::NotSent(NotSent::NextHopRequired {
            instead: route.next_hop,
        });
    }
    Export::Send(route)
}

/// The Member-AS Number `route` carries as its OTC, if it does, when it is
/// about to leave the confederation `confederation_id`, of which `local_as` is
/// our Member-AS Number.
///
/// RFC 9234 §5: "on egress from the AS Confederation, an UPDATE MUST NOT
/// contain an OTC Attribute with a value corresponding to any Member-AS Number
/// other than the AS Confederation Identifier." The Member-AS Numbers known
/// here are ours and those in the selected route's `AS_CONFED_SEQUENCE` and
/// `AS_CONFED_SET` segments (`best`, before they are removed for an external
/// peer). That covers every OTC a member can add: RFC 9234 §5 sets it to the
/// adding AS (egress 1) or to the neighbour the route came from (ingress 3),
/// and each member a route crosses puts its Member-AS Number in the path
/// (RFC 5065 §4.1 b). ironbgpd has no list of the confederation's other members.
fn member_as_otc<A: IpAddress>(
    best: &Route<A>,
    route: &Route<A>,
    local_as: u32,
    confederation_id: u32,
) -> Option<Asn> {
    let otc = route.otc()?;
    if otc.as_u32() == confederation_id {
        return None;
    }
    let crossed = best
        .as_path
        .segments()
        .iter()
        .filter(|segment| segment.is_confed())
        .any(|segment| segment.contains(otc));
    (otc.as_u32() == local_as || crossed).then_some(otc)
}

/// The `(local_as, confederation_id)` [`finish_export`] checks a route against
/// when sending it to a `peer_type` peer takes it out of our confederation:
/// an external peer, while we are a member (`public_as`, the AS the peer sees,
/// is then the identifier, not our Member-AS Number).
fn leaving_confederation(peer_type: PeerType, local_as: u32, public_as: u32) -> Option<(u32, u32)> {
    (peer_type == PeerType::External && public_as != local_as).then_some((local_as, public_as))
}

/// [`finish_export`] for an IPv4 route, from the best route and the peer's
/// session settings.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_route_v4(
    best: &Route<Ipv4Addr>,
    export_policy: &Policy<Route<Ipv4Addr>>,
    peer: PeerId,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_next_hop: Ipv4Addr,
    treatment: NextHopTreatment,
) -> Export<Ipv4Addr> {
    let route = prepare_outbound(
        best.clone(),
        peer_type,
        local_as,
        public_as,
        local_next_hop,
        treatment,
    );
    finish_export(
        best,
        route,
        export_policy,
        peer_type,
        Some(NextHop::V4(local_next_hop)),
        peer,
        false,
        leaving_confederation(peer_type, local_as, public_as),
    )
}

/// [`finish_export`] for an IPv6 route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_route_v6(
    best: &Route<Ipv6Addr>,
    export_policy: &Policy<Route<Ipv6Addr>>,
    peer: PeerId,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_ipv6: Option<Ipv6Addr>,
    treatment: NextHopTreatment,
) -> Export<Ipv6Addr> {
    let route = prepare_outbound_v6(
        best.clone(),
        peer_type,
        local_as,
        public_as,
        local_ipv6,
        treatment,
    );
    finish_export(
        best,
        route,
        export_policy,
        peer_type,
        local_ipv6.map(NextHop::V6),
        peer,
        true,
        leaving_confederation(peer_type, local_as, public_as),
    )
}

/// Adds `ORIGINATOR_ID` and `CLUSTER_LIST` to a route about to be reflected.
///
/// A route is reflected when a route reflector advertises an iBGP-learned route
/// to an iBGP peer (RFC 4456 §5); any other route is left unchanged. RFC 4456
/// §8:
///
/// - `ORIGINATOR_ID` "will be created by an RR in reflecting a route" and
///   carries "the BGP Identifier of the originator of the route in the local
///   AS". One that the route already has is kept.
/// - "When an RR reflects a route, it MUST prepend the local `CLUSTER_ID` to
///   the `CLUSTER_LIST`. If the `CLUSTER_LIST` is empty, it MUST create a new
///   one."
///
/// `route` is the outbound copy, so the Adj-RIB-In and Loc-RIB keep what was
/// received, and the Adj-RIB-Out holds what is advertised.
///
/// Returns `false` if the route must not be advertised: it needs an
/// `ORIGINATOR_ID` and the source peer's BGP Identifier is unknown. An
/// Established session always has one.
fn add_reflection_attributes<A: IpAddress>(
    route: &mut Route<A>,
    adj_rib_out: &AdjRibOut<A>,
) -> bool {
    let Some(cluster_id) = adj_rib_out.cluster_id() else {
        return true;
    };
    if route.peer_type != PeerType::Internal {
        return true;
    }
    let Some(originator_id) = route.originator_id().or(route.peer_bgp_id) else {
        // Logged where the verdict is applied (`apply_verdict`).
        return false;
    };
    let rare = route.rare_mut();
    rare.originator_id = Some(originator_id);
    rare.cluster_list.insert(0, cluster_id);
    true
}

/// Whether route reflection keeps `best`, learned from `source`, out of this
/// peer's Adj-RIB-Out.
///
/// RFC 4456 §6: "A route from a Non-Client IBGP peer: Reflect to all the
/// Clients." / "A route from a Client peer: Reflect to all the Non-Client
/// peers and also to the Client peers." So a reflector never passes a route
/// from one non-client to another.
///
/// A reflecting Adj-RIB-Out (an iBGP peer of a route reflector) does not apply
/// iBGP split horizon itself, so this is where the rule lives. The source's
/// peer type comes from the route, not from the live sessions: a route retained
/// for Graceful Restart is still a non-client's route.
fn excluded_by_reflection<A: IpAddress>(
    best: &Route<A>,
    source: Option<PeerId>,
    adj_rib_out: &AdjRibOut<A>,
    rr_clients: &HashSet<IpAddr>,
) -> bool {
    adj_rib_out.reflects()
        && best.peer_type == PeerType::Internal
        && !rr_clients.contains(&adj_rib_out.peer().ip())
        && source.is_some_and(|source| !rr_clients.contains(&source.ip()))
}

/// Why a peer is not to hold a route for a prefix: every rule of the send
/// path that keeps one out of its Adj-RIB-Out. See [`Verdict`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum WithheldBy {
    /// RFC 4724 §4.1: the family's selection-deferral gate is closed, and
    /// nothing is decided until it opens. Unlike the others, the Adj-RIB-Out
    /// is left as it is.
    Deferred,
    /// The Loc-RIB has no selected route for the prefix.
    NoRoute,
    /// The selected route was learned from this peer.
    SourcePeer,
    /// RFC 4456 §6: a reflector does not pass a route between non-clients.
    Reflection,
    /// An IPv6 route toward an eBGP peer with no IPv6 address of ours to put
    /// in its next hop (`RibSnapshot::own_next_hop_v6`, ADR-076), and none it
    /// may keep.
    NoLocalIpv6,
    /// Export policy, a well-known community, or a next-hop rule
    /// ([`NotSent`]).
    Export(NotSent),
    /// The route would be reflected, and the source's BGP Identifier, which
    /// its `ORIGINATOR_ID` needs, is unknown.
    OriginatorUnknown,
    /// iBGP split horizon ([`AdjRibOut::filters`]).
    IbgpSplitHorizon,
}

/// What a peer's Adj-RIB-Out is to hold for one prefix, from the Loc-RIB,
/// the peer's settings and its export policy as they are now. Reading it
/// changes nothing: [`propagate_prefix`] and [`propagate_prefix_v6`] apply
/// it ([`apply_verdict`]), and the export readback reports it, so the two
/// cannot disagree about whether a route is sent, or why not.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Verdict<A: IpAddress> {
    /// The route the Adj-RIB-Out is to hold, before `AdjRibOut::insert`'s
    /// own storage changes (a canonical prefix, confederation segments
    /// stripped toward an eBGP peer).
    Send(Route<A>),
    Withheld(WithheldBy),
}

/// What [`apply_verdict`] changed in the Adj-RIB-Out.
pub(crate) enum Applied<A: IpAddress> {
    Announce(Route<A>),
    Withdraw(Nlri<A>),
    NoChange,
}

/// The change [`apply_verdict`] would make for `verdict` against what the
/// Adj-RIB-Out holds now (`held`), without making it: what a read needs to
/// know whether a walk's visit would owe the peer anything.
pub(crate) fn verdict_kind<A: IpAddress>(
    verdict: &Verdict<A>,
    held: Option<&Route<A>>,
) -> DecisionKind {
    match verdict {
        Verdict::Withheld(WithheldBy::Deferred) => DecisionKind::NoChange,
        Verdict::Send(route) if held.is_some_and(|held| held.advertises_same(route)) => {
            DecisionKind::NoChange
        }
        Verdict::Send(_) => DecisionKind::Announce,
        Verdict::Withheld(_) if held.is_some() => DecisionKind::Withdraw,
        Verdict::Withheld(_) => DecisionKind::NoChange,
    }
}

/// Applies `verdict` for `nlri` to `adj_rib_out`, and says what changed.
pub(crate) fn apply_verdict<A: IpAddress>(
    nlri: Nlri<A>,
    verdict: Verdict<A>,
    adj_rib_out: &mut AdjRibOut<A>,
) -> Applied<A> {
    let withdraw = |adj_rib_out: &mut AdjRibOut<A>| {
        if adj_rib_out.withdraw(&nlri).is_some() {
            Applied::Withdraw(nlri)
        } else {
            Applied::NoChange
        }
    };
    match verdict {
        Verdict::Withheld(WithheldBy::Deferred) => Applied::NoChange,
        Verdict::Withheld(why) => {
            match why {
                WithheldBy::Export(NotSent::NextHopRequired { instead }) => tracing::warn!(
                    peer = %adj_rib_out.peer(),
                    prefix = %nlri,
                    instead = ?instead,
                    "not advertising route: it was originated with a required NEXT_HOP, and \
                     this peer would be sent another (set originated_next_hop = \"preserve\" \
                     for the peer's address family, or originate without \
                     NEXT_HOP_REQUIREMENT_EXACT)"
                ),
                WithheldBy::Export(NotSent::OtcMemberAs { otc }) => crate::otc_drops::report(
                    adj_rib_out.peer().ip(),
                    if A::BITS == 32 { "ipv4" } else { "ipv6" },
                    crate::otc_drops::OtcDrop::MemberAs,
                    &nlri,
                    Some(otc),
                ),
                WithheldBy::OriginatorUnknown => tracing::error!(
                    peer = %adj_rib_out.peer(),
                    prefix = %nlri,
                    "not reflecting route: the source peer's BGP Identifier is unknown"
                ),
                _ => {}
            }
            withdraw(adj_rib_out)
        }
        Verdict::Send(route) => match adj_rib_out.insert(route.clone()) {
            InsertOutcome::Accepted(prev) => {
                if prev
                    .as_ref()
                    .is_some_and(|prev| prev.advertises_same(&route))
                {
                    Applied::NoChange
                } else {
                    Applied::Announce(route)
                }
            }
            // The verdict asks `AdjRibOut::filters` first, so this is not
            // reached; if it were, the peer must not keep the route.
            InsertOutcome::Filtered(Some(_)) => Applied::Withdraw(nlri),
            InsertOutcome::Filtered(None) => Applied::NoChange,
        },
    }
}

/// The rules every family shares once the selected route is known: source-
/// peer split horizon, reflection, the family's export (`export`, its
/// [`finish_export`]), reflection attributes and iBGP split horizon.
fn verdict_for<A: IpAddress>(
    best: Option<(&Route<A>, Option<PeerId>)>,
    adj_rib_out: &AdjRibOut<A>,
    rr_clients: &HashSet<IpAddr>,
    export: impl FnOnce(&Route<A>) -> Export<A>,
) -> Verdict<A> {
    let Some((best, best_peer)) = best else {
        return Verdict::Withheld(WithheldBy::NoRoute);
    };
    // Never re-advertise a route back to the peer it was learned from. This
    // covers both eBGP and iBGP source-peer split horizon; the iBGP case is
    // also enforced by AdjRibOut::insert.
    if best_peer == Some(adj_rib_out.peer()) {
        return Verdict::Withheld(WithheldBy::SourcePeer);
    }
    if excluded_by_reflection(best, best_peer, adj_rib_out, rr_clients) {
        return Verdict::Withheld(WithheldBy::Reflection);
    }
    match export(best) {
        Export::NotSent(why) => Verdict::Withheld(WithheldBy::Export(why)),
        Export::Send(mut route) => {
            if !add_reflection_attributes(&mut route, adj_rib_out) {
                Verdict::Withheld(WithheldBy::OriginatorUnknown)
            } else if adj_rib_out.filters(&route) {
                Verdict::Withheld(WithheldBy::IbgpSplitHorizon)
            } else {
                Verdict::Send(route)
            }
        }
    }
}

/// The [`Verdict`] for one IPv4 prefix toward the peer whose Adj-RIB-Out is
/// `adj_rib_out`. Arguments as for [`propagate_prefix`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_verdict_v4(
    nlri: Nlri<Ipv4Addr>,
    loc_rib: &impl RibView<Ipv4Addr>,
    adj_rib_out: &AdjRibOut<Ipv4Addr>,
    rr_clients: &HashSet<IpAddr>,
    export_policy: &Policy<Route<Ipv4Addr>>,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_next_hop: Ipv4Addr,
    treatment: NextHopTreatment,
    deferred: bool,
) -> Verdict<Ipv4Addr> {
    if deferred {
        return Verdict::Withheld(WithheldBy::Deferred);
    }
    let best = loc_rib
        .best(&nlri)
        .map(|best| (best, loc_rib.best_peer(&nlri)));
    verdict_for(best, adj_rib_out, rr_clients, |best| {
        export_route_v4(
            best,
            export_policy,
            adj_rib_out.peer(),
            peer_type,
            local_as,
            public_as,
            local_next_hop,
            treatment,
        )
    })
}

/// [`export_verdict_v4`] for IPv6. Arguments as for [`propagate_prefix_v6`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_verdict_v6(
    nlri: Nlri<Ipv6Addr>,
    loc_rib: &LocRib<Ipv6Addr>,
    adj_rib_out: &AdjRibOut<Ipv6Addr>,
    rr_clients: &HashSet<IpAddr>,
    export_policy: &Policy<Route<Ipv6Addr>>,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_ipv6: Option<Ipv6Addr>,
    treatment: NextHopTreatment,
    deferred: bool,
) -> Verdict<Ipv6Addr> {
    if deferred {
        return Verdict::Withheld(WithheldBy::Deferred);
    }
    let Some(best) = loc_rib.best(&nlri) else {
        return Verdict::Withheld(WithheldBy::NoRoute);
    };
    // `local_ipv6` here is the peer's own-next-hop address
    // (`RibSnapshot::own_next_hop_v6`, ADR-076): the session's global IPv6
    // address, else `[daemon] local_ipv6`. For eBGP without one we can't
    // rewrite the next-hop, so don't announce. A route originated here that
    // keeps its next hop toward this peer is not rewritten, so needs no local
    // address.
    let can_announce = peer_type != PeerType::External
        || local_ipv6.is_some()
        || (treatment.keeps_next_hop(best.peer_type) && best.next_hop.is_some());
    if !can_announce {
        return Verdict::Withheld(WithheldBy::NoLocalIpv6);
    }
    verdict_for(
        Some((best, loc_rib.best_peer(&nlri))),
        adj_rib_out,
        rr_clients,
        |best| {
            export_route_v6(
                best,
                export_policy,
                adj_rib_out.peer(),
                peer_type,
                local_as,
                public_as,
                local_ipv6,
                treatment,
            )
        },
    )
}

/// The outbound decision for a single prefix after AdjRibOut processing.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PrefixDecision {
    Announce(Route<Ipv4Addr>),
    Withdraw(Nlri<Ipv4Addr>),
    NoChange,
}

/// Determines the outbound decision for `nlri` for one peer.
///
/// Reads the current best from `loc_rib`, applies export policy, runs eBGP
/// attribute transforms (and, on a route reflector, adds the reflection
/// attributes), and calls `AdjRibOut::insert` to record the change.
/// Returns what should be sent without transmitting anything — callers batch
/// decisions, and the outbound pump (`daemon::pump`) sends them.
///
/// Every send path decides through this function (or [`propagate_prefix_v6`]),
/// so the rules for excluding a route from a peer's Adj-RIB-Out belong here. An
/// excluded route that was advertised before yields a `Withdraw` (RFC 4271
/// §9.1.3). `rr_clients` is the reflector's client set (RFC 4456 §6), empty
/// when not a route reflector.
///
/// `deferred` implements RFC 4724 §4.1's Restarting-Speaker
/// outbound-advertisement deferral: when `true`, returns `NoChange`
/// immediately without touching `loc_rib`/`adj_rib_out`/`export_policy` at
/// all — nothing is written until the gate genuinely opens, so there is
/// nothing to reconcile once it does (see `daemon/deferral.rs`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn propagate_prefix(
    nlri: Nlri<Ipv4Addr>,
    loc_rib: &impl RibView<Ipv4Addr>,
    adj_rib_out: &mut AdjRibOut<Ipv4Addr>,
    rr_clients: &HashSet<IpAddr>,
    export_policy: &Policy<Route<Ipv4Addr>>,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_next_hop: Ipv4Addr,
    treatment: NextHopTreatment,
    deferred: bool,
) -> PrefixDecision {
    match apply_verdict(
        nlri,
        export_verdict_v4(
            nlri,
            loc_rib,
            adj_rib_out,
            rr_clients,
            export_policy,
            peer_type,
            local_as,
            public_as,
            local_next_hop,
            treatment,
            deferred,
        ),
        adj_rib_out,
    ) {
        Applied::Announce(route) => PrefixDecision::Announce(route),
        Applied::Withdraw(nlri) => PrefixDecision::Withdraw(nlri),
        Applied::NoChange => PrefixDecision::NoChange,
    }
}

/// The channel had no room, or is closed: [`send_updates`] stopped there. For
/// tests; the daemon sends through `daemon::pump`, which waits for room.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerStalled;

/// The prefixes a flush could not advertise because the route does not fit one
/// UPDATE toward the peer. They were sent as withdrawals; the caller must take
/// them out of the peer's Adj-RIB-Out.
#[must_use = "withheld routes must be removed from the Adj-RIB-Out"]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Withheld<A: IpAddress>(pub(crate) Vec<Nlri<A>>);

/// The longest IPv4 NLRI on the wire: a length octet and four of prefix.
const MAX_NLRI_V4_LEN: usize = 5;

/// The longest IPv6 NLRI on the wire: a length octet and sixteen of prefix.
const MAX_NLRI_V6_LEN: usize = 17;

/// [`PackedUpdate::open`]: the group ran out (`last`) with `room` left for a
/// prefix of the family's longest length.
fn open_if(last: bool, room: bool) -> bool {
    #[cfg(test)]
    if crate::daemon::mutants::active(crate::daemon::mutants::Mutant::ExactlyFullIsOpen) {
        return last;
    }
    last && room
}

/// Length of an UPDATE carrying `attributes` and no NLRI, as encoded for a
/// session whose AS numbers are `asn_width` wide.
fn update_len_with_attributes(attributes: &[PathAttribute], asn_width: AsnWidth) -> usize {
    BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: attributes.to_vec(),
        announced: vec![],
    })
    .encode_with(asn_width)
    .len()
}

fn session_asn_width(peer_four_byte: bool) -> AsnWidth {
    if peer_four_byte {
        AsnWidth::Four
    } else {
        AsnWidth::Two
    }
}

/// RFC 4271 §9.2: a route that does not fit is not advertised, and the speaker
/// "MAY choose to log an error locally"; RFC 8654 §4 asks operators to watch
/// for routes dropped this way.
fn warn_withheld(peer: IpAddr, family: &str, prefixes: usize, max_len: usize) {
    tracing::warn!(
        %peer,
        family,
        prefixes,
        max_len,
        "routes too large for one UPDATE: withdrawn instead of advertised (RFC 4271 §9.2)"
    );
}

/// One UPDATE built by [`UpdatePacker`], with the prefixes it announces or
/// withdraws.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PackedUpdate<A: IpAddress> {
    pub(crate) message: UpdateMessage,
    pub(crate) prefixes: Vec<Nlri<A>>,
    /// The UPDATE ended because its group (its withdrawals, or the
    /// announcements with its attributes) ran out of prefixes, and a prefix
    /// of the family's longest length would still have fitted: more of the
    /// group could have joined it. One the group filled exactly is not open.
    /// The pump's flush rule may hold an open UPDATE back (`daemon::pump`).
    pub(crate) open: bool,
}

/// What [`pack_updates`] or [`pack_updates_v6`] made of a batch of decisions.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Packed<D: OutboundDecision> {
    /// The UPDATEs, in the order they are to be sent.
    pub(crate) updates: Vec<PackedUpdate<D::Addr>>,
    /// Every prefix whose route does not fit one UPDATE, whether its
    /// withdrawal is in `updates` or in `remainder`.
    pub(crate) withheld: Withheld<D::Addr>,
    /// What the message limit left out, as decisions: packing them gives the
    /// UPDATEs that would have followed `updates`. A withheld route left out
    /// is a `Withdraw` here. An announcement left out is rebuilt from a route
    /// of its attribute group, so it may differ from the decision it came
    /// from in what does not go on the wire.
    pub(crate) remainder: Vec<D>,
}

/// Prefixes not yet packed.
type Pending<A> = std::iter::Peekable<std::vec::IntoIter<Nlri<A>>>;

/// Builds the UPDATEs for a batch of decisions one at a time, as an
/// [`Iterator`], so that a sender that stops early (a full channel) stops the
/// building too: only the UPDATE being sent exists at any time, besides the
/// grouped prefixes not yet packed.
///
/// [`Grouping::finish`] (in tests, also `UpdatePackerV4::new` and
/// `UpdatePackerV6::new`) makes one from grouped decisions, with routes too
/// large to send set aside; iterating yields the withdrawals, then each
/// attribute group's announcements.
pub(crate) struct UpdatePacker<D: OutboundDecision, G> {
    max_len: usize,
    withdrawals: Pending<D::Addr>,
    groups: std::vec::IntoIter<(G, Vec<Nlri<D::Addr>>)>,
    /// The group being packed, and its prefixes not yet packed.
    current: Option<(G, Pending<D::Addr>)>,
    withheld: Vec<Nlri<D::Addr>>,
}

/// An IPv4 attribute group: the length of an UPDATE carrying its attributes
/// and no NLRI, and the attributes.
pub(crate) struct V4Group {
    base: usize,
    attrs: Vec<PathAttribute>,
    /// One of the group's routes, to give its other prefixes back as
    /// decisions (see `Packed::remainder`, test-only): they differ only in NLRI.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by the test-only `pack_updates`")
    )]
    template: Route<Ipv4Addr>,
}

pub(crate) type UpdatePackerV4 = UpdatePacker<PrefixDecision, V4Group>;

impl<D: OutboundDecision, G> UpdatePacker<D, G> {
    /// The group whose routes are packed next, or `None` when every group is
    /// done.
    fn current_group(&mut self) -> Option<&mut (G, Pending<D::Addr>)> {
        loop {
            if self
                .current
                .as_mut()
                .is_some_and(|(_, nlris)| nlris.peek().is_some())
            {
                return self.current.as_mut();
            }
            let (group, nlris) = self.groups.next()?;
            self.current = Some((group, nlris.into_iter().peekable()));
        }
    }

    /// Whether every UPDATE has been built: the last one taken was the last.
    pub(crate) fn is_done(&mut self) -> bool {
        self.withdrawals.peek().is_none()
            && self
                .current
                .as_mut()
                .is_none_or(|(_, nlris)| nlris.peek().is_none())
            && self.groups.len() == 0
    }

    /// The prefixes whose route does not fit one UPDATE. They are among the
    /// withdrawals, whether or not those have been packed yet.
    pub(crate) fn into_withheld(self) -> Withheld<D::Addr> {
        Withheld(self.withheld)
    }

    /// `updates`, taken from this packer, and what it has not packed yet as
    /// decisions, in packing order.
    #[cfg(test)]
    fn finish(
        self,
        updates: Vec<PackedUpdate<D::Addr>>,
        withdraw: fn(Nlri<D::Addr>) -> D,
        announce: fn(&G, Nlri<D::Addr>) -> D,
    ) -> Packed<D> {
        let mut remainder: Vec<D> = self.withdrawals.map(withdraw).collect();
        if let Some((group, nlris)) = self.current {
            remainder.extend(nlris.map(|nlri| announce(&group, nlri)));
        }
        for (group, nlris) in self.groups {
            remainder.extend(nlris.into_iter().map(|nlri| announce(&group, nlri)));
        }
        Packed {
            updates,
            withheld: Withheld(self.withheld),
            remainder,
        }
    }
}

/// `template` for another prefix.
#[cfg(test)]
fn with_nlri<A: IpAddress>(template: &Route<A>, nlri: Nlri<A>) -> Route<A> {
    let mut route = template.clone();
    route.nlri = nlri;
    route
}

/// Counts the UPDATEs the packers build, so a test can show that a flush
/// stops building when the channel is full.
#[cfg(test)]
pub(crate) mod packed_count {
    use std::cell::Cell;

    thread_local! {
        static BUILT: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn note() {
        BUILT.with(|built| built.set(built.get() + 1));
    }

    /// UPDATEs built on this thread so far.
    pub(crate) fn get() -> usize {
        BUILT.with(Cell::get)
    }
}

#[cfg(not(test))]
mod packed_count {
    pub(super) fn note() {}
}

impl Iterator for UpdatePackerV4 {
    type Item = PackedUpdate<Ipv4Addr>;

    fn next(&mut self) -> Option<Self::Item> {
        let max_len = self.max_len;

        // ── Withdrawals ───────────────────────────────────────────────────────
        // Wire: header(19) + withdrawn_len(2) + nlris + attr_len(2)
        if self.withdrawals.peek().is_some() {
            let mut batch: Vec<Nlri<Ipv4Addr>> = Vec::new();
            let mut batch_bytes = UPDATE_FIXED_OVERHEAD; // attr block is empty (0 bytes)
            while let Some(nlri) = self
                .withdrawals
                .next_if(|nlri| batch.is_empty() || batch_bytes + nlri_encoded_len(nlri) <= max_len)
            {
                batch_bytes += nlri_encoded_len(&nlri);
                batch.push(nlri);
            }
            packed_count::note();
            return Some(PackedUpdate {
                message: UpdateMessage {
                    withdrawn: batch.clone(),
                    attributes: vec![],
                    announced: vec![],
                },
                prefixes: batch,
                open: open_if(
                    self.withdrawals.peek().is_none(),
                    batch_bytes + MAX_NLRI_V4_LEN <= max_len,
                ),
            });
        }

        // ── Announcements ─────────────────────────────────────────────────────
        let (group, nlris) = self.current_group()?;
        let mut batch: Vec<Nlri<Ipv4Addr>> = Vec::new();
        let mut batch_bytes = group.base;
        while let Some(nlri) = nlris
            .next_if(|nlri| batch.is_empty() || batch_bytes + nlri_encoded_len(nlri) <= max_len)
        {
            batch_bytes += nlri_encoded_len(&nlri);
            batch.push(nlri);
        }
        // The group's last UPDATE takes its attributes; the others copy them.
        let last = nlris.peek().is_none();
        let open = open_if(last, batch_bytes + MAX_NLRI_V4_LEN <= max_len);
        let attributes = if last {
            std::mem::take(&mut group.attrs)
        } else {
            group.attrs.clone()
        };
        packed_count::note();
        Some(PackedUpdate {
            message: UpdateMessage {
                withdrawn: vec![],
                attributes,
                announced: batch.clone(),
            },
            prefixes: batch,
            open,
        })
    }
}

/// Sends batched BGP UPDATE messages for a collected set of prefix decisions:
/// an [`UpdatePackerV4`] drained by [`send_updates`], so no UPDATE is built
/// after one fails to send.
///
/// Returns the withheld prefixes.
///
/// # Errors
///
/// [`PeerStalled`] on the first channel-full error. Test-only: the daemon
/// sends through `daemon::pump`, which waits for room instead.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn flush_updates(
    peer_ip: IpAddr,
    decisions: Vec<PrefixDecision>,
    max_len: usize,
    update_tx: &mpsc::Sender<UpdateMessage>,
    peer_type: PeerType,
    peer_four_byte: bool,
) -> Result<Withheld<Ipv4Addr>, PeerStalled> {
    let mut packer = UpdatePackerV4::new(peer_ip, decisions, max_len, peer_type, peer_four_byte);
    send_updates(peer_ip, &mut packer, update_tx)?;
    Ok(packer.into_withheld())
}

/// Puts `updates` on `update_tx` in order, counting each one sent. Takes no
/// UPDATE from `updates` after one fails to send.
///
/// # Errors
///
/// [`PeerStalled`] on the first that does not fit (or if the channel is
/// closed); those before it have been sent, and none after it.
#[cfg(test)]
pub(crate) fn send_updates<A: IpAddress>(
    peer_ip: IpAddr,
    updates: impl IntoIterator<Item = PackedUpdate<A>>,
    update_tx: &mpsc::Sender<UpdateMessage>,
) -> Result<(), PeerStalled> {
    for update in updates {
        match update_tx.try_send(update.message) {
            Ok(()) => crate::metrics::on_update_sent(peer_ip),
            Err(_) => return Err(PeerStalled),
        }
    }
    Ok(())
}

/// Builds batched BGP UPDATE messages for a collected set of prefix
/// decisions, without sending them: at most `limit` of them, from an
/// [`UpdatePackerV4`].
///
/// The rest is returned as [`Packed::remainder`]; packing the remainder gives
/// the UPDATEs an unlimited packing would have built after those. Apart from
/// logging withheld routes, nothing outside the return value is touched.
#[cfg(test)]
pub(crate) fn pack_updates(
    peer_ip: IpAddr,
    decisions: Vec<PrefixDecision>,
    max_len: usize,
    peer_type: PeerType,
    peer_four_byte: bool,
    limit: Option<usize>,
) -> Packed<PrefixDecision> {
    let mut packer = UpdatePackerV4::new(peer_ip, decisions, max_len, peer_type, peer_four_byte);
    let updates = packer.by_ref().take(limit.unwrap_or(usize::MAX)).collect();
    packer.finish(updates, PrefixDecision::Withdraw, |group, nlri| {
        PrefixDecision::Announce(with_nlri(&group.template, nlri))
    })
}

/// Groups decisions for an [`UpdatePacker`] one at a time, so that a caller
/// that builds its decisions in paced steps (the pump, `daemon::pump`) groups
/// each as it builds it, in the same step, instead of all of them after its
/// last reading of the clock. [`finish`](Self::finish) is linear in the number
/// of groups and encodes nothing.
pub(crate) trait Grouping {
    type Decision: OutboundDecision;
    type Group;

    /// Adds one decision. A caller gives at most one per prefix: the pump's
    /// batches come from its pending sets, which hold each prefix once; other
    /// callers (tests) go through `retain_last_per_nlri` first. RFC 7606 §5.3: a
    /// prefix appears at most once per UPDATE.
    fn push(&mut self, decision: Self::Decision);

    /// The packer for what was pushed.
    fn finish(self) -> UpdatePacker<Self::Decision, Self::Group>;
}

/// The attribute groups of a batch of IPv4 decisions, made as each is pushed.
pub(crate) struct GroupingV4 {
    peer_ip: IpAddr,
    max_len: usize,
    peer_type: PeerType,
    peer_four_byte: bool,
    withdrawals: Vec<Nlri<Ipv4Addr>>,
    groups: Vec<(V4Group, Vec<Nlri<Ipv4Addr>>)>,
    /// Group lookup by encoded attributes. A batch is usually a few groups,
    /// but a full-table dump is one per distinct attribute set (~170k for an
    /// Internet table), where a linear search made the dump quadratic.
    group_of: HashMap<Vec<u8>, usize>,
    withheld: Vec<Nlri<Ipv4Addr>>,
    /// Every prefix pushed, to check the one-per-prefix contract.
    #[cfg(test)]
    seen: HashSet<Nlri<Ipv4Addr>>,
}

impl GroupingV4 {
    pub(crate) fn new(
        peer_ip: IpAddr,
        max_len: usize,
        peer_type: PeerType,
        peer_four_byte: bool,
    ) -> Self {
        Self {
            peer_ip,
            max_len,
            peer_type,
            peer_four_byte,
            withdrawals: Vec::new(),
            groups: Vec::new(),
            group_of: HashMap::new(),
            withheld: Vec::new(),
            #[cfg(test)]
            seen: HashSet::new(),
        }
    }
}

impl Grouping for GroupingV4 {
    type Decision = PrefixDecision;
    type Group = V4Group;

    fn push(&mut self, decision: PrefixDecision) {
        #[cfg(test)]
        if let Some(nlri) = decision.nlri() {
            assert!(self.seen.insert(nlri), "{nlri} pushed twice in one batch");
        }
        match decision {
            PrefixDecision::Withdraw(nlri) => self.withdrawals.push(nlri),
            PrefixDecision::Announce(route) => {
                let attrs = route_to_attributes(&route, self.peer_type, self.peer_four_byte);
                let attr_bytes = encode_attributes(&attrs);
                let nlri = route.nlri;
                let i = if let Some(&i) = self.group_of.get(&attr_bytes) {
                    i
                } else {
                    // `attr_bytes` is the four-octet encoding, which is never
                    // shorter than what goes on the wire. Only when it leaves
                    // no room is the group worth encoding again to measure it
                    // exactly.
                    let mut base = UPDATE_FIXED_OVERHEAD + attr_bytes.len();
                    if base + MAX_NLRI_V4_LEN > self.max_len {
                        base = update_len_with_attributes(
                            &attrs,
                            session_asn_width(self.peer_four_byte),
                        );
                    }
                    let i = self.groups.len();
                    self.group_of.insert(attr_bytes, i);
                    let group = V4Group {
                        base,
                        attrs,
                        template: route,
                    };
                    self.groups.push((group, Vec::new()));
                    i
                };
                let (group, nlris) = &mut self.groups[i];
                // RFC 4271 §9.2: a route too large for one UPDATE even on its
                // own is set aside, to become a withdrawal. (Never so while
                // the estimate above leaves room for the longest NLRI.)
                if group.base + nlri_encoded_len(&nlri) > self.max_len {
                    self.withheld.push(nlri);
                } else {
                    nlris.push(nlri);
                }
            }
            PrefixDecision::NoChange => {}
        }
    }

    fn finish(mut self) -> UpdatePackerV4 {
        if !self.withheld.is_empty() {
            warn_withheld(self.peer_ip, "IPv4", self.withheld.len(), self.max_len);
            self.withdrawals.extend_from_slice(&self.withheld);
        }
        // A group whose every route was withheld sends nothing.
        self.groups.retain(|(_, nlris)| !nlris.is_empty());
        UpdatePacker {
            max_len: self.max_len,
            withdrawals: self.withdrawals.into_iter().peekable(),
            groups: self.groups.into_iter(),
            current: None,
            withheld: self.withheld,
        }
    }
}

#[cfg(test)]
impl UpdatePackerV4 {
    /// Groups `decisions` for packing.
    ///
    /// `decisions` is in the order the decisions were made; only the last one
    /// for each NLRI is sent (see [`retain_last_per_nlri`]).
    ///
    /// Announcements are grouped by identical path attributes; each group is
    /// packed into the fewest UPDATE messages that fit within `max_len`.
    /// Withdrawals are similarly batched into withdraw-only UPDATEs.
    /// Withdrawals come before announcements (conventional BGP practice).
    ///
    /// A route too large for `max_len` even on its own is not advertised
    /// (RFC 4271 §9.2) and its prefix joins the withdrawals, so the peer does
    /// not keep an earlier version of it (RFC 8654 §4). Removing attributes to
    /// make it fit (RFC 8654 §4, "attribute discard") is not done; see
    /// `RFC.md`.
    pub(crate) fn new(
        peer_ip: IpAddr,
        mut decisions: Vec<PrefixDecision>,
        max_len: usize,
        peer_type: PeerType,
        peer_four_byte: bool,
    ) -> Self {
        retain_last_per_nlri(&mut decisions);
        let mut grouping = GroupingV4::new(peer_ip, max_len, peer_type, peer_four_byte);
        for decision in decisions {
            grouping.push(decision);
        }
        grouping.finish()
    }
}

/// Outbound decision for a single IPv6 prefix after AdjRibOut processing.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PrefixDecisionV6 {
    Announce(Route<Ipv6Addr>),
    Withdraw(Nlri<Ipv6Addr>),
    NoChange,
}

/// What a per-prefix outbound decision would put on the wire, independent of
/// address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecisionKind {
    Announce,
    Withdraw,
    NoChange,
}

/// Family-agnostic view of [`PrefixDecision`] / [`PrefixDecisionV6`], so the
/// RFC 4271 §9.2.1.1 MRAI gate in `daemon/route.rs` is written once for both
/// families.
pub(crate) trait OutboundDecision {
    /// The address family's address type.
    type Addr: IpAddress;

    /// The "send nothing" decision for this family.
    const NO_CHANGE: Self;

    /// Classifies this decision.
    fn kind(&self) -> DecisionKind;

    /// The destination this decision changes at the peer, or `None` for
    /// `NoChange`.
    fn nlri(&self) -> Option<Nlri<Self::Addr>>;
}

/// Reduces a batch, given in decision order, to the last announcement or
/// withdrawal for each NLRI, and drops every `NoChange`.
///
/// RFC 4271 §3.1: a withdrawal marks a previously advertised route "as being
/// no longer available for use", and "Changing the attribute(s) of a route is
/// accomplished by advertising a replacement route". Both depend on the order
/// the peer receives them in, which packing a batch does not preserve:
/// withdrawals go first, then one run of UPDATEs per attribute set. With one
/// decision per NLRI that order cannot matter. An earlier decision is not
/// lost information: the later one was diffed against the Adj-RIB-Out the
/// earlier one left, and supersedes it.
///
/// `NoChange` supersedes nothing — the Adj-RIB-Out did not move, so an earlier
/// buffered decision still has to reach the peer.
#[cfg(test)]
fn retain_last_per_nlri<D: OutboundDecision>(decisions: &mut Vec<D>) {
    let mut seen = HashSet::with_capacity(decisions.len());
    decisions.reverse();
    decisions.retain(|d| d.nlri().is_some_and(|nlri| seen.insert(nlri)));
    decisions.reverse();
}

impl OutboundDecision for PrefixDecision {
    type Addr = Ipv4Addr;

    const NO_CHANGE: Self = Self::NoChange;

    fn kind(&self) -> DecisionKind {
        match self {
            Self::Announce(_) => DecisionKind::Announce,
            Self::Withdraw(_) => DecisionKind::Withdraw,
            Self::NoChange => DecisionKind::NoChange,
        }
    }

    fn nlri(&self) -> Option<Nlri<Ipv4Addr>> {
        match self {
            Self::Announce(route) => Some(route.nlri),
            Self::Withdraw(nlri) => Some(*nlri),
            Self::NoChange => None,
        }
    }
}

impl OutboundDecision for PrefixDecisionV6 {
    type Addr = Ipv6Addr;

    const NO_CHANGE: Self = Self::NoChange;

    fn kind(&self) -> DecisionKind {
        match self {
            Self::Announce(_) => DecisionKind::Announce,
            Self::Withdraw(_) => DecisionKind::Withdraw,
            Self::NoChange => DecisionKind::NoChange,
        }
    }

    fn nlri(&self) -> Option<Nlri<Ipv6Addr>> {
        match self {
            Self::Announce(route) => Some(route.nlri),
            Self::Withdraw(nlri) => Some(*nlri),
            Self::NoChange => None,
        }
    }
}

/// IPv6 equivalent of [`propagate_prefix`]: determines the outbound decision
/// for one IPv6 NLRI for a single peer.
///
/// `local_ipv6` is this peer's IPv6 address of ours
/// (`RibSnapshot::own_next_hop_v6`, ADR-076). For eBGP peers it must be
/// `Some` for an announcement to be generated; if `None`, eBGP routes are
/// suppressed (no next-hop to rewrite) but any previously advertised route is
/// withdrawn. The session reports that it has none when it comes up
/// (`report_own_next_hops`).
///
/// A route originated with this speaker as its next hop needs `local_ipv6` for
/// every peer type: with none there is no next hop to send, so it is not
/// advertised (RFC 4760 §3 gives the `MP_REACH_NLRI` next hop the rules of
/// `NEXT_HOP`, which RFC 4271 §6.3 requires to be "a valid IP host address").
///
/// `deferred` — see [`propagate_prefix`]'s doc comment; same semantics.
#[allow(clippy::too_many_arguments)]
pub(crate) fn propagate_prefix_v6(
    nlri: Nlri<Ipv6Addr>,
    loc_rib: &LocRib<Ipv6Addr>,
    adj_rib_out: &mut AdjRibOut<Ipv6Addr>,
    rr_clients: &HashSet<IpAddr>,
    export_policy: &Policy<Route<Ipv6Addr>>,
    peer_type: PeerType,
    local_as: u32,
    public_as: u32,
    local_ipv6: Option<Ipv6Addr>,
    treatment: NextHopTreatment,
    deferred: bool,
) -> PrefixDecisionV6 {
    match apply_verdict(
        nlri,
        export_verdict_v6(
            nlri,
            loc_rib,
            adj_rib_out,
            rr_clients,
            export_policy,
            peer_type,
            local_as,
            public_as,
            local_ipv6,
            treatment,
            deferred,
        ),
        adj_rib_out,
    ) {
        Applied::Announce(route) => PrefixDecisionV6::Announce(route),
        Applied::Withdraw(nlri) => PrefixDecisionV6::Withdraw(nlri),
        Applied::NoChange => PrefixDecisionV6::NoChange,
    }
}

/// Sends batched BGP UPDATE messages for IPv6 prefix decisions using
/// MP_REACH_NLRI / MP_UNREACH_NLRI attributes (RFC 4760): an
/// [`UpdatePackerV6`] drained by [`send_updates`], so no UPDATE is built after
/// one fails to send.
///
/// Returns the withheld prefixes.
///
/// # Errors
///
/// [`PeerStalled`] on the first channel-full error.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn flush_updates_v6(
    peer_ip: IpAddr,
    decisions: Vec<PrefixDecisionV6>,
    max_len: usize,
    update_tx: &mpsc::Sender<UpdateMessage>,
    peer_type: PeerType,
    peer_four_byte: bool,
) -> Result<Withheld<Ipv6Addr>, PeerStalled> {
    let mut packer = UpdatePackerV6::new(peer_ip, decisions, max_len, peer_type, peer_four_byte);
    send_updates(peer_ip, &mut packer, update_tx)?;
    Ok(packer.into_withheld())
}

/// An IPv6 attribute group: its framing, its MP_REACH_NLRI next hop, and its
/// attributes without MP_REACH_NLRI.
pub(crate) struct V6Group {
    framing: MpReachFraming,
    next_hop: NextHop,
    attrs: Vec<PathAttribute>,
    /// As for [`V4Group::template`].
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by the test-only `pack_updates_v6`")
    )]
    template: Route<Ipv6Addr>,
}

pub(crate) type UpdatePackerV6 = UpdatePacker<PrefixDecisionV6, V6Group>;

impl Iterator for UpdatePackerV6 {
    type Item = PackedUpdate<Ipv6Addr>;

    fn next(&mut self) -> Option<Self::Item> {
        let max_len = self.max_len;

        // ── MP_UNREACH_NLRI withdrawals ───────────────────────────────────────
        // Each MP_UNREACH_NLRI carries a batch of IPv6 NLRIs in a single UPDATE.
        // Fixed overhead: 19-byte header + 2 withdrawn_len (0) + 2 attr_len.
        if self.withdrawals.peek().is_some() {
            let mut batch: Vec<Nlri<Ipv6Addr>> = Vec::new();
            let mut batch_bytes = UPDATE_FIXED_OVERHEAD;
            // The first NLRI always goes in; later ones only if they fit (the
            // MP_UNREACH_NLRI header is paid by then).
            while let Some(nlri) = self.withdrawals.next_if(|nlri| {
                batch.is_empty() || batch_bytes + nlri_v6_encoded_len(nlri) <= max_len
            }) {
                if batch.is_empty() {
                    // MP_UNREACH_NLRI attribute header: 4 bytes
                    // (flags+type+ext-len) + 3 afi/safi.
                    batch_bytes += 4 + 3;
                }
                // Cost of this NLRI inside the MP_UNREACH_NLRI TLV.
                batch_bytes += nlri_v6_encoded_len(&nlri);
                batch.push(nlri);
            }
            packed_count::note();
            return Some(PackedUpdate {
                message: mp_unreach_v6(&batch),
                prefixes: batch,
                open: open_if(
                    self.withdrawals.peek().is_none(),
                    batch_bytes + MAX_NLRI_V6_LEN <= max_len,
                ),
            });
        }

        // ── MP_REACH_NLRI announcements ───────────────────────────────────────
        // Each group shares the same scalar path attributes + next-hop, which
        // are repeated in every UPDATE the group is split into.
        let (group, nlris) = self.current_group()?;
        let mut batch: Vec<Nlri<Ipv6Addr>> = Vec::new();
        let mut nlri_bytes = 0;
        while let Some(nlri) = nlris.next_if(|nlri| {
            batch.is_empty()
                || group
                    .framing
                    .message_len(nlri_bytes + nlri_v6_encoded_len(nlri))
                    <= max_len
        }) {
            nlri_bytes += nlri_v6_encoded_len(&nlri);
            batch.push(nlri);
        }
        // The group's last UPDATE takes its attributes; the others copy them.
        let last = nlris.peek().is_none();
        let open = open_if(
            last,
            group.framing.message_len(nlri_bytes + MAX_NLRI_V6_LEN) <= max_len,
        );
        let attributes = if last {
            std::mem::take(&mut group.attrs)
        } else {
            group.attrs.clone()
        };
        packed_count::note();
        Some(PackedUpdate {
            message: mp_reach_v6(attributes, group.next_hop, &batch),
            prefixes: batch,
            open,
        })
    }
}

/// IPv6 equivalent of [`pack_updates`]: at most `limit` UPDATEs from an
/// [`UpdatePackerV6`], and the rest as decisions.
#[cfg(test)]
pub(crate) fn pack_updates_v6(
    peer_ip: IpAddr,
    decisions: Vec<PrefixDecisionV6>,
    max_len: usize,
    peer_type: PeerType,
    peer_four_byte: bool,
    limit: Option<usize>,
) -> Packed<PrefixDecisionV6> {
    let mut packer = UpdatePackerV6::new(peer_ip, decisions, max_len, peer_type, peer_four_byte);
    let updates = packer.by_ref().take(limit.unwrap_or(usize::MAX)).collect();
    packer.finish(updates, PrefixDecisionV6::Withdraw, |group, nlri| {
        PrefixDecisionV6::Announce(with_nlri(&group.template, nlri))
    })
}

/// The attribute groups of a batch of IPv6 decisions, made as each is
/// pushed. See [`GroupingV4`].
pub(crate) struct GroupingV6 {
    peer_ip: IpAddr,
    max_len: usize,
    peer_type: PeerType,
    peer_four_byte: bool,
    withdrawals: Vec<Nlri<Ipv6Addr>>,
    groups: Vec<(V6Group, Vec<Nlri<Ipv6Addr>>)>,
    /// See `GroupingV4::group_of`. RFC 4760 §3: the next hop in
    /// MP_REACH_NLRI applies to every prefix listed in it, so it is part of
    /// what makes a group.
    group_of: HashMap<(Vec<u8>, NextHop), usize>,
    withheld: Vec<Nlri<Ipv6Addr>>,
    #[cfg(test)]
    seen: HashSet<Nlri<Ipv6Addr>>,
}

impl GroupingV6 {
    pub(crate) fn new(
        peer_ip: IpAddr,
        max_len: usize,
        peer_type: PeerType,
        peer_four_byte: bool,
    ) -> Self {
        Self {
            peer_ip,
            max_len,
            peer_type,
            peer_four_byte,
            withdrawals: Vec::new(),
            groups: Vec::new(),
            group_of: HashMap::new(),
            withheld: Vec::new(),
            #[cfg(test)]
            seen: HashSet::new(),
        }
    }
}

impl Grouping for GroupingV6 {
    type Decision = PrefixDecisionV6;
    type Group = V6Group;

    fn push(&mut self, decision: PrefixDecisionV6) {
        #[cfg(test)]
        if let Some(nlri) = decision.nlri() {
            assert!(self.seen.insert(nlri), "{nlri} pushed twice in one batch");
        }
        match decision {
            PrefixDecisionV6::Withdraw(nlri) => self.withdrawals.push(nlri),
            PrefixDecisionV6::Announce(route) => {
                let (attrs, mp_reach) =
                    route_v6_to_attributes(&route, self.peer_type, self.peer_four_byte);
                let next_hop = mp_reach.next_hop;
                let key = (encode_attributes(&attrs), next_hop);
                let nlri = route.nlri;
                let i = if let Some(&i) = self.group_of.get(&key) {
                    i
                } else {
                    // Measured with the session's AS width: AS_PATH is shorter
                    // toward a two-octet peer.
                    let framing = MpReachFraming::new(
                        &attrs,
                        next_hop,
                        session_asn_width(self.peer_four_byte),
                    );
                    let i = self.groups.len();
                    self.group_of.insert(key, i);
                    let group = V6Group {
                        framing,
                        next_hop,
                        attrs,
                        template: route,
                    };
                    self.groups.push((group, Vec::new()));
                    i
                };
                let (group, nlris) = &mut self.groups[i];
                if group.framing.message_len(nlri_v6_encoded_len(&nlri)) > self.max_len {
                    self.withheld.push(nlri);
                } else {
                    nlris.push(nlri);
                }
            }
            PrefixDecisionV6::NoChange => {}
        }
    }

    fn finish(mut self) -> UpdatePackerV6 {
        if !self.withheld.is_empty() {
            warn_withheld(self.peer_ip, "IPv6", self.withheld.len(), self.max_len);
            self.withdrawals.extend_from_slice(&self.withheld);
        }
        self.groups.retain(|(_, nlris)| !nlris.is_empty());
        UpdatePacker {
            max_len: self.max_len,
            withdrawals: self.withdrawals.into_iter().peekable(),
            groups: self.groups.into_iter(),
            current: None,
            withheld: self.withheld,
        }
    }
}

#[cfg(test)]
impl UpdatePackerV6 {
    /// IPv6 equivalent of [`UpdatePackerV4::new`], for UPDATEs using
    /// MP_REACH_NLRI / MP_UNREACH_NLRI attributes (RFC 4760).
    ///
    /// Announcements are grouped by identical path attributes and next hop;
    /// each group is packed into the fewest UPDATE messages that fit within
    /// `max_len`. Withdrawals come first as MP_UNREACH_NLRI UPDATE messages.
    /// A route too large for `max_len` even on its own is treated as for IPv4.
    pub(crate) fn new(
        peer_ip: IpAddr,
        mut decisions: Vec<PrefixDecisionV6>,
        max_len: usize,
        peer_type: PeerType,
        peer_four_byte: bool,
    ) -> Self {
        retain_last_per_nlri(&mut decisions);
        let mut grouping = GroupingV6::new(peer_ip, max_len, peer_type, peer_four_byte);
        for decision in decisions {
            grouping.push(decision);
        }
        grouping.finish()
    }
}

/// The part of an IPv6 announcement's wire length that does not depend on how
/// many prefixes it carries.
struct MpReachFraming {
    /// Everything outside the MP_REACH_NLRI attribute.
    outside: usize,
    /// The MP_REACH_NLRI value before any NLRI: AFI, SAFI, next hop and the
    /// reserved octet (RFC 4760 §3).
    value_before_nlri: usize,
}

impl MpReachFraming {
    /// Measures with the session's `asn_width`: AS_PATH is shorter toward a
    /// two-octet peer, and a route must not be withheld for a size it would
    /// not have on that wire.
    fn new(attrs: &[PathAttribute], next_hop: NextHop, asn_width: AsnWidth) -> Self {
        let outside = update_len_with_attributes(attrs, asn_width);
        let empty = encode_attributes(&[PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            next_hop,
            prefixes: vec![],
        })]);
        Self {
            outside,
            // An empty value is short, so its attribute header is 3 octets.
            value_before_nlri: empty.len() - 3,
        }
    }

    /// Length of the whole UPDATE carrying `nlri_bytes` octets of NLRI.
    fn message_len(&self, nlri_bytes: usize) -> usize {
        let value = self.value_before_nlri + nlri_bytes;
        // RFC 4271 §4.3: a value over 255 octets needs the Extended Length
        // bit and a two-octet length.
        let header = if value > 255 { 4 } else { 3 };
        self.outside + header + value
    }
}

/// An UPDATE announcing `nlris` in MP_REACH_NLRI with `attributes`.
fn mp_reach_v6(
    mut attributes: Vec<PathAttribute>,
    next_hop: NextHop,
    nlris: &[Nlri<Ipv6Addr>],
) -> UpdateMessage {
    // RFC 7606 §5.1: MP_REACH_NLRI "SHALL be encoded as the very first path
    // attribute in an UPDATE message". The session encoder enforces that on
    // the wire whatever the order here; putting it first here as well keeps
    // the message the daemon hands over in wire order (issue #310).
    attributes.insert(
        0,
        PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            next_hop,
            prefixes: nlris.iter().copied().map(Prefix::V6).collect(),
        }),
    );
    UpdateMessage {
        withdrawn: vec![],
        attributes,
        announced: vec![],
    }
}

/// An UPDATE withdrawing `nlris` in MP_UNREACH_NLRI.
fn mp_unreach_v6(nlris: &[Nlri<Ipv6Addr>]) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            prefixes: nlris.iter().copied().map(Prefix::V6).collect(),
        })],
        announced: vec![],
    }
}

/// The IPv4 unicast End-of-RIB marker.
///
/// RFC 4724 §2: the EOR for IPv4 unicast is a minimum-length UPDATE — no
/// withdrawn routes, no path attributes, no NLRI (23 octets on the wire).
/// It MUST be sent after the initial full-table dump is complete so the peer
/// knows the Adj-RIB-Out snapshot is consistent and can begin best-path
/// selection against it.
pub(crate) fn eor_ipv4() -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![],
        announced: vec![],
    }
}

/// The IPv6 unicast End-of-RIB marker.
///
/// RFC 4724 §2: for address families other than IPv4 unicast, the EOR is an
/// UPDATE carrying an empty `MP_UNREACH_NLRI` attribute for the relevant
/// `<AFI, SAFI>`.  MUST be sent after the IPv6 full-table dump (or
/// immediately on session establishment when the Loc-RIB-v6 is empty) to
/// any peer that negotiated the IPv6 unicast Multi-Protocol capability.
pub(crate) fn eor_ipv6() -> UpdateMessage {
    mp_unreach_v6(&[])
}

/// Builds the path-attribute list for an outbound IPv6 route.
///
/// `peer_type` controls attribute stripping — same rules as [`route_to_attributes`]:
/// - MED SHOULD NOT be sent to eBGP peers (RFC 4271 §5.1.4), except
///   ConfedMember peers (RFC 5065 §5.2).
/// - ORIGINATOR_ID and CLUSTER_LIST MUST be stripped for eBGP peers (RFC
///   4456 §8) — and, deliberately, for ConfedMember peers too; see
///   [`route_to_attributes`]'s doc comment for why.
///
/// The NLRI is carried in MP_REACH_NLRI (RFC 4760); the traditional
/// `NEXT_HOP` attribute is not emitted for IPv6 routes.
pub(crate) fn route_v6_to_attributes(
    route: &Route<Ipv6Addr>,
    peer_type: PeerType,
    peer_four_byte: bool,
) -> (Vec<PathAttribute>, MpReachNlri) {
    let strip_med = peer_type == PeerType::External;
    let strip_rr_metadata = matches!(peer_type, PeerType::External | PeerType::ConfedMember);
    let (wire_as_path, as4_path) = if peer_four_byte {
        ((*route.as_path).clone(), None)
    } else {
        route.as_path.downgrade_for_two_byte_peer()
    };
    let mut attrs = vec![
        PathAttribute::Origin(route.origin),
        PathAttribute::AsPath(wire_as_path),
    ];
    if let Some(lp) = route.local_pref {
        attrs.push(PathAttribute::LocalPref(lp.as_u32()));
    }
    if !strip_med && let Some(m) = route.med {
        attrs.push(PathAttribute::Med(m.as_u32()));
    }
    let rare = route.rare_or_default();
    let aggregator = egress::advertisable_aggregator(rare.aggregator);
    if !rare.communities.is_empty() {
        attrs.push(PathAttribute::Communities(rare.communities.clone()));
    }
    if !rare.large_communities.is_empty() {
        attrs.push(PathAttribute::LargeCommunities(
            rare.large_communities.clone(),
        ));
    }
    if !rare.extended_communities.is_empty() {
        attrs.push(PathAttribute::ExtendedCommunities(
            rare.extended_communities.clone(),
        ));
    }
    if rare.atomic_aggregate {
        attrs.push(PathAttribute::AtomicAggregate);
    }
    if let Some(agg) = aggregator {
        attrs.push(PathAttribute::Aggregator(agg));
    }
    if !strip_rr_metadata {
        // RFC 4456 §8: ORIGINATOR_ID and CLUSTER_LIST MUST be stripped for eBGP.
        if let Some(id) = rare.originator_id {
            attrs.push(PathAttribute::OriginatorId(id));
        }
        if !rare.cluster_list.is_empty() {
            attrs.push(PathAttribute::ClusterList(rare.cluster_list.clone()));
        }
    }
    // RFC 9234 §3: ONLY_TO_CUSTOMER is optional+transitive — forward it
    // unconditionally once set, regardless of peer type.
    if let Some(asn) = rare.otc {
        attrs.push(PathAttribute::OnlyToCustomer(asn));
    }
    // RFC 4271 §5: unrecognized transitive optional attributes — see the
    // v4 `route_to_attributes`'s comment on `unknown_attrs_to_path_attributes`.
    attrs.extend(unknown_attrs_to_path_attributes(&rare.unknown));
    push_as4_side_channel(&mut attrs, peer_four_byte, as4_path, aggregator.as_ref());
    let next_hop = route.next_hop.unwrap_or(NextHop::V6(Ipv6Addr::UNSPECIFIED));
    let mp_reach = MpReachNlri {
        afi_safi: AfiSafi::IPV6_UNICAST,
        next_hop,
        prefixes: vec![Prefix::V6(route.nlri)],
    };
    (attrs, mp_reach)
}

// ── flush_updates tests ───────────────────────────────────────────────────────

#[cfg(test)]
mod flush_updates_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use ironbgp_rib::{Route, RouteBuilder};
    use ironbgp_session::message::{MAX_LEN, UpdateMessage};
    use ironbgp_types::{AsPath, Nlri, Origin, PeerType};
    use tokio::sync::mpsc;

    use super::{PrefixDecision, flush_updates};

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn nlri(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn base_route(prefix: &str) -> Route<Ipv4Addr> {
        RouteBuilder::new(nlri(prefix), Origin::Igp, AsPath::new()).build()
    }

    /// A single announcement is sent as one UPDATE with that NLRI.
    #[test]
    fn test_flush_single_announce() {
        let route = base_route("10.0.0.0/8");
        let decisions = vec![PrefixDecision::Announce(route)];
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let msg = rx.try_recv().expect("one UPDATE expected");
        assert_eq!(msg.announced, vec![nlri("10.0.0.0/8")]);
        assert!(msg.withdrawn.is_empty());
        assert!(rx.try_recv().is_err(), "no extra messages");
    }

    /// Multiple NLRIs with identical path attributes are packed into one UPDATE.
    #[test]
    fn test_flush_same_attrs_batched_into_one_message() {
        let prefixes = ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"];
        let decisions: Vec<PrefixDecision> = prefixes
            .iter()
            .map(|p| PrefixDecision::Announce(base_route(p)))
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let msg = rx.try_recv().expect("one batched UPDATE expected");
        assert_eq!(msg.announced.len(), 3);
        assert!(rx.try_recv().is_err(), "all NLRIs in a single UPDATE");
    }

    /// Two routes with different attributes produce two separate UPDATEs.
    #[test]
    fn test_flush_different_attrs_two_messages() {
        use ironbgp_types::NextHop;

        let r1 = base_route("10.0.0.0/8");
        // r2 has a NEXT_HOP, r1 does not — different attribute set.
        let r2 = RouteBuilder::new(nlri("192.168.0.0/16"), Origin::Igp, AsPath::new())
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .build();
        let decisions = vec![PrefixDecision::Announce(r1), PrefixDecision::Announce(r2)];
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let first = rx.try_recv().expect("first UPDATE");
        let second = rx.try_recv().expect("second UPDATE");
        assert_eq!(first.announced.len(), 1);
        assert_eq!(second.announced.len(), 1);
        assert!(rx.try_recv().is_err());
    }

    /// Routes are grouped by attribute set however they interleave: each
    /// set's prefixes go in one UPDATE, sets in the order first seen.
    #[test]
    fn test_flush_interleaved_attrs_grouped_in_first_seen_order() {
        use ironbgp_types::NextHop;

        let with_nh = |p: &str| {
            RouteBuilder::new(nlri(p), Origin::Igp, AsPath::new())
                .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .build()
        };
        let decisions = vec![
            PrefixDecision::Announce(base_route("10.0.0.0/8")),
            PrefixDecision::Announce(with_nh("192.168.0.0/16")),
            PrefixDecision::Announce(base_route("172.16.0.0/12")),
            PrefixDecision::Announce(with_nh("198.51.100.0/24")),
        ];
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let first = rx.try_recv().expect("first UPDATE");
        let second = rx.try_recv().expect("second UPDATE");
        assert!(rx.try_recv().is_err());
        assert_eq!(
            first.announced,
            vec![nlri("10.0.0.0/8"), nlri("172.16.0.0/12")]
        );
        assert_eq!(
            second.announced,
            vec![nlri("192.168.0.0/16"), nlri("198.51.100.0/24")]
        );
    }

    /// A batch too large for MAX_LEN is split across multiple UPDATEs.
    #[test]
    fn test_flush_splits_when_exceeding_max_len() {
        // 1 500 /24 NLRIs with identical attrs (Origin+AsPath) exceed MAX_LEN=4096
        // in a single group, exercising the mid-loop announcement batch-flush path.
        let decisions: Vec<PrefixDecision> = (0u32..1500)
            .map(|i| {
                #[allow(clippy::cast_possible_truncation)]
                let a = (i / 256) as u8;
                #[allow(clippy::cast_possible_truncation)]
                let b = (i % 256) as u8;
                let route = RouteBuilder::new(
                    Nlri::new(Ipv4Addr::new(10, a, b, 0), 24).unwrap(),
                    Origin::Igp,
                    AsPath::new(),
                )
                .build();
                PrefixDecision::Announce(route)
            })
            .collect();

        let (tx, mut rx) = mpsc::channel(128);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );

        let mut total = 0usize;
        while let Ok(msg) = rx.try_recv() {
            use ironbgp_session::message::BgpMessage;
            let wire_len = BgpMessage::Update(msg.clone()).encode().len();
            assert!(
                wire_len <= MAX_LEN,
                "encoded message {wire_len} bytes exceeds MAX_LEN"
            );
            total += msg.announced.len();
        }
        assert_eq!(total, 1500, "all NLRIs must be sent");
    }

    /// Withdrawals are batched into a single withdraw-only UPDATE.
    #[test]
    fn test_flush_withdrawals_batched() {
        let decisions: Vec<PrefixDecision> = ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]
            .iter()
            .map(|p| PrefixDecision::Withdraw(nlri(p)))
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let msg = rx.try_recv().expect("one withdraw UPDATE expected");
        assert_eq!(msg.withdrawn.len(), 3);
        assert!(msg.announced.is_empty());
        assert!(rx.try_recv().is_err());
    }

    /// Withdrawals are sent before announcements.
    #[test]
    fn test_flush_withdrawals_before_announces() {
        let decisions = vec![
            PrefixDecision::Announce(base_route("10.0.0.0/8")),
            PrefixDecision::Withdraw(nlri("192.168.0.0/16")),
        ];
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        let first = rx.try_recv().expect("first message");
        assert!(!first.withdrawn.is_empty(), "withdraw must come first");
        let second = rx.try_recv().expect("second message");
        assert!(!second.announced.is_empty(), "announce comes second");
    }

    /// NoChange decisions produce no messages.
    #[test]
    fn test_flush_no_change_produces_nothing() {
        let decisions = vec![PrefixDecision::NoChange, PrefixDecision::NoChange];
        let (tx, mut rx) = mpsc::channel(16);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );
        assert!(rx.try_recv().is_err(), "no messages for NoChange");
    }

    /// Reports a stalled peer when the channel is full.
    #[test]
    fn test_flush_reports_stall_on_full_channel() {
        let (tx, _rx) = mpsc::channel(1);
        // Pre-fill the channel.
        tx.try_send(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        })
        .unwrap();

        let decisions = vec![PrefixDecision::Withdraw(nlri("10.0.0.0/8"))];
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_err()
        );
    }

    /// Reports a stalled peer when the channel is closed (announcement path).
    #[test]
    fn test_flush_announce_reports_stall_on_closed_channel() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let decisions = vec![PrefixDecision::Announce(base_route("10.0.0.0/8"))];
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_err()
        );
    }

    /// 1 500 withdrawals are all delivered even when they span multiple UPDATEs.
    ///
    /// 1 500 /24 NLRIs (4 bytes each) at MAX_LEN=4096 with 23-byte overhead
    /// fills more than one UPDATE, exercising the mid-loop batch-flush path.
    #[test]
    fn test_flush_withdrawal_split_delivers_all_nlris() {
        let decisions: Vec<PrefixDecision> = (0u32..1500)
            .map(|i| {
                #[allow(clippy::cast_possible_truncation)]
                let a = (i / 256) as u8;
                #[allow(clippy::cast_possible_truncation)]
                let b = (i % 256) as u8;
                PrefixDecision::Withdraw(Nlri::new(Ipv4Addr::new(10, a, b, 0), 24).unwrap())
            })
            .collect();

        let (tx, mut rx) = mpsc::channel(128);
        assert!(
            flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );

        let mut total = 0usize;
        while let Ok(msg) = rx.try_recv() {
            use ironbgp_session::message::BgpMessage;
            let wire_len = BgpMessage::Update(msg.clone()).encode().len();
            assert!(
                wire_len <= MAX_LEN,
                "withdraw UPDATE {wire_len} bytes exceeds MAX_LEN"
            );
            assert!(msg.announced.is_empty(), "withdraw batch must not announce");
            total += msg.withdrawn.len();
        }
        assert_eq!(total, 1500, "all withdrawals must be delivered");
    }

    /// Reports a stalled peer when channel is pre-filled and a mid-batch overflow flush fails.
    ///
    /// max_len = 26: fits exactly one /8 NLRI (23-byte overhead + 2 bytes = 25 ≤ 26).
    /// The second /8 NLRI triggers overflow (25 + 2 = 27 > 26) and try_send fails
    /// because the channel was pre-filled — covering the mid-batch stall exit.
    #[test]
    fn test_flush_withdrawal_mid_batch_overflow_full_channel_reports_stall() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        })
        .unwrap();
        let decisions = vec![
            PrefixDecision::Withdraw(nlri("10.0.0.0/8")),
            PrefixDecision::Withdraw(nlri("11.0.0.0/8")),
        ];
        assert!(flush_updates(TEST_PEER, decisions, 26, &tx, PeerType::External, true).is_err());
    }

    /// Reports a stalled peer when channel fills during a mid-batch announce overflow.
    ///
    /// max_len = 50: smaller than 23-byte overhead + minimal attr block + two /8 NLRIs,
    /// forcing the announcement batch to split mid-loop with a pre-filled channel.
    #[test]
    fn test_flush_announce_mid_batch_overflow_full_channel_reports_stall() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        })
        .unwrap();
        // Two identical-attrs /8 routes.  With max_len=50, the second NLRI triggers
        // an overflow try_send which fails because the channel is full.
        let decisions = vec![
            PrefixDecision::Announce(base_route("10.0.0.0/8")),
            PrefixDecision::Announce(base_route("11.0.0.0/8")),
        ];
        assert!(flush_updates(TEST_PEER, decisions, 50, &tx, PeerType::External, true).is_err());
    }

    /// `on_update_sent` fires once per real UPDATE message on the wire, not
    /// once per `flush_updates` call — a batch that splits into several
    /// messages (see `test_flush_splits_when_exceeding_max_len`) must
    /// increment the counter once per message, matching the number of
    /// messages actually received on `rx`.
    #[test]
    fn flush_updates_increments_sent_counter_once_per_actual_message() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let decisions: Vec<PrefixDecision> = (0u32..1500)
            .map(|i| {
                #[allow(clippy::cast_possible_truncation)]
                let a = (i / 256) as u8;
                #[allow(clippy::cast_possible_truncation)]
                let b = (i % 256) as u8;
                let route = RouteBuilder::new(
                    Nlri::new(Ipv4Addr::new(10, a, b, 0), 24).unwrap(),
                    Origin::Igp,
                    AsPath::new(),
                )
                .build();
                PrefixDecision::Announce(route)
            })
            .collect();

        let (tx, mut rx) = mpsc::channel(128);
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            assert!(
                flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
            );
        });

        let mut message_count = 0usize;
        while rx.try_recv().is_ok() {
            message_count += 1;
        }
        assert!(
            message_count > 1,
            "this batch must actually split into multiple UPDATE messages \
             for this test to prove anything"
        );

        let sent_total =
            snapshotter
                .snapshot()
                .into_vec()
                .into_iter()
                .find_map(|(key, _, _, value)| {
                    (key.key().name() == "ironbgpd_bgp_updates_sent_total").then_some(value)
                });
        assert_eq!(
            sent_total,
            Some(DebugValue::Counter(message_count as u64)),
            "counter must equal the real number of UPDATE messages sent, not 1 per call"
        );
    }
}

#[cfg(test)]
mod v6_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ironbgp_rib::RouteBuilder;
    use ironbgp_session::message::{MAX_LEN, PathAttribute, UpdateMessage};
    use ironbgp_types::{
        Aggregator, AsPath, Asn, Community, ExtendedCommunity, LargeCommunity, LocalPref, Med,
        NextHop, Nlri, Origin, PeerType,
    };
    use tokio::sync::mpsc;

    use super::{PrefixDecisionV6, flush_updates_v6, route_v6_to_attributes};

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn nlri6(s: &str) -> Nlri<Ipv6Addr> {
        s.parse().unwrap()
    }

    fn base_route_v6(prefix: &str) -> ironbgp_rib::Route<Ipv6Addr> {
        RouteBuilder::new(nlri6(prefix), Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build()
    }

    /// route_v6_to_attributes includes MED when set.
    #[test]
    fn test_route_v6_to_attributes_with_med() {
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .med(Med::new(100))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(attrs.iter().any(|a| matches!(a, PathAttribute::Med(100))));
    }

    /// route_v6_to_attributes includes Community when set.
    #[test]
    fn test_route_v6_to_attributes_with_community() {
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .community(Community::from(0x0001_0001u32))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::Communities(_)))
        );
    }

    /// route_v6_to_attributes includes LargeCommunities when set.
    #[test]
    fn test_route_v6_to_attributes_with_large_community() {
        let lc = LargeCommunity {
            global_administrator: 65001,
            local_data_1: 1,
            local_data_2: 2,
        };
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .large_community(lc)
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::LargeCommunities(_)))
        );
    }

    /// route_v6_to_attributes includes ExtendedCommunities when set.
    #[test]
    fn test_route_v6_to_attributes_with_extended_community() {
        let ec = ExtendedCommunity::from_bytes([0x00, 0x02, 0, 0, 0, 0, 0, 1]);
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .extended_community(ec)
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::ExtendedCommunities(_)))
        );
    }

    /// route_v6_to_attributes includes LocalPref when set.
    #[test]
    fn test_route_v6_to_attributes_with_local_pref() {
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .local_pref(LocalPref::new(200))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::LocalPref(200)))
        );
    }

    /// route_v6_to_attributes includes Aggregator when set.
    #[test]
    fn test_route_v6_to_attributes_with_aggregator() {
        let agg = Aggregator {
            asn: Asn::new(65001),
            ip: "10.0.0.1".parse().unwrap(),
        };
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .aggregator(agg)
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::Aggregator(_)))
        );
    }

    // ── IPv6 eBGP attribute stripping (findings F and G) ─────────────────────

    /// MED must be stripped for eBGP peers on the IPv6 path (RFC 4271 §5.1.4).
    #[test]
    fn test_route_v6_to_attributes_ebgp_strips_med() {
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .med(Med::new(100))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::External, true);
        assert!(
            !attrs.iter().any(|a| matches!(a, PathAttribute::Med(_))),
            "MED must be stripped for eBGP IPv6 peers (RFC 4271 §5.1.4)"
        );
    }

    /// MED must be preserved for iBGP peers on the IPv6 path.
    #[test]
    fn test_route_v6_to_attributes_ibgp_preserves_med() {
        let route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .med(Med::new(100))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs.iter().any(|a| matches!(a, PathAttribute::Med(_))),
            "MED must be preserved for iBGP IPv6 peers"
        );
    }

    /// ORIGINATOR_ID and CLUSTER_LIST must be stripped for eBGP on the IPv6 path (RFC 4456 §8).
    #[test]
    fn test_route_v6_to_attributes_ebgp_strips_rr_attributes() {
        let mut route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        route.rare_mut().originator_id = Some("1.1.1.1".parse().unwrap());
        route.rare_mut().cluster_list = vec![0x0101_0101u32];

        let (attrs, _) = route_v6_to_attributes(&route, PeerType::External, true);
        assert!(
            !attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::OriginatorId(_))),
            "ORIGINATOR_ID must be stripped for eBGP IPv6 peers (RFC 4456 §8)"
        );
        assert!(
            !attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::ClusterList(_))),
            "CLUSTER_LIST must be stripped for eBGP IPv6 peers (RFC 4456 §8)"
        );
    }

    /// ORIGINATOR_ID and CLUSTER_LIST must be preserved for iBGP on the IPv6 path.
    #[test]
    fn test_route_v6_to_attributes_ibgp_preserves_rr_attributes() {
        let mut route = RouteBuilder::new(nlri6("2001:db8::/32"), Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        route.rare_mut().originator_id = Some("1.1.1.1".parse().unwrap());
        route.rare_mut().cluster_list = vec![0x0101_0101u32];

        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::OriginatorId(_))),
            "ORIGINATOR_ID must be preserved for iBGP IPv6 peers"
        );
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::ClusterList(_))),
            "CLUSTER_LIST must be preserved for iBGP IPv6 peers"
        );
    }

    /// flush_updates_v6 reports a stalled peer when the channel is closed.
    #[test]
    fn test_flush_v6_reports_stall_on_closed_channel() {
        let (tx, rx) = mpsc::channel::<UpdateMessage>(1);
        drop(rx);
        let decisions = vec![PrefixDecisionV6::Announce(base_route_v6("2001:db8::/32"))];
        assert!(
            flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_err()
        );
    }

    /// flush_updates_v6 reports a stalled peer for withdrawals when channel is closed.
    #[test]
    fn test_flush_v6_withdrawal_reports_stall_on_closed_channel() {
        let (tx, rx) = mpsc::channel::<UpdateMessage>(1);
        drop(rx);
        let decisions = vec![PrefixDecisionV6::Withdraw(nlri6("2001:db8::/32"))];
        assert!(
            flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_err()
        );
    }

    /// Reports a stalled peer when channel fills during a mid-batch v6 withdrawal overflow.
    ///
    /// max_len = 35 fits exactly one /32 v6 NLRI (23-byte overhead + 7-byte
    /// MP_UNREACH_NLRI header + 5-byte /32 NLRI = 35).  The second NLRI triggers
    /// an overflow try_send which fails because the channel is pre-filled.
    #[test]
    fn test_flush_v6_withdrawal_mid_batch_overflow_full_channel_reports_stall() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        })
        .unwrap();
        let decisions = vec![
            PrefixDecisionV6::Withdraw(nlri6("2001:db8::/32")),
            PrefixDecisionV6::Withdraw(nlri6("2001:db8:1::/32")),
        ];
        assert!(flush_updates_v6(TEST_PEER, decisions, 35, &tx, PeerType::External, true).is_err());
    }

    /// 1 500 IPv6 withdrawals span multiple MP_UNREACH_NLRI UPDATEs.
    ///
    /// Each /32 NLRI encodes to 5 bytes; MAX_LEN=4096 with 23-byte overhead
    /// and a 7-byte MP_UNREACH_NLRI header holds ~(4096-23-7)/5 ≈ 813 NLRIs per
    /// message.  1 500 NLRIs forces at least one mid-loop batch flush.
    #[test]
    fn test_flush_v6_withdrawal_split_delivers_all_nlris() {
        use ironbgp_session::message::BgpMessage;
        let decisions: Vec<PrefixDecisionV6> = (0u32..1500)
            .map(|i| {
                let a = ((i >> 8) & 0xff) as u8;
                let b = (i & 0xff) as u8;
                let prefix: std::net::Ipv6Addr = format!("2001:{a:02x}{b:02x}::").parse().unwrap();
                PrefixDecisionV6::Withdraw(ironbgp_types::Nlri::new(prefix, 32).unwrap())
            })
            .collect();

        let (tx, mut rx) = mpsc::channel(128);
        assert!(
            flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true).is_ok()
        );

        let mut total = 0usize;
        while let Ok(msg) = rx.try_recv() {
            let wire_len = BgpMessage::Update(msg.clone()).encode().len();
            assert!(
                wire_len <= MAX_LEN,
                "v6 withdraw UPDATE {wire_len} bytes > MAX_LEN"
            );
            total += msg
                .attributes
                .iter()
                .filter_map(|a| {
                    if let PathAttribute::MpUnreachNlri(u) = a {
                        Some(u.prefixes.len())
                    } else {
                        None
                    }
                })
                .sum::<usize>();
        }
        assert_eq!(total, 1500, "all IPv6 withdrawals must be delivered");
    }

    /// route_v6_to_attributes includes AtomicAggregate when set.
    #[test]
    fn test_route_v6_to_attributes_with_atomic_aggregate() {
        use ironbgp_rib::RouteBuilder;
        let n = nlri6("2001:db8::/32");
        let route = RouteBuilder::new(n, ironbgp_types::Origin::Igp, ironbgp_types::AsPath::new())
            .atomic_aggregate()
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::Internal, true);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::AtomicAggregate)),
            "AtomicAggregate must be present when route.atomic_aggregate is true"
        );
    }

    /// route_v6_to_attributes includes As4Path when peer is two-byte-only.
    #[test]
    fn test_route_v6_to_attributes_includes_as4path_for_two_byte_peer() {
        use ironbgp_rib::RouteBuilder;
        use ironbgp_types::{AsPath, Asn};
        let n = nlri6("2001:db8::/32");
        // A 4-byte ASN triggers AS4_PATH when the peer is two-byte-only.
        let path = AsPath::from_sequence(vec![Asn::new(131_072)]); // 0x0002_0000 — four-byte
        let route = RouteBuilder::new(n, ironbgp_types::Origin::Igp, path)
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::External, false);
        assert!(
            attrs.iter().any(|a| matches!(a, PathAttribute::As4Path(_))),
            "As4Path must be present when 4-byte ASNs are downgraded for a two-byte peer"
        );
    }

    /// RFC 6793 §§3, 4.2.2: AS4_PATH must exclude AS_CONFED_SEQUENCE/
    /// AS_CONFED_SET segments — see the v4 `as4_path_excludes_confed_segments_for_two_byte_peer`
    /// test in `route_to_attributes_tests` for the full RFC citation.
    #[test]
    fn test_route_v6_to_attributes_as4path_excludes_confed_segments() {
        use ironbgp_rib::RouteBuilder;
        use ironbgp_types::{AsPath, AsPathSegment, Asn};
        let n = nlri6("2001:db8::/32");
        let path = AsPath::from_segments(vec![
            AsPathSegment::ConfedSequence(vec![Asn::new(64_512)]),
            AsPathSegment::Sequence(vec![Asn::new(131_072), Asn::new(65001)]),
        ]);
        let route = RouteBuilder::new(n, ironbgp_types::Origin::Igp, path)
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .build();
        let (attrs, _) = route_v6_to_attributes(&route, PeerType::External, false);

        let as4_asns: Vec<Asn> = attrs
            .iter()
            .find_map(|a| {
                if let PathAttribute::As4Path(p) = a {
                    Some(
                        p.segments()
                            .iter()
                            .flat_map(|s| s.asns().to_vec())
                            .collect(),
                    )
                } else {
                    None
                }
            })
            .expect("AS4_PATH must be present");
        assert!(
            !as4_asns.contains(&Asn::new(64_512)),
            "AS4_PATH must exclude AS_CONFED_SEQUENCE, got {as4_asns:?}"
        );
        assert!(
            as4_asns.contains(&Asn::new(131_072)) && as4_asns.contains(&Asn::new(65001)),
            "AS4_PATH must still carry the non-confed segment's original ASNs"
        );
    }
}

#[cfg(test)]
mod prop_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ironbgp_rib::RouteBuilder;
    use ironbgp_session::message::{BgpMessage, MAX_LEN, PathAttribute, Prefix};
    use ironbgp_types::{AsPath, NextHop, Nlri, Origin, PeerType};
    use proptest::prelude::*;
    use tokio::sync::mpsc;

    use super::{PrefixDecision, PrefixDecisionV6, flush_updates, flush_updates_v6};

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    // ── Arbitrary generators ─────────────────────────────────────────────────

    fn arb_nlri_v4() -> impl Strategy<Value = Nlri<Ipv4Addr>> {
        (any::<[u8; 4]>(), 0u8..=32u8).prop_map(|(octets, len)| {
            // Mask to the prefix length so the NLRI is well-formed.
            let addr = if len == 0 {
                Ipv4Addr::UNSPECIFIED
            } else {
                let bits = u32::from_be_bytes(octets);
                let mask = !0u32 << (32 - len);
                Ipv4Addr::from(bits & mask)
            };
            Nlri::new(addr, len).unwrap()
        })
    }

    fn arb_nlri_v6() -> impl Strategy<Value = Nlri<Ipv6Addr>> {
        (any::<[u8; 16]>(), 0u8..=128u8).prop_map(|(octets, len)| {
            let addr = if len == 0 {
                Ipv6Addr::from([0u8; 16])
            } else {
                let bits = u128::from_be_bytes(octets);
                let mask = !0u128 << (128 - len);
                Ipv6Addr::from((bits & mask).to_be_bytes())
            };
            Nlri::new(addr, len).unwrap()
        })
    }

    fn arb_decision_v4() -> impl Strategy<Value = PrefixDecision> {
        prop_oneof![
            arb_nlri_v4().prop_map(|nlri| PrefixDecision::Announce(
                RouteBuilder::new(nlri, Origin::Igp, AsPath::new()).build()
            )),
            arb_nlri_v4().prop_map(PrefixDecision::Withdraw),
            Just(PrefixDecision::NoChange),
        ]
    }

    fn arb_decision_v6() -> impl Strategy<Value = PrefixDecisionV6> {
        let nh: Ipv6Addr = "2001:db8::1".parse().unwrap();
        prop_oneof![
            arb_nlri_v6().prop_map(move |nlri| PrefixDecisionV6::Announce(
                RouteBuilder::new(nlri, Origin::Igp, AsPath::new())
                    .next_hop(NextHop::V6(nh))
                    .build()
            )),
            arb_nlri_v6().prop_map(PrefixDecisionV6::Withdraw),
            Just(PrefixDecisionV6::NoChange),
        ]
    }

    // ── Expectations ─────────────────────────────────────────────────────────
    //
    // RFC 4271 §3.1: a withdrawal or a replacement supersedes what was
    // advertised before it, so only the last decision for a prefix is owed to
    // the peer. `NoChange` changes nothing and supersedes nothing.

    /// For each NLRI, whether its last announce/withdraw was an announce.
    fn last_is_announce<A: std::hash::Hash + Eq + Copy>(
        decisions: impl Iterator<Item = Option<(A, bool)>>,
    ) -> std::collections::HashMap<A, bool> {
        decisions.flatten().collect()
    }

    fn outcome_v4(d: &PrefixDecision) -> Option<(Nlri<Ipv4Addr>, bool)> {
        match d {
            PrefixDecision::Announce(r) => Some((r.nlri, true)),
            PrefixDecision::Withdraw(n) => Some((*n, false)),
            PrefixDecision::NoChange => None,
        }
    }

    fn outcome_v6(d: &PrefixDecisionV6) -> Option<(Nlri<Ipv6Addr>, bool)> {
        match d {
            PrefixDecisionV6::Announce(r) => Some((r.nlri, true)),
            PrefixDecisionV6::Withdraw(n) => Some((*n, false)),
            PrefixDecisionV6::NoChange => None,
        }
    }

    fn ending_as<A: std::hash::Hash + Eq + Copy>(
        outcomes: std::collections::HashMap<A, bool>,
        announce: bool,
    ) -> Vec<A> {
        outcomes
            .into_iter()
            .filter_map(|(nlri, a)| (a == announce).then_some(nlri))
            .collect()
    }

    fn last_announces_v4(d: &[PrefixDecision]) -> Vec<Nlri<Ipv4Addr>> {
        ending_as(last_is_announce(d.iter().map(outcome_v4)), true)
    }

    fn last_withdraws_v4(d: &[PrefixDecision]) -> Vec<Nlri<Ipv4Addr>> {
        ending_as(last_is_announce(d.iter().map(outcome_v4)), false)
    }

    fn last_announces_v6(d: &[PrefixDecisionV6]) -> Vec<Nlri<Ipv6Addr>> {
        ending_as(last_is_announce(d.iter().map(outcome_v6)), true)
    }

    fn last_withdraws_v6(d: &[PrefixDecisionV6]) -> Vec<Nlri<Ipv6Addr>> {
        ending_as(last_is_announce(d.iter().map(outcome_v6)), false)
    }

    // ── IPv4 flush_updates properties ────────────────────────────────────────

    proptest! {
        /// No UPDATE message may exceed `max_len` bytes on the wire.
        #[test]
        fn prop_flush_updates_no_message_exceeds_max_len(
            decisions in proptest::collection::vec(arb_decision_v4(), 0..=200),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                while let Ok(msg) = rx.try_recv() {
                    let wire = BgpMessage::Update(msg).encode();
                    prop_assert!(wire.len() <= MAX_LEN,
                        "encoded UPDATE {} bytes > MAX_LEN {}", wire.len(), MAX_LEN);
                }
                Ok(())
            })?;
        }

        /// A prefix whose last decision is Announce appears in exactly one UPDATE.
        #[test]
        fn prop_flush_updates_all_announces_sent(
            decisions in proptest::collection::vec(arb_decision_v4(), 0..=100),
        ) {
            let expected_announces = last_announces_v4(&decisions);

            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                let mut sent: Vec<Nlri<Ipv4Addr>> = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    sent.extend(msg.announced);
                }
                let mut sent_sorted = sent.clone();
                let mut expected_sorted = expected_announces.clone();
                sent_sorted.sort_by_key(|n| format!("{n}"));
                expected_sorted.sort_by_key(|n| format!("{n}"));
                prop_assert_eq!(sent_sorted, expected_sorted,
                    "every announced NLRI must appear in an outbound UPDATE");
                Ok(())
            })?;
        }

        /// A prefix whose last decision is Withdraw appears in exactly one WITHDRAW.
        #[test]
        fn prop_flush_updates_all_withdrawals_sent(
            decisions in proptest::collection::vec(arb_decision_v4(), 0..=100),
        ) {
            let expected_withdrawals = last_withdraws_v4(&decisions);

            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                let mut sent: Vec<Nlri<Ipv4Addr>> = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    sent.extend(msg.withdrawn);
                }
                let mut sent_sorted = sent.clone();
                let mut expected_sorted = expected_withdrawals.clone();
                sent_sorted.sort_by_key(|n| format!("{n}"));
                expected_sorted.sort_by_key(|n| format!("{n}"));
                prop_assert_eq!(sent_sorted, expected_sorted,
                    "every withdrawn NLRI must appear in an outbound WITHDRAW");
                Ok(())
            })?;
        }
    }

    // ── IPv6 flush_updates_v6 properties ─────────────────────────────────────

    proptest! {
        /// No IPv6 UPDATE message may exceed MAX_LEN bytes on the wire.
        #[test]
        fn prop_flush_updates_v6_no_message_exceeds_max_len(
            decisions in proptest::collection::vec(arb_decision_v6(), 0..=100),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                while let Ok(msg) = rx.try_recv() {
                    let wire = BgpMessage::Update(msg).encode();
                    prop_assert!(wire.len() <= MAX_LEN,
                        "encoded IPv6 UPDATE {} bytes > MAX_LEN {}", wire.len(), MAX_LEN);
                }
                Ok(())
            })?;
        }

        /// An IPv6 prefix whose last decision is Announce appears in exactly one
        /// MP_REACH UPDATE.
        #[test]
        fn prop_flush_updates_v6_all_announces_sent(
            decisions in proptest::collection::vec(arb_decision_v6(), 0..=100),
        ) {
            let expected = last_announces_v6(&decisions);

            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                let mut sent: Vec<Nlri<Ipv6Addr>> = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    for attr in &msg.attributes {
                        if let PathAttribute::MpReachNlri(mp) = attr {
                            for p in &mp.prefixes {
                                if let Prefix::V6(nlri) = p {
                                    sent.push(*nlri);
                                }
                            }
                        }
                    }
                }
                let mut sent_sorted = sent.clone();
                let mut expected_sorted = expected.clone();
                sent_sorted.sort_by_key(|n| format!("{n}"));
                expected_sorted.sort_by_key(|n| format!("{n}"));
                prop_assert_eq!(sent_sorted, expected_sorted,
                    "every IPv6 announced NLRI must appear in an outbound MP_REACH UPDATE");
                Ok(())
            })?;
        }

        /// An IPv6 prefix whose last decision is Withdraw appears in exactly one
        /// MP_UNREACH UPDATE.
        #[test]
        fn prop_flush_updates_v6_all_withdrawals_sent(
            decisions in proptest::collection::vec(arb_decision_v6(), 0..=100),
        ) {
            let expected = last_withdraws_v6(&decisions);

            let rt = tokio::runtime::Builder::new_current_thread()
                .build().unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(512);
                let _ = flush_updates_v6(TEST_PEER, decisions, MAX_LEN, &tx, PeerType::External, true);
                let mut sent: Vec<Nlri<Ipv6Addr>> = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    for attr in &msg.attributes {
                        if let PathAttribute::MpUnreachNlri(mp) = attr {
                            for p in &mp.prefixes {
                                if let Prefix::V6(nlri) = p {
                                    sent.push(*nlri);
                                }
                            }
                        }
                    }
                }
                let mut sent_sorted = sent.clone();
                let mut expected_sorted = expected.clone();
                sent_sorted.sort_by_key(|n| format!("{n}"));
                expected_sorted.sort_by_key(|n| format!("{n}"));
                prop_assert_eq!(sent_sorted, expected_sorted,
                    "every IPv6 withdrawn NLRI must appear in an outbound MP_UNREACH UPDATE");
                Ok(())
            })?;
        }
    }
}

// ── UPDATE packer ────────────────────────────────────────────────────────────
//
// The oracle is a model peer, not the packer's own bookkeeping. Each packed
// UPDATE is encoded, checked against the size limit, decoded, and applied to
// the peer's table as RFC 4271 §3.1 describes: a prefix in WITHDRAWN ROUTES
// (or MP_UNREACH_NLRI, RFC 4760 §4) marks the route "as being no longer
// available for use", and "a replacement route with the same NLRI" replaces
// it. The expected table is computed from the generated decisions alone.
//
// Size: RFC 4271 §4.1, the Length field is "no greater than 4096"; RFC 8654
// §4, a speaker "MAY send BGP Extended Messages to a peer only if the BGP
// Extended Message Capability was received from that peer", and must then be
// able to receive "a message with a length up to and including 65,535
// octets". A route too large for the limit is not advertised and is withdrawn
// (RFC 4271 §9.2, RFC 8654 §4); the generator knows which routes those are by
// construction.
#[cfg(test)]
mod packer_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ironbgp_rib::{Route, RouteBuilder};
    use ironbgp_session::message::{
        AsnWidth, BgpMessage, MAX_LEN, MAX_LEN_EXTENDED, PathAttribute, Prefix, UpdateMessage,
    };
    use ironbgp_types::{AsPath, Community, IpAddress, NextHop, Nlri, Origin, PeerType};
    use proptest::prelude::*;

    use super::{
        OutboundDecision, Packed, PackedUpdate, PeerStalled, PrefixDecision, PrefixDecisionV6,
        eor_ipv4, eor_ipv6, flush_updates, flush_updates_v6, pack_updates, pack_updates_v6,
        packed_count,
    };
    use tokio::sync::mpsc;

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    /// What the model peer holds for a prefix: the next hop and communities
    /// it was last sent.
    type Held = (NextHop, Vec<Community>);
    type Table<A> = HashMap<Nlri<A>, Held>;

    /// How large a generated route's attributes are.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Size {
        /// A few octets of communities.
        Small,
        /// 4,000 octets of communities: fits a 4,096-octet UPDATE with room
        /// for a few prefixes, so groups split.
        Big,
        /// 4,400 octets of communities: fits only an extended message.
        Huge,
    }

    impl Size {
        fn communities(self) -> u32 {
            match self {
                Self::Small => 2,
                Self::Big => 1000,
                Self::Huge => 1100,
            }
        }

        fn fits(self, max_len: usize) -> bool {
            self != Self::Huge || max_len == MAX_LEN_EXTENDED
        }
    }

    /// One generated decision, before it is turned into a route.
    #[derive(Debug, Clone)]
    enum Spec {
        Announce {
            prefix: u16,
            marker: u16,
            size: Size,
        },
        Withdraw {
            prefix: u16,
        },
        /// Withdraws `count` prefixes from `first` on: enough to split
        /// withdrawals over several UPDATEs. They lie outside the pool the
        /// other decisions use, so they do not supersede its announcements.
        WithdrawMany {
            first: u16,
            count: u16,
        },
        NoChange,
    }

    fn communities(marker: u16, size: Size) -> Vec<Community> {
        (0..size.communities())
            .map(|i| Community::from_parts(marker, u16::try_from(i).unwrap()))
            .collect()
    }

    /// Pool of distinct prefixes, small enough that decisions repeat them.
    fn nlri_v4(i: u16) -> Nlri<Ipv4Addr> {
        let base = (10u32 << 24) | (u32::from(i) << 8);
        if i.is_multiple_of(2) {
            Nlri::new(Ipv4Addr::from(base), 24).unwrap()
        } else {
            Nlri::new(Ipv4Addr::from(base | 1), 32).unwrap()
        }
    }

    fn nlri_v6(i: u16) -> Nlri<Ipv6Addr> {
        let base = (0x2001_0db8u128 << 96) | (u128::from(i) << 80);
        if i.is_multiple_of(2) {
            Nlri::new(Ipv6Addr::from(base), 48).unwrap()
        } else {
            Nlri::new(Ipv6Addr::from(base | 1), 128).unwrap()
        }
    }

    fn next_hop_v4(marker: u16) -> NextHop {
        NextHop::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(marker).unwrap()))
    }

    fn next_hop_v6(marker: u16) -> NextHop {
        NextHop::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, marker))
    }

    fn route<A: IpAddress>(nlri: Nlri<A>, next_hop: NextHop, marker: u16, size: Size) -> Route<A> {
        communities(marker, size)
            .into_iter()
            .fold(
                RouteBuilder::new(nlri, Origin::Igp, AsPath::new()).next_hop(next_hop),
                RouteBuilder::community,
            )
            .build()
    }

    fn arb_size() -> impl Strategy<Value = Size> {
        prop_oneof![4 => Just(Size::Small), 4 => Just(Size::Big), 1 => Just(Size::Huge)]
    }

    fn arb_spec(pool: u16) -> impl Strategy<Value = Spec> {
        prop_oneof![
            6 => (0..pool, 1u16..=3, arb_size())
                .prop_map(|(prefix, marker, size)| Spec::Announce { prefix, marker, size }),
            3 => (0..pool).prop_map(|prefix| Spec::Withdraw { prefix }),
            1 => (pool..2 * pool, 0u16..1200).prop_map(|(first, count)| Spec::WithdrawMany { first, count }),
            1 => Just(Spec::NoChange),
        ]
    }

    /// The peer's table before the batch: some prefixes of the pool, each
    /// with some earlier route.
    fn arb_prior(pool: u16) -> impl Strategy<Value = Vec<(u16, u16)>> {
        proptest::collection::vec((0..3 * pool, 1u16..=3), 0..400)
    }

    fn arb_max_len() -> impl Strategy<Value = usize> {
        prop_oneof![Just(MAX_LEN), Just(MAX_LEN_EXTENDED)]
    }

    /// Everything a packing case needs: the peer's prior table, the
    /// decisions, the negotiated limit, and a message limit.
    fn arb_case() -> impl Strategy<Value = (Vec<(u16, u16)>, Vec<Spec>, usize, usize)> {
        const POOL: u16 = 400;
        (
            arb_prior(POOL),
            proptest::collection::vec(arb_spec(POOL), 0..600),
            arb_max_len(),
            0usize..12,
        )
    }

    /// The table the peer must end with: `prior`, then for each prefix the
    /// last decision about it (RFC 4271 §3.1). A route too large to send is
    /// withdrawn.
    fn expected<A: IpAddress>(
        prior: &[(u16, u16)],
        specs: &[Spec],
        max_len: usize,
        nlri: fn(u16) -> Nlri<A>,
        next_hop: fn(u16) -> NextHop,
    ) -> Table<A> {
        let mut table: Table<A> = prior
            .iter()
            .map(|&(p, m)| (nlri(p), (next_hop(m), communities(m, Size::Small))))
            .collect();
        for spec in specs {
            match *spec {
                Spec::Announce {
                    prefix,
                    marker,
                    size,
                } => {
                    if size.fits(max_len) {
                        table.insert(nlri(prefix), (next_hop(marker), communities(marker, size)));
                    } else {
                        table.remove(&nlri(prefix));
                    }
                }
                Spec::Withdraw { prefix } => {
                    table.remove(&nlri(prefix));
                }
                Spec::WithdrawMany { first, count } => {
                    for prefix in first..first + count {
                        table.remove(&nlri(prefix));
                    }
                }
                Spec::NoChange => {}
            }
        }
        table
    }

    fn decisions_v4(specs: &[Spec]) -> Vec<PrefixDecision> {
        specs
            .iter()
            .flat_map(|spec| match *spec {
                Spec::Announce {
                    prefix,
                    marker,
                    size,
                } => vec![PrefixDecision::Announce(route(
                    nlri_v4(prefix),
                    next_hop_v4(marker),
                    marker,
                    size,
                ))],
                Spec::Withdraw { prefix } => vec![PrefixDecision::Withdraw(nlri_v4(prefix))],
                Spec::WithdrawMany { first, count } => (first..first + count)
                    .map(|prefix| PrefixDecision::Withdraw(nlri_v4(prefix)))
                    .collect(),
                Spec::NoChange => vec![PrefixDecision::NoChange],
            })
            .collect()
    }

    fn decisions_v6(specs: &[Spec]) -> Vec<PrefixDecisionV6> {
        specs
            .iter()
            .flat_map(|spec| match *spec {
                Spec::Announce {
                    prefix,
                    marker,
                    size,
                } => vec![PrefixDecisionV6::Announce(route(
                    nlri_v6(prefix),
                    next_hop_v6(marker),
                    marker,
                    size,
                ))],
                Spec::Withdraw { prefix } => vec![PrefixDecisionV6::Withdraw(nlri_v6(prefix))],
                Spec::WithdrawMany { first, count } => (first..first + count)
                    .map(|prefix| PrefixDecisionV6::Withdraw(nlri_v6(prefix)))
                    .collect(),
                Spec::NoChange => vec![PrefixDecisionV6::NoChange],
            })
            .collect()
    }

    /// Puts `message` on the wire and reads it back as the peer would,
    /// failing if it is over `max_len` or does not decode cleanly.
    fn over_the_wire(message: &UpdateMessage, max_len: usize) -> Result<UpdateMessage, String> {
        let wire = BgpMessage::Update(message.clone()).encode_with(AsnWidth::Four);
        if wire.len() > max_len {
            return Err(format!("UPDATE of {} octets > {max_len}", wire.len()));
        }
        match BgpMessage::decode_with_limit_and_caps(
            &wire,
            max_len,
            AsnWidth::Four,
            PeerType::Internal,
        ) {
            Ok(BgpMessage::Update(update)) => Ok(update),
            other => Err(format!("UPDATE does not decode cleanly: {other:?}")),
        }
    }

    fn communities_of(update: &UpdateMessage) -> Vec<Community> {
        update
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::Communities(c) => Some(c.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// RFC 4271 §3.1 / §9 for an IPv4 UPDATE: withdrawals, then the routes
    /// in its NLRI, which replace any held for the same prefix. Returns the
    /// prefixes it touched.
    fn apply_v4(table: &mut Table<Ipv4Addr>, update: &UpdateMessage) -> Vec<Nlri<Ipv4Addr>> {
        for nlri in &update.withdrawn {
            table.remove(nlri);
        }
        if !update.announced.is_empty() {
            let next_hop = update
                .attributes
                .iter()
                .find_map(|a| match a {
                    PathAttribute::NextHop(nh) => Some(NextHop::V4(*nh)),
                    _ => None,
                })
                .expect("an UPDATE with NLRI carries NEXT_HOP");
            for nlri in &update.announced {
                table.insert(*nlri, (next_hop, communities_of(update)));
            }
        }
        update
            .withdrawn
            .iter()
            .chain(&update.announced)
            .copied()
            .collect()
    }

    /// The same for IPv6, carried in MP_UNREACH_NLRI and MP_REACH_NLRI
    /// (RFC 4760 §3, §4).
    fn apply_v6(table: &mut Table<Ipv6Addr>, update: &UpdateMessage) -> Vec<Nlri<Ipv6Addr>> {
        let v6 = |prefixes: &[Prefix]| -> Vec<Nlri<Ipv6Addr>> {
            prefixes
                .iter()
                .map(|p| match p {
                    Prefix::V6(nlri) => *nlri,
                    Prefix::V4(nlri) => panic!("IPv4 prefix {nlri} in an IPv6 UPDATE"),
                })
                .collect()
        };
        let mut touched = Vec::new();
        for attribute in &update.attributes {
            if let PathAttribute::MpUnreachNlri(mp) = attribute {
                for nlri in v6(&mp.prefixes) {
                    table.remove(&nlri);
                    touched.push(nlri);
                }
            }
        }
        for attribute in &update.attributes {
            if let PathAttribute::MpReachNlri(mp) = attribute {
                for nlri in v6(&mp.prefixes) {
                    table.insert(nlri, (mp.next_hop, communities_of(update)));
                    touched.push(nlri);
                }
            }
        }
        touched
    }

    /// Sends `updates` to a peer holding `table`, checking each on the way.
    fn deliver<A: IpAddress>(
        table: &mut Table<A>,
        updates: &[PackedUpdate<A>],
        max_len: usize,
        apply: fn(&mut Table<A>, &UpdateMessage) -> Vec<Nlri<A>>,
    ) -> Result<(), TestCaseError> {
        for update in updates {
            let received = over_the_wire(&update.message, max_len).map_err(TestCaseError::fail)?;
            let touched = apply(table, &received);
            prop_assert!(!touched.is_empty(), "an UPDATE that changes nothing");
            prop_assert_eq!(
                &touched,
                &update.prefixes,
                "the prefixes reported for an UPDATE must be the ones it carries"
            );
        }
        Ok(())
    }

    /// `pack(limit = k)` followed by packing its remainder gives exactly
    /// the unlimited packing, split after its first `k` UPDATEs.
    fn check_limit<D: OutboundDecision + Clone>(
        decisions: &[D],
        k: usize,
        pack: impl Fn(Vec<D>, Option<usize>) -> Packed<D>,
    ) -> Result<(), TestCaseError> {
        let all = pack(decisions.to_vec(), None);
        prop_assert!(all.remainder.is_empty());
        let first = pack(decisions.to_vec(), Some(k));
        let split = k.min(all.updates.len());
        prop_assert_eq!(&first.updates[..], &all.updates[..split]);
        prop_assert_eq!(first.remainder.is_empty(), k >= all.updates.len());
        prop_assert_eq!(&first.withheld, &all.withheld);
        let rest = pack(first.remainder, None);
        prop_assert_eq!(&rest.updates[..], &all.updates[split..]);
        prop_assert!(
            rest.withheld.0.is_empty(),
            "withheld routes are reported once"
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// The peer ends with the table the decisions imply, from UPDATEs
        /// that each fit the negotiated size, however the packing is split.
        #[test]
        fn packed_v4_updates_give_the_peer_the_decided_table(
            (prior, specs, max_len, k) in arb_case(),
        ) {
            let want = expected(&prior, &specs, max_len, nlri_v4, next_hop_v4);
            let pack = |d, limit| pack_updates(TEST_PEER, d, max_len, PeerType::External, true, limit);
            let mut peer = expected(&prior, &[], max_len, nlri_v4, next_hop_v4);
            let first = pack(decisions_v4(&specs), Some(k));
            deliver(&mut peer, &first.updates, max_len, apply_v4)?;
            let rest = pack(first.remainder, None);
            deliver(&mut peer, &rest.updates, max_len, apply_v4)?;
            prop_assert_eq!(peer, want);
        }

        #[test]
        fn packed_v6_updates_give_the_peer_the_decided_table(
            (prior, specs, max_len, k) in arb_case(),
        ) {
            let want = expected(&prior, &specs, max_len, nlri_v6, next_hop_v6);
            let pack = |d, limit| pack_updates_v6(TEST_PEER, d, max_len, PeerType::External, true, limit);
            let mut peer = expected(&prior, &[], max_len, nlri_v6, next_hop_v6);
            let first = pack(decisions_v6(&specs), Some(k));
            deliver(&mut peer, &first.updates, max_len, apply_v6)?;
            let rest = pack(first.remainder, None);
            deliver(&mut peer, &rest.updates, max_len, apply_v6)?;
            prop_assert_eq!(peer, want);
        }

        #[test]
        fn a_v4_limit_takes_a_prefix_of_the_unlimited_packing(
            (_prior, specs, max_len, k) in arb_case(),
        ) {
            check_limit(&decisions_v4(&specs), k, |d, limit| {
                pack_updates(TEST_PEER, d, max_len, PeerType::External, true, limit)
            })?;
        }

        #[test]
        fn a_v6_limit_takes_a_prefix_of_the_unlimited_packing(
            (_prior, specs, max_len, k) in arb_case(),
        ) {
            check_limit(&decisions_v6(&specs), k, |d, limit| {
                pack_updates_v6(TEST_PEER, d, max_len, PeerType::External, true, limit)
            })?;
        }
    }

    // ── Resources ────────────────────────────────────────────────────────────
    //
    // A flush builds UPDATEs only as it sends them: when the channel refuses
    // one, no further UPDATE is built. Building the whole batch first held
    // every UPDATE of a full-table dump in memory, each with its own copy of
    // the group's attributes, under the daemon's write lock.

    /// Many UPDATEs' worth of IPv4 decisions: withdrawals and one attribute
    /// group that splits.
    fn many_updates_v4() -> Vec<PrefixDecision> {
        let withdrawals = (400..2400).map(|i| PrefixDecision::Withdraw(nlri_v4(i)));
        let announcements = (0..400)
            .map(|i| PrefixDecision::Announce(route(nlri_v4(i), next_hop_v4(1), 1, Size::Big)));
        withdrawals.chain(announcements).collect()
    }

    fn many_updates_v6() -> Vec<PrefixDecisionV6> {
        let withdrawals = (400..2400).map(|i| PrefixDecisionV6::Withdraw(nlri_v6(i)));
        let announcements = (0..400)
            .map(|i| PrefixDecisionV6::Announce(route(nlri_v6(i), next_hop_v6(1), 1, Size::Big)));
        withdrawals.chain(announcements).collect()
    }

    /// UPDATEs built while `f` runs on this thread.
    fn built_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
        let before = packed_count::get();
        let out = f();
        (out, packed_count::get() - before)
    }

    /// A channel of `capacity` with `queued` UPDATEs already in it.
    fn channel(
        capacity: usize,
        queued: usize,
    ) -> (mpsc::Sender<UpdateMessage>, mpsc::Receiver<UpdateMessage>) {
        let (tx, rx) = mpsc::channel(capacity);
        for _ in 0..queued {
            tx.try_send(eor_ipv4()).unwrap();
        }
        (tx, rx)
    }

    #[test]
    fn a_v4_flush_builds_no_update_after_the_channel_refuses_one() {
        let (all, _) = built_during(|| {
            pack_updates(
                TEST_PEER,
                many_updates_v4(),
                MAX_LEN,
                PeerType::External,
                true,
                None,
            )
        });
        assert!(all.updates.len() > 20, "the batch must need many UPDATEs");
        for (capacity, queued, built) in [(1, 1, 1), (4, 0, 5)] {
            let (tx, _rx) = channel(capacity, queued);
            let (sent, n) = built_during(|| {
                flush_updates(
                    TEST_PEER,
                    many_updates_v4(),
                    MAX_LEN,
                    &tx,
                    PeerType::External,
                    true,
                )
            });
            assert_eq!(sent, Err(PeerStalled));
            assert_eq!(n, built, "capacity {capacity}, {queued} queued");
        }
    }

    #[test]
    fn a_v6_flush_builds_no_update_after_the_channel_refuses_one() {
        let (all, _) = built_during(|| {
            pack_updates_v6(
                TEST_PEER,
                many_updates_v6(),
                MAX_LEN,
                PeerType::External,
                true,
                None,
            )
        });
        assert!(all.updates.len() > 20, "the batch must need many UPDATEs");
        for (capacity, queued, built) in [(1, 1, 1), (4, 0, 5)] {
            let (tx, _rx) = channel(capacity, queued);
            let (sent, n) = built_during(|| {
                flush_updates_v6(
                    TEST_PEER,
                    many_updates_v6(),
                    MAX_LEN,
                    &tx,
                    PeerType::External,
                    true,
                )
            });
            assert_eq!(sent, Err(PeerStalled));
            assert_eq!(n, built, "capacity {capacity}, {queued} queued");
        }
    }

    /// A withheld route the limit leaves out is still reported, so the
    /// caller can forget it now, and is owed to the peer as a withdrawal.
    #[test]
    fn a_withheld_route_left_out_by_the_limit_is_a_withdrawal_in_the_remainder() {
        let huge = route(nlri_v4(1), next_hop_v4(1), 1, Size::Huge);
        let decisions = vec![
            PrefixDecision::Withdraw(nlri_v4(0)),
            PrefixDecision::Announce(huge),
        ];
        let packed = pack_updates(
            TEST_PEER,
            decisions,
            MAX_LEN,
            PeerType::External,
            true,
            Some(0),
        );
        assert!(packed.updates.is_empty());
        assert_eq!(packed.withheld.0, vec![nlri_v4(1)]);
        let remainder: Vec<_> = packed
            .remainder
            .iter()
            .map(|d| (d.kind(), d.nlri()))
            .collect();
        assert_eq!(
            remainder,
            vec![
                (super::DecisionKind::Withdraw, Some(nlri_v4(0))),
                (super::DecisionKind::Withdraw, Some(nlri_v4(1))),
            ]
        );
    }

    /// RFC 4724 §2: the IPv4 unicast End-of-RIB is "an UPDATE message with
    /// the minimum length" (23 octets); for other families it carries only an
    /// empty MP_UNREACH_NLRI for the family.
    #[test]
    fn end_of_rib_markers() {
        assert_eq!(BgpMessage::Update(eor_ipv4()).encode().len(), 23);
        let BgpMessage::Update(v6) =
            BgpMessage::decode(&BgpMessage::Update(eor_ipv6()).encode()).expect("decodes")
        else {
            panic!("not an UPDATE");
        };
        assert!(v6.withdrawn.is_empty() && v6.announced.is_empty());
        let [PathAttribute::MpUnreachNlri(mp)] = &v6.attributes[..] else {
            panic!("only MP_UNREACH_NLRI expected: {:?}", v6.attributes);
        };
        assert_eq!(mp.afi_safi, ironbgp_types::AfiSafi::IPV6_UNICAST);
        assert!(mp.prefixes.is_empty());
    }
}

// ── IPv6 UPDATE size limits ──────────────────────────────────────────────────
//
// RFC 4271 §4.1: the Length field "MUST always be at least 19 and no greater
// than 4096". RFC 8654 §4: a speaker "MAY send BGP Extended Messages to a peer
// only if the BGP Extended Message Capability was received from that peer."
// `max_len` is that negotiated limit.
//
// Wire arithmetic used below, for a route with an empty AS_PATH and no other
// optional attribute:
//   header 19 + withdrawn-length 2 + attribute-length 2
//   + ORIGIN 4 + AS_PATH 3
//   + MP_REACH_NLRI: attribute header 4 (extended length) + AFI 2 + SAFI 1
//     + next-hop length 1 + next hop 16 or 32 + reserved 1 (RFC 4760 §3)
//   + 7 octets per /48 (length octet + 6 prefix octets, RFC 4760 §5)
// = 55 + 7n with a global next hop, 71 + 7n with global + link-local
// (RFC 2545 §3).
#[cfg(test)]
mod v6_size_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ironbgp_rib::{Route, RouteBuilder};
    use ironbgp_session::message::{
        AsnWidth, BgpMessage, MAX_LEN, MAX_LEN_EXTENDED, PathAttribute, Prefix, UpdateMessage,
    };
    use ironbgp_types::{AsPath, Asn, Community, NextHop, Nlri, Origin, PeerType};
    use proptest::prelude::*;
    use tokio::sync::mpsc;

    use super::{PrefixDecisionV6, flush_updates_v6};

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const GLOBAL: NextHop = NextHop::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    const OTHER_GLOBAL: NextHop = NextHop::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    const WITH_LINK_LOCAL: NextHop = NextHop::V6WithLinkLocal {
        global: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        link_local: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    };

    /// The `i`th distinct /48.
    fn p48(i: u32) -> Nlri<Ipv6Addr> {
        let addr = (0x2001_u128 << 112) | (u128::from(i) << 80);
        Nlri::new(Ipv6Addr::from(addr), 48).unwrap()
    }

    fn announce(range: std::ops::Range<u32>, next_hop: NextHop) -> Vec<PrefixDecisionV6> {
        range
            .map(|i| {
                let route: Route<Ipv6Addr> = RouteBuilder::new(p48(i), Origin::Igp, AsPath::new())
                    .next_hop(next_hop)
                    .build();
                PrefixDecisionV6::Announce(route)
            })
            .collect()
    }

    fn flush(
        decisions: Vec<PrefixDecisionV6>,
        max_len: usize,
        four_byte: bool,
    ) -> Vec<UpdateMessage> {
        let (tx, mut rx) = mpsc::channel(4096);
        assert!(
            flush_updates_v6(
                TEST_PEER,
                decisions,
                max_len,
                &tx,
                PeerType::External,
                four_byte
            )
            .is_ok()
        );
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    fn wire_len(msg: &UpdateMessage, width: AsnWidth) -> usize {
        BgpMessage::Update(msg.clone()).encode_with(width).len()
    }

    fn sizes(msgs: &[UpdateMessage]) -> Vec<usize> {
        msgs.iter().map(|m| wire_len(m, AsnWidth::Four)).collect()
    }

    /// Every announced prefix with the next hop and other attributes of the
    /// UPDATE carrying it. Panics if a prefix is announced twice.
    fn announced(msgs: &[UpdateMessage]) -> HashMap<Nlri<Ipv6Addr>, (NextHop, Vec<PathAttribute>)> {
        let mut out = HashMap::new();
        for msg in msgs {
            let others: Vec<PathAttribute> = msg
                .attributes
                .iter()
                .filter(|a| !matches!(a, PathAttribute::MpReachNlri(_)))
                .cloned()
                .collect();
            for attr in &msg.attributes {
                if let PathAttribute::MpReachNlri(mp) = attr {
                    assert!(!mp.prefixes.is_empty(), "empty MP_REACH_NLRI");
                    for p in &mp.prefixes {
                        let Prefix::V6(n) = p else {
                            panic!("non-IPv6 prefix {p:?}")
                        };
                        assert!(
                            out.insert(*n, (mp.next_hop, others.clone())).is_none(),
                            "{n} announced twice"
                        );
                    }
                }
            }
        }
        out
    }

    fn withdrawn(msgs: &[UpdateMessage]) -> Vec<Nlri<Ipv6Addr>> {
        msgs.iter()
            .flat_map(|m| &m.attributes)
            .filter_map(|a| match a {
                PathAttribute::MpUnreachNlri(u) => Some(&u.prefixes),
                _ => None,
            })
            .flatten()
            .map(|p| match p {
                Prefix::V6(n) => *n,
                Prefix::V4(n) => panic!("non-IPv6 prefix {n}"),
            })
            .collect()
    }

    /// 71 + 7 × 575 = 4096: a message may be exactly the maximum size.
    #[test]
    fn announcement_may_fill_the_message_exactly() {
        let msgs = flush(announce(0..575, WITH_LINK_LOCAL), MAX_LEN, true);
        assert_eq!(sizes(&msgs), vec![MAX_LEN]);
        assert_eq!(announced(&msgs).len(), 575);
    }

    /// One prefix more than the exact fit needs a second message.
    #[test]
    fn announcement_one_prefix_over_the_limit_is_split() {
        let msgs = flush(announce(0..576, WITH_LINK_LOCAL), MAX_LEN, true);
        assert_eq!(msgs.len(), 2, "{:?}", sizes(&msgs));
        assert!(sizes(&msgs).iter().all(|&s| s <= MAX_LEN));
        assert_eq!(announced(&msgs).len(), 576);
    }

    /// (4096 − 55) / 7 = 577 /48s per message, so 2,000 need four. Every
    /// message repeats the attributes and next hop (RFC 4760 §3).
    #[test]
    fn large_group_is_split_and_every_prefix_keeps_next_hop_and_attributes() {
        let msgs = flush(announce(0..2000, GLOBAL), MAX_LEN, true);
        assert_eq!(msgs.len(), 4, "{:?}", sizes(&msgs));
        assert!(
            sizes(&msgs).iter().all(|&s| s <= MAX_LEN),
            "{:?}",
            sizes(&msgs)
        );
        let sent = announced(&msgs);
        assert_eq!(sent.len(), 2000);
        for i in 0..2000 {
            let (next_hop, attrs) = &sent[&p48(i)];
            assert_eq!(*next_hop, GLOBAL);
            assert_eq!(
                *attrs,
                vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::new()),
                ]
            );
        }
    }

    /// RFC 8654: toward an Extended Message peer the limit is 65,535, which a
    /// large enough group passes too. (65535 − 55) / 7 = 9354 per message.
    #[test]
    fn large_group_is_split_at_the_extended_message_limit() {
        let msgs = flush(announce(0..20_000, GLOBAL), MAX_LEN_EXTENDED, true);
        assert_eq!(msgs.len(), 3, "{:?}", sizes(&msgs));
        assert!(sizes(&msgs).iter().all(|&s| s <= MAX_LEN_EXTENDED));
        assert_eq!(announced(&msgs).len(), 20_000);
    }

    /// Splitting must not mix the prefixes of groups with different next hops.
    #[test]
    fn split_groups_keep_their_own_next_hops() {
        let mut decisions = announce(0..1000, GLOBAL);
        decisions.extend(announce(1000..2000, OTHER_GLOBAL));
        let msgs = flush(decisions, MAX_LEN, true);
        assert!(sizes(&msgs).iter().all(|&s| s <= MAX_LEN));
        let sent = announced(&msgs);
        assert_eq!(sent.len(), 2000);
        for i in 0..2000 {
            let expected = if i < 1000 { GLOBAL } else { OTHER_GLOBAL };
            assert_eq!(sent[&p48(i)].0, expected, "prefix {i}");
        }
    }

    fn with_communities(i: u32, asns: u32, communities: u32) -> PrefixDecisionV6 {
        let path = AsPath::from_sequence((0..asns).map(|a| Asn::new(64_512 + a)).collect());
        let mut builder = RouteBuilder::new(p48(i), Origin::Igp, path).next_hop(GLOBAL);
        for c in 0..communities {
            builder = builder.community(Community::new(0xFDE8_0000 + c));
        }
        PrefixDecisionV6::Announce(builder.build())
    }

    /// RFC 4271 §9.2: when "a single route doesn't fit into the message, the
    /// BGP speaker MUST not advertise the route to its peers". RFC 8654 §4: "if
    /// the NLRI was previously advertised to that peer, it must be withdrawn
    /// from service". Routes that do fit are unaffected.
    #[test]
    fn route_too_large_for_one_message_is_not_advertised_but_withdrawn() {
        // 1,100 communities alone are 4,400 octets.
        let mut decisions = vec![with_communities(0, 0, 1100)];
        decisions.extend(announce(1..4, GLOBAL));
        decisions.push(PrefixDecisionV6::Withdraw(p48(4)));
        let msgs = flush(decisions, MAX_LEN, true);
        assert!(
            sizes(&msgs).iter().all(|&s| s <= MAX_LEN),
            "{:?}",
            sizes(&msgs)
        );
        let sent = announced(&msgs);
        assert_eq!(sent.len(), 3);
        assert!(!sent.contains_key(&p48(0)));
        let mut gone = withdrawn(&msgs);
        gone.sort_by_key(|n| n.prefix().ip());
        assert_eq!(gone, vec![p48(0), p48(4)]);
    }

    /// The same route fits within the Extended Message limit.
    #[test]
    fn route_over_4096_is_advertised_to_an_extended_message_peer() {
        let msgs = flush(vec![with_communities(0, 0, 1100)], MAX_LEN_EXTENDED, true);
        assert_eq!(announced(&msgs).len(), 1);
        assert!(withdrawn(&msgs).is_empty());
    }

    /// RFC 6793: toward a two-octet peer AS_PATH takes two octets per AS, so
    /// the size that matters is the one at the session's width. 200 ASNs and
    /// 850 communities are 3,868 octets there and 4,268 with four-octet ASNs.
    #[test]
    fn size_is_measured_at_the_peers_as_number_width() {
        let two = flush(vec![with_communities(0, 200, 850)], MAX_LEN, false);
        assert_eq!(announced(&two).len(), 1);
        assert_eq!(wire_len(&two[0], AsnWidth::Two), 3868);

        let four = flush(vec![with_communities(0, 200, 850)], MAX_LEN, true);
        assert!(announced(&four).is_empty());
        assert_eq!(withdrawn(&four), vec![p48(0)]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// For groups large enough to need several messages, under either
        /// limit: nothing exceeds it, each prefix is announced once with its
        /// own next hop, and a group is not split more than it has to be.
        #[test]
        fn prop_large_v6_groups_respect_the_limit(
            groups in proptest::collection::vec(0u32..2500, 3),
            extended in any::<bool>(),
        ) {
            let max_len = if extended { MAX_LEN_EXTENDED } else { MAX_LEN };
            let hops = [GLOBAL, OTHER_GLOBAL, WITH_LINK_LOCAL];
            let mut decisions = Vec::new();
            let mut expected = HashMap::new();
            let mut next = 0;
            let mut expected_messages = 0;
            for (&count, hop) in groups.iter().zip(hops) {
                decisions.extend(announce(next..next + count, hop));
                expected.extend((next..next + count).map(|i| (p48(i), hop)));
                next += count;
                let overhead = if hop == WITH_LINK_LOCAL { 71 } else { 55 };
                expected_messages += (count as usize).div_ceil((max_len - overhead) / 7);
            }

            let msgs = flush(decisions, max_len, true);
            prop_assert!(sizes(&msgs).iter().all(|&s| s <= max_len), "{:?}", sizes(&msgs));
            prop_assert_eq!(msgs.len(), expected_messages);
            let sent: HashMap<_, _> = announced(&msgs)
                .into_iter()
                .map(|(n, (hop, _))| (n, hop))
                .collect();
            prop_assert_eq!(sent, expected);
        }
    }
}

// ── AS_TRANS / AS4_PATH (RFC 6793 §4) ────────────────────────────────────────
#[cfg(test)]
mod route_to_attributes_tests {
    use std::net::Ipv4Addr;

    use ironbgp_rib::RouteBuilder;
    use ironbgp_session::message::PathAttribute;
    use ironbgp_types::{AsPath, Asn, NextHop, Nlri, Origin, PeerType};

    use super::route_to_attributes;

    fn nlri(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn route_with_asns(asns: Vec<Asn>) -> ironbgp_rib::Route<Ipv4Addr> {
        RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, AsPath::from_sequence(asns))
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .build()
    }

    fn as_path_asns(attrs: &[PathAttribute]) -> Vec<Asn> {
        attrs
            .iter()
            .find_map(|a| {
                if let PathAttribute::AsPath(p) = a {
                    Some(p.clone())
                } else {
                    None
                }
            })
            .expect("AS_PATH must be present")
            .segments()
            .iter()
            .flat_map(|s| s.asns().to_vec())
            .collect()
    }

    fn as4_path_asns(attrs: &[PathAttribute]) -> Option<Vec<Asn>> {
        attrs.iter().find_map(|a| {
            if let PathAttribute::As4Path(p) = a {
                Some(
                    p.segments()
                        .iter()
                        .flat_map(|s| s.asns().to_vec())
                        .collect(),
                )
            } else {
                None
            }
        })
    }

    /// 2-byte-only peer with all-2-byte ASNs: no AS_TRANS substitution, no AS4_PATH.
    #[test]
    fn two_byte_asns_to_two_byte_peer_no_trans_no_as4_path() {
        let route = route_with_asns(vec![Asn::new(65001), Asn::new(65002)]);
        let attrs = route_to_attributes(&route, PeerType::External, false);

        let asns = as_path_asns(&attrs);
        assert!(
            !asns.contains(&Asn::TRANS),
            "no AS_TRANS for all-2-byte path"
        );
        assert!(asns.contains(&Asn::new(65001)));

        assert!(
            as4_path_asns(&attrs).is_none(),
            "no AS4_PATH when no substitution occurred"
        );
    }

    /// 4-byte ASN sent to 2-byte-only peer: AS_TRANS substituted in AS_PATH;
    /// original ASN preserved in AS4_PATH (RFC 6793 §4).
    #[test]
    fn four_byte_asn_to_two_byte_peer_inserts_trans_and_as4_path() {
        let route = route_with_asns(vec![Asn::new(65001), Asn::new(131_072)]);
        let attrs = route_to_attributes(&route, PeerType::External, false);

        let wire_asns = as_path_asns(&attrs);
        assert!(
            wire_asns.contains(&Asn::TRANS),
            "AS_TRANS must replace 4-byte ASN in AS_PATH"
        );
        assert!(
            !wire_asns.contains(&Asn::new(131_072)),
            "original 4-byte ASN must not appear in wire AS_PATH"
        );

        let as4_asns =
            as4_path_asns(&attrs).expect("AS4_PATH must be present for 2-byte-only peer");
        assert!(
            as4_asns.contains(&Asn::new(131_072)),
            "original 4-byte ASN must be preserved in AS4_PATH"
        );
    }

    /// 4-byte ASN sent to 4-byte-capable peer: no substitution, no AS4_PATH.
    #[test]
    fn four_byte_asn_to_four_byte_peer_no_trans_no_as4_path() {
        let route = route_with_asns(vec![Asn::new(65001), Asn::new(131_072)]);
        let attrs = route_to_attributes(&route, PeerType::External, true);

        let wire_asns = as_path_asns(&attrs);
        assert!(
            !wire_asns.contains(&Asn::TRANS),
            "no AS_TRANS for 4-byte-capable peer"
        );
        assert!(
            wire_asns.contains(&Asn::new(131_072)),
            "original 4-byte ASN preserved"
        );

        assert!(
            as4_path_asns(&attrs).is_none(),
            "no AS4_PATH for 4-byte-capable peer"
        );
    }

    /// AS4_PATH must appear as the last attribute so 2-byte speakers that don't
    /// understand it can skip it without affecting earlier well-known attributes.
    #[test]
    fn as4_path_is_last_attribute_for_two_byte_peer() {
        let route = route_with_asns(vec![Asn::new(131_072)]);
        let attrs = route_to_attributes(&route, PeerType::External, false);
        assert!(
            matches!(attrs.last(), Some(PathAttribute::As4Path(_))),
            "AS4_PATH must be the last attribute"
        );
    }

    /// RFC 6793 §4.2.2: "except for the case where all of the AS path
    /// information is composed of mappable four-octet AS numbers only. In
    /// this case, the NEW BGP speaker MUST NOT send the AS4_PATH attribute."
    /// A four-byte ASN that lives only in a confederation segment is absent
    /// from the (confed-stripped) AS4_PATH, so nothing non-mappable remains
    /// to preserve and no AS4_PATH may be sent.
    #[test]
    fn no_as4_path_when_the_only_four_byte_asn_is_in_a_confed_segment() {
        use ironbgp_types::AsPathSegment;
        let path = AsPath::from_segments(vec![
            AsPathSegment::ConfedSequence(vec![Asn::new(131_072)]),
            AsPathSegment::Sequence(vec![Asn::new(65001)]),
        ]);
        let route = RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, path)
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .build();
        let attrs = route_to_attributes(&route, PeerType::External, false);
        assert!(as4_path_asns(&attrs).is_none(), "{attrs:?}");
    }

    /// RFC 6793 §4.2.2: a non-mappable aggregating AS needs AS4_AGGREGATOR
    /// ("MUST use"), a mappable one must not get it ("MUST NOT be sent"),
    /// and a four-octet peer never gets it (§4.1).
    #[test]
    fn as4_aggregator_only_for_non_mappable_aggregator_toward_two_byte_peer() {
        let build = |asn: u32| {
            RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, AsPath::new())
                .aggregator(ironbgp_types::Aggregator {
                    asn: Asn::new(asn),
                    ip: Ipv4Addr::new(10, 0, 0, 9),
                })
                .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .build()
        };
        let has_as4_agg = |attrs: &[PathAttribute]| {
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::As4Aggregator { .. }))
        };
        let wide = route_to_attributes(&build(131_072), PeerType::External, false);
        assert!(wide.contains(&PathAttribute::As4Aggregator {
            asn: 131_072,
            bgp_id: Ipv4Addr::new(10, 0, 0, 9),
        }));
        assert!(!has_as4_agg(&route_to_attributes(
            &build(65001),
            PeerType::External,
            false
        )));
        assert!(!has_as4_agg(&route_to_attributes(
            &build(131_072),
            PeerType::External,
            true
        )));
    }

    /// RFC 6793 §§3, 4.2.2: AS_CONFED_SEQUENCE/AS_CONFED_SET "are declared
    /// invalid for the AS4_PATH attribute and MUST NOT be included." A route
    /// relayed toward a `ConfedMember` peer can carry a leading
    /// ConfedSequence (RFC 5065 §4.1(b)); if that same route is later
    /// downgraded for a two-byte peer, AS4_PATH must exclude the confed
    /// segment while the wire AS_PATH keeps it (downgraded to AS_TRANS for
    /// the four-byte ASN inside it).
    #[test]
    fn as4_path_excludes_confed_segments_for_two_byte_peer() {
        use ironbgp_types::AsPathSegment;
        let path = AsPath::from_segments(vec![
            AsPathSegment::ConfedSequence(vec![Asn::new(64_512)]),
            AsPathSegment::Sequence(vec![Asn::new(131_072), Asn::new(65001)]),
        ]);
        let route = RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, path)
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .build();
        let attrs = route_to_attributes(&route, PeerType::External, false);

        // Wire AS_PATH keeps the confed segment (downgraded: no four-byte
        // ASNs in it here, so it's untouched) plus AS_TRANS for the 4-byte ASN.
        let wire_asns = as_path_asns(&attrs);
        assert!(
            wire_asns.contains(&Asn::new(64_512)),
            "wire AS_PATH must keep the confed segment's ASN"
        );
        assert!(
            wire_asns.contains(&Asn::TRANS),
            "wire AS_PATH must substitute AS_TRANS for the 4-byte ASN"
        );

        // AS4_PATH must NOT contain the confed segment's ASN at all.
        let as4_asns = as4_path_asns(&attrs).expect("AS4_PATH must be present");
        assert!(
            !as4_asns.contains(&Asn::new(64_512)),
            "AS4_PATH must exclude AS_CONFED_SEQUENCE (RFC 6793 §§3, 4.2.2), got {as4_asns:?}"
        );
        assert!(
            as4_asns.contains(&Asn::new(131_072)) && as4_asns.contains(&Asn::new(65001)),
            "AS4_PATH must still carry the non-confed segment's original ASNs"
        );
    }

    /// RFC 6793 §4.2.2 through both address families' attribute builders:
    /// what AS4_PATH carries, if anything, for each mix of confederation and
    /// public segments with mappable and non-mappable ASNs (issue #109).
    #[test]
    fn as4_path_content_in_both_builders() {
        use ironbgp_types::AsPathSegment::{ConfedSequence, Sequence};
        let asns = |v: &[u32]| v.iter().copied().map(Asn::new).collect::<Vec<_>>();
        let seq = |v: &[u32]| Sequence(asns(v));
        let cseq = |v: &[u32]| ConfedSequence(asns(v));

        // (route AS_PATH, expected AS4_PATH segments)
        let cases = [
            // Mixed, four-octet member and public ASNs.
            (
                vec![cseq(&[200_000]), seq(&[131_072, 65001])],
                Some(vec![seq(&[131_072, 65001])]),
            ),
            // Confederation segments only.
            (vec![cseq(&[200_000, 65010])], None),
            // Only the member ASN is non-mappable.
            (vec![cseq(&[200_000]), seq(&[65001])], None),
            // Everything mappable.
            (vec![cseq(&[65010]), seq(&[65001])], None),
        ];
        for (path, want) in cases {
            let want = want.map(AsPath::from_segments);
            let path = AsPath::from_segments(path);
            let v4 = RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, path.clone()).build();
            let v6 = RouteBuilder::new(
                "2001:db8::/32".parse::<Nlri<std::net::Ipv6Addr>>().unwrap(),
                Origin::Igp,
                path.clone(),
            )
            .build();
            for attrs in [
                route_to_attributes(&v4, PeerType::ConfedMember, false),
                super::route_v6_to_attributes(&v6, PeerType::ConfedMember, false).0,
            ] {
                let as4 = attrs.iter().find_map(|a| match a {
                    PathAttribute::As4Path(p) => Some(p),
                    _ => None,
                });
                assert_eq!(as4, want.as_ref(), "AS4_PATH for {path}");
                // The two-octet AS_PATH keeps its confederation segments.
                assert!(
                    attrs.contains(&PathAttribute::AsPath(path.downgrade_for_two_byte_peer().0)),
                    "{attrs:?}"
                );
            }
        }
    }

    /// All-4-byte path sent to 2-byte peer: every ASN becomes AS_TRANS, all
    /// original ASNs are recoverable from AS4_PATH.
    #[test]
    fn all_four_byte_asns_to_two_byte_peer_full_trans_substitution() {
        let asns = vec![Asn::new(131_072), Asn::new(262_144), Asn::new(393_216)];
        let route = route_with_asns(asns.clone());
        let attrs = route_to_attributes(&route, PeerType::External, false);

        let wire_asns = as_path_asns(&attrs);
        assert!(
            wire_asns.iter().all(|&a| a == Asn::TRANS),
            "every wire ASN must be AS_TRANS when all ASNs are 4-byte"
        );

        let as4_asns = as4_path_asns(&attrs).expect("AS4_PATH must be present");
        assert_eq!(
            as4_asns, asns,
            "AS4_PATH must preserve all original 4-byte ASNs in order"
        );
    }

    /// RFC 4271 §5: an unrecognized transitive optional attribute stored on
    /// a route must be re-forwarded with the Optional and Transitive flags
    /// set — ironbgp-session's own encoder then sets the Partial bit
    /// when it sees this exact flag combination on a `PathAttribute::Unknown`.
    #[test]
    fn unrecognized_transitive_attribute_is_forwarded_with_optional_transitive_flags() {
        use ironbgp_types::UnknownAttribute;

        let route = RouteBuilder::new(
            nlri("10.0.0.0/8"),
            Origin::Igp,
            AsPath::from_sequence(vec![Asn::new(65001)]),
        )
        .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .unknown_attribute(UnknownAttribute::new(200, vec![0xDE, 0xAD]))
        .build();

        let attrs = route_to_attributes(&route, PeerType::External, true);
        let unknown = attrs
            .iter()
            .find_map(|a| match a {
                PathAttribute::Unknown {
                    flags,
                    type_code,
                    value,
                } => Some((*flags, *type_code, value.clone())),
                _ => None,
            })
            .expect("PathAttribute::Unknown must be present in outbound attributes");
        assert_eq!(
            unknown.0,
            0x80 | 0x40,
            "Optional and Transitive bits must both be set"
        );
        assert_eq!(unknown.1, 200);
        assert_eq!(unknown.2, vec![0xDE, 0xAD]);
    }
}

#[cfg(test)]
mod propagate_tests {
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ironbgp_policy::{
        Accept, ActionSequence, AddCommunity, AnyCondition, DefaultAction, Policy, RemoveCommunity,
        Term,
    };
    use ironbgp_rib::{AdjRibOut, LocRib, PeerId, RouteBuilder};
    use ironbgp_types::{AsPath, Community, NextHop, Nlri, Origin, PeerType};

    use super::{PrefixDecision, PrefixDecisionV6, propagate_prefix, propagate_prefix_v6};

    fn peer(ip: &str) -> PeerId {
        PeerId::from(ip.parse::<Ipv4Addr>().unwrap())
    }

    fn nlri4(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn nlri6(s: &str) -> Nlri<Ipv6Addr> {
        s.parse().unwrap()
    }

    fn route_v4(n: Nlri<Ipv4Addr>) -> ironbgp_rib::Route<Ipv4Addr> {
        RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .peer_type(PeerType::External)
            .build()
    }

    fn route_v6(n: Nlri<Ipv6Addr>) -> ironbgp_rib::Route<Ipv6Addr> {
        RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(PeerType::External)
            .build()
    }

    /// RFC 4271 §5.1.3 forbids a peer's own address only on "a route originated
    /// by a BGP speaker". For one that "is not locally originated" the speaker
    /// "SHOULD NOT modify the NEXT_HOP" sent to an internal peer.
    #[test]
    fn a_learned_routes_next_hop_is_kept_even_when_it_is_the_peers() {
        let n = nlri4("203.0.113.0/24");
        let destination = peer("10.0.0.3");
        let next_hop = NextHop::V4(Ipv4Addr::new(10, 0, 0, 3));
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            peer("10.0.0.2"),
            RouteBuilder::new(n, Origin::Igp, AsPath::new())
                .next_hop(next_hop)
                .peer_type(PeerType::External)
                .build(),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut AdjRibOut::new(destination, PeerType::Internal),
            &HashSet::new(),
            &accept_policy(),
            PeerType::Internal,
            65001,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );

        let PrefixDecision::Announce(route) = decision else {
            panic!("expected an announcement, got {decision:?}");
        };
        assert_eq!(route.next_hop, Some(next_hop));
    }

    fn accept_policy() -> Policy<ironbgp_rib::Route<Ipv4Addr>> {
        Policy::new(DefaultAction::Accept)
    }

    fn accept_policy_v6() -> Policy<ironbgp_rib::Route<Ipv6Addr>> {
        Policy::new(DefaultAction::Accept)
    }

    fn reject_policy_v6() -> Policy<ironbgp_rib::Route<Ipv6Addr>> {
        Policy::new(DefaultAction::Reject)
    }

    // ── propagate_prefix ─────────────────────────────────────────────────────

    /// Split-horizon Withdraw: when the best route came from the target peer and
    /// there was a previously advertised route, propagate_prefix must withdraw it.
    #[test]
    fn test_propagate_prefix_split_horizon_withdraw() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(src, route_v4(n), &ironbgp_rib::oracle::AlwaysReachable);

        // adj_rib_out for the same source peer — split-horizon applies.
        let mut adj_out = AdjRibOut::new(src, PeerType::External);

        // Pre-advertise the route so withdraw() returns Some.
        adj_out.insert(route_v4(n));

        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecision::Withdraw(_)),
            "split-horizon must produce Withdraw when route was previously advertised"
        );
    }

    // ── propagate_prefix_v6 ──────────────────────────────────────────────────

    /// Split-horizon Withdraw (v6): same as above for IPv6.
    #[test]
    fn test_propagate_prefix_v6_split_horizon_withdraw() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, route_v6(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(src, PeerType::External);
        adj_out.insert(route_v6(n));

        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::Withdraw(_)),
            "split-horizon must produce Withdraw for v6 when route was previously advertised"
        );
    }

    /// Regression guard for the IPv6 export-policy gap: `propagate_prefix_v6`
    /// used to take no `export_policy` parameter at all, so a Reject policy
    /// had no effect on IPv6 UPDATEs. A rejecting policy must suppress the
    /// announcement (NoChange, since nothing was previously advertised).
    #[test]
    fn test_propagate_prefix_v6_reject_policy_suppresses_announcement() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, route_v6(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);

        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &reject_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::NoChange),
            "a rejecting export policy must suppress the v6 announcement, not send it"
        );
    }

    /// Regression guard for the IPv6 export-policy gap: a previously
    /// announced route must be withdrawn once the export policy starts
    /// rejecting it (e.g. an operator flips `export_default` to reject, or
    /// an RFC 9234 OTC-propagation-block term now matches).
    #[test]
    fn test_propagate_prefix_v6_reject_policy_withdraws_previously_announced() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, route_v6(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);

        // First call with an accepting policy: Announce, recorded in AdjRibOut.
        let first = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(matches!(first, PrefixDecisionV6::Announce(_)));

        // Second call with a rejecting policy: must withdraw the route it
        // previously announced, not silently leave it advertised.
        let second = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &reject_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(second, PrefixDecisionV6::Withdraw(_)),
            "a route must be withdrawn once the export policy starts rejecting it"
        );
    }

    /// NoChange (v6): inserting the same route twice yields NoChange on the second call.
    #[test]
    fn test_propagate_prefix_v6_no_change_when_route_unchanged() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, route_v6(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);

        // First call: Announce.
        let _ = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );

        // Second call with same best route: NoChange.
        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::NoChange),
            "re-propagating the same route must produce NoChange"
        );
    }

    /// Filtered(Some) (v6): iBGP split horizon evicts a previously stored route.
    #[test]
    fn test_propagate_prefix_v6_ibgp_filtered_with_eviction() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let ibgp_dest = peer("10.0.0.3");

        // Route comes from an iBGP peer.
        let ibgp_route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(PeerType::Internal)
            .build();

        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(
            src,
            ibgp_route.clone(),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        // adj_rib_out for an iBGP peer — iBGP split horizon applies.
        let mut adj_out = AdjRibOut::new(ibgp_dest, PeerType::Internal);

        // Pre-seed adj_rib_out by forcing a direct insert (bypassing propagate),
        // so that AdjRibOut::insert later returns Filtered(Some(_)).
        let seed_route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(PeerType::External) // eBGP type passes the filter
            .build();
        adj_out.insert(seed_route);

        // Now propagate with an iBGP-sourced route → AdjRibOut::insert returns
        // Filtered(Some(prev)) because peer_type == Internal on both sides.
        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::Internal,
            65001,
            65001,
            None,
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::Withdraw(_)),
            "iBGP split-horizon with evicted route must produce Withdraw"
        );
    }

    /// Filtered(None) (v6): iBGP split horizon with no previous entry → NoChange.
    #[test]
    fn test_propagate_prefix_v6_ibgp_filtered_no_prior_entry() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let ibgp_dest = peer("10.0.0.3");

        let ibgp_route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(PeerType::Internal)
            .build();

        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, ibgp_route, &ironbgp_rib::oracle::AlwaysReachable);

        // Empty adj_rib_out for an iBGP peer → Filtered(None).
        let mut adj_out = AdjRibOut::new(ibgp_dest, PeerType::Internal);

        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::Internal,
            65001,
            65001,
            None,
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::NoChange),
            "iBGP split-horizon with no prior entry must produce NoChange"
        );
    }

    // ── RFC 1997 well-known community enforcement ───────────────────────────
    //
    // NO_ADVERTISE: "MUST NOT be advertised to other BGP peers" — blocks
    // every peer, internal or external.
    // NO_EXPORT / NO_EXPORT_SUBCONFED: "MUST NOT be advertised outside a BGP
    // confederation boundary" / "MUST NOT be advertised to external BGP
    // peers" — this project has no confederation-member `PeerType` (see
    // TODO.md item 22's RFC 5065 gap), so a stand-alone AS's confederation
    // boundary collapses to its own AS boundary: both block eBGP only,
    // leaving iBGP unaffected.

    fn route_v4_with_community(
        n: Nlri<Ipv4Addr>,
        c: ironbgp_types::Community,
    ) -> ironbgp_rib::Route<Ipv4Addr> {
        RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .peer_type(PeerType::External)
            .community(c)
            .build()
    }

    fn route_v6_with_community(
        n: Nlri<Ipv6Addr>,
        c: ironbgp_types::Community,
    ) -> ironbgp_rib::Route<Ipv6Addr> {
        RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(PeerType::External)
            .community(c)
            .build()
    }

    #[test]
    fn test_propagate_prefix_no_advertise_suppresses_ebgp_announcement() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v4_with_community(n, ironbgp_types::Community::NO_ADVERTISE),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecision::NoChange),
            "RFC 1997: NO_ADVERTISE must suppress advertisement to an eBGP peer"
        );
    }

    #[test]
    fn test_propagate_prefix_no_advertise_suppresses_ibgp_announcement() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v4_with_community(n, ironbgp_types::Community::NO_ADVERTISE),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let mut adj_out = AdjRibOut::new(dest, PeerType::Internal);
        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::Internal,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecision::NoChange),
            "RFC 1997: NO_ADVERTISE must suppress advertisement to an iBGP peer too"
        );
    }

    #[test]
    fn test_propagate_prefix_no_export_suppresses_ebgp_but_allows_ibgp() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");

        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v4_with_community(n, ironbgp_types::Community::NO_EXPORT),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let ebgp_dest = peer("10.0.0.3");
        let mut ebgp_adj_out = AdjRibOut::new(ebgp_dest, PeerType::External);
        let ebgp_decision = propagate_prefix(
            n,
            &loc_rib,
            &mut ebgp_adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ebgp_decision, PrefixDecision::NoChange),
            "RFC 1997: NO_EXPORT must suppress advertisement to an eBGP peer"
        );

        let ibgp_dest = peer("10.0.0.4");
        let mut ibgp_adj_out = AdjRibOut::new(ibgp_dest, PeerType::Internal);
        let ibgp_decision = propagate_prefix(
            n,
            &loc_rib,
            &mut ibgp_adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::Internal,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ibgp_decision, PrefixDecision::Announce(_)),
            "RFC 1997: NO_EXPORT must not suppress advertisement to an iBGP peer"
        );
    }

    #[test]
    fn test_propagate_prefix_no_export_subconfed_suppresses_ebgp_but_allows_ibgp() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");

        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v4_with_community(n, ironbgp_types::Community::NO_EXPORT_SUBCONFED),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let ebgp_dest = peer("10.0.0.3");
        let mut ebgp_adj_out = AdjRibOut::new(ebgp_dest, PeerType::External);
        let ebgp_decision = propagate_prefix(
            n,
            &loc_rib,
            &mut ebgp_adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ebgp_decision, PrefixDecision::NoChange),
            "RFC 1997: NO_EXPORT_SUBCONFED must suppress advertisement to an eBGP peer"
        );

        let ibgp_dest = peer("10.0.0.4");
        let mut ibgp_adj_out = AdjRibOut::new(ibgp_dest, PeerType::Internal);
        let ibgp_decision = propagate_prefix(
            n,
            &loc_rib,
            &mut ibgp_adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::Internal,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ibgp_decision, PrefixDecision::Announce(_)),
            "RFC 1997: NO_EXPORT_SUBCONFED must not suppress advertisement to an iBGP peer"
        );
    }

    /// A route already advertised must be withdrawn once it starts carrying
    /// a suppressing community (e.g. an operator or import policy tags it
    /// NO_ADVERTISE reactively) — suppression must behave like a rejecting
    /// export policy, not merely block the first announcement.
    #[test]
    fn test_propagate_prefix_no_advertise_withdraws_previously_announced() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");

        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(src, route_v4(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        let first = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(matches!(first, PrefixDecision::Announce(_)));

        // Best route now carries NO_ADVERTISE.
        loc_rib.insert(
            src,
            route_v4_with_community(n, ironbgp_types::Community::NO_ADVERTISE),
            &ironbgp_rib::oracle::AlwaysReachable,
        );
        let second = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(second, PrefixDecision::Withdraw(_)),
            "RFC 1997: a previously advertised route must be withdrawn once NO_ADVERTISE applies"
        );
    }

    #[test]
    fn test_propagate_prefix_v6_no_advertise_suppresses_ebgp_announcement() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v6_with_community(n, ironbgp_types::Community::NO_ADVERTISE),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecisionV6::NoChange),
            "RFC 1997: NO_ADVERTISE must suppress v6 advertisement to an eBGP peer"
        );
    }

    #[test]
    fn test_propagate_prefix_v6_no_export_suppresses_ebgp_but_allows_ibgp() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");

        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v6_with_community(n, ironbgp_types::Community::NO_EXPORT),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let ebgp_dest = peer("10.0.0.3");
        let mut ebgp_adj_out = AdjRibOut::new(ebgp_dest, PeerType::External);
        let ebgp_decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut ebgp_adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ebgp_decision, PrefixDecisionV6::NoChange),
            "RFC 1997: NO_EXPORT must suppress v6 advertisement to an eBGP peer"
        );

        let ibgp_dest = peer("10.0.0.4");
        let mut ibgp_adj_out = AdjRibOut::new(ibgp_dest, PeerType::Internal);
        let ibgp_decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut ibgp_adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::Internal,
            65001,
            65001,
            None,
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(ibgp_decision, PrefixDecisionV6::Announce(_)),
            "RFC 1997: NO_EXPORT must not suppress v6 advertisement to an iBGP peer"
        );
    }

    // ── RFC 1997 / RFC 8642 ordering: suppression reflects post-policy state ───
    //
    // RFC 8642 (Policy Behavior for Well-Known BGP Communities) confirms
    // operators routinely add/remove/replace well-known communities via
    // export policy ("set"/"add"/"delete community" directives). Since
    // `is_export_suppressed()` is checked after `export_policy.evaluate()`
    // mutates the route, it must reflect communities *as policy leaves
    // them*, not the pre-policy state from Loc-RIB — otherwise an operator
    // couldn't use policy to either impose or lift a well-known-community
    // restriction.

    /// A policy that unconditionally adds `NO_ADVERTISE` and accepts must
    /// suppress the announcement, even though the Loc-RIB route never
    /// carried the community itself.
    #[test]
    fn test_propagate_prefix_export_policy_added_no_advertise_suppresses_announcement() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");

        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(src, route_v4(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut policy: Policy<ironbgp_rib::Route<Ipv4Addr>> = Policy::new(DefaultAction::Accept);
        policy.add_term(Term::new(
            AnyCondition,
            ActionSequence::new()
                .then(AddCommunity::new(Community::NO_ADVERTISE))
                .then(Accept),
        ));

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &policy,
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecision::NoChange),
            "RFC 8642: a NO_ADVERTISE community added by export policy must suppress \
             the announcement, not just one already present on the Loc-RIB route"
        );
    }

    /// A policy that removes `NO_EXPORT` before accepting must allow the
    /// announcement to an eBGP peer, even though the Loc-RIB route carried
    /// the community — suppression must reflect policy's final say, not the
    /// pre-policy attribute set.
    #[test]
    fn test_propagate_prefix_export_policy_removes_no_export_allows_ebgp_announcement() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");

        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(
            src,
            route_v4_with_community(n, Community::NO_EXPORT),
            &ironbgp_rib::oracle::AlwaysReachable,
        );

        let mut policy: Policy<ironbgp_rib::Route<Ipv4Addr>> = Policy::new(DefaultAction::Accept);
        policy.add_term(Term::new(
            AnyCondition,
            ActionSequence::new()
                .then(RemoveCommunity::new(Community::NO_EXPORT))
                .then(Accept),
        ));

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &policy,
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            false,
        );
        assert!(
            matches!(decision, PrefixDecision::Announce(_)),
            "RFC 8642: removing NO_EXPORT via export policy must lift the RFC 1997 \
             suppression, since the check reflects post-policy communities"
        );
    }

    // ── RFC 4724 §4.1 selection-deferral gate ────────────────────────────────

    /// `deferred = true` must suppress what would otherwise be an Announce,
    /// and must leave `adj_rib_out` completely untouched — nothing is
    /// written until the gate genuinely opens (see `daemon/deferral.rs`).
    #[test]
    fn test_propagate_prefix_deferred_suppresses_announce_and_leaves_adj_rib_out_untouched() {
        let n = nlri4("10.0.0.0/8");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        loc_rib.insert(src, route_v4(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        assert_eq!(adj_out.len(), 0, "precondition: nothing advertised yet");

        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            true, // deferred
        );
        assert!(
            matches!(decision, PrefixDecision::NoChange),
            "deferred must return NoChange even though this would otherwise Announce"
        );
        assert_eq!(
            adj_out.len(),
            0,
            "deferred must not write anything to adj_rib_out"
        );
        assert!(adj_out.get(&n).is_none());
    }

    /// `deferred = true` must suppress what would otherwise be a Withdraw,
    /// and must leave the previously-advertised entry in `adj_rib_out`
    /// exactly as it was.
    #[test]
    fn test_propagate_prefix_deferred_suppresses_withdraw_and_leaves_adj_rib_out_untouched() {
        let n = nlri4("10.0.0.0/8");
        let dest = peer("10.0.0.3");
        // Empty Loc-RIB — the route has since been withdrawn upstream, which
        // would normally produce PrefixDecision::Withdraw.
        let loc_rib: LocRib<Ipv4Addr> = LocRib::new();

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        adj_out.insert(route_v4(n));
        assert_eq!(adj_out.len(), 1, "precondition: previously advertised");

        let decision = propagate_prefix(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy(),
            PeerType::External,
            65001,
            65001,
            Ipv4Addr::new(10, 1, 0, 1),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            true, // deferred
        );
        assert!(
            matches!(decision, PrefixDecision::NoChange),
            "deferred must return NoChange even though this would otherwise Withdraw"
        );
        assert_eq!(
            adj_out.len(),
            1,
            "deferred must not remove the previously-advertised entry"
        );
        assert!(adj_out.get(&n).is_some());
    }

    /// IPv6 counterpart: deferred suppresses Announce, adj_rib_out_v6 untouched.
    #[test]
    fn test_propagate_prefix_v6_deferred_suppresses_announce_and_leaves_adj_rib_out_untouched() {
        let n = nlri6("2001:db8::/32");
        let src = peer("10.0.0.2");
        let dest = peer("10.0.0.3");
        let mut loc_rib: LocRib<Ipv6Addr> = LocRib::new();
        loc_rib.insert(src, route_v6(n), &ironbgp_rib::oracle::AlwaysReachable);

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        assert_eq!(adj_out.len(), 0);

        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            true, // deferred
        );
        assert!(matches!(decision, PrefixDecisionV6::NoChange));
        assert_eq!(adj_out.len(), 0);
        assert!(adj_out.get(&n).is_none());
    }

    /// IPv6 counterpart: deferred suppresses Withdraw, adj_rib_out_v6 untouched.
    #[test]
    fn test_propagate_prefix_v6_deferred_suppresses_withdraw_and_leaves_adj_rib_out_untouched() {
        let n = nlri6("2001:db8::/32");
        let dest = peer("10.0.0.3");
        let loc_rib: LocRib<Ipv6Addr> = LocRib::new();

        let mut adj_out = AdjRibOut::new(dest, PeerType::External);
        adj_out.insert(route_v6(n));
        assert_eq!(adj_out.len(), 1);

        let decision = propagate_prefix_v6(
            n,
            &loc_rib,
            &mut adj_out,
            &HashSet::new(),
            &accept_policy_v6(),
            PeerType::External,
            65001,
            65001,
            Some("2001:db8::ff".parse().unwrap()),
            ironbgp_rib::next_hop::NextHopTreatment::from(false),
            true, // deferred
        );
        assert!(matches!(decision, PrefixDecisionV6::NoChange));
        assert_eq!(adj_out.len(), 1);
        assert!(adj_out.get(&n).is_some());
    }
}

/// RFC 7607 §2: "A BGP speaker MUST NOT originate or propagate a route with an
/// AS number of zero in the AS_PATH, AS4_PATH, AGGREGATOR, or AS4_AGGREGATOR
/// attributes" (issue #111), and RFC 9774 §3 on sets (issue #110). Ingress
/// rejects such routes, so these cases reach the Loc-RIB only from a non-wire
/// source.
#[cfg(test)]
mod egress_rules_tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ironbgp_policy::{DefaultAction, Policy};
    use ironbgp_rib::{AdjRibOut, LocRib, PeerId, Route, RouteBuilder, oracle::AlwaysReachable};
    use ironbgp_session::message::PathAttribute;
    use ironbgp_types::{Aggregator, AsPath, Asn, IpAddress, NextHop, Nlri, Origin, PeerType};

    use super::{
        PrefixDecision, PrefixDecisionV6, propagate_prefix, propagate_prefix_v6,
        route_to_attributes, route_v6_to_attributes,
    };

    fn peer(n: u8) -> PeerId {
        PeerId::from(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)))
    }

    fn n4() -> Nlri<Ipv4Addr> {
        "203.0.113.0/24".parse().unwrap()
    }

    fn n6() -> Nlri<Ipv6Addr> {
        "2001:db8::/32".parse().unwrap()
    }

    fn route<A: IpAddress>(nlri: Nlri<A>, asns: &[u32]) -> Route<A> {
        let path = AsPath::from_sequence(asns.iter().copied().map(Asn::new).collect());
        RouteBuilder::new(nlri, Origin::Igp, path)
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .build()
    }

    /// Advertise `first`, replace it with `second`, and return both decisions.
    fn advertise_then_replace_v4(
        peer_type: PeerType,
        first: Route<Ipv4Addr>,
        second: Route<Ipv4Addr>,
    ) -> (PrefixDecision, PrefixDecision) {
        let mut loc_rib = LocRib::new();
        let mut out = AdjRibOut::new(peer(3), peer_type);
        let policy = Policy::new(DefaultAction::Accept);
        let mut send = |r: Route<Ipv4Addr>| {
            loc_rib.insert(peer(2), r, &AlwaysReachable);
            propagate_prefix(
                n4(),
                &loc_rib,
                &mut out,
                &HashSet::new(),
                &policy,
                peer_type,
                65001,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                ironbgp_rib::next_hop::NextHopTreatment::from(false),
                false,
            )
        };
        (send(first), send(second))
    }

    fn advertise_then_replace_v6(
        peer_type: PeerType,
        first: Route<Ipv6Addr>,
        second: Route<Ipv6Addr>,
    ) -> (PrefixDecisionV6, PrefixDecisionV6) {
        let mut loc_rib = LocRib::new();
        let mut out = AdjRibOut::new(peer(3), peer_type);
        let policy = Policy::new(DefaultAction::Accept);
        let mut send = |r: Route<Ipv6Addr>| {
            loc_rib.insert(peer(2), r, &AlwaysReachable);
            propagate_prefix_v6(
                n6(),
                &loc_rib,
                &mut out,
                &HashSet::new(),
                &policy,
                peer_type,
                65001,
                65001,
                Some("2001:db8::ff".parse().unwrap()),
                ironbgp_rib::next_hop::NextHopTreatment::from(false),
                false,
            )
        };
        (send(first), send(second))
    }

    /// Not advertised, and a previously advertised route is withdrawn rather
    /// than left standing.
    #[test]
    fn as_zero_in_as_path_is_never_advertised() {
        for peer_type in [PeerType::External, PeerType::ConfedMember] {
            let (first, second) = advertise_then_replace_v4(
                peer_type,
                route(n4(), &[65002]),
                route(n4(), &[65002, 0]),
            );
            assert!(matches!(first, PrefixDecision::Announce(_)), "{first:?}");
            assert!(matches!(second, PrefixDecision::Withdraw(_)), "{second:?}");

            let (first, second) = advertise_then_replace_v6(
                peer_type,
                route(n6(), &[65002]),
                route(n6(), &[0, 65002]),
            );
            assert!(matches!(first, PrefixDecisionV6::Announce(_)), "{first:?}");
            assert!(
                matches!(second, PrefixDecisionV6::Withdraw(_)),
                "{second:?}"
            );

            let (_, only) =
                advertise_then_replace_v4(peer_type, route(n4(), &[0]), route(n4(), &[0]));
            assert!(matches!(only, PrefixDecision::NoChange), "{only:?}");
        }
    }

    /// RFC 9774 §3: no UPDATE containing a set is sent. The judgement is on
    /// the path as it would go out: AS_CONFED_SET is stripped toward a
    /// genuine external peer (RFC 5065 §5.3) and the route is then fine to
    /// send, but not toward a confederation member.
    #[test]
    fn sets_are_judged_on_the_path_that_would_be_sent() {
        use ironbgp_types::AsPathSegment::{ConfedSet, Sequence, Set};
        let with = |segments: Vec<ironbgp_types::AsPathSegment>| {
            RouteBuilder::new(n4(), Origin::Igp, AsPath::from_segments(segments))
                .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .build()
        };
        let seq = || Sequence(vec![Asn::new(65002)]);
        let set = || with(vec![seq(), Set(vec![Asn::new(65003)])]);
        let confed_set = || with(vec![ConfedSet(vec![Asn::new(65010)]), seq()]);

        for peer_type in [
            PeerType::External,
            PeerType::Internal,
            PeerType::ConfedMember,
        ] {
            let (first, second) = advertise_then_replace_v4(peer_type, with(vec![seq()]), set());
            // iBGP split horizon does not apply: the source is eBGP.
            assert!(matches!(first, PrefixDecision::Announce(_)), "{first:?}");
            assert!(matches!(second, PrefixDecision::Withdraw(_)), "{second:?}");
        }
        for peer_type in [PeerType::Internal, PeerType::ConfedMember] {
            let (_, second) = advertise_then_replace_v4(peer_type, with(vec![seq()]), confed_set());
            assert!(matches!(second, PrefixDecision::Withdraw(_)), "{second:?}");
        }
        let (_, external) =
            advertise_then_replace_v4(PeerType::External, with(vec![seq()]), confed_set());
        match external {
            PrefixDecision::NoChange => {}
            PrefixDecision::Announce(r) => assert!(!r.as_path.contains_as_set(), "{r:?}"),
            PrefixDecision::Withdraw(_) => panic!("stripped path is advertisable"),
        }
    }

    /// AGGREGATOR is informational (RFC 7606 §7.7 discards a malformed one),
    /// so the route is sent without it — and without an AS4_AGGREGATOR.
    #[test]
    fn as_zero_aggregator_is_omitted_by_both_builders() {
        let agg = Aggregator {
            asn: Asn::ZERO,
            ip: Ipv4Addr::new(10, 0, 0, 9),
        };
        let v4 = RouteBuilder::new(n4(), Origin::Igp, AsPath::new())
            .aggregator(agg)
            .build();
        let v6 = RouteBuilder::new(n6(), Origin::Igp, AsPath::new())
            .aggregator(agg)
            .build();
        for four_byte in [false, true] {
            for attrs in [
                route_to_attributes(&v4, PeerType::External, four_byte),
                route_v6_to_attributes(&v6, PeerType::External, four_byte).0,
            ] {
                assert!(
                    !attrs.iter().any(|a| matches!(
                        a,
                        PathAttribute::Aggregator(_) | PathAttribute::As4Aggregator { .. }
                    )),
                    "{attrs:?}"
                );
            }
        }
    }
}

// ── IPv4 routes too large for one UPDATE (issue #222) ────────────────────────
#[cfg(test)]
mod v4_size_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use ironbgp_rib::{Route, RouteBuilder};
    use ironbgp_session::message::{
        AsnWidth, BgpMessage, MAX_LEN, MAX_LEN_EXTENDED, UpdateMessage, encode_attributes,
    };
    use ironbgp_types::{Aggregator, AsPath, Asn, Community, Nlri, Origin, PeerType};
    use proptest::prelude::*;
    use tokio::sync::mpsc;

    use super::{
        PrefixDecision, UPDATE_FIXED_OVERHEAD, Withheld, flush_updates, route_to_attributes,
    };

    const TEST_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn nlri(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn route(prefix: &str, asns: u32, communities: u32) -> Route<Ipv4Addr> {
        let path = AsPath::from_sequence((0..asns).map(|a| Asn::new(64_512 + a)).collect());
        let mut builder = RouteBuilder::new(nlri(prefix), Origin::Igp, path);
        for c in 0..communities {
            builder = builder.community(Community::new(0xFDE8_0000 + c));
        }
        builder.build()
    }

    fn flush(
        routes: Vec<Route<Ipv4Addr>>,
        max_len: usize,
        four_byte: bool,
    ) -> (Vec<UpdateMessage>, Withheld<Ipv4Addr>) {
        let decisions = routes.into_iter().map(PrefixDecision::Announce).collect();
        let (tx, mut rx) = mpsc::channel(64);
        let withheld = flush_updates(
            TEST_PEER,
            decisions,
            max_len,
            &tx,
            PeerType::External,
            four_byte,
        )
        .unwrap();
        (
            std::iter::from_fn(|| rx.try_recv().ok()).collect(),
            withheld,
        )
    }

    fn wire_len(msg: &UpdateMessage, width: AsnWidth) -> usize {
        BgpMessage::Update(msg.clone()).encode_with(width).len()
    }

    /// 23 fixed + ORIGIN 4 + empty AS_PATH 3 + COMMUNITIES 4 + 4 × 1015 + a /8
    /// of 2 = 4096.
    #[test]
    fn a_route_may_fill_the_message_exactly_and_no_more() {
        let (msgs, withheld) = flush(vec![route("10.0.0.0/8", 0, 1015)], MAX_LEN, true);
        assert_eq!(wire_len(&msgs[0], AsnWidth::Four), MAX_LEN);
        assert!(withheld.0.is_empty());

        // The same attributes with a /16, one octet more.
        let (msgs, withheld) = flush(vec![route("10.1.0.0/16", 0, 1015)], MAX_LEN, true);
        assert_eq!(withheld.0, [nlri("10.1.0.0/16")]);
        assert_eq!(msgs.len(), 1, "only the withdrawal");
        assert_eq!(msgs[0].withdrawn, [nlri("10.1.0.0/16")]);
        assert!(msgs[0].announced.is_empty());
    }

    /// Prefixes sharing attributes are judged one by one, and the rest of the
    /// batch is unaffected.
    #[test]
    fn only_the_prefixes_that_do_not_fit_are_withheld() {
        let routes = vec![
            route("10.0.0.0/8", 0, 1015),
            route("10.1.0.0/16", 0, 1015),
            route("192.0.2.0/24", 0, 0),
        ];
        let (msgs, withheld) = flush(routes, MAX_LEN, true);
        assert_eq!(withheld.0, [nlri("10.1.0.0/16")]);
        let announced: Vec<_> = msgs.iter().flat_map(|m| m.announced.clone()).collect();
        assert_eq!(announced.len(), 2, "{announced:?}");
        assert!(msgs.iter().all(|m| wire_len(m, AsnWidth::Four) <= MAX_LEN));
        assert_eq!(msgs[0].withdrawn, [nlri("10.1.0.0/16")]);
    }

    #[test]
    fn the_same_route_fits_an_extended_message_peer() {
        let (msgs, withheld) = flush(vec![route("10.1.0.0/16", 0, 1100)], MAX_LEN_EXTENDED, true);
        assert!(withheld.0.is_empty());
        assert_eq!(msgs[0].announced.len(), 1);
    }

    /// RFC 6793: 200 ASNs and 850 communities fit a two-octet session and not a
    /// four-octet one.
    #[test]
    fn size_is_measured_at_the_peers_as_number_width() {
        let (msgs, withheld) = flush(vec![route("10.0.0.0/8", 200, 850)], MAX_LEN, false);
        assert!(withheld.0.is_empty());
        assert!(wire_len(&msgs[0], AsnWidth::Two) <= MAX_LEN);

        let (_, withheld) = flush(vec![route("10.0.0.0/8", 200, 850)], MAX_LEN, true);
        assert_eq!(withheld.0, [nlri("10.0.0.0/8")]);
    }

    proptest! {
        /// `flush_updates` measures a group exactly only when the four-octet
        /// encoding leaves no room, which is sound only if that encoding is
        /// never the shorter one, whatever the session's AS number width.
        #[test]
        fn prop_four_octet_encoding_bounds_the_wire_length(
            asns in proptest::collection::vec(any::<u32>(), 0..300),
            aggregator in proptest::option::of(any::<u32>()),
            four_byte in any::<bool>(),
        ) {
            let path = AsPath::from_sequence(asns.into_iter().map(Asn::new).collect());
            let mut builder = RouteBuilder::new(nlri("10.0.0.0/8"), Origin::Igp, path);
            if let Some(asn) = aggregator {
                builder = builder.aggregator(Aggregator {
                    asn: Asn::new(asn),
                    ip: Ipv4Addr::new(192, 0, 2, 9),
                });
            }
            let attributes = route_to_attributes(&builder.build(), PeerType::External, four_byte);
            let estimate = UPDATE_FIXED_OVERHEAD + encode_attributes(&attributes).len();
            let msg = UpdateMessage { withdrawn: vec![], attributes, announced: vec![] };
            let width = if four_byte { AsnWidth::Four } else { AsnWidth::Two };
            prop_assert!(wire_len(&msg, width) <= estimate);
        }
    }
}

/// The Adj-RIB-Out shares one `Arc<AsPath>` between stored routes with equal
/// paths. That is storage only: the UPDATEs built from what it stores must be
/// the bytes they were before the sharing.
#[cfg(test)]
mod shared_as_path_wire_tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use ironbgp_policy::{DefaultAction, Policy};
    use ironbgp_rib::{AdjRibOut, LocRib, PeerId, Route, RouteBuilder, oracle::AlwaysReachable};
    use ironbgp_session::message::{AsnWidth, BgpMessage, MAX_LEN};
    use ironbgp_types::{AsPath, AsPathSegment, Asn, NextHop, Nlri, Origin, PeerType};

    use super::{PrefixDecision, pack_updates, propagate_prefix};

    const LOCAL_AS: u32 = 65001;
    const DEST: &str = "192.0.2.2";
    const LOCAL_NEXT_HOP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// The UPDATEs this fixed export produced before `AdjRibOut` shared
    /// `AS_PATH`s: recorded from `main` at 5e34e4f, each message hex-encoded,
    /// sorted (the packer's message order is not part of the contract).
    ///
    /// Read against RFC 4271 §4.3, each is: marker, length, type 2, no
    /// withdrawn routes, then `ORIGIN` IGP (`40 01 01 00`), `AS_PATH` with one
    /// `AS_SEQUENCE` of four-octet ASNs starting with 65001 (`fde9`), and
    /// `NEXT_HOP` 192.0.2.1 (`40 03 04 c0000201`); no `LOCAL_PREF` toward an
    /// external peer (§5.1.5). The NLRI are 198.18.0.0/15 on 65001 65003, its
    /// confederation segment gone (RFC 5065 §4.1 (c)(1)); 100.64.0.0/10 on
    /// 65001 65004 65005; and the three prefixes on 65001 65002 in one UPDATE.
    const BEFORE: &[&str] = &[
        "ffffffffffffffffffffffffffffffff003202000000184001010040020a02020000fde90000fdeb400304c00002010fc612",
        "ffffffffffffffffffffffffffffffff0036020000001c4001010040020e02030000fde90000fdec0000fded400304c00002010a6440",
        "ffffffffffffffffffffffffffffffff003c02000000184001010040020a02020000fde90000fdea400304c000020118cb007118cb007219cb007300",
    ];

    fn nlri(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn learned(n: &str, path: Arc<AsPath>, from: PeerType, next_hop: [u8; 4]) -> Route<Ipv4Addr> {
        RouteBuilder::with_shared_as_path(nlri(n), Origin::Igp, path)
            .next_hop(NextHop::V4(Ipv4Addr::from(next_hop)))
            .peer_type(from)
            .build()
    }

    /// One eBGP export of a small table: three prefixes on one shared path, one
    /// learned from a confederation peer with an `AS_CONFED_SEQUENCE`, and one on
    /// another path. Returns the hex of every UPDATE built from the routes the
    /// Adj-RIB-Out stores, as the pump builds them, sorted; and the table.
    fn export() -> (Vec<String>, AdjRibOut<Ipv4Addr>, Vec<Nlri<Ipv4Addr>>) {
        let ebgp = PeerId::from("198.51.100.1".parse::<Ipv4Addr>().unwrap());
        let confed = PeerId::from("10.1.1.1".parse::<Ipv4Addr>().unwrap());
        let one = Arc::new(AsPath::from_sequence(vec![Asn::new(65002)]));
        let routes = [
            (
                ebgp,
                learned(
                    "203.0.113.0/24",
                    Arc::clone(&one),
                    PeerType::External,
                    [198, 51, 100, 1],
                ),
            ),
            (
                ebgp,
                learned(
                    "203.0.114.0/24",
                    Arc::clone(&one),
                    PeerType::External,
                    [198, 51, 100, 1],
                ),
            ),
            (
                ebgp,
                learned(
                    "203.0.115.0/25",
                    Arc::clone(&one),
                    PeerType::External,
                    [198, 51, 100, 1],
                ),
            ),
            (
                confed,
                learned(
                    "198.18.0.0/15",
                    Arc::new(AsPath::from_segments(vec![
                        AsPathSegment::ConfedSequence(vec![Asn::new(65100)]),
                        AsPathSegment::Sequence(vec![Asn::new(65003)]),
                    ])),
                    PeerType::ConfedMember,
                    [10, 1, 1, 1],
                ),
            ),
            (
                ebgp,
                learned(
                    "100.64.0.0/10",
                    Arc::new(AsPath::from_sequence(vec![
                        Asn::new(65004),
                        Asn::new(65005),
                    ])),
                    PeerType::External,
                    [198, 51, 100, 1],
                ),
            ),
        ];
        let mut loc_rib: LocRib<Ipv4Addr> = LocRib::new();
        let mut order = Vec::new();
        for (from, route) in routes {
            order.push(route.nlri);
            loc_rib.insert(from, route, &AlwaysReachable);
        }
        let dest = PeerId::from(DEST.parse::<Ipv4Addr>().unwrap());
        let mut adj = AdjRibOut::new(dest, PeerType::External);
        let policy = Policy::new(DefaultAction::Accept);
        for n in &order {
            let decision = propagate_prefix(
                *n,
                &loc_rib,
                &mut adj,
                &HashSet::new(),
                &policy,
                PeerType::External,
                LOCAL_AS,
                LOCAL_AS,
                LOCAL_NEXT_HOP,
                ironbgp_rib::next_hop::NextHopTreatment::from(false),
                false,
            );
            assert!(
                matches!(decision, PrefixDecision::Announce(_)),
                "{n}: {decision:?}"
            );
        }
        // As `daemon::pump` does: announce what the Adj-RIB-Out stores.
        let decisions = order
            .iter()
            .map(|n| PrefixDecision::Announce(adj.get(n).unwrap().clone()))
            .collect();
        let packed = pack_updates(
            DEST.parse::<IpAddr>().unwrap(),
            decisions,
            MAX_LEN,
            PeerType::External,
            true,
            None,
        );
        assert!(packed.withheld.0.is_empty());
        let mut hex: Vec<String> = packed
            .updates
            .into_iter()
            .map(|u| {
                use std::fmt::Write as _;
                let bytes = BgpMessage::Update(u.message).encode_with(AsnWidth::Four);
                bytes.iter().fold(String::new(), |mut hex, b| {
                    write!(hex, "{b:02x}").unwrap();
                    hex
                })
            })
            .collect();
        hex.sort();
        (hex, adj, order)
    }

    #[test]
    fn updates_from_shared_paths_are_the_bytes_sent_before_sharing() {
        let (hex, _, _) = export();
        assert_eq!(hex, BEFORE);
    }

    /// The same export, read from storage: the prefixes on one path share one
    /// allocation, and RFC 5065 §4.1 (c)(1) and §5 still hold for the one
    /// learned with a confederation segment.
    #[test]
    fn equal_exported_paths_share_one_allocation() {
        let (_, adj, order) = export();
        let path = |i: usize| Arc::clone(&adj.get(&order[i]).unwrap().as_path);
        assert!(Arc::ptr_eq(&path(0), &path(1)));
        assert!(Arc::ptr_eq(&path(0), &path(2)));
        assert_eq!(
            *path(0),
            AsPath::from_sequence(vec![Asn::new(LOCAL_AS), Asn::new(65002)])
        );
        assert_eq!(
            *path(3),
            AsPath::from_sequence(vec![Asn::new(LOCAL_AS), Asn::new(65003)]),
            "RFC 5065 §5: no AS_CONFED_SEQUENCE toward a peer outside the confederation"
        );
        assert_eq!(
            *path(4),
            AsPath::from_sequence(vec![Asn::new(LOCAL_AS), Asn::new(65004), Asn::new(65005)])
        );
    }
}
