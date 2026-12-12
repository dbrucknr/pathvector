// daemon/advertised_next_hop.rs — what each peer is (or would be) sent as the
// NEXT_HOP of a locally originated route.
//
// Two questions, both answered from the same code the send path uses
// (`outbound::export_route_v4`/`_v6`), so they cannot drift from it:
//
// - [`DaemonState::unmet_required_next_hop_v4`]: before an `EXACT` origination
//   is committed, which peers would be sent something else?
// - [`DaemonState::advertised_next_hops_v4`]: after it, which next hop does
//   each peer have?
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::outbound::{Export, NotSent, export_route_v4, export_route_v6};

/// Why a peer would not be sent the next hop an `EXACT` origination requires.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Unmet {
    /// RFC 4271 §5.1.3: the required next hop is the peer's own address, which
    /// a route this speaker originates SHALL NOT be advertised with, and there
    /// is no other address of ours to send instead.
    IsPeersAddress,
    /// The peer would be sent `instead`: the daemon's own address under the
    /// default eBGP rewrite, or its own where `next_hop_self` applies.
    SentInstead(Option<NextHop>),
}

/// A peer that would be sent a next hop other than the required one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct UnmetNextHop {
    pub(crate) peer: IpAddr,
    pub(crate) peer_type: PeerType,
    pub(crate) why: Unmet,
}

fn unmet<A: ironbgp_types::IpAddress>(
    peer: IpAddr,
    peer_type: PeerType,
    export: &Export<A>,
) -> Option<UnmetNextHop> {
    let why = match export {
        // Policy keeps the route from this peer altogether, or it carries the
        // requirement and is sent as it is: nothing differs from what was
        // required.
        Export::NotSent(NotSent::Policy | NotSent::NoNextHop | NotSent::OtcMemberAs { .. })
        | Export::Send(_) => return None,
        Export::NotSent(NotSent::PeersOwnAddress) => Unmet::IsPeersAddress,
        Export::NotSent(NotSent::NextHopRequired { instead }) => Unmet::SentInstead(*instead),
    };
    Some(UnmetNextHop {
        peer,
        peer_type,
        why,
    })
}

impl DaemonState {
    /// The established peers that `route`, carrying a required next hop, would
    /// not be sent as required. Sorted by address. Empty means every peer that
    /// would get it gets exactly its next hop.
    ///
    /// Peers whose session is not established are not judged: they are sent
    /// nothing now, and when one comes up the send path withholds the route
    /// from it if it would be sent another next hop (`Export::NotSent`). Nor
    /// are peers that did not negotiate IPv4 unicast, which are sent no IPv4
    /// route (RFC 4760 §8, ADR-055).
    pub(crate) fn unmet_required_next_hop_v4(&self, route: &Route<Ipv4Addr>) -> Vec<UnmetNextHop> {
        debug_assert!(route.next_hop_required());
        let local_as = self.rib.local_as;
        let public_as = self.rib.confederation_id.unwrap_or(local_as);
        let mut peers: Vec<(IpAddr, PeerType)> = self
            .rib
            .peer_types
            .iter()
            .filter(|(ip, _)| self.ipv4_capable_peers.contains(ip))
            .map(|(&ip, &peer_type)| (ip, peer_type))
            .collect();
        peers.sort_by_key(|&(ip, _)| ip);
        peers
            .into_iter()
            .filter_map(|(peer, peer_type)| {
                let policy = self.export_policies.get(&peer)?;
                let local_next_hop = self.rib.own_next_hop_v4(&peer);
                let export = export_route_v4(
                    route,
                    policy,
                    PeerId::from(peer),
                    peer_type,
                    local_as,
                    public_as,
                    local_next_hop,
                    self.rib.next_hop_treatment_v4(&peer),
                );
                unmet(peer, peer_type, &export)
            })
            .collect()
    }

    /// [`unmet_required_next_hop_v4`](Self::unmet_required_next_hop_v4) for an
    /// IPv6 route. Only peers that negotiated IPv6 unicast are judged.
    pub(crate) fn unmet_required_next_hop_v6(&self, route: &Route<Ipv6Addr>) -> Vec<UnmetNextHop> {
        debug_assert!(route.next_hop_required());
        let local_as = self.rib.local_as;
        let public_as = self.rib.confederation_id.unwrap_or(local_as);
        let mut peers: Vec<(IpAddr, PeerType)> = self
            .rib
            .peer_types
            .iter()
            .filter(|(ip, _)| self.ipv6_capable_peers.contains(ip))
            .map(|(&ip, &peer_type)| (ip, peer_type))
            .collect();
        peers.sort_by_key(|&(ip, _)| ip);
        peers
            .into_iter()
            .filter_map(|(peer, peer_type)| {
                let policy = self.export_policies_v6.get(&peer)?;
                let export = export_route_v6(
                    route,
                    policy,
                    PeerId::from(peer),
                    peer_type,
                    local_as,
                    public_as,
                    self.rib.own_next_hop_v6(&peer),
                    self.rib.next_hop_treatment_v6(&peer),
                );
                unmet(peer, peer_type, &export)
            })
            .collect()
    }

    /// Says, when `peer`'s session is established, which of its families has
    /// no next hop of ours (ADR-076). A peer that negotiated IPv6 unicast and
    /// has no IPv6 address of ours (an IPv4 session and no `[daemon]
    /// local_ipv6`, or a link-local session address) is sent no IPv6 route
    /// that needs our address as its next hop: that is logged at WARN and
    /// shown by `ironbgpd_bgp_ipv6_next_hop_missing{peer}`, so it is never
    /// silent. The gauge falls back to 0 when the session ends.
    pub(crate) fn report_own_next_hops(&self, peer: IpAddr, ipv6_unicast: bool) {
        let missing_v6 = ipv6_unicast && self.rib.own_next_hop_v6(&peer).is_none();
        if missing_v6 {
            tracing::warn!(
                peer = %peer,
                session_local_address = ?self.rib.local_addrs.get(&peer),
                "peer negotiated IPv6 unicast, but this daemon has no IPv6 address to give it as \
                 next hop; IPv6 routes that need one are not sent to it. Set [daemon] local_ipv6 \
                 (ADR-076)"
            );
        }
        crate::metrics::set_ipv6_next_hop_missing(peer, missing_v6);
        if matches!(
            self.rib.local_addrs.get(&peer).map(IpAddr::to_canonical),
            Some(IpAddr::V6(_))
        ) && self.ipv4_capable_peers.contains(&peer)
        {
            tracing::info!(
                peer = %peer,
                next_hop = %self.rib.local_bgp_id,
                "IPv4 unicast over an IPv6 session: IPv4 routes that need this daemon's own \
                 address as next hop carry the BGP Identifier (ADR-076)"
            );
        }
    }

    /// The next hop each peer has in its Adj-RIB-Out for `nlri`, sorted by peer
    /// address. A peer with no entry is absent.
    pub(crate) fn advertised_next_hops_v4(
        &self,
        nlri: &Nlri<Ipv4Addr>,
    ) -> Vec<proto::AdvertisedNextHop> {
        let mut out: Vec<_> = self
            .adj_ribs_out
            .iter()
            .filter_map(|(&peer, adj)| Some((peer, adj.get(nlri)?.next_hop?)))
            .collect();
        out.sort_by_key(|&(peer, _)| peer);
        out.into_iter().map(advertised_to_proto).collect()
    }

    /// [`advertised_next_hops_v4`](Self::advertised_next_hops_v4) for IPv6.
    pub(crate) fn advertised_next_hops_v6(
        &self,
        nlri: &Nlri<Ipv6Addr>,
    ) -> Vec<proto::AdvertisedNextHop> {
        let mut out: Vec<_> = self
            .adj_ribs_out_v6
            .iter()
            .filter_map(|(&peer, adj)| Some((peer, adj.get(nlri)?.next_hop?)))
            .collect();
        out.sort_by_key(|&(peer, _)| peer);
        out.into_iter().map(advertised_to_proto).collect()
    }
}

fn advertised_to_proto((peer, next_hop): (IpAddr, NextHop)) -> proto::AdvertisedNextHop {
    proto::AdvertisedNextHop {
        peer_address: peer.to_string(),
        next_hop: match next_hop {
            NextHop::V4(address) => address.to_string(),
            NextHop::V6(address)
            | NextHop::V6WithLinkLocal {
                global: address, ..
            } => address.to_string(),
        },
    }
}
