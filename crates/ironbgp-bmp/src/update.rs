//! Applying the BGP UPDATE of a Route Monitoring message to a RIB view.

use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ironbgp_rib::{AdjRibIn, Route, RouteBuilder};
use ironbgp_session::message::{BgpMessage, PathAttribute, Prefix, UpdateMessage};
use ironbgp_types::{
    Afi, AfiSafi, AsPath, IpAddress, LocalPref, Med, NextHop, Nlri, Origin, PeerType, Safi,
    UnknownAttribute,
};

use crate::message::PerPeerHeader;

/// What one UPDATE did to a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AppliedUpdate {
    /// Prefixes announced (added or replaced).
    pub announced: usize,
    /// Prefixes withdrawn that the view held.
    pub withdrawn: usize,
    /// Withdrawals for prefixes the view did not hold. RFC 7854 §9: "the
    /// monitoring station may receive a bogus withdraw it can safely
    /// ignore."
    pub withdrawn_unknown: usize,
    /// Prefixes of families other than IPv4 and IPv6 unicast, not kept.
    pub other_families: usize,
}

/// Why an UPDATE was not applied, or not applied as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// The PDU is not a decodable BGP message; nothing was applied.
    Undecodable(String),
    /// The PDU is a BGP message of another type; nothing was applied.
    NotAnUpdate(u8),
    /// The UPDATE was applied as treat-as-withdraw (RFC 7606 §2): every
    /// prefix it announced was withdrawn instead. `reason` says why.
    TreatedAsWithdraw {
        /// What made it so.
        reason: String,
    },
    /// The UPDATE has an error for which a BGP speaker resets the session
    /// (RFC 7606 §3(g), a repeated `MP_REACH_NLRI` or `MP_UNREACH_NLRI`;
    /// §3(j): "If this is not possible", locating the NLRI, the "session
    /// reset" approach "MUST be followed", which covers an incorrect
    /// multiprotocol attribute under §5.3 and §7.11). There is no BGP
    /// session here to reset: every prefix the decoder still found was
    /// withdrawn, but the UPDATE may have carried others that cannot be
    /// identified.
    SessionResetError {
        /// What made it so.
        reason: String,
    },
}

impl UpdateError {
    /// Whether, after this error, the view may differ from the router's RIB
    /// in a way the station cannot repair: the UPDATE may have announced or
    /// withdrawn prefixes it could not read. A treat-as-withdraw does not:
    /// every prefix it carried is known, and withdrawn.
    #[must_use]
    pub fn loses_sync(&self) -> bool {
        !matches!(self, Self::TreatedAsWithdraw { .. })
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Undecodable(e) => write!(f, "undecodable UPDATE: {e}"),
            Self::NotAnUpdate(t) => write!(f, "BGP message type {t} is not an UPDATE"),
            Self::TreatedAsWithdraw { reason } => write!(f, "treated as withdraw: {reason}"),
            Self::SessionResetError { reason } => {
                write!(f, "error a BGP speaker resets the session for: {reason}")
            }
        }
    }
}

/// The result of [`apply_update`].
#[derive(Debug, Default)]
pub(crate) struct UpdateResult {
    pub(crate) applied: AppliedUpdate,
    pub(crate) end_of_rib: Option<AfiSafi>,
    pub(crate) error: Option<UpdateError>,
}

/// The End-of-RIB marker the UPDATE PDU `pdu` is, if it is one (RFC 4724
/// §2): "For the IPv4 unicast address family, the End-of-RIB marker is an
/// UPDATE message with the minimum length", 23 bytes; "For any other address
/// family, it is an UPDATE message that contains only the `MP_UNREACH_NLRI`
/// attribute ... with no withdrawn routes for that <AFI, SAFI>".
///
/// Read from the bytes as sent, not from the decoded message: decoding
/// discards and merges attributes (`AS4_PATH` from a four-octet speaker, an
/// attribute RFC 7606 discards), which could otherwise make an UPDATE that
/// carried something look empty.
fn end_of_rib(pdu: &[u8]) -> Option<AfiSafi> {
    const HEADER: usize = 19;
    let body = pdu.get(HEADER..)?;
    if body == [0, 0, 0, 0] {
        return Some(AfiSafi::IPV4_UNICAST);
    }
    // Withdrawn Routes Length 0, then the attributes, then no NLRI.
    let (&[0, 0, a0, a1], attrs) = body.split_first_chunk::<4>()? else {
        return None;
    };
    if usize::from(u16::from_be_bytes([a0, a1])) != attrs.len() {
        return None;
    }
    // Exactly one attribute: MP_UNREACH_NLRI (15) holding only AFI + SAFI.
    let value = match attrs {
        [flags, 15, len, value @ ..] if flags & 0x10 == 0 && usize::from(*len) == value.len() => {
            value
        }
        [flags, 15, l0, l1, value @ ..]
            if flags & 0x10 != 0 && usize::from(u16::from_be_bytes([*l0, *l1])) == value.len() =>
        {
            value
        }
        _ => return None,
    };
    let &[afi0, afi1, safi] = value else {
        return None;
    };
    Some(AfiSafi::new(
        Afi::new(u16::from_be_bytes([afi0, afi1])),
        Safi::new(safi),
    ))
}

/// The prefixes of one UPDATE, by family.
#[derive(Default)]
struct Nlris {
    withdrawn_v4: Vec<Nlri<Ipv4Addr>>,
    withdrawn_v6: Vec<Nlri<Ipv6Addr>>,
    announced_v4: Vec<(Nlri<Ipv4Addr>, Option<NextHop>)>,
    announced_v6: Vec<(Nlri<Ipv6Addr>, NextHop)>,
    other_families: usize,
}

/// Applies a decoded Route Monitoring PDU to the view's two tables.
///
/// Prefixes are applied as a BGP speaker applies an UPDATE to an Adj-RIB-In
/// (RFC 4271 §9): each withdrawn prefix is removed, then each announced
/// prefix replaces any route the view holds for it.
///
/// A prefix both withdrawn and announced in one UPDATE is announced. RFC
/// 4271 §4.3: "a BGP speaker MUST be able to process UPDATE messages in this
/// form. A BGP speaker SHOULD treat an UPDATE message of this form as though
/// the WITHDRAWN ROUTES do not contain the address prefix." For the
/// multiprotocol fields RFC 4760 §3 says "The processing of an UPDATE
/// message in this form is undefined"; the same rule is applied to every
/// field, so the result does not depend on which encoding the router used.
/// RFC 7606 §5.1 forbids sending such combinations but requires receiving
/// them: "an implementation MUST still be prepared to receive these fields
/// in any position or combination".
///
/// Errors follow RFC 7606, which the router applied before storing the
/// route: an attribute the codec discarded is simply absent; an UPDATE the
/// codec marks treat-as-withdraw has its announcements withdrawn (§2); and
/// one missing `ORIGIN`, `AS_PATH`, or for IPv4 NLRI `NEXT_HOP`, is likewise
/// treat-as-withdraw (§3(d)). An error a BGP speaker answers with a session
/// reset ([`UpdateError::SessionResetError`]) cannot reset anything here:
/// the prefixes the decoder found are withdrawn, and the error reports that
/// the view may no longer match the router ([`UpdateError::loses_sync`]).
pub(crate) fn apply_update(
    pdu: &[u8],
    msg: BgpMessage,
    header: &PerPeerHeader,
    peer_type: PeerType,
    v4: &mut AdjRibIn<Ipv4Addr>,
    v6: &mut AdjRibIn<Ipv6Addr>,
) -> UpdateResult {
    let mut result = UpdateResult::default();
    let (msg, mut failure) = match msg {
        BgpMessage::Update(u) => (u, None),
        BgpMessage::MalformedUpdate(m) => {
            let reason = || {
                m.errors
                    .iter()
                    .map(|e| format!("attribute {}: {}", e.type_code, e.detail))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            // RFC 7606 §3(h): the strongest action wins.
            let failure = if m.session_reset {
                Some(UpdateError::SessionResetError { reason: reason() })
            } else if m.treat_as_withdraw {
                Some(UpdateError::TreatedAsWithdraw { reason: reason() })
            } else {
                // Attribute discard only: the codec has already dropped
                // them, the rest of the UPDATE stands.
                None
            };
            (m.update, failure)
        }
        other => {
            result.error = Some(UpdateError::NotAnUpdate(other.type_code()));
            return result;
        }
    };

    if failure.is_none()
        && let Some(afi_safi) = end_of_rib(pdu)
    {
        result.end_of_rib = Some(afi_safi);
        return result;
    }

    let mut nlris = collect_nlris(&msg);
    let has_announcements = !nlris.announced_v4.is_empty() || !nlris.announced_v6.is_empty();
    if failure.is_none() && has_announcements {
        failure = missing_mandatory(&msg).map(|code| UpdateError::TreatedAsWithdraw {
            reason: format!("well-known mandatory attribute {code} is missing (RFC 7606 §3(d))"),
        });
    }
    if failure.is_none() {
        // RFC 4271 §4.3: as though the withdrawn routes did not hold a
        // prefix that is also announced.
        let v4: HashSet<_> = nlris.announced_v4.iter().map(|(n, _)| *n).collect();
        nlris.withdrawn_v4.retain(|n| !v4.contains(n));
        let v6: HashSet<_> = nlris.announced_v6.iter().map(|(n, _)| *n).collect();
        nlris.withdrawn_v6.retain(|n| !v6.contains(n));
    }

    let a = &mut result.applied;
    a.other_families = nlris.other_families;
    withdraw_all(v4, nlris.withdrawn_v4, a);
    withdraw_all(v6, nlris.withdrawn_v6, a);

    if let Some(error) = failure {
        withdraw_all(v4, nlris.announced_v4.into_iter().map(|(n, _)| n), a);
        withdraw_all(v6, nlris.announced_v6.into_iter().map(|(n, _)| n), a);
        result.error = Some(error);
        return result;
    }

    let attrs = Attributes::from_update(&msg);
    for (nlri, next_hop) in nlris.announced_v4 {
        v4.insert(attrs.route(nlri, next_hop, header, peer_type));
        a.announced += 1;
    }
    for (nlri, next_hop) in nlris.announced_v6 {
        v6.insert(attrs.route(nlri, Some(next_hop), header, peer_type));
        a.announced += 1;
    }
    result
}

fn withdraw_all<A: IpAddress>(
    rib: &mut AdjRibIn<A>,
    nlris: impl IntoIterator<Item = Nlri<A>>,
    applied: &mut AppliedUpdate,
) {
    for nlri in nlris {
        if rib.withdraw(&nlri).is_some() {
            applied.withdrawn += 1;
        } else {
            applied.withdrawn_unknown += 1;
        }
    }
}

fn collect_nlris(msg: &UpdateMessage) -> Nlris {
    let mut n = Nlris {
        withdrawn_v4: msg.withdrawn.clone(),
        ..Nlris::default()
    };
    let next_hop = msg.attributes.iter().find_map(|a| match a {
        PathAttribute::NextHop(ip) => Some(NextHop::V4(*ip)),
        _ => None,
    });
    n.announced_v4 = msg.announced.iter().map(|p| (*p, next_hop)).collect();
    for attr in &msg.attributes {
        match attr {
            PathAttribute::MpReachNlri(mp) => {
                for prefix in &mp.prefixes {
                    match prefix {
                        Prefix::V4(p) if mp.afi_safi == AfiSafi::IPV4_UNICAST => {
                            n.announced_v4.push((*p, Some(mp.next_hop)));
                        }
                        Prefix::V6(p) if mp.afi_safi == AfiSafi::IPV6_UNICAST => {
                            n.announced_v6.push((*p, mp.next_hop));
                        }
                        _ => n.other_families += 1,
                    }
                }
            }
            PathAttribute::MpUnreachNlri(mp) => {
                for prefix in &mp.prefixes {
                    match prefix {
                        Prefix::V4(p) if mp.afi_safi == AfiSafi::IPV4_UNICAST => {
                            n.withdrawn_v4.push(*p);
                        }
                        Prefix::V6(p) if mp.afi_safi == AfiSafi::IPV6_UNICAST => {
                            n.withdrawn_v6.push(*p);
                        }
                        _ => n.other_families += 1,
                    }
                }
            }
            _ => {}
        }
    }
    n
}

/// The type code of the first well-known mandatory attribute an UPDATE that
/// announces routes lacks (RFC 4271 §5: `ORIGIN`, `AS_PATH`, and `NEXT_HOP`
/// when IPv4 prefixes are announced in the NLRI field; RFC 4760 §3 moves the
/// next hop of `MP_REACH_NLRI` prefixes into that attribute).
fn missing_mandatory(msg: &UpdateMessage) -> Option<u8> {
    let has = |f: fn(&PathAttribute) -> bool| msg.attributes.iter().any(f);
    if !has(|a| matches!(a, PathAttribute::Origin(_))) {
        Some(1)
    } else if !has(|a| matches!(a, PathAttribute::AsPath(_))) {
        Some(2)
    } else if !msg.announced.is_empty() && !has(|a| matches!(a, PathAttribute::NextHop(_))) {
        Some(3)
    } else {
        None
    }
}

/// The path attributes of one UPDATE, as a route carries them.
struct Attributes<'a> {
    origin: Origin,
    as_path: AsPath,
    local_pref: Option<u32>,
    med: Option<u32>,
    rest: Vec<&'a PathAttribute>,
}

impl<'a> Attributes<'a> {
    fn from_update(msg: &'a UpdateMessage) -> Self {
        let mut attrs = Self {
            origin: Origin::Incomplete,
            as_path: AsPath::new(),
            local_pref: None,
            med: None,
            rest: Vec::new(),
        };
        for attr in &msg.attributes {
            match attr {
                PathAttribute::Origin(o) => attrs.origin = *o,
                PathAttribute::AsPath(p) => attrs.as_path = p.clone(),
                PathAttribute::LocalPref(v) => attrs.local_pref = Some(*v),
                PathAttribute::Med(v) => attrs.med = Some(*v),
                // Carried as the route's next hop or its prefixes. An
                // undecoded `MP_REACH_NLRI` (a family whose encoding is not
                // implemented) carries no prefix this station can read.
                PathAttribute::NextHop(_)
                | PathAttribute::MpReachNlri(_)
                | PathAttribute::MpReachNlriUndecoded(_)
                | PathAttribute::MpUnreachNlri(_) => {}
                other => attrs.rest.push(other),
            }
        }
        attrs
    }

    /// A route for `nlri`, with every attribute the codec kept.
    fn route<A: IpAddress>(
        &self,
        nlri: Nlri<A>,
        next_hop: Option<NextHop>,
        header: &PerPeerHeader,
        peer_type: PeerType,
    ) -> Route<A> {
        let mut b = RouteBuilder::new(nlri, self.origin, self.as_path.clone())
            .peer_type(peer_type)
            .peer_bgp_id(header.bgp_id);
        if let Some(nh) = next_hop {
            b = b.next_hop(nh);
        }
        if let Some(lp) = self.local_pref {
            b = b.local_pref(LocalPref::new(lp));
        }
        if let Some(med) = self.med {
            b = b.med(Med::new(med));
        }
        for attr in &self.rest {
            b = match attr {
                PathAttribute::AtomicAggregate => b.atomic_aggregate(),
                PathAttribute::Aggregator(a) => b.aggregator(*a),
                PathAttribute::Communities(cs) => cs.iter().fold(b, |b, c| b.community(*c)),
                PathAttribute::LargeCommunities(cs) => {
                    cs.iter().fold(b, |b, c| b.large_community(*c))
                }
                PathAttribute::ExtendedCommunities(cs) => {
                    cs.iter().fold(b, |b, c| b.extended_community(*c))
                }
                PathAttribute::OriginatorId(id) => b.originator_id(*id),
                PathAttribute::ClusterList(list) => b.cluster_list(list.clone()),
                PathAttribute::OnlyToCustomer(asn) => b.otc(*asn),
                // Every other attribute, whatever its flags: it was in the
                // RIB the router reported.
                PathAttribute::Unknown {
                    type_code, value, ..
                } => b.unknown_attribute(UnknownAttribute::new(*type_code, value.clone())),
                // Read above, or (AS4_*) merged into AS_PATH / AGGREGATOR
                // by the codec (RFC 6793 §4.2.3). Listed, not wildcarded, so
                // a new attribute variant cannot be dropped unnoticed.
                PathAttribute::Origin(_)
                | PathAttribute::AsPath(_)
                | PathAttribute::NextHop(_)
                | PathAttribute::LocalPref(_)
                | PathAttribute::Med(_)
                | PathAttribute::MpReachNlri(_)
                | PathAttribute::MpReachNlriUndecoded(_)
                | PathAttribute::MpUnreachNlri(_)
                | PathAttribute::As4Path(_)
                | PathAttribute::As4Aggregator { .. } => b,
            };
        }
        let mut route = b.build();
        // RFC 7854 §4.2: the timestamp is "the time when the encapsulated
        // routes were received ... If zero, the time is unavailable", in
        // which case the route keeps the time the station received it.
        if header.timestamp_secs != 0 {
            route.received_at = header.timestamp_secs;
        }
        route
    }
}
