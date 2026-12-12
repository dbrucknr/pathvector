//! Inbound routes for an address family the session did not negotiate
//! (ADR-057): discarded and counted, never applied.
//!
//! RFC 4760 §8: "To have a bi-directional exchange of routing information for
//! a particular <AFI, SAFI> between a pair of BGP speakers, each such speaker
//! MUST advertise to the other (via the Capability Advertisement mechanism)
//! the capability to support that particular <AFI, SAFI> route." RFC 5492 §3:
//! "If either peer has not advertised it, the capability cannot be used."
//! Routes in the base UPDATE fields are `<1, 1>` routes (RFC 4724 §3), so the
//! same rule covers them, with ADR-055's exception: an OPEN that lists no
//! Multiprotocol capability at all is a base BGP-4 speaker's, and `<1, 1>` is
//! its family.
//!
//! No RFC says what a receiver does with a well-formed route of a family that
//! was not negotiated. RFC 7606 is about malformed UPDATEs, which this is not;
//! its §5.4 discard is for unrecognized NLRI types *within* an advertised
//! family. So such a route is neither a reason for a session reset nor for
//! treat-as-withdraw: it is discarded, per family, and the rest of the UPDATE
//! is applied.
//!
//! The gate runs on the decoded UPDATE, after every RFC 7606 / RFC 4760 check
//! that `ironbgp-session` makes, and the daemon's own RFC 7606 checks judge
//! the UPDATE as received ([`WireShape`]): discarding a family never removes a
//! session reset or a treat-as-withdraw that the UPDATE's malformation
//! requires.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ironbgp_session::message::{PathAttribute, UpdateMessage};
use ironbgp_types::AfiSafi;

/// The families an established session negotiated, as far as routes are
/// concerned: this speaker's OPEN lists `<1, 1>` and `<2, 1>` and no other
/// Multiprotocol family (`build_local_capabilities`), so any other family is
/// never negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) ipv4_unicast: bool,
    pub(crate) ipv6_unicast: bool,
}

impl Negotiated {
    /// Whether routes of `family` may be applied.
    pub(crate) fn permits(self, family: AfiSafi) -> bool {
        if family == AfiSafi::IPV4_UNICAST {
            self.ipv4_unicast || mutant(Mutant::Ipv4GateOff)
        } else if family == AfiSafi::IPV6_UNICAST {
            self.ipv6_unicast || mutant(Mutant::Ipv6GateOff)
        } else {
            false
        }
    }
}

/// The metric label of a family. The label set is closed so that a peer
/// cannot create a series per AFI/SAFI pair it makes up: every pair this
/// speaker does not name is `other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FamilyLabel {
    Ipv4Unicast,
    Ipv6Unicast,
    Ipv4Multicast,
    Ipv6Multicast,
    Other,
}

impl FamilyLabel {
    pub(crate) fn of(family: AfiSafi) -> Self {
        match family {
            AfiSafi::IPV4_UNICAST => Self::Ipv4Unicast,
            AfiSafi::IPV6_UNICAST => Self::Ipv6Unicast,
            AfiSafi::IPV4_MULTICAST => Self::Ipv4Multicast,
            AfiSafi::IPV6_MULTICAST => Self::Ipv6Multicast,
            _ => Self::Other,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4Unicast => "ipv4_unicast",
            Self::Ipv6Unicast => "ipv6_unicast",
            Self::Ipv4Multicast => "ipv4_multicast",
            Self::Ipv6Multicast => "ipv6_multicast",
            Self::Other => "other",
        }
    }
}

/// What part of an UPDATE was discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// The NLRI field, or an `MP_REACH_NLRI`.
    Announcement,
    /// The Withdrawn Routes field, or an `MP_UNREACH_NLRI` that is not an
    /// End-of-RIB.
    Withdrawal,
    /// An End-of-RIB marker (RFC 4724 §2).
    EndOfRib,
}

impl Kind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Announcement => "announcement",
            Self::Withdrawal => "withdrawal",
            Self::EndOfRib => "end_of_rib",
        }
    }
}

/// One discarded part of an UPDATE: a base field or a multiprotocol
/// attribute, with the number of prefixes it named (zero for an End-of-RIB,
/// and for a family whose NLRI encoding `ironbgp-session` does not decode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Discard {
    pub(crate) family: AfiSafi,
    pub(crate) kind: Kind,
    pub(crate) prefixes: usize,
}

/// The family whose End-of-RIB `msg` is, if it is one (RFC 4724 §2): "For the
/// IPv4 unicast address family, the End-of-RIB marker is an UPDATE message
/// with the minimum length [BGP-4]. For any other address family, it is an
/// UPDATE message that contains only the `MP_UNREACH_NLRI` attribute [BGP-MP]
/// with no withdrawn routes for that <AFI, SAFI>."
///
/// The `MP_UNREACH_NLRI` form is for "any other address family": an UPDATE
/// holding only an empty `MP_UNREACH_NLRI` for <1, 1> is not the IPv4
/// End-of-RIB. It withdraws nothing, and is processed (or, without IPv4
/// unicast, discarded) as the empty withdrawal it is.
///
/// An `MP_UNREACH_NLRI` of a family whose NLRI `ironbgp-session` does not
/// decode reports no prefixes whatever it held; it is taken for that family's
/// End-of-RIB, which is never negotiated, so it is discarded either way.
pub(crate) fn end_of_rib_family(msg: &UpdateMessage) -> Option<AfiSafi> {
    if !msg.withdrawn.is_empty() || !msg.announced.is_empty() {
        return None;
    }
    match msg.attributes.as_slice() {
        [] => Some(AfiSafi::IPV4_UNICAST),
        [PathAttribute::MpUnreachNlri(m)]
            if m.prefixes.is_empty()
                && (m.afi_safi != AfiSafi::IPV4_UNICAST || mutant(Mutant::MpIpv4EndOfRib)) =>
        {
            Some(m.afi_safi)
        }
        _ => None,
    }
}

/// An End-of-RIB `msg` that must be discarded: one for a family `negotiated`
/// does not permit.
pub(crate) fn discarded_end_of_rib(msg: &UpdateMessage, negotiated: Negotiated) -> Option<Discard> {
    let family = end_of_rib_family(msg)?;
    if negotiated.permits(family) || mutant(Mutant::EndOfRibGateOff) {
        return None;
    }
    Some(Discard {
        family,
        kind: Kind::EndOfRib,
        prefixes: 0,
    })
}

/// What the RFC 7606 checks in `process_update` must judge about the UPDATE
/// as it was received, before any family was discarded: whether it is
/// malformed does not depend on what the session negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireShape {
    /// The NLRI field or an `MP_REACH_NLRI` names at least one prefix
    /// (RFC 7606 §5.2's "reachable NLRI").
    pub(crate) reachable_nlri: bool,
    /// An attribute other than `MP_UNREACH_NLRI` is present (§5.2).
    pub(crate) non_unreach_attr: bool,
    /// The NLRI field is not empty, so the UPDATE needs a NEXT_HOP attribute
    /// (RFC 4271 §5.1.3, RFC 4760 §3) and that attribute is judged.
    pub(crate) classic_nlri: bool,
}

impl WireShape {
    pub(crate) fn of(msg: &UpdateMessage) -> Self {
        Self {
            reachable_nlri: !msg.announced.is_empty()
                || msg.attributes.iter().any(|a| match a {
                    PathAttribute::MpReachNlri(mp) => !mp.prefixes.is_empty(),
                    // NLRI of a family whose encoding is not implemented: on
                    // the wire it is reachable NLRI, though none is read.
                    PathAttribute::MpReachNlriUndecoded(mp) => mp.has_nlri(),
                    _ => false,
                }),
            non_unreach_attr: msg
                .attributes
                .iter()
                .any(|a| !matches!(a, PathAttribute::MpUnreachNlri(_))),
            classic_nlri: !msg.announced.is_empty(),
        }
    }
}

/// Removes from `msg` every part of a family `negotiated` does not permit,
/// returning what was removed. The parts of a permitted family, and every
/// other attribute, are kept as received.
pub(crate) fn split(
    mut msg: UpdateMessage,
    negotiated: Negotiated,
) -> (UpdateMessage, Vec<Discard>) {
    let mut discarded = Vec::new();
    if mutant(Mutant::EndOfRibGateOff) && end_of_rib_family(&msg).is_some() {
        return (msg, discarded);
    }
    if mutant(Mutant::MixedUpdateDropped) {
        let all_negotiated = msg.attributes.iter().all(|a| match a {
            PathAttribute::MpReachNlri(m) => negotiated.permits(m.afi_safi),
            PathAttribute::MpReachNlriUndecoded(m) => negotiated.permits(m.afi_safi),
            PathAttribute::MpUnreachNlri(m) => negotiated.permits(m.afi_safi),
            _ => true,
        }) && (negotiated.permits(AfiSafi::IPV4_UNICAST)
            || (msg.withdrawn.is_empty() && msg.announced.is_empty()));
        if !all_negotiated {
            msg.withdrawn.clear();
            msg.announced.clear();
            msg.attributes.retain(|a| {
                !matches!(
                    a,
                    PathAttribute::MpReachNlri(_)
                        | PathAttribute::MpReachNlriUndecoded(_)
                        | PathAttribute::MpUnreachNlri(_)
                )
            });
            return (msg, discarded);
        }
    }
    if !negotiated.permits(AfiSafi::IPV4_UNICAST) {
        if !msg.withdrawn.is_empty() {
            discarded.push(Discard {
                family: AfiSafi::IPV4_UNICAST,
                kind: Kind::Withdrawal,
                prefixes: std::mem::take(&mut msg.withdrawn).len(),
            });
        }
        if !msg.announced.is_empty() {
            discarded.push(Discard {
                family: AfiSafi::IPV4_UNICAST,
                kind: Kind::Announcement,
                prefixes: std::mem::take(&mut msg.announced).len(),
            });
        }
    }
    msg.attributes.retain(|a| {
        let (family, kind, prefixes) = match a {
            PathAttribute::MpReachNlri(m) => (m.afi_safi, Kind::Announcement, m.prefixes.len()),
            // A family whose encoding is not implemented is never negotiated
            // (this speaker's OPEN does not list it); its prefixes are not
            // read, so none are counted.
            PathAttribute::MpReachNlriUndecoded(m) => (m.afi_safi, Kind::Announcement, 0),
            PathAttribute::MpUnreachNlri(m) => (m.afi_safi, Kind::Withdrawal, m.prefixes.len()),
            _ => return true,
        };
        if negotiated.permits(family) {
            return true;
        }
        discarded.push(Discard {
            family,
            kind,
            prefixes,
        });
        false
    });
    (msg, discarded)
}

/// How often a peer's continuing discards of one family are summarised in
/// the log, after the first is logged.
pub(crate) const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// What to log for a discard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogLine {
    /// The session's first discard of this family.
    First,
    /// A summary: `parts` parts, naming `prefixes` prefixes, discarded since
    /// the last line, this one included.
    Summary { parts: u64, prefixes: u64 },
    /// Nothing: a line was written less than [`SUMMARY_INTERVAL`] ago.
    Quiet,
}

#[derive(Debug)]
struct Pending {
    logged_at: Instant,
    parts: u64,
    prefixes: u64,
}

/// The log rate limit for discards: the first per session and family label,
/// then at most one summary per [`SUMMARY_INTERVAL`]. Keyed by the bounded
/// [`FamilyLabel`], so a peer cycling through AFI/SAFI pairs adds at most
/// five entries per peer.
#[derive(Debug, Default)]
pub(crate) struct DiscardLog {
    pending: HashMap<(IpAddr, FamilyLabel), Pending>,
}

impl DiscardLog {
    /// Records `discard` from `peer` at `now` and says what to log.
    pub(crate) fn record(&mut self, peer: IpAddr, discard: Discard, now: Instant) -> LogLine {
        let key = (peer, FamilyLabel::of(discard.family));
        let prefixes = discard.prefixes as u64;
        let Some(p) = self.pending.get_mut(&key) else {
            self.pending.insert(
                key,
                Pending {
                    logged_at: now,
                    parts: 0,
                    prefixes: 0,
                },
            );
            return LogLine::First;
        };
        p.parts += 1;
        p.prefixes += prefixes;
        if now.saturating_duration_since(p.logged_at) < SUMMARY_INTERVAL {
            return LogLine::Quiet;
        }
        let line = LogLine::Summary {
            parts: p.parts,
            prefixes: p.prefixes,
        };
        p.logged_at = now;
        p.parts = 0;
        p.prefixes = 0;
        line
    }

    /// Forgets `peer`, so that its next session logs its first discard again.
    pub(crate) fn forget(&mut self, peer: IpAddr) {
        self.pending.retain(|(ip, _), _| *ip != peer);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }
}

/// Counts and logs each of `discards` from `peer`.
pub(crate) fn report(log: &mut DiscardLog, peer: IpAddr, discards: &[Discard], now: Instant) {
    for &d in discards {
        let family = FamilyLabel::of(d.family);
        if !mutant(Mutant::DiscardUncounted) {
            crate::metrics::on_unnegotiated_discard(peer, family.as_str(), d.kind.as_str());
        }
        match log.record(peer, d, now) {
            LogLine::First => tracing::warn!(
                %peer,
                afi_safi = %d.family,
                reason = "family not negotiated",
                kind = d.kind.as_str(),
                prefixes = d.prefixes,
                "discarding routes for an address family this session did not negotiate \
                 (RFC 4760 §8, ADR-057); further discards of this family are summarised \
                 at most every {}s",
                SUMMARY_INTERVAL.as_secs()
            ),
            LogLine::Summary { parts, prefixes } => tracing::warn!(
                %peer,
                family = family.as_str(),
                last_afi_safi = %d.family,
                reason = "family not negotiated",
                parts,
                prefixes,
                "still discarding routes for an address family this session did not \
                 negotiate (RFC 4760 §8, ADR-057)"
            ),
            LogLine::Quiet => {}
        }
    }
}

// ── Negative controls ────────────────────────────────────────────────────

// Test builds switch these on through `super::mutants`; a daemon never has
// one on, and its build compiles each check to `false`.

#[cfg(test)]
use super::mutants::{Mutant, active as mutant};

#[cfg(not(test))]
#[derive(Clone, Copy)]
enum Mutant {
    Ipv4GateOff,
    Ipv6GateOff,
    EndOfRibGateOff,
    MixedUpdateDropped,
    DiscardUncounted,
    MpIpv4EndOfRib,
}

#[cfg(not(test))]
const fn mutant(_: Mutant) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironbgp_session::message::{MpReachNlri, MpUnreachNlri, Prefix};
    use ironbgp_types::{Afi, NextHop, Nlri, Safi};

    fn peer() -> IpAddr {
        "192.0.2.10".parse().unwrap()
    }

    fn d(family: AfiSafi, prefixes: usize) -> Discard {
        Discard {
            family,
            kind: Kind::Announcement,
            prefixes,
        }
    }

    /// Label buckets: the named families keep their label, and every other
    /// pair a peer can put on the wire falls into `other`, so at most five
    /// family labels exist.
    #[test]
    fn labels_are_bounded() {
        let mut labels = std::collections::HashSet::new();
        for afi in [0u16, 1, 2, 3, 25, 0xffff] {
            for safi in [0u8, 1, 2, 4, 128, 133, 255] {
                labels.insert(FamilyLabel::of(AfiSafi::new(
                    Afi::new(afi),
                    Safi::new(safi),
                )));
            }
        }
        assert_eq!(labels.len(), 5, "{labels:?}");
        assert_eq!(
            FamilyLabel::of(AfiSafi::new(Afi::new(25), Safi::new(70))),
            FamilyLabel::Other
        );
    }

    /// First discard per peer and family is logged; later ones within the
    /// interval are quiet; the next after the interval is a summary carrying
    /// everything since.
    #[test]
    fn log_is_first_then_periodic_summary() {
        let mut log = DiscardLog::default();
        let t0 = Instant::now();
        assert_eq!(
            log.record(peer(), d(AfiSafi::IPV6_UNICAST, 3), t0),
            LogLine::First
        );
        for i in 1..=1000u64 {
            let at = t0 + Duration::from_millis(i * 50); // 50 s in all
            assert_eq!(
                log.record(peer(), d(AfiSafi::IPV6_UNICAST, 2), at),
                LogLine::Quiet
            );
        }
        assert_eq!(
            log.record(peer(), d(AfiSafi::IPV6_UNICAST, 2), t0 + SUMMARY_INTERVAL),
            LogLine::Summary {
                parts: 1001,
                prefixes: 2002
            }
        );
        // A different family has its own first line.
        assert_eq!(
            log.record(peer(), d(AfiSafi::IPV4_UNICAST, 1), t0),
            LogLine::First
        );
    }

    /// Sustained input over many AFI/SAFI pairs keeps the log state bounded,
    /// and `forget` (a new session) logs the first discard again.
    #[test]
    fn log_state_is_bounded_and_reset_per_session() {
        let mut log = DiscardLog::default();
        let t0 = Instant::now();
        for afi in 0..=u16::MAX {
            log.record(peer(), d(AfiSafi::new(Afi::new(afi), Safi::new(7)), 0), t0);
        }
        assert!(log.len() <= 5, "{}", log.len());
        log.forget(peer());
        assert_eq!(log.len(), 0);
        assert_eq!(
            log.record(peer(), d(AfiSafi::IPV6_UNICAST, 1), t0),
            LogLine::First
        );
    }

    fn v6_reach() -> PathAttribute {
        PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
            prefixes: vec![Prefix::V6(
                Nlri::new("2001:db8:1::".parse().unwrap(), 48).unwrap(),
            )],
        })
    }

    /// RFC 7606 §5.2 must judge the UPDATE as received: a discarded
    /// `MP_REACH_NLRI` is still reachable NLRI on the wire.
    #[test]
    fn wire_shape_is_taken_before_the_split() {
        let msg = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Med(5), v6_reach()],
            announced: vec![],
        };
        let wire = WireShape::of(&msg);
        let (kept, gone) = split(
            msg,
            Negotiated {
                ipv4_unicast: true,
                ipv6_unicast: false,
            },
        );
        assert!(wire.reachable_nlri && wire.non_unreach_attr);
        assert_eq!(kept.attributes, vec![PathAttribute::Med(5)]);
        assert_eq!(gone.len(), 1);
        assert!(
            !WireShape::of(&kept).reachable_nlri,
            "why the shape is taken first"
        );
    }

    #[test]
    fn end_of_rib_forms() {
        let empty = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        };
        assert_eq!(end_of_rib_family(&empty), Some(AfiSafi::IPV4_UNICAST));
        let v6 = UpdateMessage {
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                prefixes: vec![],
            })],
            ..empty.clone()
        };
        assert_eq!(end_of_rib_family(&v6), Some(AfiSafi::IPV6_UNICAST));
        // RFC 4724 §2: the MP_UNREACH_NLRI form is for "any other address
        // family" than IPv4 unicast.
        let mp_v4 = UpdateMessage {
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV4_UNICAST,
                prefixes: vec![],
            })],
            ..empty.clone()
        };
        assert_eq!(end_of_rib_family(&mp_v4), None);
        let not = UpdateMessage {
            attributes: vec![v6_reach()],
            ..empty
        };
        assert_eq!(end_of_rib_family(&not), None);
    }
}
