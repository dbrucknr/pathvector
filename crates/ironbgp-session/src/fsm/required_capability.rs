//! Capabilities a peer must advertise (RFC 5492 §3), and when it has.

use ironbgp_types::AfiSafi;

use crate::message::Capability;

/// A capability the peer's OPEN must advertise (RFC 5492 §3).
///
/// Each variant holds exactly what is compared, so a requirement cannot carry a
/// value that would be ignored. A peer that does not meet one is refused, and
/// is not retried until the session is started again (§3: such peering "SHOULD
/// NOT be re-established automatically"). [`Role`](Self::Role) is the
/// exception: RFC 9234 has its own NOTIFICATION, and the session is retried.
///
/// Only capabilities this crate implements can be required: §3 speaks of a
/// speaker "that supports a certain capability".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequiredCapability {
    /// Multiprotocol Extensions for this `<AFI, SAFI>`.
    ///
    /// RFC 4760 §8: one capability per tuple, so each required family is its
    /// own requirement. A peer that sends no Multiprotocol capability does not
    /// meet a required IPv4 unicast, although plain BGP-4 carries it.
    MultiProtocol(AfiSafi),
    /// Route Refresh (RFC 2918).
    RouteRefresh,
    /// Extended Message (RFC 8654).
    ExtendedMessage,
    /// Four-octet AS numbers (RFC 6793), whatever the peer's AS. The AS itself
    /// is checked against [`FsmConfig::peer_as`](super::FsmConfig::peer_as).
    FourOctetAs,
    /// Graceful Restart (RFC 4724), whatever its flags, time and families.
    GracefulRestart,
    /// A BGP Role: RFC 9234 §4.2 "strict mode". Whether the peer's Role suits
    /// ours is checked whether or not it is required. A peer without one gets
    /// Role Mismatch.
    Role,
}

impl RequiredCapability {
    /// Whether any of the peer's capabilities meets this requirement.
    ///
    /// Several instances of a code are separate advertisements (RFC 5492 §4),
    /// so one that matches is enough, and identical copies change nothing. A
    /// value the decoder does not recognize ([`Capability::Unknown`]) meets
    /// nothing. An unassigned Role is one of those, but [`Self::Role`] is not
    /// judged here: `validate_open` refuses it with Role Mismatch.
    pub(super) fn is_met_by(self, advertised: &[Capability]) -> bool {
        advertised
            .iter()
            .any(|capability| match (self, capability) {
                (Self::MultiProtocol(required), Capability::MultiProtocol(offered)) => {
                    required == *offered
                }
                (Self::RouteRefresh, Capability::RouteRefresh)
                | (Self::ExtendedMessage, Capability::ExtendedMessage)
                | (Self::FourOctetAs, Capability::FourByteAsn(_))
                | (Self::GracefulRestart, Capability::GracefulRestart { .. })
                | (Self::Role, Capability::Role(_)) => true,
                _ => false,
            })
    }

    /// The capability to name in an Unsupported Capability NOTIFICATION.
    ///
    /// RFC 5492 §5: it "is encoded in the same way as it would be encoded in
    /// the OPEN message". Where the requirement fixes no value, the one in our
    /// own OPEN (`ours`) is sent, and if we advertise none, `fallback_asn` or
    /// an empty Graceful Restart. `None` for [`Self::Role`], which is reported
    /// as Role Mismatch instead.
    pub(super) fn reported(self, ours: &[Capability], fallback_asn: u32) -> Option<Capability> {
        let own = || {
            ours.iter()
                .find(|c| self.is_met_by(std::slice::from_ref(c)))
                .cloned()
        };
        Some(match self {
            Self::MultiProtocol(family) => Capability::MultiProtocol(family),
            Self::RouteRefresh => Capability::RouteRefresh,
            Self::ExtendedMessage => Capability::ExtendedMessage,
            Self::FourOctetAs => own().unwrap_or(Capability::FourByteAsn(fallback_asn)),
            Self::GracefulRestart => own().unwrap_or_else(|| Capability::GracefulRestart {
                restart_flags: 0,
                restart_time: 0,
                families: Vec::new(),
            }),
            Self::Role => return None,
        })
    }
}
