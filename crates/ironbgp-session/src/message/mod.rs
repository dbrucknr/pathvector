mod as_rules;
#[cfg(test)]
mod as_rules_tests;
mod asn_width;
#[cfg(test)]
mod asn_width_tests;
mod attr_frame;
#[cfg(test)]
mod attribute_flags_encode_tests;
mod decode_failure;
mod error;
mod header;
mod mp_attr;
#[cfg(test)]
mod mp_nlri_order_tests;
mod notification;
mod open;
#[cfg(test)]
mod outbound_bounds_tests;
#[cfg(test)]
mod prop_tests;
#[cfg(test)]
mod rfc7606_attribute_tests;
#[cfg(test)]
mod rfc7606_length_tests;
#[cfg(test)]
mod rfc7606_mp_tests;
#[cfg(test)]
mod rfc7606_neighbor_tests;
mod route_refresh;
mod shutdown;
mod size;
mod update;

pub use asn_width::AsnWidth;
pub use decode_failure::{DecodeFailure, DecodeFailureClass};
pub use error::CodecError;
pub use header::{MAX_LEN, MAX_LEN_EXTENDED, MessageType};
pub use notification::{
    CeaseError, MsgHeaderError, NotificationError, NotificationMessage, OpenMsgError,
    UpdateMsgError, decode_shutdown_message, encode_shutdown_message,
};
pub(crate) use open::encode_capability_value;
pub use open::{Capability, GracefulRestartFamily, OpenMessage};
pub use route_refresh::{RouteRefreshMessage, RouteRefreshSubtype};
pub use shutdown::ShutdownCommunication;
pub use size::{EncodeError, MessageSizeLimit};
pub use update::{
    AttributeDecodeError, AttributeErrorPolicy, MpReachNlri, MpReachUndecoded, MpUnreachNlri,
    PathAttribute, Prefix, UpdateMessage, encode_attributes, nlri_encoded_len, nlri_v6_encoded_len,
};

use header::{MessageType as MsgType, decode_header, encode_header};
use ironbgp_types::PeerType;
use update::UpdateDecodeOutcome;

// ── Shared codec primitives ───────────────────────────────────────────────────
//
// Cursor<'a> and Writer are private to this module tree. Child modules import
// them via `use super::{Cursor, Writer}`.

/// A cursor for reading typed fields from a byte slice.
///
/// Every read method advances the internal position. All methods return
/// `CodecError::Truncated` rather than panicking when the buffer is
/// exhausted, making the codec safe to use on untrusted input.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, CodecError> {
        if self.remaining() < 1 {
            return Err(CodecError::Truncated {
                needed: 1,
                available: 0,
            });
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_u16(&mut self) -> Result<u16, CodecError> {
        if self.remaining() < 2 {
            return Err(CodecError::Truncated {
                needed: 2,
                available: self.remaining(),
            });
        }
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    fn read_u32(&mut self) -> Result<u32, CodecError> {
        if self.remaining() < 4 {
            return Err(CodecError::Truncated {
                needed: 4,
                available: self.remaining(),
            });
        }
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < n {
            return Err(CodecError::Truncated {
                needed: n,
                available: self.remaining(),
            });
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_ipv4addr(&mut self) -> Result<std::net::Ipv4Addr, CodecError> {
        let b = self.read_bytes(4)?;
        Ok(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    }

    /// Create a sub-cursor over the next `n` bytes, advancing `self` past them.
    ///
    /// Used for parsing fixed-length sub-structures (optional parameters,
    /// path attribute values) without risking reading beyond their boundaries.
    fn fork(&mut self, n: usize) -> Result<Cursor<'a>, CodecError> {
        let slice = self.read_bytes(n)?;
        Ok(Cursor::new(slice))
    }

    /// Return all remaining bytes and advance the cursor to the end.
    fn read_remaining(&mut self) -> &'a [u8] {
        let slice = &self.data[self.pos..];
        self.pos = self.data.len();
        slice
    }
}

/// A writer for building BGP message byte buffers.
struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn put_u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn put_u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn put_u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn put_slice(&mut self, s: &[u8]) {
        self.0.extend_from_slice(s);
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

// ── BgpMessage ───────────────────────────────────────────────────────────────

/// A BGP UPDATE whose attributes could not all be decoded cleanly.
///
/// Produced by [`BgpMessage::decode`] when one or more path attributes are
/// malformed. It is data only: the RFC 7606 recovery decision is made by
/// [`UpdateRecovery::classify`](crate::fsm::UpdateRecovery::classify) and
/// applied by the FSM (RFC 4271 §8.2.2 state rules first), never by the
/// transport.
#[derive(Debug, Clone, PartialEq)]
pub struct MalformedUpdate {
    /// The UPDATE with undecodable and discarded attributes removed. An
    /// attribute that decoded but may not carry what it does (AS 0, RFC 7607;
    /// `AS_SET` / `AS_CONFED_SET`, RFC 9774), and calls for treat-as-withdraw,
    /// is kept so the UPDATE can be inspected as received; recovery strips it.
    pub update: UpdateMessage,
    /// Per-attribute errors with their RFC 7606 policies.
    pub errors: Vec<AttributeDecodeError>,
    /// `true` if any error has `TreatAsWithdraw` policy.
    pub treat_as_withdraw: bool,
    /// `true` if any error has `SessionReset` policy (RFC 7606 §3(g): a
    /// duplicated `MP_REACH_NLRI`/`MP_UNREACH_NLRI`). Takes priority over
    /// `treat_as_withdraw` per §3(h)'s "strongest action" rule.
    pub session_reset: bool,
}

/// A decoded BGP message.
///
/// This is the central type of the message codec. `decode` parses any of the
/// five BGP message types from a complete byte slice (including the 19-byte
/// header). `encode` serialises back to wire format including the header.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpMessage {
    Open(OpenMessage),
    Update(UpdateMessage),
    Notification(NotificationMessage),
    /// KEEPALIVE has no body — it is just the 19-byte header.
    Keepalive,
    RouteRefresh(RouteRefreshMessage),
    /// UPDATE with one or more malformed attributes handled per RFC 7606.
    ///
    /// Not acted on where it is received: the transport hands it to the FSM as
    /// [`FsmInput::MalformedUpdate`](crate::fsm::FsmInput::MalformedUpdate), which
    /// applies the RFC 4271 §8.2.2 state rules before any RFC 7606 recovery
    /// (treat-as-withdraw, attribute discard, or session reset).
    MalformedUpdate(MalformedUpdate),
}

impl BgpMessage {
    /// Decode one complete BGP message from `buf`.
    ///
    /// `buf` must contain exactly one message: the 19-byte header followed by
    /// the body. Use the framing layer to split a TCP stream into individual
    /// messages before calling this.
    ///
    /// # Errors
    ///
    /// Returns `CodecError` if the marker is corrupt, the length is out of
    /// range, the type is unknown, or any field within the body is malformed.
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        Self::decode_with_limit(buf, MAX_LEN_EXTENDED)
    }

    /// Decode from wire bytes, enforcing `max_len` as the upper bound on total
    /// message size. Use [`MAX_LEN`] for the RFC 4271 default or
    /// [`MAX_LEN_EXTENDED`] when RFC 8654 Extended Message is in effect.
    ///
    /// # Errors
    ///
    /// Returns `CodecError` if the marker is corrupt, the length is out of
    /// range or exceeds `max_len`, the type is unknown, or any field within
    /// the body is malformed.
    pub fn decode_with_limit(buf: &[u8], max_len: usize) -> Result<Self, CodecError> {
        // Defaults to `AsnWidth::Four` (assume the 4-octet AS number
        // capability is negotiated) to preserve this method's existing
        // behavior for callers with no session/capability context (tests,
        // fuzzing, `ironbgp-mrt`). The framing layer's `BgpCodec`, which
        // decodes messages for a real, capability-negotiated session, calls
        // `decode_with_limit_and_caps` directly instead.
        //
        // With no session, the sender's neighbor type is unknown too. It is
        // taken as `Internal`, the one under which RFC 7606 §7.5, §7.9 and
        // §7.10 judge every attribute rather than discard some unread.
        Self::decode_with_limit_and_caps(buf, max_len, AsnWidth::Four, PeerType::Internal)
    }

    /// Like [`Self::decode_with_limit`], but `asn_width` explicitly states
    /// how AS numbers are encoded on this session (RFC 6793 §4): it governs
    /// the width of every ASN in `AS_PATH` and `AGGREGATOR` (RFC 7606 §7.7:
    /// 6 vs. 8 bytes), and decides how `AS4_PATH` / `AS4_AGGREGATOR` are
    /// handled — merged into `AS_PATH` / `AGGREGATOR` for a two-octet peer
    /// (§4.2.3), discarded for a four-octet peer (§4.1).
    ///
    /// `peer_type` states what kind of neighbor sent the message. RFC 7606
    /// handles a malformed `LOCAL_PREF` (§7.5), `ORIGINATOR_ID` (§7.9) or
    /// `CLUSTER_LIST` (§7.10) by treat-as-withdraw from an internal neighbor
    /// and by attribute discard from an external one. A confederation member
    /// is internal for `LOCAL_PREF` and external for the other two
    /// (ADR-059).
    ///
    /// # Errors
    ///
    /// Same as [`Self::decode_with_limit`].
    pub fn decode_with_limit_and_caps(
        buf: &[u8],
        max_len: usize,
        asn_width: AsnWidth,
        peer_type: PeerType,
    ) -> Result<Self, CodecError> {
        let mut cur = Cursor::new(buf);
        let (msg_type, total_len) = decode_header(&mut cur, max_len)?;

        // RFC 4271 §6.1: a Length below "the minimum length" of an OPEN or an
        // UPDATE is Bad Message Length, not an error in its body. A short
        // NOTIFICATION is not refused here: it is never answered (§6.4).
        if buf.len() != total_len as usize || usize::from(total_len) < msg_type.min_len() {
            return Err(CodecError::InvalidLength(total_len));
        }

        // cur is now positioned at the body (total_len - HEADER_LEN bytes remain).
        match msg_type {
            MsgType::Open => {
                let open = OpenMessage::decode(&mut cur)?;
                // RFC 4271 §4.1: "'padding' of extra data after the message
                // is not allowed. Therefore, the Length field MUST have the
                // smallest value required, given the rest of the message."
                // OPEN's own fields are all explicitly length-prefixed
                // (fixed fields + a declared optional-parameters length), so
                // any bytes left in `cur` once those are consumed are
                // padding the declared header Length permitted but the
                // message content didn't need.
                if cur.remaining() != 0 {
                    return Err(CodecError::InvalidLength(total_len));
                }
                Ok(Self::Open(open))
            }
            MsgType::Update => match UpdateMessage::decode(&mut cur, asn_width, peer_type)? {
                UpdateDecodeOutcome::Clean(u) => Ok(Self::Update(u)),
                UpdateDecodeOutcome::Partial {
                    update,
                    errors,
                    treat_as_withdraw,
                    session_reset,
                } => Ok(Self::MalformedUpdate(MalformedUpdate {
                    update,
                    errors,
                    treat_as_withdraw,
                    session_reset,
                })),
            },
            MsgType::Notification => Ok(Self::Notification(NotificationMessage::decode(&mut cur)?)),
            MsgType::Keepalive => {
                if cur.remaining() != 0 {
                    return Err(CodecError::InvalidLength(total_len));
                }
                Ok(Self::Keepalive)
            }
            MsgType::RouteRefresh => {
                let rr = RouteRefreshMessage::decode(&mut cur)?;
                // RFC 4271 §4.1, same rationale as the OPEN arm above:
                // ROUTE_REFRESH's body is a fixed 4 bytes (AFI + subtype +
                // SAFI); anything past that within the declared header
                // Length is disallowed padding.
                if cur.remaining() != 0 {
                    return Err(CodecError::InvalidLength(total_len));
                }
                Ok(Self::RouteRefresh(rr))
            }
        }
    }

    /// The BGP message Type octet this message carries on the wire (RFC 4271
    /// §4.1: 1 OPEN, 2 UPDATE, 3 NOTIFICATION, 4 KEEPALIVE; RFC 2918: 5
    /// ROUTE-REFRESH). A [`BgpMessage::MalformedUpdate`] was received as an
    /// UPDATE, so it reports 2.
    ///
    /// This is the value RFC 6608 §4 requires in the Data field of a Finite
    /// State Machine Error NOTIFICATION identifying the unexpected message.
    #[must_use]
    pub fn type_code(&self) -> u8 {
        self.message_type().as_u8()
    }

    fn message_type(&self) -> MsgType {
        match self {
            Self::Open(_) => MsgType::Open,
            Self::Update(_) | Self::MalformedUpdate(_) => MsgType::Update,
            Self::Notification(_) => MsgType::Notification,
            Self::Keepalive => MsgType::Keepalive,
            Self::RouteRefresh(_) => MsgType::RouteRefresh,
        }
    }

    /// Encode this message to wire format, including the 19-byte header,
    /// using four-octet AS numbers ([`AsnWidth::Four`]).
    ///
    /// Equivalent to `self.encode_with(AsnWidth::Four)`. Use
    /// [`Self::encode_with`] for a session whose peer did not negotiate the
    /// four-octet AS capability.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(AsnWidth::Four)
    }

    /// Encode this message to wire format for a session whose AS numbers are
    /// `asn_width` octets wide (RFC 6793).
    ///
    /// Only UPDATEs depend on the width. For [`AsnWidth::Two`] the encoder
    /// performs RFC 6793 §4.2.2: every non-mappable ASN in `AS_PATH` /
    /// `AGGREGATOR` is written as `AS_TRANS`, and the true values are
    /// preserved in `AS4_PATH` / `AS4_AGGREGATOR` (generated when the
    /// caller has not already attached them). For [`AsnWidth::Four`],
    /// `AS4_PATH` / `AS4_AGGREGATOR` are omitted (§4.1: "MUST NOT be
    /// carried in an UPDATE message between NEW BGP speakers").
    ///
    /// No length is checked: a message too large to represent comes out
    /// corrupt. Use [`Self::encode_within`] for bytes that go on the wire.
    ///
    /// # Panics
    ///
    /// On [`Self::MalformedUpdate`], which only the decoder produces.
    #[must_use]
    pub fn encode_with(&self, asn_width: AsnWidth) -> Vec<u8> {
        match self {
            Self::Open(m) => m.encode(),
            Self::Update(m) => m.encode_with(asn_width),
            Self::Notification(m) => m.encode(),
            Self::Keepalive => {
                let mut w = Writer::new();
                encode_header(&mut w, MsgType::Keepalive, 0);
                w.finish()
            }
            Self::RouteRefresh(m) => m.encode(),
            Self::MalformedUpdate(_) => {
                unreachable!("MalformedUpdate is a decode-only variant and is never sent")
            }
        }
    }

    /// Encode as [`Self::encode_with`] does, for a peer that accepts messages
    /// up to `limit`, never producing one that it may not be sent.
    ///
    /// A NOTIFICATION that is too long has its data cut to fit instead of
    /// being refused: it must still be sent (RFC 8654 §5).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the message cannot be represented within `limit`.
    pub fn encode_within(
        &self,
        asn_width: AsnWidth,
        limit: MessageSizeLimit,
    ) -> Result<Vec<u8>, EncodeError> {
        match self {
            Self::MalformedUpdate(_) => return Err(EncodeError::NotSendable),
            Self::Open(open) => open.check_lengths()?,
            Self::Update(_) | Self::Notification(_) | Self::Keepalive | Self::RouteRefresh(_) => {}
        }
        // Every two-octet length field is covered by the check on the whole
        // message: a section that would overflow one makes the message longer
        // than any limit.
        let mut bytes = self.encode_with(asn_width);
        let message_type = self.message_type();
        let max = limit.for_message(message_type);
        if bytes.len() > max {
            if message_type != MsgType::Notification {
                return Err(EncodeError::MessageTooLong {
                    message_type,
                    length: bytes.len(),
                    limit: max,
                });
            }
            bytes.truncate(max);
            header::set_length(&mut bytes);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ironbgp_types::{AfiSafi, AsPath, Asn, Origin};

    use super::*;

    fn roundtrip(msg: &BgpMessage) -> BgpMessage {
        let encoded = msg.encode();
        BgpMessage::decode(&encoded).unwrap()
    }

    #[test]
    fn test_keepalive_roundtrip() {
        assert_eq!(roundtrip(&BgpMessage::Keepalive), BgpMessage::Keepalive);
    }

    #[test]
    fn test_keepalive_is_19_bytes() {
        assert_eq!(BgpMessage::Keepalive.encode().len(), 19);
    }

    #[test]
    fn test_open_roundtrip() {
        let msg = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65001,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![
                Capability::FourByteAsn(65001),
                Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
                Capability::RouteRefresh,
            ],
        });
        assert_eq!(roundtrip(&msg), msg);
    }

    #[test]
    fn test_update_roundtrip() {
        let nlri: ironbgp_types::Nlri<Ipv4Addr> = "10.0.0.0/8".parse().unwrap();
        let msg = BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
            announced: vec![nlri],
        });
        assert_eq!(roundtrip(&msg), msg);
    }

    // ── EOR wire encoding ─────────────────────────────────────────────────────
    //
    // RFC 4724 §2: the IPv4 End-of-RIB marker is a minimum-length UPDATE (23
    // bytes).  The IPv6 EOR is an UPDATE carrying an empty MP_UNREACH_NLRI for
    // IPv6 unicast.  We verify both the byte-count and the roundtrip so that a
    // codec change can't silently produce a malformed EOR that would cause the
    // remote peer to send a NOTIFICATION.

    #[test]
    fn test_ipv4_eor_encodes_to_23_bytes() {
        // RFC 4271 §4.3: minimum UPDATE = 19-byte header + 2-byte withdrawn_len
        // + 2-byte total_attr_len = 23 bytes.  An all-empty UPDATE IS that
        // minimum; a receiver MUST treat it as End-of-RIB per RFC 4724 §2.
        let eor = BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        });
        assert_eq!(
            eor.encode().len(),
            23,
            "IPv4 EOR must be the minimum-length UPDATE (23 bytes per RFC 4271 §4.3)"
        );
    }

    #[test]
    fn test_ipv4_eor_roundtrip() {
        let eor = BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![],
            announced: vec![],
        });
        assert_eq!(
            roundtrip(&eor),
            eor,
            "IPv4 EOR must survive encode→decode unchanged"
        );
    }

    #[test]
    fn test_ipv6_eor_roundtrip() {
        // RFC 4724 §2: for non-IPv4 families the EOR is an UPDATE carrying
        // an empty MP_UNREACH_NLRI for the relevant <AFI, SAFI>.
        use crate::message::MpUnreachNlri;
        use ironbgp_types::AfiSafi;
        let eor = BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                prefixes: vec![],
            })],
            announced: vec![],
        });
        assert_eq!(
            roundtrip(&eor),
            eor,
            "IPv6 EOR must survive encode→decode unchanged"
        );
    }

    #[test]
    fn test_ipv6_eor_has_no_ipv4_content() {
        // The IPv6 EOR must not carry any IPv4 withdrawn or announced NLRIs —
        // only the MP_UNREACH_NLRI path attribute.
        use crate::message::MpUnreachNlri;
        use ironbgp_types::AfiSafi;
        let eor = BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                prefixes: vec![],
            })],
            announced: vec![],
        })
        .encode();
        let decoded = BgpMessage::decode(&eor).unwrap();
        if let BgpMessage::Update(u) = decoded {
            assert!(
                u.withdrawn.is_empty(),
                "IPv6 EOR must have no IPv4 withdrawn NLRIs"
            );
            assert!(
                u.announced.is_empty(),
                "IPv6 EOR must have no IPv4 announced NLRIs"
            );
            assert_eq!(
                u.attributes.len(),
                1,
                "IPv6 EOR must carry exactly one path attribute"
            );
            assert!(
                matches!(
                    &u.attributes[0],
                    PathAttribute::MpUnreachNlri(m) if m.afi_safi == AfiSafi::IPV6_UNICAST && m.prefixes.is_empty()
                ),
                "IPv6 EOR attribute must be empty MP_UNREACH_NLRI for IPv6 unicast: {:?}",
                u.attributes[0]
            );
        } else {
            panic!("decoded message is not an UPDATE: {decoded:?}");
        }
    }

    #[test]
    fn test_notification_roundtrip() {
        let msg = BgpMessage::Notification(NotificationMessage {
            error: NotificationError::HoldTimerExpired,
            data: vec![],
        });
        assert_eq!(roundtrip(&msg), msg);
    }

    #[test]
    fn test_route_refresh_roundtrip() {
        let msg = BgpMessage::RouteRefresh(RouteRefreshMessage::new(AfiSafi::IPV6_UNICAST));
        assert_eq!(roundtrip(&msg), msg);
    }

    #[test]
    fn test_decode_rejects_wrong_length() {
        // A buffer that claims to be 19 bytes long but has 20 bytes.
        let mut keepalive = BgpMessage::Keepalive.encode();
        keepalive.push(0x00);
        assert!(matches!(
            BgpMessage::decode(&keepalive),
            Err(CodecError::InvalidLength(_))
        ));
    }

    #[test]
    fn test_decode_rejects_bad_marker() {
        let mut keepalive = BgpMessage::Keepalive.encode();
        keepalive[0] = 0x00;
        assert_eq!(
            BgpMessage::decode(&keepalive),
            Err(CodecError::InvalidMarker)
        );
    }

    // ── Cursor truncated-read paths ───────────────────────────────────────────

    /// Build a syntactically valid BGP frame (all-0xFF marker, correct length)
    /// but with a custom body, so that body-level parsing can fail.
    fn make_raw_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let total_len = 19 + body.len();
        let mut bytes = vec![0xFF_u8; 16];
        bytes.extend_from_slice(&u16::try_from(total_len).unwrap().to_be_bytes());
        bytes.push(msg_type);
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn test_truncated_read_u8_notification_no_body() {
        // NOTIFICATION with empty body → read_u8 for error code fails.
        let raw = make_raw_message(3, &[]);
        assert!(matches!(
            BgpMessage::decode(&raw),
            Err(CodecError::Truncated {
                needed: 1,
                available: 0
            })
        ));
    }

    /// RFC 4271 §6.1: a Length below the minimum of an UPDATE (23) or an OPEN
    /// (29) is Bad Message Length, so the body is not read at all.
    #[test]
    fn test_length_below_the_type_minimum_is_invalid_length() {
        for (msg_type, body, length) in [
            (2, &[0x00][..], 20),
            (1, &[4][..], 20),
            (1, &[4, 0xFF, 0x00, 0x00, 0x5A, 0x0A][..], 25),
        ] {
            assert_eq!(
                BgpMessage::decode(&make_raw_message(msg_type, body)),
                Err(CodecError::InvalidLength(length))
            );
        }
    }

    #[test]
    fn test_cursor_read_u16_and_bytes_truncated() {
        let mut cur = Cursor::new(&[0x00]);
        assert_eq!(
            cur.read_u16(),
            Err(CodecError::Truncated {
                needed: 2,
                available: 1
            })
        );
        assert_eq!(
            cur.read_ipv4addr(),
            Err(CodecError::Truncated {
                needed: 4,
                available: 1
            })
        );
    }

    #[test]
    fn test_cursor_read_u32_truncated() {
        // read_u32 with 3 bytes remaining — its own truncation guard (lines 71-75).
        // All production callers pre-check `remaining() < 4` so this branch is
        // unreachable through `BgpMessage::decode`, requiring a direct Cursor test.
        let mut cur = Cursor::new(&[0x00, 0x01, 0x02]);
        assert!(matches!(
            cur.read_u32(),
            Err(CodecError::Truncated {
                needed: 4,
                available: 3
            })
        ));
    }

    #[test]
    fn test_keepalive_with_extra_body_is_error() {
        // Header claims length=20 and body has 1 byte → Keepalive body must be empty.
        let raw = make_raw_message(4, &[0x00]);
        assert!(matches!(
            BgpMessage::decode(&raw),
            Err(CodecError::InvalidLength(20))
        ));
    }

    #[test]
    fn test_open_with_trailing_padding_is_error() {
        // RFC 4271 §4.1: "'padding' of extra data after the message is not
        // allowed." A minimal OPEN body (version, my_as, hold_time, bgp_id,
        // opt_len=0) is 10 bytes; one extra trailing byte inside the
        // declared header Length must be rejected, not silently discarded.
        let body: &[u8] = &[
            4, // version
            0xFF, 0xE9, // my_as = 65001
            0x00, 0x5A, // hold_time = 90
            10, 0, 0, 1,    // bgp_id
            0,    // opt_len = 0
            0x00, // trailing padding byte
        ];
        let raw = make_raw_message(1, body);
        assert!(matches!(
            BgpMessage::decode(&raw),
            Err(CodecError::InvalidLength(30))
        ));
    }

    #[test]
    fn test_open_with_trailing_padding_after_capabilities_is_error() {
        // Same clause, but with a non-empty (and otherwise valid) optional
        // parameters block, to confirm the check isn't accidentally tied to
        // the opt_len=0 case above.
        let body: &[u8] = &[
            4, // version
            0xFF, 0xE9, // my_as
            0x00, 0x5A, // hold_time
            10, 0, 0, 1, // bgp_id
            4, // opt_len = 4
            2, 2, 6,
            0,    // type=2 (Capabilities), len=2, cap_code=6 (ExtendedMessage), cap_len=0
            0x00, // trailing padding byte, outside the declared opt_len
        ];
        let raw = make_raw_message(1, body);
        assert!(matches!(
            BgpMessage::decode(&raw),
            Err(CodecError::InvalidLength(34))
        ));
    }

    #[test]
    fn test_route_refresh_with_trailing_padding_is_error() {
        // RFC 4271 §4.1, same clause: ROUTE_REFRESH's body is a fixed 4
        // bytes (AFI + subtype + SAFI); a trailing byte within the declared
        // header Length must be rejected.
        let body: &[u8] = &[0x00, 0x01, 0x00, 0x01, 0x00]; // AFI=1, subtype=0, SAFI=1, + padding
        let raw = make_raw_message(5, body);
        assert!(matches!(
            BgpMessage::decode(&raw),
            Err(CodecError::InvalidLength(24))
        ));
    }

    #[test]
    fn test_malformed_update_decode_produces_malformed_update_variant() {
        // UPDATE with an invalid ORIGIN value (5) → Partial decode → MalformedUpdate.
        // Wire: 2-byte withdrawn-len=0, 2-byte attr-len=4, ORIGIN attr with value 5.
        let body: &[u8] = &[
            0x00, 0x00, // withdrawn routes length
            0x00, 0x04, // total path attribute length
            0x40, // flags: well-known mandatory
            0x01, // type: ORIGIN
            0x01, // length: 1
            0x05, // value: 5 (invalid — only 0/1/2 are defined)
        ];
        let raw = make_raw_message(2, body);
        let msg = BgpMessage::decode(&raw).unwrap();
        assert!(
            matches!(msg, BgpMessage::MalformedUpdate(_)),
            "expected MalformedUpdate, got {msg:?}"
        );
    }

    #[test]
    #[should_panic(expected = "MalformedUpdate is a decode-only variant")]
    fn test_malformed_update_encode_panics() {
        let msg = BgpMessage::MalformedUpdate(MalformedUpdate {
            update: UpdateMessage {
                withdrawn: vec![],
                attributes: vec![],
                announced: vec![],
            },
            errors: vec![],
            treat_as_withdraw: false,
            session_reset: false,
        });
        let _ = msg.encode();
    }
}
