//! Wire-level proof for issue #310: the encoder puts `MP_REACH_NLRI` /
//! `MP_UNREACH_NLRI` before every other path attribute.
//!
//! RFC 7606 §5.1 (Encoding NLRI):
//!
//! > The MP_REACH_NLRI or MP_UNREACH_NLRI attribute (if present) SHALL be
//! > encoded as the very first path attribute in an UPDATE message.
//!
//! and, for the receiving side of the same section:
//!
//! > Since older BGP speakers may not implement these restrictions, an
//! > implementation MUST still be prepared to receive these fields in any
//! > position or combination.
//!
//! Expected bytes are written out by hand from RFC 4271 §4.3 (attribute
//! header: flags, type code, length) and RFC 4760 §3 / §4 (attribute values;
//! both are "optional non-transitive", so flags `0x80`), never produced by
//! the codec under test.

use std::net::Ipv6Addr;

use ironbgp_types::{AfiSafi, AsPath, Asn, NextHop, Nlri, Origin};

use super::{
    AsnWidth, BgpMessage, MpReachNlri, MpReachUndecoded, MpUnreachNlri, PathAttribute, Prefix,
    UpdateMessage,
};

/// RFC 4760 §3, type code 14.
const MP_REACH_NLRI: u8 = 14;

/// `ORIGIN` IGP: well-known (transitive, `0x40`), type 1, length 1, value 0.
const ORIGIN_IGP: [u8; 4] = [0x40, 0x01, 0x01, 0x00];
/// An empty `AS_PATH` (RFC 4271 §5.1.2, sent to internal peers): `0x40`, type 2,
/// length 0.
const EMPTY_AS_PATH: [u8; 3] = [0x40, 0x02, 0x00];

/// `MP_REACH_NLRI` for `2001:db8::/32` via `2001:db8::1` (RFC 4760 §3): AFI 2,
/// SAFI 1, next-hop length 16, the next hop, Reserved 0, then the prefix
/// as length 32 followed by its four significant octets. Value length:
/// 2 + 1 + 1 + 16 + 1 + 5 = 26.
const MP_REACH_2001_DB8_32: [u8; 29] = [
    0x80, 0x0E, 26, // flags, type 14, length
    0x00, 0x02, // AFI IPv6
    0x01, // SAFI unicast
    16,   // length of next hop
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, // 2001:db8::1
    0x00, // Reserved
    32, 0x20, 0x01, 0x0d, 0xb8, // 2001:db8::/32
];

/// `MP_UNREACH_NLRI` withdrawing `2001:db8::/32` (RFC 4760 §4): AFI 2, SAFI 1,
/// then the prefix. Value length: 2 + 1 + 5 = 8.
const MP_UNREACH_2001_DB8_32: [u8; 11] = [
    0x80, 0x0F, 8, // flags, type 15, length
    0x00, 0x02, 0x01, // AFI IPv6, SAFI unicast
    32, 0x20, 0x01, 0x0d, 0xb8, // 2001:db8::/32
];

fn nlri6(s: &str) -> Nlri<Ipv6Addr> {
    s.parse().unwrap()
}

fn mp_reach() -> PathAttribute {
    PathAttribute::MpReachNlri(MpReachNlri {
        afi_safi: AfiSafi::IPV6_UNICAST,
        next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
        prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
    })
}

fn mp_unreach() -> PathAttribute {
    PathAttribute::MpUnreachNlri(MpUnreachNlri {
        afi_safi: AfiSafi::IPV6_UNICAST,
        prefixes: vec![Prefix::V6(nlri6("2001:db8::/32"))],
    })
}

/// A complete UPDATE (RFC 4271 §4.3) with no withdrawn routes, `attrs` as
/// the path attributes and no NLRI.
fn frame_update(attrs: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8, 0]; // Withdrawn Routes Length
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(attrs);
    let mut f = vec![0xFF; 16];
    f.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    f.push(2);
    f.extend_from_slice(&body);
    f
}

/// The path attribute type codes of an encoded UPDATE, in wire order. Walks
/// the attribute headers by hand (RFC 4271 §4.3: an Extended Length flag of
/// `0x10` means a two-octet length) rather than through the decoder.
fn wire_attribute_type_codes(message: &[u8]) -> Vec<u8> {
    let body = &message[19..];
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let at = 2 + withdrawn_len;
    let attrs_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    let attrs = &body[at + 2..at + 2 + attrs_len];
    let mut codes = Vec::new();
    let mut i = 0;
    while i < attrs.len() {
        let flags = attrs[i];
        codes.push(attrs[i + 1]);
        let (len, header) = if flags & 0x10 == 0 {
            (usize::from(attrs[i + 2]), 3)
        } else {
            (
                usize::from(u16::from_be_bytes([attrs[i + 2], attrs[i + 3]])),
                4,
            )
        };
        i += header + len;
    }
    codes
}

/// RFC 7606 §5.1: an announcement whose attributes list `MP_REACH_NLRI`
/// last still carries it as the very first path attribute on the wire.
#[test]
fn mp_reach_listed_last_is_encoded_first() {
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::new()),
            mp_reach(),
        ],
        announced: vec![],
    });
    let mut attrs = MP_REACH_2001_DB8_32.to_vec();
    attrs.extend_from_slice(&ORIGIN_IGP);
    attrs.extend_from_slice(&EMPTY_AS_PATH);
    assert_eq!(msg.encode_with(AsnWidth::Four), frame_update(&attrs));
}

/// RFC 7606 §5.1 applies to `MP_UNREACH_NLRI` as well.
#[test]
fn mp_unreach_listed_last_is_encoded_first() {
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![PathAttribute::Origin(Origin::Igp), mp_unreach()],
        announced: vec![],
    });
    let mut attrs = MP_UNREACH_2001_DB8_32.to_vec();
    attrs.extend_from_slice(&ORIGIN_IGP);
    assert_eq!(msg.encode_with(AsnWidth::Four), frame_update(&attrs));
}

/// RFC 7606 §5.1 is about the attribute, not its family: an
/// `MP_REACH_NLRI` of a family whose encoding is not implemented (here L2VPN
/// EVPN, AFI 25, SAFI 70), kept undecoded, is encoded first too.
#[test]
fn undecoded_mp_reach_listed_last_is_encoded_first() {
    // AFI 25, SAFI 70, a 4-octet next hop 192.0.2.1, Reserved, one octet of
    // NLRI the encoder does not interpret.
    let value = vec![0x00, 25, 70, 4, 192, 0, 2, 1, 0x00, 0x03];
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::new()),
            PathAttribute::MpReachNlriUndecoded(MpReachUndecoded {
                afi_safi: AfiSafi::new(ironbgp_types::Afi::new(25), ironbgp_types::Safi::new(70)),
                value: value.clone(),
            }),
        ],
        announced: vec![],
    });
    let mut attrs = vec![0x80, MP_REACH_NLRI, u8::try_from(value.len()).unwrap()];
    attrs.extend_from_slice(&value);
    attrs.extend_from_slice(&ORIGIN_IGP);
    attrs.extend_from_slice(&EMPTY_AS_PATH);
    assert_eq!(msg.encode_with(AsnWidth::Four), frame_update(&attrs));
}

/// Toward a two-octet peer the encoder appends an `AS4_PATH` of its own
/// (RFC 6793 §4.2.2). RFC 7606 §5.1 still puts `MP_REACH_NLRI` ahead of it
/// and of everything else.
#[test]
fn mp_reach_stays_first_when_the_encoder_adds_as4_path() {
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            // 131072 is not mappable to two octets, so AS4_PATH is needed.
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(131_072)])),
            mp_reach(),
        ],
        announced: vec![],
    });
    // ORIGIN 1, AS_PATH 2, AS4_PATH 17.
    assert_eq!(
        wire_attribute_type_codes(&msg.encode_with(AsnWidth::Two)),
        vec![MP_REACH_NLRI, 1, 2, 17]
    );
}

/// An `MP_REACH_NLRI` long enough to need the Extended Length bit is still
/// written first.
#[test]
fn extended_length_mp_reach_is_encoded_first() {
    let prefixes = (0..100u16)
        .map(|i| Prefix::V6(Nlri::new(Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0), 48).unwrap()))
        .collect();
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::new()),
            PathAttribute::LocalPref(100),
            PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi: AfiSafi::IPV6_UNICAST,
                next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
                prefixes,
            }),
        ],
        announced: vec![],
    });
    let wire = msg.encode_with(AsnWidth::Four);
    // First attribute header: optional non-transitive with Extended Length.
    assert_eq!(&wire[23..25], &[0x90, MP_REACH_NLRI]);
    assert_eq!(
        wire_attribute_type_codes(&wire),
        vec![MP_REACH_NLRI, 1, 2, 5]
    );
}

/// The IPv6 End-of-RIB marker (RFC 4724 §2) is an UPDATE whose only
/// attribute is an empty `MP_UNREACH_NLRI`, so it is first by construction.
#[test]
fn ipv6_end_of_rib_carries_mp_unreach_first() {
    let msg = BgpMessage::Update(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            prefixes: vec![],
        })],
        announced: vec![],
    });
    assert_eq!(
        msg.encode_with(AsnWidth::Four),
        frame_update(&[0x80, 0x0F, 3, 0x00, 0x02, 0x01])
    );
}

/// RFC 7606 §5.1: "an implementation MUST still be prepared to receive these
/// fields in any position". An UPDATE from an older speaker with
/// `MP_REACH_NLRI` after `ORIGIN` and `AS_PATH` decodes cleanly, attributes in
/// wire order.
#[test]
fn mp_reach_received_last_is_accepted() {
    let mut attrs = ORIGIN_IGP.to_vec();
    attrs.extend_from_slice(&EMPTY_AS_PATH);
    attrs.extend_from_slice(&MP_REACH_2001_DB8_32);
    let decoded = BgpMessage::decode(&frame_update(&attrs)).unwrap();
    assert_eq!(
        decoded,
        BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::new()),
                mp_reach(),
            ],
            announced: vec![],
        })
    );
}

/// The same for `MP_UNREACH_NLRI` received after another attribute.
#[test]
fn mp_unreach_received_last_is_accepted() {
    let mut attrs = ORIGIN_IGP.to_vec();
    attrs.extend_from_slice(&MP_UNREACH_2001_DB8_32);
    let decoded = BgpMessage::decode(&frame_update(&attrs)).unwrap();
    assert_eq!(
        decoded,
        BgpMessage::Update(UpdateMessage {
            withdrawn: vec![],
            attributes: vec![PathAttribute::Origin(Origin::Igp), mp_unreach()],
            announced: vec![],
        })
    );
}
