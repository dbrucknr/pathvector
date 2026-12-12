//! RFC 7606 handling of an incorrect `MP_REACH_NLRI` / `MP_UNREACH_NLRI`
//! (issue #353).
//!
//! Expected behaviour is derived from the RFC text, not from the decoder.
//!
//! RFC 7606 §3(j):
//!
//! > in order to use the approach of "treat-as-withdraw", the entire NLRI field
//! > and/or the MP_REACH_NLRI and MP_UNREACH_NLRI attributes need to be
//! > successfully parsed [...] If this is not possible, the procedures of
//! > [RFC4271] and/or [RFC4760] continue to apply, meaning that the "session
//! > reset" approach (or the "AFI/SAFI disable" approach) MUST be followed.
//!
//! RFC 7606 §5.3, the `MP_REACH_NLRI` or `MP_UNREACH_NLRI` attribute "SHALL be
//! considered to be incorrect" if an NLRI length is inconsistent with the
//! AFI/SAFI, if the last NLRI exceeds what remains of the attribute, if the
//! attribute flags are inconsistent with RFC 4760, or if "The length of the
//! MP_UNREACH_NLRI attribute is less than 3, or the length of the
//! MP_REACH_NLRI attribute is less than 5."
//!
//! RFC 7606 §7.11: for an unexpected Length of Next Hop Network Address, "the
//! "session reset" or "AFI/SAFI disable" approach MUST be used."
//!
//! This speaker takes the "session reset" approach. RFC 7606 §3(a) requires an
//! UPDATE Message Error NOTIFICATION; RFC 4760 §7 says the session "SHOULD be
//! terminated with the Notification message code/subcode indicating "UPDATE
//! Message Error"/"Optional Attribute Error""; RFC 4271 §6.3: "The Data field
//! MUST contain the attribute (type, length, and value)", where §4.3 defines
//! the attribute type as the flags octet followed by the type code.
//!
//! Every attribute below is written out by hand from RFC 4271 §4.3 and RFC
//! 4760 §3 / §4, and every UPDATE is decoded by the production codec.

#![allow(clippy::doc_markdown)] // quoted RFC prose, not identifiers

use ironbgp_types::{Afi, AfiSafi, Nlri, Safi};

use super::{
    AttributeErrorPolicy, BgpMessage, MalformedUpdate, NotificationError, NotificationMessage,
    PathAttribute, UpdateMsgError,
};
use crate::fsm::UpdateRecovery;

/// Optional, non-transitive: the flags RFC 4760 §3 / §4 give both attributes.
const OPTIONAL: u8 = 0x80;
const MP_REACH: u8 = 14;
const MP_UNREACH: u8 = 15;

const ORIGIN_IGP: [u8; 4] = [0x40, 0x01, 0x01, 0x00];
/// An empty `AS_PATH`.
const AS_PATH: [u8; 3] = [0x40, 0x02, 0x00];
const NEXT_HOP: [u8; 7] = [0x40, 0x03, 0x04, 192, 0, 2, 1];
/// The classic NLRI field announcing 198.51.100.0/24.
const CLASSIC_NLRI: [u8; 4] = [24, 198, 51, 100];

const AFI_IPV4: u8 = 1;
const AFI_IPV6: u8 = 2;
const SAFI_UNICAST: u8 = 1;
const SAFI_MULTICAST: u8 = 2;

/// 2001:db8:1::/48 in RFC 4760 §5 encoding.
const V6_PREFIX: [u8; 7] = [48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01];
/// 203.0.113.0/24.
const V4_PREFIX: [u8; 4] = [24, 203, 0, 113];

/// One path attribute with a one-octet length.
fn attr(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, type_code, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}

/// An `MP_REACH_NLRI` value (RFC 4760 §3).
fn reach_value(afi: u8, safi: u8, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut v = vec![0, afi, safi, u8::try_from(next_hop.len()).unwrap()];
    v.extend_from_slice(next_hop);
    v.push(0); // Reserved
    v.extend_from_slice(nlri);
    v
}

/// An `MP_UNREACH_NLRI` value (RFC 4760 §4).
fn unreach_value(afi: u8, safi: u8, nlri: &[u8]) -> Vec<u8> {
    let mut v = vec![0, afi, safi];
    v.extend_from_slice(nlri);
    v
}

/// 2001:db8::1, or the first `len` octets of a longer filler.
fn next_hop(len: usize) -> Vec<u8> {
    let mut nh = vec![0u8; len];
    for (i, b) in [0x20, 0x01, 0x0d, 0xb8].iter().enumerate() {
        if i < len {
            nh[i] = *b;
        }
    }
    if let Some(last) = nh.last_mut() {
        *last = 1;
    }
    nh
}

/// A complete UPDATE with `attrs` as the path attributes and `nlri` as the
/// classic NLRI field.
fn frame(attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8, 0]; // Withdrawn Routes Length
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(attrs);
    body.extend_from_slice(nlri);
    let mut f = vec![0xFF; 16];
    f.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    f.push(2);
    f.extend_from_slice(&body);
    f
}

/// The two shapes an UPDATE carrying `broken` can take: on its own, and next
/// to a classic IPv4 route with its mandatory attributes. The second is the
/// one where treating the UPDATE as a withdrawal would leave the routes the
/// broken attribute was replacing installed.
fn shapes(broken: &[u8]) -> [(&'static str, Vec<u8>); 2] {
    let mut alone = broken.to_vec();
    alone.extend_from_slice(&ORIGIN_IGP);
    alone.extend_from_slice(&AS_PATH);
    let mut mixed = alone.clone();
    mixed.extend_from_slice(&NEXT_HOP);
    [
        ("alone", frame(&alone, &[])),
        ("with classic NLRI", frame(&mixed, &CLASSIC_NLRI)),
    ]
}

fn decode_malformed(bytes: &[u8]) -> MalformedUpdate {
    match BgpMessage::decode(bytes).expect("an attribute error is not a framing error") {
        BgpMessage::MalformedUpdate(m) => m,
        other => panic!("expected a malformed UPDATE, got {other:?}"),
    }
}

/// UPDATE Message Error / Optional Attribute Error, Data = the attribute.
fn optional_attribute_error(attribute: &[u8]) -> NotificationMessage {
    NotificationMessage {
        error: NotificationError::UpdateMessage(UpdateMsgError::OptionalAttributeError),
        data: attribute.to_vec(),
    }
}

/// Asserts the session-reset approach for `broken`, whatever else the UPDATE
/// carries.
#[track_caller]
fn assert_resets(case: &str, broken: &[u8]) {
    for (shape, bytes) in shapes(broken) {
        let recovery = UpdateRecovery::classify(decode_malformed(&bytes));
        assert_eq!(
            recovery.notification(),
            Some(&optional_attribute_error(broken)),
            "{case}, {shape}"
        );
    }
}

/// RFC 7606 §7.11: the next hop for IPv6 unicast is 16 octets, or 32 with a
/// link-local address (RFC 2545 §3).
#[test]
fn rfc7606_7_11_unexpected_ipv6_next_hop_length_resets_the_session() {
    for len in [0, 4, 12, 15, 17, 24, 31, 33] {
        let broken = attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(len), &V6_PREFIX),
        );
        assert_resets(&format!("IPv6 next hop of {len} octets"), &broken);
    }
}

/// RFC 7606 §7.11, RFC 4760 §3: an IPv4 next hop is 4 octets. RFC 8950, which
/// would also allow 16 or 32, is not advertised.
#[test]
fn rfc7606_7_11_unexpected_ipv4_next_hop_length_resets_the_session() {
    for len in [0, 3, 5, 12, 16, 32] {
        let broken = attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_IPV4, SAFI_UNICAST, &next_hop(len), &V4_PREFIX),
        );
        assert_resets(&format!("IPv4 next hop of {len} octets"), &broken);
    }
}

/// RFC 7606 §5.3: "the length of the MP_REACH_NLRI attribute is less than 5".
#[test]
fn rfc7606_5_3_mp_reach_shorter_than_five_octets_resets_the_session() {
    let full = [0, AFI_IPV6, SAFI_UNICAST, 0];
    for len in 0..=full.len() {
        let broken = attr(OPTIONAL, MP_REACH, &full[..len]);
        assert_resets(&format!("MP_REACH_NLRI of {len} octets"), &broken);
    }
}

/// RFC 7606 §5.3: "The length of the MP_UNREACH_NLRI attribute is less than 3".
#[test]
fn rfc7606_5_3_mp_unreach_shorter_than_three_octets_resets_the_session() {
    let full = [0, AFI_IPV6];
    for len in 0..=full.len() {
        let broken = attr(OPTIONAL, MP_UNREACH, &full[..len]);
        assert_resets(&format!("MP_UNREACH_NLRI of {len} octets"), &broken);
    }
}

/// RFC 7606 §5.3: "if an IPv4 NLRI has a length greater than 32 or an IPv6
/// NLRI has a length greater than 128".
#[test]
fn rfc7606_5_3_nlri_length_too_long_for_the_family_resets_the_session() {
    // Enough octets follow each length for it to be the only defect.
    let long = |bits: u8| {
        let mut nlri = vec![bits];
        nlri.extend(std::iter::repeat_n(0xAA, usize::from(bits).div_ceil(8)));
        nlri
    };
    for (afi, safi, nh_len, bits) in [
        (AFI_IPV4, SAFI_UNICAST, 4, 33),
        (AFI_IPV6, SAFI_UNICAST, 16, 129),
        (AFI_IPV6, SAFI_UNICAST, 16, 255),
        (AFI_IPV4, SAFI_MULTICAST, 4, 33),
        (AFI_IPV6, SAFI_MULTICAST, 16, 129),
    ] {
        let case = format!("NLRI of {bits} bits, AFI {afi} SAFI {safi}");
        let reach = reach_value(afi, safi, &next_hop(nh_len), &long(bits));
        assert_resets(&case, &attr(OPTIONAL, MP_REACH, &reach));
        let unreach = unreach_value(afi, safi, &long(bits));
        assert_resets(&case, &attr(OPTIONAL, MP_UNREACH, &unreach));
    }
}

/// RFC 7606 §5.3: "the length of the last NLRI found exceeds the amount of
/// unconsumed data remaining in the attribute." A good prefix comes first, so
/// the error is only in the last one.
#[test]
fn rfc7606_5_3_last_nlri_overrunning_the_attribute_resets_the_session() {
    for (afi, nh_len, good) in [
        (AFI_IPV4, 4, &V4_PREFIX[..]),
        (AFI_IPV6, 16, &V6_PREFIX[..]),
    ] {
        let mut nlri = good.to_vec();
        nlri.extend_from_slice(&[24, 10, 0]); // /24 needs three octets
        let case = format!("truncated last NLRI, AFI {afi}");
        let reach = reach_value(afi, SAFI_UNICAST, &next_hop(nh_len), &nlri);
        assert_resets(&case, &attr(OPTIONAL, MP_REACH, &reach));
        let unreach = unreach_value(afi, SAFI_UNICAST, &nlri);
        assert_resets(&case, &attr(OPTIONAL, MP_UNREACH, &unreach));
    }
}

/// RFC 7606 §5.3: "The attribute flags of the attribute are inconsistent with
/// those specified in [RFC4760]" — optional and non-transitive. §3(c) allows
/// treat-as-withdraw for flag conflicts only where the attribute's own
/// specification does not mandate otherwise, as §5.3 does here.
#[test]
fn rfc7606_5_3_wrong_flags_reset_the_session() {
    let reach = reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(16), &V6_PREFIX);
    let unreach = unreach_value(AFI_IPV6, SAFI_UNICAST, &V6_PREFIX);
    // Optional+Transitive, well-known transitive, well-known non-transitive.
    for flags in [0xC0, 0x40, 0x00] {
        let case = format!("flags {flags:#04x}");
        assert_resets(&case, &attr(flags, MP_REACH, &reach));
        assert_resets(&case, &attr(flags, MP_UNREACH, &unreach));
    }
}

/// RFC 7606 §3(j): a next hop that runs past the attribute, or no room for
/// the Reserved octet after it, means the NLRI cannot be located. This holds
/// for any AFI/SAFI, since RFC 4760 §3 fixes this framing.
#[test]
fn rfc7606_3_j_next_hop_overrunning_the_attribute_resets_the_session() {
    for (afi, safi) in [(2, 1), (1, 1), (25, 70), (1, 128)] {
        // Next hop length 16 with only four octets following.
        let overrun = [0, afi, safi, 16, 0x20, 0x01, 0x0d, 0xb8];
        assert_resets(
            &format!("next hop overrun, AFI {afi} SAFI {safi}"),
            &attr(OPTIONAL, MP_REACH, &overrun),
        );
        // Next hop complete, Reserved octet missing.
        let no_reserved = [0, afi, safi, 4, 192, 0, 2, 1];
        assert_resets(
            &format!("no Reserved octet, AFI {afi} SAFI {safi}"),
            &attr(OPTIONAL, MP_REACH, &no_reserved),
        );
    }
}

/// RFC 4271 §4.3: an Extended Length attribute carries a two-octet length,
/// and the Data field returns the attribute as it was sent.
#[test]
fn an_extended_length_attribute_is_returned_whole_in_the_data_field() {
    let value = reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(4), &V6_PREFIX);
    let mut broken = vec![0x90, MP_REACH, 0, u8::try_from(value.len()).unwrap()];
    broken.extend_from_slice(&value);
    assert_resets("extended length", &broken);
}

/// RFC 7606 §3(h): "the approach with the strongest action MUST be used": a
/// treat-as-withdraw error beside a broken `MP_UNREACH_NLRI` does not soften
/// the reset.
#[test]
fn rfc7606_3_h_the_reset_beats_a_treat_as_withdraw_error() {
    let broken = attr(OPTIONAL, MP_UNREACH, &[0, AFI_IPV6]);
    let mut attrs = vec![0x40, 0x01, 0x01, 0x07]; // undefined ORIGIN value
    attrs.extend_from_slice(&AS_PATH);
    attrs.extend_from_slice(&NEXT_HOP);
    attrs.extend_from_slice(&broken);
    let m = decode_malformed(&frame(&attrs, &CLASSIC_NLRI));
    assert!(m.treat_as_withdraw && m.session_reset);
    assert_eq!(
        UpdateRecovery::classify(m).notification(),
        Some(&optional_attribute_error(&broken))
    );
}

/// Negative control: everything RFC 4760 allows still decodes cleanly.
#[test]
fn correct_mp_attributes_are_accepted() {
    let mut cases = vec![
        // IPv6 with a global next hop, and with a link-local one (RFC 2545 §3).
        attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(16), &V6_PREFIX),
        ),
        attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(32), &V6_PREFIX),
        ),
        attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_IPV4, SAFI_MULTICAST, &next_hop(4), &V4_PREFIX),
        ),
        // The shortest legal values: 5 octets and 3 (RFC 4724 §2's EoR).
        attr(
            OPTIONAL,
            MP_UNREACH,
            &unreach_value(AFI_IPV6, SAFI_UNICAST, &[]),
        ),
        // Host routes.
        attr(
            OPTIONAL,
            MP_UNREACH,
            &unreach_value(AFI_IPV4, SAFI_UNICAST, &[32, 192, 0, 2, 9]),
        ),
        // The Partial bit is not one RFC 7606 §3(c) judges.
        attr(
            0xA0,
            MP_UNREACH,
            &unreach_value(AFI_IPV6, SAFI_UNICAST, &V6_PREFIX),
        ),
    ];
    let mut host_v6 = vec![128];
    host_v6.extend(next_hop(16));
    cases.push(attr(
        OPTIONAL,
        MP_UNREACH,
        &unreach_value(AFI_IPV6, SAFI_UNICAST, &host_v6),
    ));
    for attribute in cases {
        for (shape, bytes) in shapes(&attribute) {
            let msg = BgpMessage::decode(&bytes).unwrap();
            assert!(
                matches!(msg, BgpMessage::Update(_)),
                "{shape}: {attribute:02x?} gave {msg:?}"
            );
        }
    }
}

// ── A family whose encoding is not implemented (audit 2026-12-12 F1) ──────
//
// RFC 4760 §7, for an *incorrect* MP attribute: "the speaker MUST delete all
// the BGP routes received from that neighbor whose AFI/SAFI is the same as
// the one carried in the incorrect MP_REACH_NLRI or MP_UNREACH_NLRI
// attribute. For the duration of the BGP session over which the UPDATE
// message was received, the speaker then SHOULD ignore all the subsequent
// routes with that AFI/SAFI received over that session." Its consequences are
// scoped to the one family.
//
// RFC 7606 §5.3 judges an NLRI length "inconsistent with the given
// AFI/SAFI", and §7.11 a next-hop length "inconsistent with that which was
// expected ... for the Address Family Identifier and Subsequent Address
// Family Identifier fields": both need the family's own encoding. A speaker
// that does not implement the family has nothing to judge them by, so a
// well-framed attribute of such a family is not a path attribute error, and
// RFC 7606 §5.2 ("if any path attribute errors are encountered") does not
// apply to it. ADR-057: an MP attribute of a family the session did not
// negotiate "changes nothing and is counted; the negotiated part of a mixed
// UPDATE is applied; no reset or treat-as-withdraw for this alone".
//
// So: the attribute is kept as its family (for the daemon to discard and
// count), the rest of the UPDATE is a clean UPDATE, and the session stays up.

/// L2VPN EVPN (RFC 7432): AFI 25, SAFI 70.
const AFI_L2VPN: u8 = 25;
const SAFI_EVPN: u8 = 70;
/// VPN-IPv4 / VPN-IPv6 (RFC 4364, RFC 4659): SAFI 128.
const SAFI_VPN: u8 = 128;
/// Labelled unicast (RFC 8277): SAFI 4.
const SAFI_LABELLED: u8 = 4;

/// Families whose encodings this speaker does not implement, each with a
/// next hop and an NLRI well formed for that family.
fn unimplemented_cases() -> Vec<(&'static str, u8, u8, usize, Vec<u8>)> {
    // VPN-IPv4 NLRI (RFC 4364 §4.3.4, RFC 8277 §2): length in bits, label
    // (3), RD (8), prefix. 24 + 64 + 24 = 112 bits for 198.51.100.0/24.
    let mut vpn_v4 = vec![112, 0, 0x01, 0x01];
    vpn_v4.extend_from_slice(&[0, 0, 0xFB, 0xF0, 0, 0, 0, 1]); // RD 0:64496:1
    vpn_v4.extend_from_slice(&[198, 51, 100]);
    // Labelled IPv4 (RFC 8277 §2): label (3) then 203.0.113.0/24: 48 bits.
    let labelled = vec![48, 0, 0x01, 0x01, 203, 0, 113];
    // EVPN route type 3 (RFC 7432 §7.3): type, length, RD, Ethernet Tag,
    // IP Address Length 32, originating router 192.0.2.1.
    let mut evpn = vec![3, 17];
    evpn.extend_from_slice(&[0, 0, 0xFB, 0xF0, 0, 0, 0, 1]);
    evpn.extend_from_slice(&[0, 0, 0, 0, 32, 192, 0, 2, 1]);
    vec![
        // RFC 4364 §4.3.2: an RD of zero then the IPv4 address: 12 octets.
        ("VPN-IPv4", AFI_IPV4, SAFI_VPN, 12, vpn_v4.clone()),
        // RFC 4659 §3.2.1.1: an RD of zero then the IPv6 address: 24 octets.
        ("VPN-IPv6", AFI_IPV6, SAFI_VPN, 24, vpn_v4),
        ("labelled IPv4", AFI_IPV4, SAFI_LABELLED, 4, labelled),
        ("L2VPN EVPN", AFI_L2VPN, SAFI_EVPN, 4, evpn),
        // An AFI no RFC assigns, with an arbitrary next hop.
        ("AFI 3 SAFI 1", 3, SAFI_UNICAST, 7, vec![1, 2, 3]),
    ]
}

/// What a decoded attribute of a family not implemented must be: kept as its
/// family, `MP_REACH_NLRI` with its value as received, `MP_UNREACH_NLRI` with
/// no prefix read.
#[track_caller]
fn assert_kept_as_family(
    case: &str,
    attrs: &[PathAttribute],
    reach: bool,
    afi: u8,
    safi: u8,
    value: &[u8],
) {
    let family = AfiSafi::new(Afi::new(u16::from(afi)), Safi::new(safi));
    let kept = attrs.iter().any(|a| match a {
        PathAttribute::MpReachNlriUndecoded(mp) => {
            reach && mp.afi_safi == family && mp.value == value
        }
        PathAttribute::MpUnreachNlri(mp) => {
            !reach && mp.afi_safi == family && mp.prefixes.is_empty()
        }
        _ => false,
    });
    assert!(kept, "{case}: not kept as its family: {attrs:?}");
}

/// The regression for F1, shape 2: next to classic IPv4 NLRI, the UPDATE is
/// a clean UPDATE. The IPv4 route is announced with its attributes, not
/// withdrawn, and the attribute of the other family is kept as that family.
#[test]
fn rfc4760_7_an_unimplemented_family_leaves_the_classic_routes_announced() {
    let classic: Nlri<std::net::Ipv4Addr> = "198.51.100.0/24".parse().unwrap();
    for (name, afi, safi, nh_len, nlri) in unimplemented_cases() {
        for reach in [true, false] {
            let value = if reach {
                reach_value(afi, safi, &next_hop(nh_len), &nlri)
            } else {
                unreach_value(afi, safi, &nlri)
            };
            let attribute = attr(OPTIONAL, if reach { MP_REACH } else { MP_UNREACH }, &value);
            let (_, bytes) = &shapes(&attribute)[1];
            let case = format!("{name}, {}", if reach { "MP_REACH" } else { "MP_UNREACH" });
            let BgpMessage::Update(u) = BgpMessage::decode(bytes).unwrap() else {
                panic!(
                    "{case}: not a clean UPDATE: {:?}",
                    BgpMessage::decode(bytes)
                );
            };
            assert_eq!(u.announced, vec![classic], "{case}");
            assert!(u.withdrawn.is_empty(), "{case}");
            assert!(
                u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::Origin(_))),
                "{case}"
            );
            assert!(
                u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::AsPath(_))),
                "{case}"
            );
            assert!(
                u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::NextHop(_))),
                "{case}"
            );
            assert_kept_as_family(&case, &u.attributes, reach, afi, safi, &value);
        }
    }
}

/// The regression for F1, shape 1: the usual shape of such an UPDATE, the MP
/// attribute with ORIGIN and AS_PATH and no classic NLRI. It is a clean
/// UPDATE, so neither RFC 7606 §5.2 (which needs a path attribute error) nor
/// any other recovery applies, and the session stays up.
#[test]
fn rfc4760_7_an_unimplemented_family_alone_is_not_an_error() {
    for (name, afi, safi, nh_len, nlri) in unimplemented_cases() {
        for reach in [true, false] {
            let value = if reach {
                reach_value(afi, safi, &next_hop(nh_len), &nlri)
            } else {
                unreach_value(afi, safi, &nlri)
            };
            let attribute = attr(OPTIONAL, if reach { MP_REACH } else { MP_UNREACH }, &value);
            let (_, bytes) = &shapes(&attribute)[0];
            let case = format!("{name}, {}", if reach { "MP_REACH" } else { "MP_UNREACH" });
            let msg = BgpMessage::decode(bytes).unwrap();
            let BgpMessage::Update(u) = &msg else {
                // Report what recovery would have done, as the audit probe did.
                let reset = matches!(&msg, BgpMessage::MalformedUpdate(m)
                    if UpdateRecovery::classify(m.clone()).is_session_reset());
                panic!("{case}: not a clean UPDATE (session reset: {reset}): {msg:?}");
            };
            assert!(
                u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::Origin(_))),
                "{case}"
            );
            assert!(
                u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::AsPath(_))),
                "{case}"
            );
            assert_kept_as_family(&case, &u.attributes, reach, afi, safi, &value);
        }
    }
}

/// An undecoded attribute encodes back to the octets received, so nothing
/// built from a received UPDATE can send a different one.
#[test]
fn an_undecoded_mp_reach_encodes_as_received() {
    for (name, afi, safi, nh_len, nlri) in unimplemented_cases() {
        let attribute = attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(afi, safi, &next_hop(nh_len), &nlri),
        );
        let (_, bytes) = &shapes(&attribute)[1];
        let msg = BgpMessage::decode(bytes).unwrap();
        assert_eq!(&msg.encode(), bytes, "{name}");
    }
}

/// RFC 7606 §3(j): with a treat-as-withdraw error elsewhere, the NLRI of the
/// unimplemented family cannot be withdrawn as parsed; §3(j) then allows the
/// "AFI/SAFI disable" approach instead of a reset, and this speaker never
/// accepts that family at all. So a malformed ORIGIN next to an EVPN
/// MP_REACH_NLRI that carries NLRI is a treat-as-withdraw, not a reset.
///
/// The contrast: the same MP_REACH_NLRI with no NLRI, so that the UPDATE
/// "doesn't encode any reachable NLRI" (§5.2), is a reset.
#[test]
fn rfc7606_3_j_a_withdraw_error_beside_an_unimplemented_family() {
    let bad_origin = [0x40, 0x01, 0x01, 0x07]; // §7.1: an undefined value
    let (_, _, _, _, evpn) = unimplemented_cases().remove(3);
    for (nlri, resets) in [(evpn, false), (Vec::new(), true)] {
        let mut attrs = attr(
            OPTIONAL,
            MP_REACH,
            &reach_value(AFI_L2VPN, SAFI_EVPN, &next_hop(4), &nlri),
        );
        attrs.extend_from_slice(&bad_origin);
        attrs.extend_from_slice(&AS_PATH);
        let m = decode_malformed(&frame(&attrs, &[]));
        assert!(m.treat_as_withdraw && !m.session_reset, "{m:?}");
        let recovery = UpdateRecovery::classify(m);
        assert_eq!(
            recovery.is_session_reset(),
            resets,
            "NLRI {nlri:02x?}: {recovery:?}"
        );
    }
}

/// The framing and flags are the same for every family (RFC 4760 §3, §4;
/// RFC 7606 §5.3), so an attribute of an unimplemented family that breaks
/// them is still incorrect and still resets the session.
#[test]
fn an_unimplemented_family_with_broken_framing_still_resets() {
    // The next-hop length runs past the attribute.
    let mut overrun = vec![0, AFI_L2VPN, SAFI_EVPN, 40];
    overrun.extend_from_slice(&[0; 8]);
    assert_resets(
        "EVPN next hop overruns",
        &attr(OPTIONAL, MP_REACH, &overrun),
    );
    // No Reserved octet.
    let no_reserved = [0, AFI_L2VPN, SAFI_EVPN, 4, 192, 0, 2, 1];
    assert_resets(
        "EVPN without Reserved",
        &attr(OPTIONAL, MP_REACH, &no_reserved),
    );
    // Shorter than 3 octets.
    assert_resets(
        "MP_UNREACH of 2 octets",
        &attr(OPTIONAL, MP_UNREACH, &[0, AFI_L2VPN]),
    );
    // Flags: transitive (§5.3, "inconsistent with those specified").
    let value = reach_value(AFI_L2VPN, SAFI_EVPN, &next_hop(4), &[]);
    assert_resets("EVPN with transitive flags", &attr(0xC0, MP_REACH, &value));
}

/// Negative case: an implemented family that is malformed is still incorrect
/// (RFC 7606 §5.3) and still resets the session when an unimplemented one
/// sits beside it.
#[test]
fn a_malformed_implemented_family_beside_an_unimplemented_one_still_resets() {
    let mut bad_v6 = V6_PREFIX.to_vec();
    bad_v6.push(129); // §5.3: longer than an IPv6 prefix
    let broken = attr(
        OPTIONAL,
        MP_UNREACH,
        &unreach_value(AFI_IPV6, SAFI_UNICAST, &bad_v6),
    );
    let (_, _, _, _, evpn) = unimplemented_cases().remove(3);
    let evpn = attr(
        OPTIONAL,
        MP_REACH,
        &reach_value(AFI_L2VPN, SAFI_EVPN, &next_hop(4), &evpn),
    );
    let mut attrs = evpn;
    attrs.extend_from_slice(&broken);
    for (shape, bytes) in shapes(&attrs) {
        let recovery = UpdateRecovery::classify(decode_malformed(&bytes));
        assert_eq!(
            recovery.notification(),
            Some(&optional_attribute_error(&broken)),
            "{shape}"
        );
    }
}

/// The decoded UPDATE keeps nothing of a broken attribute: no prefix it
/// carried is announced to the consumer.
#[test]
fn a_broken_mp_attribute_contributes_no_prefixes() {
    let mut nlri = V6_PREFIX.to_vec();
    nlri.push(129);
    let broken = attr(
        OPTIONAL,
        MP_REACH,
        &reach_value(AFI_IPV6, SAFI_UNICAST, &next_hop(16), &nlri),
    );
    for (_, bytes) in shapes(&broken) {
        let m = decode_malformed(&bytes);
        assert!(
            !m.update
                .attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri(_)))
        );
        assert!(m.errors.iter().any(|e| e.type_code == MP_REACH
            && matches!(e.policy, AttributeErrorPolicy::SessionReset { .. })));
        let classic: Nlri<std::net::Ipv4Addr> = "198.51.100.0/24".parse().unwrap();
        assert!(m.update.announced.iter().all(|n| *n == classic));
    }
}

proptest::proptest! {
    /// RFC 7606 §3(j) leaves two answers for a multiprotocol attribute of a
    /// family this speaker implements: it parses, or the session is reset
    /// (§5.3, §7.11). Whatever the value octets are, it is never treated as a
    /// withdrawal and never discarded.
    #[test]
    fn rfc7606_3_j_an_implemented_family_is_parsed_or_reset(
        reach in proptest::bool::ANY,
        afi in proptest::sample::select(vec![AFI_IPV4, AFI_IPV6]),
        safi in proptest::sample::select(vec![SAFI_UNICAST, SAFI_MULTICAST]),
        nh_len in proptest::sample::select(vec![0u8, 4, 16, 32]),
        tail in proptest::collection::vec(proptest::num::u8::ANY, 0..80),
    ) {
        let mut value = vec![0, afi, safi];
        if reach {
            value.push(nh_len);
        }
        value.extend_from_slice(&tail);
        let type_code = if reach { MP_REACH } else { MP_UNREACH };
        let broken = attr(OPTIONAL, type_code, &value);
        for (_, bytes) in shapes(&broken) {
            match BgpMessage::decode(&bytes).unwrap() {
                BgpMessage::Update(_) => {}
                BgpMessage::MalformedUpdate(m) => {
                    let recovery = UpdateRecovery::classify(m);
                    let expected = optional_attribute_error(&broken);
                    proptest::prop_assert_eq!(recovery.notification(), Some(&expected));
                }
                other => proptest::prop_assert!(false, "{other:?}"),
            }
        }
    }
}

proptest::proptest! {
    /// RFC 4760 §7 / RFC 7606 §5.3, §7.11 over the whole space of families
    /// this speaker does not implement: whatever the AFI, SAFI, next-hop
    /// length and NLRI octets, the session is reset only when the framing
    /// common to every family is broken (§5.3: under 5 / 3 octets; a next hop
    /// that overruns the attribute). Otherwise the UPDATE is clean, the
    /// classic route stays announced and the attribute is kept as its family.
    #[test]
    fn rfc4760_7_an_unimplemented_family_never_resets_unless_misframed(
        reach in proptest::bool::ANY,
        afi in proptest::num::u16::ANY,
        safi in proptest::num::u8::ANY,
        nh_len in proptest::num::u8::ANY,
        tail in proptest::collection::vec(proptest::num::u8::ANY, 0..80),
        with_classic in proptest::bool::ANY,
    ) {
        proptest::prop_assume!(!(matches!(afi, 1 | 2) && matches!(safi, 1 | 2)));
        let [afi_hi, afi_lo] = afi.to_be_bytes();
        let mut value = vec![afi_hi, afi_lo, safi];
        if reach {
            value.push(nh_len);
        }
        value.extend_from_slice(&tail);
        // RFC 4760 §3: AFI 2, SAFI 1, length 1, next hop, Reserved 1.
        let framed = if reach {
            value.len() >= 5 + usize::from(nh_len)
        } else {
            true
        };
        let type_code = if reach { MP_REACH } else { MP_UNREACH };
        let attribute = attr(OPTIONAL, type_code, &value);
        let (_, bytes) = &shapes(&attribute)[usize::from(with_classic)];
        let msg = BgpMessage::decode(bytes).unwrap();
        if framed {
            let BgpMessage::Update(u) = &msg else {
                return Err(proptest::test_runner::TestCaseError::fail(format!("{msg:?}")));
            };
            proptest::prop_assert_eq!(u.announced.len(), usize::from(with_classic));
            let family = AfiSafi::new(Afi::new(afi), Safi::new(safi));
            let kept = u.attributes.iter().any(|a| match a {
                PathAttribute::MpReachNlriUndecoded(mp) => mp.afi_safi == family && mp.value == value,
                PathAttribute::MpUnreachNlri(mp) => mp.afi_safi == family && mp.prefixes.is_empty(),
                _ => false,
            });
            proptest::prop_assert!(kept, "{:?}", u.attributes);
            // An undecoded MP_REACH_NLRI encodes back to what was received.
            // (An MP_UNREACH_NLRI of such a family keeps only its family.)
            if reach {
                proptest::prop_assert_eq!(&msg.encode(), bytes);
            }
        } else {
            let BgpMessage::MalformedUpdate(m) = msg else {
                return Err(proptest::test_runner::TestCaseError::fail("misframed, yet clean"));
            };
            let recovery = UpdateRecovery::classify(m);
            proptest::prop_assert_eq!(
                recovery.notification(),
                Some(&optional_attribute_error(&attribute))
            );
        }
    }
}
