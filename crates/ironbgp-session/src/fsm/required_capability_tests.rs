//! Which peer OPENs meet the configured capability requirements, and what a
//! refused one is told.
//!
//! The expectations come from the capability's defining RFC:
//!
//! - RFC 5492 §3: refuse with Unsupported Capability, naming "the capability or
//!   capabilities that cause the speaker to send the message"; §4: identical
//!   copies "do not change the meaning"; §5: each is encoded as in an OPEN.
//! - RFC 4760 §8: Multiprotocol is code 1, length 4, `<AFI, Res., SAFI>`, and
//!   several tuples are several capabilities.
//! - RFC 6793 §3: the four-octet AS capability's value is the speaker's own AS.
//! - RFC 9234 §4.2: a required Role that is missing is Role Mismatch.
//!
//! TLVs are written out by hand rather than produced by the encoder under test.

use std::net::Ipv4Addr;

use proptest::prelude::*;

use ironbgp_types::{AfiSafi, Role};

use super::*;

const IPV4_UNICAST_TLV: [u8; 6] = [1, 4, 0, 1, 0, 1];
const IPV6_UNICAST_TLV: [u8; 6] = [1, 4, 0, 2, 0, 1];
const IPV4_MULTICAST_TLV: [u8; 6] = [1, 4, 0, 1, 0, 2];
const OUR_ASN: u32 = 65001;

fn mp(family: AfiSafi) -> Capability {
    Capability::MultiProtocol(family)
}

fn graceful_restart(restart_time: u16) -> Capability {
    Capability::GracefulRestart {
        restart_flags: 0,
        restart_time,
        families: vec![],
    }
}

/// What the session does with a peer OPEN offering `offered`, given that it
/// advertises `ours` and requires `required`.
fn receive_open(
    required: &[RequiredCapability],
    ours: &[Capability],
    offered: &[Capability],
) -> (State, Vec<FsmOutput>) {
    let mut fsm = Fsm::new(FsmConfig {
        local_as: OUR_ASN,
        public_as: OUR_ASN,
        local_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
        hold_time: 90,
        capabilities: ours.to_vec(),
        required_capabilities: required.to_vec(),
        peer_as: None,
        confederation_member: false,
        send_hold_time: SendHoldTime::default(),
    });
    fsm.process(FsmInput::ManualStart);
    fsm.process(FsmInput::TcpConnected);
    let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Open(OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_id: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: offered.to_vec(),
    })));
    (fsm.state(), outputs)
}

fn notification(outputs: &[FsmOutput]) -> Option<(NotificationError, Vec<u8>)> {
    outputs.iter().find_map(|o| match o {
        FsmOutput::SendMessage(BgpMessage::Notification(n)) => {
            Some((n.error.clone(), n.data.clone()))
        }
        _ => None,
    })
}

#[track_caller]
fn accepted(required: &[RequiredCapability], ours: &[Capability], offered: &[Capability]) {
    let (state, outputs) = receive_open(required, ours, offered);
    assert_eq!(notification(&outputs), None, "{offered:?}");
    assert_eq!(state, State::OpenConfirm, "{offered:?}");
}

#[track_caller]
fn refused_naming(
    required: &[RequiredCapability],
    ours: &[Capability],
    offered: &[Capability],
    data: &[u8],
) {
    let (state, outputs) = receive_open(required, ours, offered);
    assert_eq!(
        notification(&outputs),
        Some((
            NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability),
            data.to_vec()
        )),
        "{offered:?}"
    );
    assert_eq!(state, State::Idle, "{offered:?}");
}

const REQUIRE_V6: RequiredCapability = RequiredCapability::MultiProtocol(AfiSafi::IPV6_UNICAST);
const REQUIRE_V4: RequiredCapability = RequiredCapability::MultiProtocol(AfiSafi::IPV4_UNICAST);

#[test]
fn rfc4760_8_another_family_does_not_meet_a_required_one() {
    refused_naming(
        &[REQUIRE_V6],
        &[],
        &[mp(AfiSafi::IPV4_UNICAST)],
        &IPV6_UNICAST_TLV,
    );
}

#[test]
fn rfc4760_8_both_the_afi_and_the_safi_count() {
    let near_misses = [
        mp(AfiSafi::IPV4_UNICAST),   // the SAFI alone
        mp(AfiSafi::IPV6_MULTICAST), // the AFI alone
    ];
    refused_naming(&[REQUIRE_V6], &[], &near_misses, &IPV6_UNICAST_TLV);
}

#[test]
fn rfc4760_8_a_required_family_is_found_among_several() {
    accepted(
        &[REQUIRE_V4, REQUIRE_V6],
        &[],
        &[
            mp(AfiSafi::IPV4_MULTICAST),
            mp(AfiSafi::IPV6_UNICAST),
            mp(AfiSafi::IPV4_UNICAST),
        ],
    );
}

#[test]
fn rfc5492_3_only_the_missing_capabilities_are_named() {
    let required = [
        REQUIRE_V4,
        REQUIRE_V6,
        RequiredCapability::MultiProtocol(AfiSafi::IPV4_MULTICAST),
    ];
    refused_naming(
        &required,
        &[],
        &[mp(AfiSafi::IPV4_UNICAST)],
        &[IPV6_UNICAST_TLV, IPV4_MULTICAST_TLV].concat(),
    );
    // No Multiprotocol capability at all, so not IPv4 unicast either.
    refused_naming(&[REQUIRE_V4], &[], &[], &IPV4_UNICAST_TLV);
}

#[test]
fn rfc5492_4_identical_copies_change_nothing() {
    let twice = [mp(AfiSafi::IPV6_UNICAST), mp(AfiSafi::IPV6_UNICAST)];
    accepted(&[REQUIRE_V6], &[], &twice);
    // A requirement configured twice is still one capability in the "set".
    refused_naming(&[REQUIRE_V6, REQUIRE_V6], &[], &[], &IPV6_UNICAST_TLV);
}

#[test]
fn rfc6793_four_octet_as_support_does_not_depend_on_the_asn() {
    let ours = [Capability::FourByteAsn(OUR_ASN)];
    accepted(
        &[RequiredCapability::FourOctetAs],
        &ours,
        &[Capability::FourByteAsn(65002)],
    );
    // Missing: code 65, length 4, the AS our own OPEN carries (65001 = 0xfde9).
    refused_naming(
        &[RequiredCapability::FourOctetAs],
        &ours,
        &[],
        &[65, 4, 0, 0, 0xfd, 0xe9],
    );
    refused_naming(
        &[RequiredCapability::FourOctetAs],
        &[],
        &[],
        &[65, 4, 0, 0, 0xfd, 0xe9],
    );
}

#[test]
fn rfc4724_graceful_restart_is_met_whatever_its_values() {
    let required = [RequiredCapability::GracefulRestart];
    accepted(&required, &[graceful_restart(120)], &[graceful_restart(5)]);
    // Missing: our own advertisement, code 64, length 2, Restart Time 120.
    refused_naming(&required, &[graceful_restart(120)], &[], &[64, 2, 0, 120]);
    refused_naming(&required, &[], &[], &[64, 2, 0, 0]);
}

#[test]
fn rfc2918_and_rfc8654_capabilities_have_no_value() {
    let required = [
        RequiredCapability::RouteRefresh,
        RequiredCapability::ExtendedMessage,
    ];
    accepted(
        &required,
        &[],
        &[Capability::ExtendedMessage, Capability::RouteRefresh],
    );
    refused_naming(&required, &[], &[], &[2, 0, 6, 0]);
}

#[test]
fn rfc9234_4_2_strict_mode_refuses_a_missing_role_with_role_mismatch() {
    let required = [RequiredCapability::Role];
    let ours = [Capability::Role(Role::Provider)];
    // Role 7 is unassigned (§4.1, Table 1): a Role Capability, but one that
    // corresponds to nothing in Table 2, so it is refused the same way.
    let unassigned = Capability::Unknown {
        code: 9,
        value: vec![7],
    };
    for offered in [vec![], vec![unassigned]] {
        let (state, outputs) = receive_open(&required, &ours, &offered);
        assert_eq!(
            notification(&outputs),
            Some((
                NotificationError::OpenMessage(OpenMsgError::RoleMismatch),
                vec![]
            )),
            "{offered:?}"
        );
        assert_eq!(state, State::Idle);
    }
    accepted(&required, &ours, &[Capability::Role(Role::Customer)]);
}

#[test]
fn rfc9234_4_2_without_strict_mode_a_missing_role_is_ignored() {
    accepted(&[], &[Capability::Role(Role::Provider)], &[]);
}

/// RFC 5492 §5 names what was missing; a Role is reported by RFC 9234's own
/// NOTIFICATION, so the other capabilities go first.
#[test]
fn another_missing_capability_is_reported_before_a_missing_role() {
    refused_naming(
        &[RequiredCapability::Role, REQUIRE_V6],
        &[Capability::Role(Role::Provider)],
        &[],
        &IPV6_UNICAST_TLV,
    );
}

fn family() -> impl Strategy<Value = (u16, u8)> {
    (1u16..=2, 1u8..=2)
}

fn afi_safi((afi, safi): (u16, u8)) -> AfiSafi {
    AfiSafi::new(ironbgp_types::Afi::new(afi), ironbgp_types::Safi::new(safi))
}

proptest! {
    /// Refused exactly when a required tuple is not among those offered, naming
    /// those tuples once each in the order required.
    #[test]
    fn prop_required_families_are_a_subset_of_the_offered_ones(
        required in prop::collection::vec(family(), 0..5),
        offered in prop::collection::vec(family(), 0..5),
    ) {
        let mut missing: Vec<(u16, u8)> = Vec::new();
        for f in &required {
            if !offered.contains(f) && !missing.contains(f) {
                missing.push(*f);
            }
        }
        let expected = (!missing.is_empty()).then(|| {
            let data = missing
                .iter()
                .flat_map(|&(afi, safi)| {
                    let [high, low] = afi.to_be_bytes();
                    [1, 4, high, low, 0, safi]
                })
                .collect();
            (NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability), data)
        });

        let required: Vec<_> = required
            .iter()
            .map(|&f| RequiredCapability::MultiProtocol(afi_safi(f)))
            .collect();
        let offered: Vec<_> = offered.iter().map(|&f| mp(afi_safi(f))).collect();
        let (_, outputs) = receive_open(&required, &[], &offered);

        prop_assert_eq!(notification(&outputs), expected);
    }
}
