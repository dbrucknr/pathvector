//! RFC 9234 §4.2 Role correctness, for every value a peer can send.
//!
//! The expectations come from the RFC text, written out here rather than taken
//! from [`ironbgp_types::Role`]:
//!
//! - §4.1, Table 1: "0 Provider, 1 RS, 2 RS-Client, 3 Customer, 4 Peer,
//!   5-255 Unassigned".
//! - §4.2: "If the BGP Role Capability is advertised, and one is also received
//!   from the peer, the Roles MUST correspond to the relationships in Table 2.
//!   If the Roles do not correspond, the BGP speaker MUST reject the connection
//!   using the Role Mismatch Notification (code 2, subcode 11)." Table 2 lists
//!   Provider/Customer, Customer/Provider, RS/RS-Client, RS-Client/RS and
//!   Peer/Peer, and nothing with an unassigned value.
//! - §4.2: "If an eBGP speaker receives multiple but identical BGP Role
//!   Capabilities with the same value in each, then the speaker considers them
//!   to be a single BGP Role Capability and proceeds [RFC5492]. If multiple BGP
//!   Role Capabilities are received and not all of them have the same value,
//!   then the BGP speaker MUST reject the connection using the Role Mismatch
//!   Notification (code 2, subcode 11)."
//! - §4.2: "if the BGP Role Capability is sent but one is not received, the BGP
//!   Speaker SHOULD ignore the absence"; in "strict mode" it is rejected with
//!   Role Mismatch.
//!
//! The peer's OPEN is built as wire bytes and decoded by the codec, so the
//! decoder's handling of an unassigned value is under test too. The verdict is
//! read from the NOTIFICATION's encoded bytes.

use std::net::Ipv4Addr;

use proptest::prelude::*;

use super::*;

const OUR_ASN: u32 = 65001;
const PEER_ASN: u16 = 64496;

/// RFC 9234 Table 2 as (local, remote) wire values, from Table 1's numbering.
const TABLE_2: [(u8, u8); 5] = [
    (0, 3), // Provider  - Customer
    (3, 0), // Customer  - Provider
    (1, 2), // RS        - RS-Client
    (2, 1), // RS-Client - RS
    (4, 4), // Peer      - Peer
];

/// What RFC 9234 §4.2 requires of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Proceed,
    RoleMismatch,
}

/// The model: §4.2 applied to our advertised Role value (if any) and the Role
/// values the peer sent, in order.
fn expected(local: Option<u8>, received: &[u8], strict: bool) -> Verdict {
    let Some(&first) = received.first() else {
        return if strict {
            Verdict::RoleMismatch
        } else {
            Verdict::Proceed
        };
    };
    if received.iter().any(|&value| value != first) {
        return Verdict::RoleMismatch;
    }
    match local {
        Some(ours) if !TABLE_2.contains(&(ours, first)) => Verdict::RoleMismatch,
        _ => Verdict::Proceed,
    }
}

/// A peer OPEN on the wire, with a four-octet AS capability and one Role
/// Capability (code 9, length 1) per entry of `roles`.
fn peer_open_bytes(roles: &[u8]) -> Vec<u8> {
    let mut caps = vec![65, 4];
    caps.extend_from_slice(&u32::from(PEER_ASN).to_be_bytes());
    for &role in roles {
        caps.extend_from_slice(&[9, 1, role]);
    }
    let mut params = vec![2, u8::try_from(caps.len()).expect("capabilities fit")];
    params.extend_from_slice(&caps);

    let mut body = vec![4];
    body.extend_from_slice(&PEER_ASN.to_be_bytes());
    body.extend_from_slice(&90u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.push(u8::try_from(params.len()).expect("parameters fit"));
    body.extend_from_slice(&params);

    let mut msg = vec![0xff; 16];
    msg.extend_from_slice(
        &u16::try_from(19 + body.len())
            .expect("OPEN fits")
            .to_be_bytes(),
    );
    msg.push(1);
    msg.extend_from_slice(&body);
    msg
}

/// Runs the OPEN through the codec and the FSM. Returns the state and the
/// (code, subcode) of any NOTIFICATION, read from its encoded bytes.
fn receive(local: Option<u8>, received: &[u8], strict: bool) -> (State, Option<(u8, u8)>) {
    let mut capabilities = vec![Capability::FourByteAsn(OUR_ASN)];
    if let Some(value) = local {
        capabilities.push(Capability::Role(
            ironbgp_types::Role::from_wire_value(value).expect("local Role is assigned"),
        ));
    }
    let mut fsm = Fsm::new(FsmConfig {
        local_as: OUR_ASN,
        public_as: OUR_ASN,
        local_bgp_id: Ipv4Addr::new(192, 0, 2, 1),
        hold_time: 90,
        capabilities,
        required_capabilities: if strict {
            vec![RequiredCapability::Role]
        } else {
            vec![]
        },
        peer_as: Some(u32::from(PEER_ASN)),
        confederation_member: false,
        send_hold_time: SendHoldTime::default(),
    });
    fsm.process(FsmInput::ManualStart);
    fsm.process(FsmInput::TcpConnected);
    let open = BgpMessage::decode(&peer_open_bytes(received))
        .expect("a Role Capability with any value byte decodes");
    let out = fsm.process(FsmInput::MessageReceived(open));
    let notification = out.iter().find_map(|o| match o {
        FsmOutput::SendMessage(msg @ BgpMessage::Notification(_)) => {
            let bytes = msg.encode();
            assert_eq!(bytes[18], 3, "message type is NOTIFICATION");
            Some((bytes[19], bytes[20]))
        }
        _ => None,
    });
    (fsm.state(), notification)
}

fn check(local: Option<u8>, received: &[u8], strict: bool) -> Result<(), String> {
    let (state, notification) = receive(local, received, strict);
    let got = match (state, notification) {
        (State::OpenConfirm, None) => Verdict::Proceed,
        (State::Idle, Some((2, 11))) => Verdict::RoleMismatch,
        other => return Err(format!("unexpected outcome {other:?}")),
    };
    let want = expected(local, received, strict);
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "local {local:?}, received {received:?}, strict {strict}: \
             expected {want:?}, got {got:?}"
        ))
    }
}

/// Every (local Role, received value) pair: no local Role or each of 0-4,
/// against every byte 0-255. 1,536 cases, so all of them, not a sample.
#[test]
fn every_local_and_received_role_pair_follows_table_2() {
    let mut failures = Vec::new();
    for local in std::iter::once(None).chain((0..=4).map(Some)) {
        for received in 0..=u8::MAX {
            if let Err(e) = check(local, &[received], false) {
                failures.push(e);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures: {failures:#?}",
        failures.len()
    );
}

/// The defect: an unassigned value was ignored, as if no Role had been sent,
/// so a Customer reached `OpenConfirm` with a peer whose Role is 5.
#[test]
fn an_unassigned_received_role_is_a_role_mismatch() {
    assert_eq!(receive(Some(3), &[5], false), (State::Idle, Some((2, 11))));
    assert_eq!(
        receive(Some(4), &[255], false),
        (State::Idle, Some((2, 11)))
    );
}

/// The defect's duplicate form: Provider plus an unassigned value was taken as
/// one consistent Provider.
#[test]
fn an_assigned_and_an_unassigned_role_differ_and_are_rejected() {
    assert_eq!(
        receive(Some(3), &[0, 200], false),
        (State::Idle, Some((2, 11)))
    );
    assert_eq!(
        receive(Some(3), &[200, 0], false),
        (State::Idle, Some((2, 11)))
    );
}

/// Control: with no Role of ours there is nothing for Table 2 to compare, so a
/// single unassigned value proceeds; two differing values are still refused.
#[test]
fn without_a_local_role_only_the_duplicate_rule_applies() {
    assert_eq!(receive(None, &[200], false), (State::OpenConfirm, None));
    assert_eq!(
        receive(None, &[200, 200], false),
        (State::OpenConfirm, None)
    );
    assert_eq!(
        receive(None, &[3, 200], false),
        (State::Idle, Some((2, 11)))
    );
}

/// Strict mode: an unassigned Role is a received Role (it is not missing), and
/// it corresponds to nothing, so it is still Role Mismatch.
#[test]
fn strict_mode_refuses_an_unassigned_role_and_a_missing_one() {
    assert_eq!(receive(Some(0), &[7], true), (State::Idle, Some((2, 11))));
    assert_eq!(receive(Some(0), &[], true), (State::Idle, Some((2, 11))));
    assert_eq!(receive(Some(0), &[3], true), (State::OpenConfirm, None));
}

/// A peer's Role values: mostly drawn from a few values so that identical
/// duplicates are common, sometimes from the whole byte.
fn role_value() -> impl Strategy<Value = u8> {
    prop_oneof![
        3 => prop::sample::select(vec![0u8, 1, 2, 3, 4, 5]),
        1 => any::<u8>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Any number of Role Capabilities (0-4), any values, any local Role or
    /// none, strict or not: the session does what §4.2 requires.
    #[test]
    fn any_set_of_received_roles_follows_rfc_9234(
        local in prop::option::of(0u8..=4),
        received in prop::collection::vec(role_value(), 0..=4),
        strict in any::<bool>(),
    ) {
        // Strict mode is only meaningful when we advertise a Role.
        let strict = strict && local.is_some();
        if let Err(e) = check(local, &received, strict) {
            return Err(TestCaseError::fail(e));
        }
    }
}
