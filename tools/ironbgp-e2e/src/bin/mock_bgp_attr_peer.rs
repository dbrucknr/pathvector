//! A peer pair for `ironbgp-e2e`'s RFC 4271 §5 unrecognized-attribute
//! relay test: proves the *entire* decode → daemon storage → RIB →
//! outbound-reconstruction → encode pipeline for unrecognized transitive
//! optional attributes, not just any one layer in isolation.
//!
//! Listens on `:179` and, on the accepted connection, plays one of two
//! roles selected by its only argument:
//!
//! - `source` — completes the handshake, then sends a single hand-rolled
//!   UPDATE announcing [`TEST_PREFIX`] carrying two unrecognized attributes:
//!   [`UNKNOWN_TRANSITIVE_TYPE`] (Optional+Transitive, Partial bit
//!   genuinely clear on the wire — RFC 4271 §5's "Paths with unrecognized
//!   transitive optional attributes SHOULD be accepted" case) and
//!   [`UNKNOWN_NONTRANSITIVE_TYPE`] (Optional only — the "Unrecognized
//!   non-transitive optional attributes MUST be quietly ignored and not
//!   passed along" case, included as a negative control). Then holds the
//!   connection open.
//! - `observer` — completes the handshake, waits for ironbgpd's
//!   re-advertisement of [`TEST_PREFIX`], and decodes the real wire bytes
//!   of the UPDATE it actually receives (a GoBGP CLI's rendered RIB text
//!   is not precise enough to assert an exact flags octet). Prints a
//!   single `SCENARIO_OUTCOME:` line recording, for the attribute matching
//!   [`UNKNOWN_TRANSITIVE_TYPE`]: whether it is present, whether its Partial
//!   bit (0x20) is now set (RFC 4271 §5: "passed along to other BGP peers
//!   with the Partial bit in the Attribute Flags octet set to 1"), and
//!   whether its value round-tripped unchanged; and for
//!   [`UNKNOWN_NONTRANSITIVE_TYPE`]: whether it is (wrongly) present at all.
//!
//! Two more roles exercise a family ironbgpd does not implement (issue #525,
//! RFC 4760 §7, ADR-057):
//!
//! - `unimplemented-family-source` — sends, in order: an L2VPN EVPN (AFI 25,
//!   SAFI 70) `MP_REACH_NLRI` beside classic NLRI for [`MIXED_PREFIX`]; the
//!   same attribute alone with ORIGIN and AS_PATH (the usual shape); classic
//!   NLRI for [`LATER_PREFIX`]. Prints `SOURCE_NOTIFICATION:` for any
//!   NOTIFICATION it receives.
//! - `unimplemented-family-observer` — waits until ironbgpd has advertised
//!   both prefixes and prints `SCENARIO_OUTCOME: unimplemented_family
//!   mixed_prefix=… later_prefix=…`.
//!
//! `source`'s UPDATE is hand-rolled raw bytes, not built through
//! `ironbgp_session`'s typed `BgpMessage`/`PathAttribute` encoder —
//! that encoder unconditionally ORs the Partial bit into any
//! Optional+Transitive `PathAttribute::Unknown` on encode (RFC 4271 §5's
//! forwarding rule, applied indiscriminately), so a `source` built through
//! it would already send Partial=1 on the wire, making it impossible to
//! prove ironbgpd itself performs the clear-to-set transition. See
//! `source()`'s doc comment for the full explanation; this was caught by
//! external code review (PR #52) after the original version of this file
//! shipped with exactly that false-positive.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ironbgp_session::framing::BgpCodec;
use ironbgp_session::message::{BgpMessage, Capability, OpenMessage, PathAttribute};
use ironbgp_types::AfiSafi;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

const MOCK_AS: u16 = 65001;
const MOCK_BGP_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const TEST_PREFIX: &str = "10.160.0.0/24";

/// Optional (0x80) + Transitive (0x40) — RFC 4271 §5's "SHOULD be accepted
/// ... passed along ... with the Partial bit set" case. Not a type code any
/// `PathAttribute` variant recognizes (see `ironbgp-session`'s
/// `update.rs` `ATTR_*` consts).
const UNKNOWN_TRANSITIVE_TYPE: u8 = 200;
const FLAGS_OPTIONAL_TRANSITIVE: u8 = 0x80 | 0x40;
const FLAG_PARTIAL: u8 = 0x20;
const UNKNOWN_TRANSITIVE_VALUE: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

/// Optional (0x80) only, non-transitive — RFC 4271 §5's "MUST be quietly
/// ignored and not passed along" case, included as a negative control.
const UNKNOWN_NONTRANSITIVE_TYPE: u8 = 201;
const FLAGS_OPTIONAL_NONTRANSITIVE: u8 = 0x80;
const UNKNOWN_NONTRANSITIVE_VALUE: [u8; 2] = [0xCA, 0xFE];

#[tokio::main]
async fn main() {
    let role = std::env::args()
        .nth(1)
        .expect("usage: mock_bgp_attr_peer <source|observer>");

    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_attr_peer ({role}) listening on :179");
    loop {
        let (stream, addr) = listener.accept().await.expect("accept connection");
        println!("accepted connection from {addr}, running role {role}");
        tokio::spawn(handle_connection(stream, role.clone()));
    }
}

async fn handle_connection(stream: TcpStream, role: String) {
    match role.as_str() {
        "source" => source(stream).await,
        "observer" => observer(stream).await,
        "unimplemented-family-source" => unimplemented_family_source(stream).await,
        "unimplemented-family-observer" => unimplemented_family_observer(stream).await,
        other => panic!("unknown role: {other}"),
    }
}

async fn do_handshake(stream: TcpStream) -> Framed<TcpStream, BgpCodec> {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        panic!("expected OPEN as the first message");
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: MOCK_AS,
        hold_time: 9,
        bgp_id: MOCK_BGP_ID,
        capabilities: vec![
            Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
            Capability::FourByteAsn(u32::from(MOCK_AS)),
        ],
    };
    framed.send(BgpMessage::Open(our_open)).await.unwrap();
    framed.send(BgpMessage::Keepalive).await.unwrap();

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            other => panic!("expected KEEPALIVE to complete the handshake, got {other:?}"),
        }
    }
    println!("session established");
    framed
}

/// How often an observer sends a KEEPALIVE: a third of the hold time this
/// mock advertises (RFC 4271 §4.4).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);

/// The KEEPALIVE schedule of one session, kept for the session's whole life:
/// receiving a message does not move it, so a peer that sends more often than
/// [`KEEPALIVE_INTERVAL`] cannot postpone this side's KEEPALIVEs.
fn keepalive_schedule() -> tokio::time::Interval {
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + KEEPALIVE_INTERVAL,
        KEEPALIVE_INTERVAL,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

/// The next message from ironbgpd, sending a KEEPALIVE whenever `schedule`
/// is due while it waits, so a slow route never lets ironbgpd's hold timer
/// expire this session. A KEEPALIVE that cannot be sent ends the wait as a
/// closed connection.
async fn next_keeping_alive<S, E>(
    framed: &mut S,
    schedule: &mut tokio::time::Interval,
) -> Option<Result<BgpMessage, E>>
where
    S: futures::Stream<Item = Result<BgpMessage, E>> + futures::Sink<BgpMessage> + Unpin,
{
    loop {
        tokio::select! {
            message = framed.next() => return message,
            _ = schedule.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return None;
                }
            }
        }
    }
}

async fn hold_forever(mut framed: Framed<TcpStream, BgpCodec>) {
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if framed.send(BgpMessage::Keepalive).await.is_err() {
            return;
        }
    }
}

async fn source(stream: TcpStream) {
    let framed = do_handshake(stream).await;

    // `ironbgp_session::message::update::encode` (the only way to build a
    // wire frame through the typed `UpdateMessage`/`PathAttribute` API)
    // unconditionally ORs the Partial bit into any Optional+Transitive
    // `PathAttribute::Unknown` on encode, per RFC 4271 §5's forwarding rule —
    // so going through that encoder here would already send Partial=1 on the
    // wire, making it impossible to prove ironbgpd itself performs the
    // clear-to-set transition (a source that also uses that encoder can't
    // originate a Partial-clear instance to relay in the first place). Hand-
    // rolling the raw frame is required, mirroring
    // `mock_bgp_fault_peer.rs`'s `attribute_flags_conflict_frame()` pattern.
    let mut stream = framed.into_inner();
    if stream
        .write_all(&unknown_transitive_partial_clear_frame())
        .await
        .is_err()
    {
        return;
    }
    println!(
        "sent route for {TEST_PREFIX} carrying unknown-transitive (type \
         {UNKNOWN_TRANSITIVE_TYPE}, Partial bit genuinely clear on the wire) and \
         unknown-non-transitive (type {UNKNOWN_NONTRANSITIVE_TYPE}) attributes"
    );

    let mut buf = [0u8; 256];
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(3)) => {
                if stream.write_all(&keepalive_frame()).await.is_err() {
                    return;
                }
            }
            n = stream.read(&mut buf) => {
                if matches!(n, Ok(0) | Err(_)) {
                    return;
                }
            }
        }
    }
}

/// Marker + length + type — RFC 4271 §4.1.
const HEADER_LEN: u16 = 19;
const MARKER_VALID: [u8; 16] = [0xFF; 16];
const MSG_TYPE_UPDATE: u8 = 2;
const MSG_TYPE_KEEPALIVE: u8 = 4;

fn keepalive_frame() -> Vec<u8> {
    let mut frame = MARKER_VALID.to_vec();
    frame.extend_from_slice(&HEADER_LEN.to_be_bytes());
    frame.push(MSG_TYPE_KEEPALIVE);
    frame
}

/// Hand-rolled UPDATE for [`TEST_PREFIX`] carrying well-formed mandatory
/// attributes plus the two unrecognized-attribute test cases, with the
/// unknown-transitive attribute's Partial bit (0x20) genuinely clear —
/// see `source()`'s doc comment for why this can't go through the typed
/// encoder.
fn unknown_transitive_partial_clear_frame() -> Vec<u8> {
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN = IGP
    // AS_PATH: one Sequence segment containing MOCK_AS as a 4-byte ASN.
    let mock_as = u32::from(MOCK_AS).to_be_bytes();
    attrs.extend_from_slice(&[0x40, 2, 6, 2, 1]);
    attrs.extend_from_slice(&mock_as);
    attrs.extend_from_slice(&[0x40, 3, 4]); // NEXT_HOP
    attrs.extend_from_slice(&MOCK_BGP_ID.octets());
    // Unknown transitive: Optional(0x80)|Transitive(0x40), Partial(0x20) NOT
    // set — the exact case this test needs and the typed encoder cannot
    // produce.
    attrs.push(FLAGS_OPTIONAL_TRANSITIVE);
    attrs.push(UNKNOWN_TRANSITIVE_TYPE);
    attrs.push(u8::try_from(UNKNOWN_TRANSITIVE_VALUE.len()).expect("value fits in one byte"));
    attrs.extend_from_slice(&UNKNOWN_TRANSITIVE_VALUE);
    // Unknown non-transitive: Optional(0x80) only — the negative control.
    attrs.push(FLAGS_OPTIONAL_NONTRANSITIVE);
    attrs.push(UNKNOWN_NONTRANSITIVE_TYPE);
    attrs.push(u8::try_from(UNKNOWN_NONTRANSITIVE_VALUE.len()).expect("value fits in one byte"));
    attrs.extend_from_slice(&UNKNOWN_NONTRANSITIVE_VALUE);

    let mut body = vec![0u8, 0]; // withdrawn_len = 0
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);

    let prefix: Ipv4Addr = TEST_PREFIX
        .split('/')
        .next()
        .expect("prefix literal has an address part")
        .parse()
        .expect("valid prefix address");
    body.push(24); // /24, matching TEST_PREFIX
    body.extend_from_slice(&prefix.octets()[..3]);

    let mut frame = MARKER_VALID.to_vec();
    let total_len = HEADER_LEN + u16::try_from(body.len()).expect("body always fits in u16");
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(MSG_TYPE_UPDATE);
    frame.extend_from_slice(&body);
    frame
}

async fn observer(stream: TcpStream) {
    let mut framed = do_handshake(stream).await;
    let mut schedule = keepalive_schedule();

    loop {
        match next_keeping_alive(&mut framed, &mut schedule).await {
            Some(Ok(BgpMessage::Update(update))) => {
                if !update
                    .announced
                    .iter()
                    .any(|nlri| nlri.to_string() == TEST_PREFIX)
                {
                    continue;
                }

                let transitive = update.attributes.iter().find_map(|attr| match attr {
                    PathAttribute::Unknown {
                        flags,
                        type_code,
                        value,
                    } if *type_code == UNKNOWN_TRANSITIVE_TYPE => Some((*flags, value.clone())),
                    _ => None,
                });
                let nontransitive_present = update.attributes.iter().any(|attr| {
                    matches!(
                        attr,
                        PathAttribute::Unknown { type_code, .. }
                            if *type_code == UNKNOWN_NONTRANSITIVE_TYPE
                    )
                });

                let (transitive_present, partial_bit_set, value_matches) = match transitive {
                    Some((flags, value)) => (
                        true,
                        flags & FLAG_PARTIAL != 0,
                        value == UNKNOWN_TRANSITIVE_VALUE,
                    ),
                    None => (false, false, false),
                };

                println!(
                    "SCENARIO_OUTCOME: transitive_present={transitive_present} \
                     partial_bit_set={partial_bit_set} value_matches={value_matches} \
                     nontransitive_present={nontransitive_present}"
                );

                hold_forever(framed).await;
                return;
            }
            Some(Ok(_)) => {}
            other => panic!("connection closed unexpectedly while waiting for UPDATE: {other:?}"),
        }
    }
}

// ── A family ironbgpd does not implement (issue #525) ──────────────────────

/// Announced beside the EVPN attribute: must reach the observer.
const MIXED_PREFIX: &str = "10.161.0.0/24";
/// Announced after the EVPN-only UPDATE: reaches the observer only if that
/// UPDATE did not reset the session.
const LATER_PREFIX: &str = "10.162.0.0/24";

/// L2VPN EVPN `MP_REACH_NLRI` (RFC 4760 §3, RFC 7432 §7.3): AFI 25, SAFI 70,
/// a 4-octet next hop, Reserved, one route type 3 (RD 0:64496:1, Ethernet
/// Tag 0, originating router 192.0.2.1). Optional, non-transitive.
fn evpn_mp_reach() -> Vec<u8> {
    let mut value = vec![0, 25, 70, 4];
    value.extend_from_slice(&MOCK_BGP_ID.octets());
    value.push(0);
    value.extend_from_slice(&[3, 17, 0, 0, 0xFB, 0xF0, 0, 0, 0, 1]);
    value.extend_from_slice(&[0, 0, 0, 0, 32, 192, 0, 2, 1]);
    let mut attr = vec![0x80, 14, u8::try_from(value.len()).unwrap()];
    attr.extend_from_slice(&value);
    attr
}

/// An UPDATE with ORIGIN, AS_PATH, `extra` attributes and, if `prefix` is
/// given, NEXT_HOP and that /24 as classic NLRI.
fn update_frame(extra: &[u8], prefix: Option<&str>) -> Vec<u8> {
    let mut attrs = extra.to_vec();
    attrs.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN = IGP
    attrs.extend_from_slice(&[0x40, 2, 6, 2, 1]);
    attrs.extend_from_slice(&u32::from(MOCK_AS).to_be_bytes());
    let mut nlri = Vec::new();
    if let Some(prefix) = prefix {
        attrs.extend_from_slice(&[0x40, 3, 4]);
        attrs.extend_from_slice(&MOCK_BGP_ID.octets());
        let addr: Ipv4Addr = prefix.split('/').next().unwrap().parse().unwrap();
        nlri.push(24);
        nlri.extend_from_slice(&addr.octets()[..3]);
    }
    let mut body = vec![0u8, 0];
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(&nlri);
    let mut frame = MARKER_VALID.to_vec();
    let total_len = HEADER_LEN + u16::try_from(body.len()).unwrap();
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(MSG_TYPE_UPDATE);
    frame.extend_from_slice(&body);
    frame
}

async fn unimplemented_family_source(stream: TcpStream) {
    let mut framed = do_handshake(stream).await;
    let updates = [
        update_frame(&evpn_mp_reach(), Some(MIXED_PREFIX)),
        update_frame(&evpn_mp_reach(), None),
        update_frame(&[], Some(LATER_PREFIX)),
    ];
    for frame in &updates {
        if framed.get_mut().write_all(frame).await.is_err() {
            println!("SOURCE_CLOSED: while sending");
            return;
        }
    }
    println!("sent the EVPN UPDATEs, then {LATER_PREFIX}");
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(3)) => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    println!("SOURCE_CLOSED: keepalive failed");
                    return;
                }
            }
            message = framed.next() => match message {
                Some(Ok(BgpMessage::Notification(n))) => {
                    println!("SOURCE_NOTIFICATION: {n:?}");
                }
                Some(Ok(_)) => {}
                other => {
                    println!("SOURCE_CLOSED: {other:?}");
                    return;
                }
            },
        }
    }
}

async fn unimplemented_family_observer(stream: TcpStream) {
    let mut framed = do_handshake(stream).await;
    let mut schedule = keepalive_schedule();
    let mut mixed = false;
    let mut later = false;
    while !(mixed && later) {
        match next_keeping_alive(&mut framed, &mut schedule).await {
            Some(Ok(BgpMessage::Update(update))) => {
                for nlri in &update.announced {
                    let text = nlri.to_string();
                    mixed |= text == MIXED_PREFIX;
                    later |= text == LATER_PREFIX;
                }
            }
            Some(Ok(_)) => {}
            other => panic!("connection closed while waiting for UPDATEs: {other:?}"),
        }
    }
    println!("SCENARIO_OUTCOME: unimplemented_family mixed_prefix={mixed} later_prefix={later}");
    hold_forever(framed).await;
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    /// A peer for [`next_keeping_alive`]: yields the messages of `incoming`
    /// and records when each message is sent to it.
    struct Peer {
        incoming: futures::channel::mpsc::UnboundedReceiver<Result<BgpMessage, ()>>,
        sent: Vec<tokio::time::Instant>,
    }

    impl futures::Stream for Peer {
        type Item = Result<BgpMessage, ()>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Pin::new(&mut self.incoming).poll_next(cx)
        }
    }

    impl futures::Sink<BgpMessage> for Peer {
        type Error = ();
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), ()>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(mut self: Pin<&mut Self>, _: BgpMessage) -> Result<(), ()> {
            self.sent.push(tokio::time::Instant::now());
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), ()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), ()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A peer that sends a message every 2.9 s, more often than
    /// [`KEEPALIVE_INTERVAL`], must not postpone the observer's KEEPALIVEs:
    /// over 60 s of waiting, the observer sends one at least every 3 s.
    /// With a fresh timer per wait (the bug Codex found) it sends none.
    #[tokio::test(start_paused = true)]
    async fn a_chatty_peer_does_not_postpone_keepalives() {
        let (tx, incoming) = futures::channel::mpsc::unbounded();
        let mut peer = Peer {
            incoming,
            sent: Vec::new(),
        };
        let start = tokio::time::Instant::now();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(2900)).await;
                if tx.unbounded_send(Ok(BgpMessage::Keepalive)).is_err() {
                    return;
                }
            }
        });
        let mut schedule = keepalive_schedule();
        while start.elapsed() < Duration::from_secs(60) {
            let message = next_keeping_alive(&mut peer, &mut schedule).await;
            assert!(matches!(message, Some(Ok(BgpMessage::Keepalive))));
        }
        let mut last = start;
        for at in &peer.sent {
            assert!(
                *at - last <= KEEPALIVE_INTERVAL,
                "a gap of {:?}",
                *at - last
            );
            last = *at;
        }
        assert!(
            tokio::time::Instant::now() - last <= KEEPALIVE_INTERVAL,
            "sent {} KEEPALIVEs in 60 s, the last at {:?}",
            peer.sent.len(),
            last - start
        );
        assert!(
            peer.sent.len() >= 19,
            "{} KEEPALIVEs in 60 s",
            peer.sent.len()
        );
    }
}
