//! A deliberately adversarial BGP peer for `ironbgp-e2e`'s fault-injection
//! tests (TODO.md Tier 3 #11).
//!
//! Listens on `:179` and, on each accepted connection, replays one of a fixed
//! set of scenarios selected by its only argument:
//!
//! - `bad-marker` / `bad-length` / `bad-type` — a single 19-byte frame with a
//!   corrupted marker, length, or type field (RFC 4271 §6.1 Message Header
//!   Error). Sent immediately, with no preceding OPEN exchange, so
//!   ironbgpd is in `OpenSent` when it arrives — the state where a prior
//!   bug in `ironbgp-session` silently dropped the connection instead of
//!   sending the RFC-mandated NOTIFICATION first.
//! - `truncated-header` — fewer than 19 bytes, then the connection is held
//!   open indefinitely (never closed), so ironbgpd's codec is left
//!   genuinely waiting for more bytes that never arrive.
//! - `truncated-open` — a few bytes short of a complete header, then an
//!   immediate close — exercises the EOF path during the OPEN exchange.
//! - `malformed-update-origin` — a real OPEN/KEEPALIVE handshake to
//!   Established, one clean UPDATE, then a second UPDATE for the same prefix
//!   carrying an invalid ORIGIN value (RFC 7606 treat-as-withdraw).
//! - `missing-origin` — same shape as `malformed-update-origin`, but the
//!   second UPDATE omits the ORIGIN attribute entirely rather than carrying
//!   an invalid value (RFC 7606 §3(d): missing well-known mandatory
//!   attribute, still treat-as-withdraw).
//! - `duplicate-mp-reach` — a real OPEN/KEEPALIVE handshake to Established,
//!   then a single UPDATE carrying two `MP_REACH_NLRI` attributes (RFC 7606
//!   §3(g): unlike every other malformed-attribute case in this file, this
//!   one is NOT treat-as-withdraw — it MUST reset the session with a
//!   Malformed Attribute List NOTIFICATION).
//! - `attribute-flags-conflict` — same shape as `malformed-update-origin`,
//!   but the second UPDATE's ORIGIN attribute carries a *valid* value (IGP)
//!   with a *wrong* flags byte (Optional bit set, which RFC 4271 §4.3
//!   forbids for a well-known attribute) — isolating RFC 7606 §3(c)'s
//!   Attribute Flags Error check from the pre-existing invalid-value check
//!   `malformed-update-origin` already proves.
//! - `malformed-otc` — same shape again, but the second UPDATE carries an
//!   ONLY_TO_CUSTOMER (RFC 9234 §5) attribute with length 3 instead of the
//!   required 4 — proving the security-relevant fix that a malformed OTC is
//!   treated as withdraw rather than silently discarded (which would let a
//!   route bypass OTC-based leak detection entirely).
//! - `ebgp-local-pref` — unlike every other scenario above, this UPDATE is
//!   not malformed at all: a real OPEN/KEEPALIVE handshake to Established,
//!   then one well-formed UPDATE carrying an explicit LOCAL_PREF attribute
//!   (RFC 4271 §5.1.5: LOCAL_PREF received from an external peer MUST be
//!   ignored by the receiving speaker). Tests policy-violating-but-
//!   well-formed input, not corrupted wire format.
//!
//! For the three header-error and two truncation scenarios, no valid frame
//! exists to reuse from `ironbgp_session`'s encoder by construction, so
//! the bytes are hand-rolled directly — mirroring `mock_rtr_server.rs`'s
//! independent raw-byte-builder pattern. The `malformed-update-origin`
//! scenario's legitimate preamble (OPEN, KEEPALIVE, first clean UPDATE) does
//! reuse `ironbgp_session::message` and `Framed`/`BgpCodec`, since that
//! decoder-side behavior is already unit/transport-tested elsewhere — only
//! the one deliberately-invalid ORIGIN attribute can't be constructed through
//! the type system (`Origin::from_u8` has no invalid discriminant to pick),
//! so that one frame is hand-rolled after reclaiming the raw stream via
//! `Framed::into_inner`. `missing-origin` doesn't need any hand-rolling at
//! all — simply omitting an attribute from `UpdateMessage.attributes` is
//! fully expressible through the normal encoder.
//!
//! - `gr-duplicate-capabilities` — our own OPEN advertises two
//!   `GracefulRestart` capabilities with different `restart_time` values
//!   (RFC 4724 §3: the receiver MUST ignore all but the *last* instance).
//!   Fully expressible via the normal encoder — no hand-rolling needed, a
//!   `Vec<Capability>` naturally allows pushing the same variant twice.
//! - `role-differing-duplicates` — our own OPEN advertises two *differing*
//!   `Role` capabilities (RFC 9234 §4.2: MUST reject the connection with
//!   Role Mismatch). This rejection is unconditional on our own Role
//!   capabilities' consistency, independent of whatever Role (if any)
//!   ironbgpd is locally configured with for this peer.
//! - `rfc5065-confed-segment-with-nlri` — same shape as `missing-origin`: a
//!   real handshake, one clean UPDATE, then a second UPDATE for the same
//!   prefix whose AS_PATH carries a leading AS_CONFED_SEQUENCE segment. This
//!   fault peer is configured on ironbgpd's side as a plain `External`
//!   peer (no `confederation_member`), so a confederation segment in its
//!   AS_PATH is RFC 5065 §5 condition 1 — malformed, treat-as-withdraw per
//!   RFC 7606 §3(e) since the UPDATE has reachable NLRI. Fully expressible
//!   via `AsPath`/`AsPathSegment`, no hand-rolling needed.
//! - `rfc5065-confed-segment-no-nlri` — same malformed AS_PATH as above, but
//!   sent as the *only* UPDATE, with no announced NLRI at all. RFC 7606
//!   §5.2: treat-as-withdraw would be a no-op here, so this must instead
//!   reset the session with a `MalformedAsPath` NOTIFICATION.
//! - `rfc5065-confed-member-wrong-first-segment-with-nlri` — RFC 5065 §5
//!   condition 2: "a UPDATE... received... with an AS_PATH attribute that
//!   does not start with an AS_CONFED_SEQUENCE... from a neighbor that is
//!   located in the same confederation." This fault peer is configured on
//!   ironbgpd's side as `confederation_member = true` (see
//!   `FaultInjectionHarness::new_confed_member`), so a first UPDATE with a
//!   correct leading `AS_CONFED_SEQUENCE` is accepted normally, then a
//!   second UPDATE for the same prefix whose AS_PATH's first segment is an
//!   ordinary `AS_SEQUENCE` instead is malformed — treat-as-withdraw per RFC
//!   7606 §3(e) since the UPDATE has reachable NLRI.
//! - `rfc5065-confed-member-wrong-first-segment-no-nlri` — same malformed
//!   AS_PATH as above, but sent as the *only* UPDATE, with no announced
//!   NLRI at all. RFC 7606 §5.2: treat-as-withdraw would be a no-op here, so
//!   this must instead reset the session with a `MalformedAsPath`
//!   NOTIFICATION.
//! - `confederation-id-loop` — a real OPEN/KEEPALIVE handshake to
//!   Established, then a single well-formed UPDATE whose AS_PATH contains
//!   the confederation identifier (RFC 5065 §4: a route can loop back into
//!   the confederation via the identifier itself, e.g. relayed out to a
//!   genuine external peer and back in through a different Member-AS).
//!   This peer is configured plain `External` on ironbgpd's side — the
//!   check applies to AS_PATH content regardless of peer type. Unlike every
//!   other scenario above, this UPDATE is not malformed at all: the loop is
//!   silently dropped (the announced NLRI never reaches Loc-RIB), and the
//!   session stays Established throughout. Tests policy-violating-but-
//!   well-formed input, not corrupted wire format — same shape as
//!   `ebgp-local-pref`.
//! - `unrecognized-well-known-attribute` — a real OPEN/KEEPALIVE handshake to
//!   Established, then a single UPDATE carrying the mandatory well-known
//!   attributes plus one extra `PathAttribute::Unknown` with the Optional
//!   bit clear (RFC 4271 §6.3: "Unrecognized Well-known Attribute" — a
//!   sender claiming an unrecognized attribute type is well-known, not
//!   optional). Unlike the confederation/LOCAL_PREF scenarios above, this
//!   is a session-reset case (RFC 4271 §6.3's original, unamended
//!   procedure — RFC 7606 does not touch this specific error), so this
//!   scenario doubles as this project's first Docker/testcontainers-level
//!   proof of it (`ironbgp-session`'s own coverage is a real-TCP
//!   loopback test within a single process, not a separate container).
//!   Run via `FaultInjectionHarness::new`, which always pairs the fault
//!   peer with a well-behaved GoBGP control peer — this scenario's test
//!   also asserts that control peer's session is unaffected.
//! - `as-loop-replacement` — a real handshake, one clean UPDATE, then a
//!   second UPDATE for the same prefix whose AS_PATH contains ironbgpd's
//!   own AS (RFC 4271 §9.1.2). Well formed, so the session stays up, but the
//!   route is ineligible: RFC 4271 §9 says the replacement "thus implicitly
//!   withdrawing the older route from service", so the first route must leave
//!   the Loc-RIB (issue #138).
//! - `invalid-next-hop-replacement` — same shape, but the second UPDATE's
//!   NEXT_HOP is 0.0.0.0, not a valid host address (RFC 4271 §6.3). RFC 7606
//!   §3(e) makes that treat-as-withdraw, so the first route must be removed
//!   and the session must stay up (issue #138).

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ironbgp_session::framing::BgpCodec;
use ironbgp_session::message::{
    BgpMessage, Capability, GracefulRestartFamily, MpReachNlri, NotificationError, OpenMessage,
    OpenMsgError, PathAttribute, Prefix, UpdateMessage, UpdateMsgError,
};
use ironbgp_types::{AfiSafi, AsPath, AsPathSegment, Asn, NextHop, Origin, Role};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

const FAULT_PEER_AS: u16 = 65098;
/// ironbgpd's own AS in `FaultInjectionHarness`'s config. Kept in sync
/// manually with `write_daemon_config_fault_injection` in
/// `tools/ironbgp-e2e/src/lib.rs`.
const IRONBGPD_AS: u32 = 65_002;
const FAULT_PEER_BGP_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 98);
const TEST_PREFIX: &str = "10.99.0.0/24";

/// Marker + length + type — RFC 4271 §4.1.
const HEADER_LEN: u16 = 19;
const MARKER_VALID: [u8; 16] = [0xFF; 16];

const MSG_TYPE_UPDATE: u8 = 2;
const MSG_TYPE_KEEPALIVE: u8 = 4;

#[tokio::main]
async fn main() {
    let scenario = std::env::args()
        .nth(1)
        .expect("usage: mock_bgp_fault_peer <scenario>");

    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_fault_peer ({scenario}) listening on :179");
    loop {
        let (stream, addr) = listener.accept().await.expect("accept connection");
        println!("accepted connection from {addr}, running scenario {scenario}");
        tokio::spawn(handle_connection(stream, scenario.clone()));
    }
}

async fn handle_connection(stream: TcpStream, scenario: String) {
    match scenario.as_str() {
        "bad-marker" => write_frame_then_drain(stream, &bad_marker_frame()).await,
        "bad-length" => write_frame_then_drain(stream, &bad_length_frame()).await,
        "bad-type" => write_frame_then_drain(stream, &bad_type_frame()).await,
        "truncated-header" => truncated_header(stream).await,
        "truncated-open" => truncated_open(stream).await,
        "malformed-update-origin" => malformed_update_origin(stream).await,
        "missing-origin" => missing_origin_update(stream).await,
        "duplicate-mp-reach" => duplicate_mp_reach_update(stream).await,
        "attribute-flags-conflict" => attribute_flags_conflict_update(stream).await,
        "malformed-otc" => malformed_otc_update(stream).await,
        "ebgp-local-pref" => ebgp_local_pref_update(stream).await,
        "gr-duplicate-capabilities" => gr_duplicate_capabilities_open(stream).await,
        "role-differing-duplicates" => role_differing_duplicates_open(stream).await,
        "rfc5065-confed-segment-with-nlri" => rfc5065_confed_segment_with_nlri_update(stream).await,
        "rfc5065-confed-segment-no-nlri" => rfc5065_confed_segment_no_nlri_update(stream).await,
        "rfc5065-confed-member-wrong-first-segment-with-nlri" => {
            rfc5065_confed_member_wrong_first_segment_with_nlri_update(stream).await;
        }
        "rfc5065-confed-member-wrong-first-segment-no-nlri" => {
            rfc5065_confed_member_wrong_first_segment_no_nlri_update(stream).await;
        }
        "confederation-id-loop" => confederation_id_loop_update(stream).await,
        "unrecognized-well-known-attribute" => {
            unrecognized_well_known_attribute_update(stream).await;
        }
        "as-loop-replacement" => {
            replacement_update(
                stream,
                &[Asn::new(u32::from(FAULT_PEER_AS)), Asn::new(IRONBGPD_AS)],
                FAULT_PEER_BGP_ID,
            )
            .await;
        }
        "invalid-next-hop-replacement" => {
            replacement_update(
                stream,
                &[Asn::new(u32::from(FAULT_PEER_AS))],
                Ipv4Addr::UNSPECIFIED,
            )
            .await;
        }
        other => panic!("unknown scenario: {other}"),
    }
}

// ── RFC 4271 §6.1 Message Header Error frames ─────────────────────────────

/// 19-byte frame with an all-zero marker (must be all `0xFF` per RFC 4271
/// §4.1) — triggers `CodecError::InvalidMarker`. The type byte is
/// irrelevant: the marker is checked before the length or type.
fn bad_marker_frame() -> Vec<u8> {
    let mut buf = vec![0u8; 16];
    buf.extend_from_slice(&HEADER_LEN.to_be_bytes());
    buf.push(MSG_TYPE_KEEPALIVE);
    buf
}

/// Valid marker, length field (10) below the 19-byte minimum — triggers
/// `CodecError::InvalidLength`.
fn bad_length_frame() -> Vec<u8> {
    let mut buf = MARKER_VALID.to_vec();
    buf.extend_from_slice(&10u16.to_be_bytes());
    buf.push(MSG_TYPE_KEEPALIVE);
    buf
}

/// Valid marker and length, unrecognized type byte (99; the valid range is
/// 1-5) — triggers `CodecError::UnknownMessageType`.
fn bad_type_frame() -> Vec<u8> {
    let mut buf = MARKER_VALID.to_vec();
    buf.extend_from_slice(&HEADER_LEN.to_be_bytes());
    buf.push(99);
    buf
}

/// Write `frame`, then drain (ignoring content) until ironbgpd closes the
/// connection — expected once it sends its NOTIFICATION and tears down.
async fn write_frame_then_drain(mut stream: TcpStream, frame: &[u8]) {
    if stream.write_all(frame).await.is_err() {
        return;
    }
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

// ── OPEN-exchange truncation scenarios ─────────────────────────────────────

/// Fewer than `HEADER_LEN` bytes, then the connection is held open
/// indefinitely. Dropping the stream here would send FIN, silently turning
/// this into the `truncated-open` (EOF) case instead of "codec waiting for
/// more bytes that never arrive."
async fn truncated_header(mut stream: TcpStream) {
    let _ = stream.write_all(&[0xFFu8; 10]).await;
    std::future::pending::<()>().await;
}

/// A handful of bytes, not even a complete header, then an immediate close —
/// exercises ironbgpd's EOF path during the OPEN exchange.
async fn truncated_open(mut stream: TcpStream) {
    let _ = stream.write_all(&[0xFFu8; 5]).await;
    let _ = stream.shutdown().await;
}

// ── RFC 7606 malformed UPDATE over a real handshake ────────────────────────

async fn malformed_update_origin(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below — without this, both UPDATEs
    // could be processed between two of the test's polling ticks, and the
    // route would never be observably present at all.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A valid `Origin` can't encode an out-of-range value, so this frame
    // can't be built via `UpdateMessage`/`.encode()` — reclaim the raw
    // stream and hand-roll it directly.
    let mut stream = framed.into_inner();
    if stream
        .write_all(&malformed_origin_update_frame())
        .await
        .is_err()
    {
        return;
    }
    println!("sent malformed UPDATE (invalid ORIGIN) for {TEST_PREFIX}");

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown.
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// Hand-rolled malformed UPDATE: no withdrawn routes, one ORIGIN attribute
/// with an invalid value byte (the valid range is 0-2), announcing
/// `TEST_PREFIX`.
fn malformed_origin_update_frame() -> Vec<u8> {
    let mut body = vec![0u8, 0]; // withdrawn_len = 0

    // flags (well-known mandatory, transitive), type = ORIGIN (1), len = 1,
    // value = 5 (invalid — RFC 4271 ORIGIN is 0-2).
    let attrs: [u8; 4] = [0x40, 1, 1, 5];
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);

    body.push(24); // prefix length for 10.99.0.0/24
    body.extend_from_slice(&[10, 99, 0]);

    let mut frame = MARKER_VALID.to_vec();
    let total_len = HEADER_LEN + u16::try_from(body.len()).expect("body always fits in u16");
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(MSG_TYPE_UPDATE);
    frame.extend_from_slice(&body);
    frame
}

fn keepalive_frame() -> Vec<u8> {
    let mut frame = MARKER_VALID.to_vec();
    frame.extend_from_slice(&HEADER_LEN.to_be_bytes());
    frame.push(MSG_TYPE_KEEPALIVE);
    frame
}

/// RFC 7606 §3(c) (revising RFC 4271 §4.3): "If the value of either the
/// Optional or Transitive bits in the Attribute Flags is in conflict with
/// their specified values, then the attribute MUST be treated as malformed
/// and the 'treat-as-withdraw' approach used."
///
/// Same shape as `malformed_update_origin`, but the fault is in the flags
/// byte, not the value — a normal `PathAttribute::Origin` encode always
/// emits the correct flags, so this can't be built through the type-safe
/// encoder either, and gets the same raw-byte hand-roll treatment.
async fn attribute_flags_conflict_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A normal encode of `PathAttribute::Origin` always emits the correct
    // flags byte, so this frame can't be built via `UpdateMessage`/`.encode()`
    // — reclaim the raw stream and hand-roll it directly.
    let mut stream = framed.into_inner();
    if stream
        .write_all(&attribute_flags_conflict_frame())
        .await
        .is_err()
    {
        return;
    }
    println!("sent UPDATE with ORIGIN carrying a valid value but conflicting flags");

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown.
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// Hand-rolled malformed UPDATE: no withdrawn routes, one ORIGIN attribute
/// with a *valid* value (0 = IGP) but flags `0xC0` (Optional=1, Transitive=1)
/// instead of the required well-known-mandatory `0x40` (Optional=0,
/// Transitive=1) — isolates the flags check from the value check.
fn attribute_flags_conflict_frame() -> Vec<u8> {
    let mut attrs = Vec::new();
    // ORIGIN: flags = 0xC0 (wrong: Optional bit set on a well-known
    // attribute), type = 1, len = 1, value = 0 (IGP — a valid value). This
    // is the one attribute under test.
    attrs.extend_from_slice(&[0xC0, 1, 1, 0]);
    // AS_PATH and NEXT_HOP: present with *correct* flags and valid content,
    // deliberately included so this scenario isolates the Attribute Flags
    // Error check from the separate (already fixed, already tested)
    // missing-well-known-mandatory-attribute check — without these, a
    // broken/disabled flags check would still make this UPDATE end up
    // treat-as-withdrawn for the wrong reason (missing AS_PATH/NEXT_HOP),
    // masking a real regression in the flags check itself.
    attrs.extend_from_slice(&[0x40, 2, 0]); // AS_PATH: empty sequence
    attrs.extend_from_slice(&[0x40, 3, 4, 10, 0, 0, 98]); // NEXT_HOP

    let mut body = vec![0u8, 0]; // withdrawn_len = 0
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);

    body.push(24); // prefix length for 10.99.0.0/24
    body.extend_from_slice(&[10, 99, 0]);

    let mut frame = MARKER_VALID.to_vec();
    let total_len = HEADER_LEN + u16::try_from(body.len()).expect("body always fits in u16");
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(MSG_TYPE_UPDATE);
    frame.extend_from_slice(&body);
    frame
}

/// RFC 9234 §5: "The OTC Attribute is considered malformed if the length
/// value is not 4. An UPDATE message with a malformed OTC Attribute SHALL be
/// handled using the approach of 'treat-as-withdraw' \[RFC7606\]." Security-
/// relevant: OTC is RFC 9234's entire route-leak-detection mechanism, so a
/// malformed OTC being silently discarded (rather than withdrawing the
/// route) would let a route bypass leak detection instead of being dropped.
///
/// Same shape as `attribute_flags_conflict_update` — a 3-byte OTC value
/// can't be built via the type-safe encoder (`PathAttribute::OnlyToCustomer`
/// always encodes exactly 4 bytes), so this is hand-rolled too.
async fn malformed_otc_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut stream = framed.into_inner();
    if stream.write_all(&malformed_otc_frame()).await.is_err() {
        return;
    }
    println!("sent UPDATE with 3-byte (malformed) OTC attribute");

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown.
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// Hand-rolled malformed UPDATE: no withdrawn routes, well-formed ORIGIN/
/// AS_PATH/NEXT_HOP, plus an ONLY_TO_CUSTOMER (type 35) attribute with a
/// 3-byte value instead of the required 4.
fn malformed_otc_frame() -> Vec<u8> {
    let mut attrs = Vec::new();
    // ORIGIN: well-known mandatory, transitive, len 1, IGP.
    attrs.extend_from_slice(&[0x40, 1, 1, 0]);
    // AS_PATH: well-known mandatory, transitive, len 0 (empty sequence — a
    // single-hop path from this fault peer's own perspective doesn't matter
    // for this test, only that the attribute is syntactically present).
    attrs.extend_from_slice(&[0x40, 2, 0]);
    // NEXT_HOP: well-known mandatory, transitive, len 4, 10.0.0.98.
    attrs.extend_from_slice(&[0x40, 3, 4, 10, 0, 0, 98]);
    // ONLY_TO_CUSTOMER: optional transitive (0xC0), type 35, len 3 (wrong —
    // RFC 9234 §5 requires exactly 4), 3 arbitrary value bytes.
    attrs.extend_from_slice(&[0xC0, 35, 3, 0, 0, 1]);

    let mut body = vec![0u8, 0]; // withdrawn_len = 0
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);

    body.push(24); // prefix length for 10.99.0.0/24
    body.extend_from_slice(&[10, 99, 0]);

    let mut frame = MARKER_VALID.to_vec();
    let total_len = HEADER_LEN + u16::try_from(body.len()).expect("body always fits in u16");
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(MSG_TYPE_UPDATE);
    frame.extend_from_slice(&body);
    frame
}

/// RFC 7606 §3(d): "If any of the well-known mandatory attributes are not
/// present in an UPDATE message, then 'treat-as-withdraw' MUST be used."
///
/// Same shape as `malformed_update_origin`, but the second UPDATE simply
/// omits `PathAttribute::Origin` from `attributes` (keeping `AsPath`/
/// `NextHop`) instead of carrying an invalid value — no raw-byte hand-rolling
/// needed, since a missing attribute is expressible through the normal
/// `UpdateMessage`/encoder path.
async fn missing_origin_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below — without this, both UPDATEs
    // could be processed between two of the test's polling ticks, and the
    // route would never be observably present at all.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // RFC 7606 §3(d): same prefix, ORIGIN omitted entirely (AS_PATH and
    // NEXT_HOP still present, so this is unambiguously "missing mandatory
    // attribute," not "missing everything").
    let missing_origin = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed
        .send(BgpMessage::Update(missing_origin))
        .await
        .is_err()
    {
        return;
    }
    println!("sent UPDATE missing ORIGIN for {TEST_PREFIX}");

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown — and to prove the session itself survives
    // (RFC 7606 §3(d) treat-as-withdraw, not a NOTIFICATION/session reset).
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 7606 §3(g): "If the MP_REACH_NLRI attribute or the MP_UNREACH_NLRI
/// attribute appears more than once in the UPDATE message, then a
/// NOTIFICATION message MUST be sent with the Error Subcode 'Malformed
/// Attribute List'." Unlike every other scenario in this file, this one
/// expects ironbgpd to actually reset the session — no `into_inner`
/// hand-rolling needed, since encoding two attributes of the same type is
/// just normal `Vec` iteration in the encoder (see the equivalent unit-level
/// trick in `crates/ironbgp-session/src/message/update.rs`'s
/// `test_duplicate_mp_reach_nlri_requires_session_reset`).
async fn duplicate_mp_reach_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    // Unlike the other scenarios in this file, this one negotiates the
    // MultiProtocol(IPv4 unicast) capability — the MP_REACH_NLRI attribute
    // sent below carries IPv4 unicast content, and properly negotiating it
    // removes capability-mismatch handling as a confound: if the duplicate
    // detection were ever disabled/broken, the single (post-dedup)
    // MpReachNlri would fall through to ironbgpd's already-supported,
    // deterministic mp_v4 route-install path instead of an unnegotiated-
    // AFI/SAFI code path whose behavior isn't what this scenario means to
    // exercise.
    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![
            Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
            Capability::FourByteAsn(u32::from(FAULT_PEER_AS)),
        ],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Give the e2e test a real window to observe the fault peer's session
    // as Established (via gRPC) before the fault below resets it — without
    // this, "session reached Established" and "session got reset" could
    // both happen faster than the test's own polling could ever observe
    // the intermediate Established state, letting a broken fix produce a
    // false pass (never confirmed Established, so "not Established" is
    // trivially and vacuously true from the very first poll).
    tokio::time::sleep(Duration::from_secs(2)).await;

    // IPv4 unicast content (not IPv6) deliberately: this scenario's fault
    // peer never negotiates the IPv6 MultiProtocol capability (its OPEN
    // carries none), so an IPv6 MP_REACH_NLRI would additionally exercise
    // capability-mismatch handling — a second, unrelated variable this
    // scenario isn't meant to test. IPv4-via-MP_REACH_NLRI is always
    // meaningful regardless of capability negotiation (ironbgpd already
    // supports it independently, per the RFC 7606 §3(d) fix's mp_v4
    // handling), keeping this scenario isolated to §3(g) alone.
    let mp_reach = || {
        PathAttribute::MpReachNlri(MpReachNlri {
            afi_safi: AfiSafi::IPV4_UNICAST,
            next_hop: NextHop::V4(FAULT_PEER_BGP_ID),
            prefixes: vec![Prefix::V4(
                TEST_PREFIX.parse().expect("valid prefix literal"),
            )],
        })
    };
    let duplicate = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![mp_reach(), mp_reach()],
        announced: vec![],
    };
    if framed.send(BgpMessage::Update(duplicate)).await.is_err() {
        return;
    }
    println!("sent UPDATE with duplicate MP_REACH_NLRI attributes");

    // Keep sending our own KEEPALIVEs after this — critically, this means if
    // ironbgpd's fix were disabled/broken, the session would stay fully
    // alive (bidirectional keepalives, no hold-timer expiry) rather than
    // eventually being torn down by an unrelated 9s HoldTimerExpired that
    // would make this test pass for the wrong reason. A real regression here
    // must show up as "no NOTIFICATION arrives, session stays Established
    // indefinitely," not as a hold-timer timeout race. A 1s interval
    // (rather than the RFC-typical hold_time/3 = 3s) is deliberate: under
    // real-teeth testing, a 3s interval left too little margin against
    // ordinary Docker/host scheduling jitter, and a delayed keepalive was
    // directly observed causing a spurious `HoldTimerExpired` NOTIFICATION
    // instead of the fix's own `MalformedAttributeList` — a false signal
    // unrelated to the code under test.
    let mut ticks = 0;
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
                ticks += 1;
                if ticks > 60 {
                    // Long past any reasonable test timeout — give up rather
                    // than looping forever if something is very wrong.
                    return;
                }
            }
            msg = framed.next() => {
                match msg {
                    Some(Ok(BgpMessage::Notification(n))) => {
                        println!("received NOTIFICATION as expected: {n:?}");
                        return;
                    }
                    Some(Ok(_)) => {} // ignore KEEPALIVE/other, keep looping
                    _ => return, // EOF or codec error — connection closed
                }
            }
        }
    }
}

/// RFC 4271 §5.1.5: "If it is contained in an UPDATE message that is
/// received from an external peer, then this attribute MUST be ignored by
/// the receiving speaker." Unlike every other scenario in this file, the
/// UPDATE here is entirely well-formed — this tests policy-violating input
/// (an eBGP peer attaching LOCAL_PREF, which it's never entitled to
/// influence), not corrupted wire format. Fully expressible through the
/// normal type-safe encoder, so no raw-byte hand-rolling needed.
async fn ebgp_local_pref_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // A bogus, deliberately extreme LOCAL_PREF — if it were honored, it
    // would trivially win any best-path comparison against a route with the
    // conventional default (100).
    let update = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
            PathAttribute::LocalPref(u32::MAX),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(update)).await.is_err() {
        return;
    }
    println!(
        "sent UPDATE for {TEST_PREFIX} carrying LOCAL_PREF={}",
        u32::MAX
    );

    // Hold the session open with periodic keepalives — this UPDATE is
    // entirely well-formed, so the session must stay Established
    // indefinitely regardless of how LOCAL_PREF ends up handled.
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 4724 §3: "A BGP speaker MUST NOT include more than one instance of
/// the Graceful Restart Capability in the capability advertisement... If
/// more than one instance... is carried..., the receiver of the
/// advertisement MUST ignore all but the last instance of the Graceful
/// Restart Capability." Fully expressible via the normal encoder — a
/// `Vec<Capability>` naturally allows pushing the same variant twice, no
/// hand-rolling needed.
async fn gr_duplicate_capabilities_open(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let gr_cap = |restart_time: u16| Capability::GracefulRestart {
        restart_flags: 0,
        restart_time,
        families: vec![GracefulRestartFamily {
            afi_safi: AfiSafi::IPV4_UNICAST,
            forwarding_preserved: true,
        }],
    };
    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![gr_cap(90), gr_cap(300)],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }
    println!("sent OPEN with two GracefulRestart capabilities (restart_time=90, then 300)");

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established despite the duplicate capability.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Hold the session open so the test can poll gRPC state
    // (peer_gr_restart_time) without racing a session teardown.
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 9234 §4.2: "If multiple BGP Role Capabilities are received and not
/// all of them have the same value, then the BGP speaker MUST reject the
/// connection using the Role Mismatch Notification." Unlike every GR/UPDATE
/// scenario in this file, the fault here is in the OPEN we send, and the
/// expected outcome is that ironbgpd rejects it before the session ever
/// reaches Established — no preceding handshake to complete.
async fn role_differing_duplicates_open(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![
            Capability::Role(Role::Customer),
            Capability::Role(Role::Peer),
        ],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    println!("sent OPEN with two differing Role capabilities (Customer, Peer)");

    // If ironbgpd's fix is working, it rejects here with a NOTIFICATION
    // before ever completing the handshake. If the fix is broken, it
    // proceeds normally (its own KEEPALIVE arrives) — reply in kind so a
    // broken fix genuinely reaches Established, rather than this mock
    // silently stalling the handshake and producing "never reached
    // Established" for the wrong reason regardless of whether the fix
    // actually works.
    //
    // The outcome is reported via a distinct, greppable stdout line rather
    // than an in-process `assert_eq!`: this function runs inside a spawned
    // connection task in a container the test process doesn't share memory
    // with, so a panic here would only kill that task silently — the test
    // would still observe "not Established" and pass for the wrong reason
    // (the same false-pass shape this scenario exists to catch). The test
    // asserts on this exact line via `docker logs`, not just on session
    // state, so it fails loudly if the NOTIFICATION is missing or wrong.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Notification(n))) => {
                if n.error == NotificationError::OpenMessage(OpenMsgError::RoleMismatch) {
                    println!("SCENARIO_OUTCOME: role_mismatch_notification_received");
                } else {
                    println!("SCENARIO_OUTCOME: wrong_notification_received: {n:?}");
                }
                return;
            }
            Some(Ok(BgpMessage::Keepalive)) => {
                println!(
                    "SCENARIO_OUTCOME: handshake_completed_without_notification (received \
                     KEEPALIVE instead) — completing the handshake so a broken fix genuinely \
                     reaches Established"
                );
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
            }
            Some(Ok(other)) => {
                println!("WARNING: unexpected message while waiting: {other:?}");
            }
            _ => {
                println!(
                    "SCENARIO_OUTCOME: connection_closed_without_notification (EOF/codec error)"
                );
                return;
            }
        }
    }
}

/// RFC 5065 §5 condition 1: "It is an error for a BGP speaker to receive an
/// UPDATE message with an AS_PATH attribute that contains AS_CONFED_SEQUENCE
/// or AS_CONFED_SET segments from a neighbor that is not located in the same
/// confederation." This fault peer is configured on ironbgpd's side as a
/// plain `External` peer (no `confederation_member`), so any confed segment
/// in its AS_PATH is malformed. Since the UPDATE carries reachable NLRI, RFC
/// 7606 §3(e) reclassifies this as treat-as-withdraw — the session must stay
/// Established. Same shape as `missing_origin_update`: fully expressible via
/// `AsPath`/`AsPathSegment`, no hand-rolling needed.
async fn rfc5065_confed_segment_with_nlri_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    // Drain until ironbgpd's own KEEPALIVE arrives, confirming it reached
    // Established on its side before we send anything UPDATE-shaped.
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // RFC 5065 §5 condition 1: a leading AS_CONFED_SEQUENCE segment from an
    // External peer is malformed. Well-formed as a wire message — the fault
    // is purely relational (this fault peer isn't configured as a fellow
    // confederation Member-AS on ironbgpd's side).
    let malformed = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_segments(vec![
                AsPathSegment::ConfedSequence(vec![Asn::new(64_999)]),
                AsPathSegment::Sequence(vec![Asn::new(u32::from(FAULT_PEER_AS))]),
            ])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(malformed)).await.is_err() {
        return;
    }
    println!("sent UPDATE with AS_CONFED_SEQUENCE from an External peer for {TEST_PREFIX}");

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown — and to prove the session itself survives
    // (RFC 7606 §3(e) treat-as-withdraw, not a NOTIFICATION/session reset).
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 5065 §5 condition 1 again, but sent as the *only* UPDATE with no
/// announced NLRI at all (no traditional NLRI, no MP_REACH_NLRI). RFC 7606
/// §5.2: "if any path attribute errors are encountered in such an UPDATE
/// message and if any encountered error specifies an error-handling
/// approach other than 'attribute discard', then the 'session reset'
/// approach MUST be used" — treat-as-withdraw would be a no-op with no NLRI
/// to withdraw, so this must instead reset the session with a
/// `MalformedAsPath` NOTIFICATION. Same shape as `duplicate_mp_reach_update`:
/// keep sending our own KEEPALIVEs and watch for the peer's NOTIFICATION.
async fn rfc5065_confed_segment_no_nlri_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Give the test a real window to observe Established before the fault
    // below resets it.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let malformed_no_nlri = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_segments(vec![AsPathSegment::ConfedSequence(
                vec![Asn::new(64_999)],
            )])),
        ],
        announced: vec![],
    };
    if framed
        .send(BgpMessage::Update(malformed_no_nlri))
        .await
        .is_err()
    {
        return;
    }
    println!("sent UPDATE with AS_CONFED_SEQUENCE and no reachable NLRI");

    // Keep sending our own KEEPALIVEs (same 1s cadence and reasoning as
    // `duplicate_mp_reach_update`) so a broken fix that leaves the session
    // alive shows up as "no NOTIFICATION arrives" rather than an unrelated
    // hold-timer expiry.
    let mut ticks = 0;
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
                ticks += 1;
                if ticks > 60 {
                    return;
                }
            }
            msg = framed.next() => {
                match msg {
                    Some(Ok(BgpMessage::Notification(n))) => {
                        println!("received NOTIFICATION: {n:?}");
                        if matches!(
                            n.error,
                            NotificationError::UpdateMessage(UpdateMsgError::MalformedAsPath)
                        ) {
                            println!("SCENARIO_OUTCOME: malformed_as_path_notification_received");
                        } else {
                            println!("SCENARIO_OUTCOME: unexpected_notification_received");
                        }
                        return;
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
    }
}

/// RFC 5065 §5 condition 2: a peer ironbgpd is configured to treat as a
/// fellow confederation Member-AS (`confederation_member = true`) must lead
/// its AS_PATH with an `AS_CONFED_SEQUENCE` segment. A first, well-formed
/// UPDATE establishes this baseline (leading `AS_CONFED_SEQUENCE`, accepted
/// normally), then a second UPDATE for the same prefix swaps in an ordinary
/// `AS_SEQUENCE` as the first segment instead — malformed per condition 2.
/// Since the UPDATE carries reachable NLRI, RFC 7606 §3(e) reclassifies
/// this as treat-as-withdraw — the session must stay Established.
async fn rfc5065_confed_member_wrong_first_segment_with_nlri_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Well-formed per condition 2: leading AS_CONFED_SEQUENCE, from a peer
    // configured as confederation_member = true.
    let clean = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_segments(vec![AsPathSegment::ConfedSequence(
                vec![Asn::new(u32::from(FAULT_PEER_AS))],
            )])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE (leading AS_CONFED_SEQUENCE) for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route present in
    // Loc-RIB before it gets withdrawn below.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // RFC 5065 §5 condition 2: an ordinary AS_SEQUENCE as the first segment
    // from a confed-member peer is malformed. Well-formed as a wire message
    // — the fault is purely relational (this peer IS configured as a fellow
    // Member-AS on ironbgpd's side, unlike the condition-1 scenarios).
    let malformed = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_segments(vec![AsPathSegment::Sequence(vec![
                Asn::new(u32::from(FAULT_PEER_AS)),
            ])])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(malformed)).await.is_err() {
        return;
    }
    println!(
        "sent UPDATE with AS_SEQUENCE-first AS_PATH from a confed-member peer for {TEST_PREFIX}"
    );

    // Hold the session open so the test can observe the withdrawal without
    // racing a session teardown — and to prove the session itself survives
    // (RFC 7606 §3(e) treat-as-withdraw, not a NOTIFICATION/session reset).
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 5065 §5 condition 2 again, but sent as the *only* UPDATE with no
/// announced NLRI at all. RFC 7606 §5.2: treat-as-withdraw would be a no-op
/// with no NLRI to withdraw, so this must instead reset the session with a
/// `MalformedAsPath` NOTIFICATION.
async fn rfc5065_confed_member_wrong_first_segment_no_nlri_update(stream: TcpStream) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Give the test a real window to observe Established before the fault
    // below resets it.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let malformed_no_nlri = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_segments(vec![AsPathSegment::Sequence(vec![
                Asn::new(u32::from(FAULT_PEER_AS)),
            ])])),
        ],
        announced: vec![],
    };
    if framed
        .send(BgpMessage::Update(malformed_no_nlri))
        .await
        .is_err()
    {
        return;
    }
    println!(
        "sent UPDATE with AS_SEQUENCE-first AS_PATH (confed-member peer) and no reachable NLRI"
    );

    // Keep sending our own KEEPALIVEs (same 1s cadence and reasoning as
    // `duplicate_mp_reach_update`) so a broken fix that leaves the session
    // alive shows up as "no NOTIFICATION arrives" rather than an unrelated
    // hold-timer expiry.
    let mut ticks = 0;
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
                ticks += 1;
                if ticks > 60 {
                    return;
                }
            }
            msg = framed.next() => {
                match msg {
                    Some(Ok(BgpMessage::Notification(n))) => {
                        println!("received NOTIFICATION: {n:?}");
                        if matches!(
                            n.error,
                            NotificationError::UpdateMessage(UpdateMsgError::MalformedAsPath)
                        ) {
                            println!("SCENARIO_OUTCOME: malformed_as_path_notification_received");
                        } else {
                            println!("SCENARIO_OUTCOME: unexpected_notification_received");
                        }
                        return;
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
    }
}

/// RFC 5065 §4: a route can loop back into the confederation via the
/// confederation identifier itself, not just via a Member-AS Number (e.g.
/// relayed out to a genuine external peer and back in through a different
/// Member-AS). This peer is configured plain `External` on ironbgpd's
/// side (see `FaultInjectionHarness::new_with_confederation_id`) — the
/// check applies to AS_PATH content regardless of peer type. A well-formed
/// UPDATE whose AS_PATH contains the confederation identifier must be
/// silently dropped (the announced NLRI never reaches Loc-RIB), while the
/// session itself stays Established throughout.
async fn confederation_id_loop_update(stream: TcpStream) {
    /// Kept in sync manually with `CONFEDERATION_ID` in
    /// `tools/ironbgp-e2e/src/lib.rs` — there is no shared crate boundary
    /// between the mock binary and the harness.
    const CONFEDERATION_ID: u32 = 64_512;

    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let update = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![
                Asn::new(u32::from(FAULT_PEER_AS)),
                Asn::new(CONFEDERATION_ID),
            ])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(update)).await.is_err() {
        return;
    }
    println!(
        "sent UPDATE with confederation identifier ({CONFEDERATION_ID}) in AS_PATH for {TEST_PREFIX}"
    );

    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// Issue #138: a real handshake, one clean UPDATE for `TEST_PREFIX`, then a
/// well-formed replacement for the same prefix carrying `replacement_path`
/// and `replacement_next_hop`. The replacement is dropped by ironbgpd
/// before import policy (AS loop, invalid NEXT_HOP), and RFC 4271 §9 says it
/// still supersedes the first route, which must therefore leave service.
async fn replacement_update(
    stream: TcpStream,
    replacement_path: &[Asn],
    replacement_next_hop: Ipv4Addr,
) {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }
    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    let announce = |path: Vec<Asn>, next_hop: Ipv4Addr| UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(path)),
            PathAttribute::NextHop(next_hop),
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };

    let clean = announce(vec![Asn::new(u32::from(FAULT_PEER_AS))], FAULT_PEER_BGP_ID);
    if framed.send(BgpMessage::Update(clean)).await.is_err() {
        return;
    }
    println!("sent clean UPDATE for {TEST_PREFIX}");

    // Give the test a real window to observe the clean route in Loc-RIB
    // before the replacement removes it.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let replacement = announce(replacement_path.to_vec(), replacement_next_hop);
    if framed.send(BgpMessage::Update(replacement)).await.is_err() {
        return;
    }
    println!(
        "sent replacement UPDATE for {TEST_PREFIX} (AS_PATH {replacement_path:?}, \
         NEXT_HOP {replacement_next_hop})"
    );

    // Hold the session open: the replacement is well formed, so the session
    // must survive it.
    let mut stream = framed.into_inner();
    let mut buf = [0u8; 256];
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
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

/// RFC 4271 §6.3 "Unrecognized Well-known Attribute": an unrecognized
/// attribute type with the Optional bit clear (the sender is claiming it is
/// well-known) must reset the session with NOTIFICATION(UPDATE Error,
/// subcode 2), Data = the unrecognized attribute (type, length, value) — not
/// silently accepted as `PathAttribute::Unknown` the way an unrecognized
/// *optional* attribute would be.
#[allow(clippy::too_many_lines)]
async fn unrecognized_well_known_attribute_update(stream: TcpStream) {
    /// Optional bit clear, Transitive bit set — "well-known" per RFC 4271
    /// §4.3's flag semantics. Matches the flags used by
    /// `ironbgp-session`'s own
    /// `test_unrecognized_well_known_attribute_is_session_reset`.
    const FLAG_TRANSITIVE_ONLY: u8 = 0x40;
    const UNRECOGNIZED_TYPE_CODE: u8 = 210;
    const UNRECOGNIZED_VALUE: [u8; 3] = [1, 2, 3];

    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        eprintln!("expected OPEN as the first message; closing");
        return;
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    let our_open = OpenMessage {
        version: 4,
        my_as: FAULT_PEER_AS,
        hold_time: 9,
        bgp_id: FAULT_PEER_BGP_ID,
        capabilities: vec![Capability::FourByteAsn(u32::from(FAULT_PEER_AS))],
    };
    if framed.send(BgpMessage::Open(our_open)).await.is_err() {
        return;
    }
    if framed.send(BgpMessage::Keepalive).await.is_err() {
        return;
    }

    loop {
        match framed.next().await {
            Some(Ok(BgpMessage::Keepalive)) => break,
            Some(Ok(_)) => {}
            _ => return,
        }
    }
    println!("session established");

    // Give the e2e test a real window to observe this session as
    // Established (via gRPC) before the fault below resets it — same
    // reasoning as `duplicate_mp_reach_update`'s identical sleep.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let update = UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                FAULT_PEER_AS,
            ))])),
            PathAttribute::NextHop(FAULT_PEER_BGP_ID),
            PathAttribute::Unknown {
                flags: FLAG_TRANSITIVE_ONLY,
                type_code: UNRECOGNIZED_TYPE_CODE,
                value: UNRECOGNIZED_VALUE.to_vec(),
            },
        ],
        announced: vec![TEST_PREFIX.parse().expect("valid prefix literal")],
    };
    if framed.send(BgpMessage::Update(update)).await.is_err() {
        return;
    }
    println!(
        "sent UPDATE with unrecognized well-known attribute (type {UNRECOGNIZED_TYPE_CODE}, \
         Optional bit clear)"
    );

    // Same 1s-keepalive reasoning as `duplicate_mp_reach_update`: a broken
    // fix that leaves the session alive must show up as "no NOTIFICATION
    // arrives," not an unrelated hold-timer expiry.
    let mut ticks = 0;
    // An interval, not a sleep re-armed on every message: ironbgpd's own
    // KEEPALIVEs would otherwise keep resetting it, and this side would never send.
    let mut keepalive = keepalive_every(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if framed.send(BgpMessage::Keepalive).await.is_err() {
                    return;
                }
                ticks += 1;
                if ticks > 60 {
                    return;
                }
            }
            msg = framed.next() => {
                match msg {
                    Some(Ok(BgpMessage::Notification(n))) => {
                        println!("received NOTIFICATION: {n:?}");
                        let correct_error = matches!(
                            n.error,
                            NotificationError::UpdateMessage(
                                UpdateMsgError::UnrecognizedWellKnownAttribute
                            )
                        );
                        let expected_data = {
                            // `UNRECOGNIZED_VALUE`'s length is fixed at compile time
                            // ([u8; 3]), so the length byte is a literal, not a cast.
                            // RFC 4271 §4.3: the attribute type is the flags
                            // and type code octets.
                            let mut d = vec![FLAG_TRANSITIVE_ONLY, UNRECOGNIZED_TYPE_CODE, 3u8];
                            d.extend_from_slice(&UNRECOGNIZED_VALUE);
                            d
                        };
                        let correct_data = n.data == expected_data;
                        if correct_error && correct_data {
                            println!(
                                "SCENARIO_OUTCOME: unrecognized_well_known_attribute_notification_received"
                            );
                        } else {
                            println!(
                                "SCENARIO_OUTCOME: unexpected_notification_received \
                                 (correct_error={correct_error}, correct_data={correct_data})"
                            );
                        }
                        return;
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
    }
}

/// A KEEPALIVE timer whose first tick is one `period` from now. Unlike a
/// `sleep` created inside a `select!` loop, it is not restarted by each
/// message received.
fn keepalive_every(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}
