//! A GracefulRestart-capable BGP peer for `ironbgp-e2e`'s RFC 4724 tests:
//! the §4.1 Restarting-Speaker Selection_Deferral_Timer and the §4.2
//! Receiving-Speaker rules at session re-establishment.
//!
//! Listens on `:179` and runs the scenario selected by its first argument.
//!
//! - `withhold-eor` — advertises the GracefulRestart capability with a
//!   nonzero `restart_time`, announces a single route, then deliberately
//!   never sends an End-of-RIB marker for the rest of the connection's
//!   lifetime. Proves ironbgpd's own Selection_Deferral_Timer (not the
//!   wait-set-satisfied path) is what eventually releases outbound
//!   advertisement to other peers when a configured GR peer never completes
//!   its resync.
//! - `restart-time-zero-delayed-eor` — advertises GracefulRestart with
//!   `restart_time == 0` (RFC 4724 §3's EOR-only mode: "to indicate its
//!   intention of generating the End-of-RIB marker" with no forwarding-state
//!   preservation claim), announces the same route, then blocks until it
//!   receives an explicit release signal on [`EOR_RELEASE_CONTROL_PORT`]
//!   before sending its End-of-RIB marker. Proves the wait-set-satisfied
//!   release path treats a `restart_time == 0` peer the same as any other
//!   GR-capable peer — it must still be waited on until its real EOR
//!   arrives, not treated as if it never advertised the capability at all.
//!   Test-controlled rather than a fixed sleep (flagged by code review on
//!   PR #52: a fixed-wall-clock delay races against harness-startup and
//!   session-establishment overhead that isn't bounded by anything the mock
//!   controls) — see `SelectionDeferralHarness::release_delayed_eor` in
//!   `tools/ironbgp-e2e/src/lib.rs`.
//! - `eor-immediately` — advertises GracefulRestart with a nonzero
//!   `restart_time`, sends its End-of-RIB marker as soon as the handshake
//!   completes (no route announced first), then holds the connection open.
//!   Used alongside a second, slower mock peer (a `withhold-eor` instance
//!   under a different AS) to prove the Selection_Deferral_Timer wait-set is
//!   evaluated over the *full configured peer set*: this peer's fast EOR
//!   must not be mistaken for satisfying the other peer's outstanding EOR.
//!
//! The RFC 4724 §4.2 scenarios cover two sessions. The first advertises
//! IPv4 unicast with the Forwarding State ("F") bit set, announces two
//! routes and sends End-of-RIB. The test then drives the mock over
//! [`CONTROL_PORT`]: `drop` closes the TCP connection without a
//! NOTIFICATION, and `resume` completes the handshake of the next one. The
//! scenario name selects what that second OPEN carries:
//!
//! - `reconnect-f-set` — IPv4 unicast with F set. Re-announces the first
//!   route only, then holds End-of-RIB until the `eor` command.
//! - `reconnect-f-clear` — IPv4 unicast with F clear.
//! - `reconnect-family-not-listed` — only IPv6 unicast (F set).
//! - `reconnect-no-capability` — no Graceful Restart Capability at all.
//!
//! The last three then send no route and no End-of-RIB, so only the §4.2
//! rule can remove anything.
//!
//! - `reconnect-f-set-mp` — as `reconnect-f-set`, but for IPv4 and IPv6
//!   unicast together, every route in MP_REACH_NLRI (RFC 4760), both sessions.
//!   Two IPv6 routes join the two IPv4 ones; the first of each family is
//!   re-announced, and `eor` sends both End-of-RIB markers. A route refreshed
//!   in MP_REACH_NLRI is no longer stale and must survive its End-of-RIB
//!   (RFC 4724 §4.2). An optional second argument is the IPv6 next hop.
//!
//! `relay <address>` is not a speaker but a byte-for-byte TCP relay to a real
//! one. It logs the Graceful Restart Capability of each OPEN the real speaker
//! sends, and takes `drop` / `resume` to end a session without either
//! speaker restarting.
//!
//! Fully expressible via `ironbgp_session`'s own `BgpMessage`/`Capability`
//! encoder — no raw-byte hand-rolling needed, matching `mock_bgp_peer.rs`'s
//! precedent (the thing under test here is ironbgpd's daemon-level
//! deferral logic, not `ironbgp-session`'s own codec).

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ironbgp_session::framing::BgpCodec;
use ironbgp_session::message::{
    BgpMessage, Capability, GracefulRestartFamily, MpReachNlri, MpUnreachNlri, OpenMessage,
    PathAttribute, Prefix, UpdateMessage,
};
use ironbgp_types::{AfiSafi, AsPath, Asn, NextHop, Origin};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio_util::bytes::BytesMut;
use tokio_util::codec::{Decoder, Framed};

const MOCK_AS: u16 = 65001;
const MOCK_BGP_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const TEST_PREFIX: &str = "10.150.0.0/24";
/// Port the `restart-time-zero-delayed-eor` scenario listens on for an
/// explicit "release the held-back EOR now" signal from the test — see
/// `SelectionDeferralHarness::release_delayed_eor` in
/// `tools/ironbgp-e2e/src/lib.rs`. Kept in sync manually with that constant;
/// no shared crate boundary between this binary and the harness.
const EOR_RELEASE_CONTROL_PORT: u16 = 1790;
/// Port the `reconnect-*` and `relay` scenarios read one-word commands from.
/// Kept in sync manually with `GrReconnectHarness::control` in
/// `tools/ironbgp-e2e/src/lib.rs`.
const CONTROL_PORT: u16 = 1790;
/// The route a `reconnect-*` scenario announces only before the session drops.
/// [`TEST_PREFIX`] is announced again afterwards.
const UNREFRESHED_PREFIX: &str = "10.150.1.0/24";
/// Restart Time of the `reconnect-*` scenarios. Long enough that its expiry
/// cannot be what removes a route during a test.
const RECONNECT_RESTART_TIME: u16 = 120;
/// The IPv6 counterparts of [`TEST_PREFIX`] and [`UNREFRESHED_PREFIX`] in
/// `reconnect-f-set-mp`. Kept in sync manually with `GR_KEPT_PREFIX_V6` and
/// `GR_DROPPED_PREFIX_V6` in `tools/ironbgp-e2e/src/lib.rs`.
const TEST_PREFIX_V6: &str = "2001:db8:150::/48";
const UNREFRESHED_PREFIX_V6: &str = "2001:db8:151::/48";
/// The IPv6 next hop of `reconnect-f-set-mp`'s routes when no second argument
/// gives one. The harness passes an address of the test network's IPv6 subnet,
/// so that ironbgpd can resolve it and the routes are eligible.
const NEXT_HOP_V6: &str = "2001:db8::1";

#[tokio::main]
async fn main() {
    let scenario = std::env::args()
        .nth(1)
        .expect("usage: mock_bgp_gr_peer <scenario> [relay upstream]");

    if scenario == "relay" {
        let upstream = std::env::args()
            .nth(2)
            .expect("usage: mock_bgp_gr_peer relay <address>");
        return relay(upstream).await;
    }
    if let Some(second) = scenario.strip_prefix("reconnect-") {
        return reconnect(SecondOpen::from_name(second)).await;
    }

    let eor_release = Arc::new(Notify::new());
    if scenario == "restart-time-zero-delayed-eor" {
        let notify = eor_release.clone();
        tokio::spawn(async move {
            let control_listener = TcpListener::bind(("0.0.0.0", EOR_RELEASE_CONTROL_PORT))
                .await
                .expect("bind EOR-release control port");
            println!("listening for EOR-release control signal on :{EOR_RELEASE_CONTROL_PORT}");
            loop {
                if control_listener.accept().await.is_ok() {
                    println!("received EOR-release control signal");
                    notify.notify_one();
                }
            }
        });
    }

    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_gr_peer ({scenario}) listening on :179");
    loop {
        let (stream, addr) = listener.accept().await.expect("accept connection");
        println!("accepted connection from {addr}, running scenario {scenario}");
        tokio::spawn(handle_connection(
            stream,
            scenario.clone(),
            eor_release.clone(),
        ));
    }
}

async fn handle_connection(stream: TcpStream, scenario: String, eor_release: Arc<Notify>) {
    match scenario.as_str() {
        "withhold-eor" => withhold_eor(stream, 60).await,
        "restart-time-zero-delayed-eor" => restart_time_zero_delayed_eor(stream, eor_release).await,
        "eor-immediately" => eor_immediately(stream).await,
        other => panic!("unknown scenario: {other}"),
    }
}

fn gr_capability(restart_time: u16) -> Capability {
    Capability::GracefulRestart {
        // N-bit (0x04, RFC 8538) irrelevant here since restart_time carries
        // the meaning we need either way; R-bit (0x08) intentionally clear —
        // this mock is not itself claiming to be mid-restart.
        restart_flags: 0x00,
        restart_time,
        families: vec![GracefulRestartFamily {
            afi_safi: AfiSafi::IPV4_UNICAST,
            forwarding_preserved: false,
        }],
    }
}

async fn do_handshake(stream: TcpStream, restart_time: u16) -> Framed<TcpStream, BgpCodec> {
    let mut framed = Framed::new(stream, BgpCodec::new());

    let Some(Ok(BgpMessage::Open(peer_open))) = framed.next().await else {
        panic!("expected OPEN as the first message");
    };
    println!("received OPEN from peer AS {}", peer_open.my_as);

    complete_handshake(&mut framed, Some(gr_capability(restart_time))).await;
    println!("session established (restart_time={restart_time})");
    framed
}

/// Answers an already-received OPEN and waits for the peer's KEEPALIVE.
async fn complete_handshake(framed: &mut Framed<TcpStream, BgpCodec>, gr: Option<Capability>) {
    complete_handshake_with(framed, gr, &[AfiSafi::IPV4_UNICAST]).await;
}

/// [`complete_handshake`] advertising Multiprotocol for `families`.
async fn complete_handshake_with(
    framed: &mut Framed<TcpStream, BgpCodec>,
    gr: Option<Capability>,
    families: &[AfiSafi],
) {
    let mut capabilities: Vec<Capability> = families
        .iter()
        .map(|&f| Capability::MultiProtocol(f))
        .collect();
    capabilities.push(Capability::FourByteAsn(u32::from(MOCK_AS)));
    capabilities.extend(gr);
    let our_open = OpenMessage {
        version: 4,
        my_as: MOCK_AS,
        hold_time: 9,
        bgp_id: MOCK_BGP_ID,
        capabilities,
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
}

fn route_update() -> UpdateMessage {
    announce(TEST_PREFIX)
}

fn announce(prefix: &str) -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(MOCK_AS))])),
            PathAttribute::NextHop(MOCK_BGP_ID),
        ],
        announced: vec![prefix.parse().expect("valid prefix literal")],
    }
}

/// RFC 4724 §2: "The End-of-RIB marker... For the IPv4 Unicast address
/// family, the End-of-RIB marker is an UPDATE message with the minimum
/// length." I.e. no withdrawn routes, no path attributes, no NLRI.
fn end_of_rib() -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![],
        announced: vec![],
    }
}

/// Hold the connection open indefinitely with periodic KEEPALIVEs — mirrors
/// `mock_bgp_fault_peer.rs`'s tail-loop pattern.
async fn hold_forever(mut framed: Framed<TcpStream, BgpCodec>) {
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if framed.send(BgpMessage::Keepalive).await.is_err() {
            return;
        }
    }
}

async fn withhold_eor(stream: TcpStream, restart_time: u16) {
    let mut framed = do_handshake(stream, restart_time).await;

    framed
        .send(BgpMessage::Update(route_update()))
        .await
        .unwrap();
    println!("sent route for {TEST_PREFIX}; withholding End-of-RIB indefinitely");

    hold_forever(framed).await;
}

async fn eor_immediately(stream: TcpStream) {
    let mut framed = do_handshake(stream, 60).await;

    framed.send(BgpMessage::Update(end_of_rib())).await.unwrap();
    println!("sent End-of-RIB immediately after the handshake");

    hold_forever(framed).await;
}

async fn restart_time_zero_delayed_eor(stream: TcpStream, eor_release: Arc<Notify>) {
    let mut framed = do_handshake(stream, 0).await;

    framed
        .send(BgpMessage::Update(route_update()))
        .await
        .unwrap();
    println!(
        "sent route for {TEST_PREFIX}; holding End-of-RIB until an explicit release signal \
         arrives on :{EOR_RELEASE_CONTROL_PORT}"
    );

    eor_release.notified().await;

    framed.send(BgpMessage::Update(end_of_rib())).await.unwrap();
    println!("sent End-of-RIB after the release signal");

    hold_forever(framed).await;
}

// ── RFC 4724 §4.2: re-establishment ─────────────────────────────────────────

/// What the second session's OPEN says about Graceful Restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondOpen {
    ForwardingSet,
    /// [`Self::ForwardingSet`] for both unicast families, in MP_REACH_NLRI.
    ForwardingSetMp,
    ForwardingClear,
    FamilyNotListed,
    NoCapability,
}

impl SecondOpen {
    fn from_name(name: &str) -> Self {
        match name {
            "f-set" => Self::ForwardingSet,
            "f-set-mp" => Self::ForwardingSetMp,
            "f-clear" => Self::ForwardingClear,
            "family-not-listed" => Self::FamilyNotListed,
            "no-capability" => Self::NoCapability,
            other => panic!("unknown scenario: reconnect-{other}"),
        }
    }

    fn capability(self) -> Option<Capability> {
        match self {
            Self::ForwardingSet => Some(reconnect_capability(AfiSafi::IPV4_UNICAST, true)),
            Self::ForwardingSetMp => Some(both_families_capability()),
            Self::ForwardingClear => Some(reconnect_capability(AfiSafi::IPV4_UNICAST, false)),
            Self::FamilyNotListed => Some(reconnect_capability(AfiSafi::IPV6_UNICAST, true)),
            Self::NoCapability => None,
        }
    }
}

fn reconnect_capability(afi_safi: AfiSafi, forwarding_preserved: bool) -> Capability {
    Capability::GracefulRestart {
        restart_flags: 0x00,
        restart_time: RECONNECT_RESTART_TIME,
        families: vec![GracefulRestartFamily {
            afi_safi,
            forwarding_preserved,
        }],
    }
}

/// GR for IPv4 and IPv6 unicast, F set on both.
fn both_families_capability() -> Capability {
    Capability::GracefulRestart {
        restart_flags: 0x00,
        restart_time: RECONNECT_RESTART_TIME,
        families: [AfiSafi::IPV4_UNICAST, AfiSafi::IPV6_UNICAST]
            .into_iter()
            .map(|afi_safi| GracefulRestartFamily {
                afi_safi,
                forwarding_preserved: true,
            })
            .collect(),
    }
}

/// `prefix` (IPv4 or IPv6 unicast) announced in MP_REACH_NLRI, an IPv6 one
/// with `next_hop_v6`.
fn announce_mp(prefix: &str, next_hop_v6: Ipv6Addr) -> UpdateMessage {
    let (afi_safi, next_hop, prefix) = if prefix.contains(':') {
        (
            AfiSafi::IPV6_UNICAST,
            NextHop::V6(next_hop_v6),
            Prefix::V6(prefix.parse().expect("valid prefix literal")),
        )
    } else {
        (
            AfiSafi::IPV4_UNICAST,
            NextHop::V4(MOCK_BGP_ID),
            Prefix::V4(prefix.parse().expect("valid prefix literal")),
        )
    };
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(MOCK_AS))])),
            PathAttribute::MpReachNlri(MpReachNlri {
                afi_safi,
                next_hop,
                prefixes: vec![prefix],
            }),
        ],
        announced: vec![],
    }
}

/// RFC 4724 §2: the IPv6 unicast End-of-RIB marker, an UPDATE holding only an
/// empty MP_UNREACH_NLRI for AFI 2, SAFI 1.
fn end_of_rib_v6() -> UpdateMessage {
    UpdateMessage {
        withdrawn: vec![],
        attributes: vec![PathAttribute::MpUnreachNlri(MpUnreachNlri {
            afi_safi: AfiSafi::IPV6_UNICAST,
            prefixes: vec![],
        })],
        announced: vec![],
    }
}

/// Reads one command per connection to [`CONTROL_PORT`].
async fn control_commands() -> mpsc::UnboundedReceiver<String> {
    let listener = TcpListener::bind(("0.0.0.0", CONTROL_PORT))
        .await
        .expect("bind control port");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let mut line = String::new();
            if BufReader::new(stream).read_line(&mut line).await.is_ok() {
                println!("control command: {}", line.trim());
                let _ = tx.send(line.trim().to_owned());
            }
        }
    });
    rx
}

async fn expect_command(commands: &mut mpsc::UnboundedReceiver<String>, expected: &str) {
    let command = commands.recv().await.expect("control channel closed");
    assert_eq!(command, expected, "control commands out of order");
}

/// The next connection that starts with an OPEN. The container's healthcheck
/// connects and closes without sending anything; those are skipped.
async fn next_open(listener: &TcpListener) -> Framed<TcpStream, BgpCodec> {
    loop {
        let (stream, addr) = listener.accept().await.expect("accept connection");
        let mut framed = Framed::new(stream, BgpCodec::new());
        if let Some(Ok(BgpMessage::Open(_))) = framed.next().await {
            println!("received OPEN from {addr}");
            return framed;
        }
    }
}

/// Keeps the session up until the next control command arrives.
async fn keep_alive_until(
    framed: &mut Framed<TcpStream, BgpCodec>,
    commands: &mut mpsc::UnboundedReceiver<String>,
    expected: &str,
) {
    let mut keepalive = tokio::time::interval(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                framed.send(BgpMessage::Keepalive).await.expect("send KEEPALIVE");
            }
            message = framed.next() => {
                assert!(matches!(message, Some(Ok(_))), "session ended early: {message:?}");
            }
            command = commands.recv() => {
                assert_eq!(command.as_deref(), Some(expected), "control commands out of order");
                return;
            }
        }
    }
}

async fn send_update(framed: &mut Framed<TcpStream, BgpCodec>, update: UpdateMessage) {
    framed
        .send(BgpMessage::Update(update))
        .await
        .expect("send UPDATE");
}

async fn reconnect(second: SecondOpen) {
    if second == SecondOpen::ForwardingSetMp {
        let next_hop = std::env::args()
            .nth(2)
            .unwrap_or_else(|| NEXT_HOP_V6.to_owned())
            .parse()
            .expect("an IPv6 next hop");
        return reconnect_mp(next_hop).await;
    }
    let mut commands = control_commands().await;
    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_gr_peer (reconnect, {second:?}) listening on :179");

    let mut framed = next_open(&listener).await;
    complete_handshake(
        &mut framed,
        Some(reconnect_capability(AfiSafi::IPV4_UNICAST, true)),
    )
    .await;
    send_update(&mut framed, announce(TEST_PREFIX)).await;
    send_update(&mut framed, announce(UNREFRESHED_PREFIX)).await;
    send_update(&mut framed, end_of_rib()).await;
    println!("first session established; announced both routes and End-of-RIB");

    keep_alive_until(&mut framed, &mut commands, "drop").await;
    drop(framed);
    println!("dropped the first session without a NOTIFICATION");

    expect_command(&mut commands, "resume").await;
    let mut framed = next_open(&listener).await;
    complete_handshake(&mut framed, second.capability()).await;
    println!("second session established ({second:?})");

    if second == SecondOpen::ForwardingSet {
        send_update(&mut framed, announce(TEST_PREFIX)).await;
        println!("re-announced {TEST_PREFIX}; holding End-of-RIB");
        keep_alive_until(&mut framed, &mut commands, "eor").await;
        send_update(&mut framed, end_of_rib()).await;
        println!("sent End-of-RIB");
    }
    hold_forever(framed).await;
}

// ── Relay to a real speaker ─────────────────────────────────────────────────

async fn relay(upstream: String) {
    let mut commands = control_commands().await;
    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_gr_peer (relay to {upstream}) listening on :179");

    loop {
        let (mut client, first) = loop {
            let (mut stream, _) = listener.accept().await.expect("accept connection");
            let mut first = vec![0; 4096];
            // Healthcheck probes close without sending anything.
            let read = stream.read(&mut first).await.unwrap_or(0);
            if read > 0 {
                first.truncate(read);
                break (stream, first);
            }
        };
        let mut server = TcpStream::connect(&upstream)
            .await
            .expect("connect to the upstream speaker");
        server.write_all(&first).await.expect("forward to upstream");

        tokio::select! {
            () = forward(&mut client, &mut server) => println!("relayed session ended"),
            command = commands.recv() => {
                assert_eq!(command.as_deref(), Some("drop"), "control commands out of order");
                drop((client, server));
                println!("dropped the relayed session");
                expect_command(&mut commands, "resume").await;
            }
        }
    }
}

/// Relays both directions unchanged, logging the upstream speaker's OPEN on
/// the way. Nothing is re-encoded.
async fn forward(client: &mut TcpStream, server: &mut TcpStream) {
    let mut seen = BytesMut::new();
    let mut codec = BgpCodec::new();
    let mut logged = false;
    let (mut client_read, mut client_write) = client.split();
    let (mut server_read, mut server_write) = server.split();

    let downstream = async {
        let mut chunk = [0; 4096];
        loop {
            let Ok(read @ 1..) = server_read.read(&mut chunk).await else {
                return;
            };
            if !logged {
                seen.extend_from_slice(&chunk[..read]);
                if let Some(message) = codec.decode(&mut seen).expect("decode upstream OPEN") {
                    log_upstream_open(&message);
                    logged = true;
                }
            }
            if client_write.write_all(&chunk[..read]).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = downstream => {}
        _ = tokio::io::copy(&mut client_read, &mut server_write) => {}
    }
}

/// One line per OPEN, read by the e2e tests.
fn log_upstream_open(message: &BgpMessage) {
    let BgpMessage::Open(open) = message else {
        panic!("expected the upstream speaker's first message to be OPEN, got {message:?}");
    };
    let mut described = String::from("no Graceful Restart capability");
    // RFC 4724 §3: of several instances only the last counts.
    for capability in &open.capabilities {
        if let Capability::GracefulRestart {
            restart_flags,
            restart_time,
            families,
        } = capability
        {
            let families: Vec<String> = families
                .iter()
                .map(|family| {
                    let name = match family.afi_safi {
                        AfiSafi::IPV4_UNICAST => "ipv4-unicast",
                        AfiSafi::IPV6_UNICAST => "ipv6-unicast",
                        _ => "other",
                    };
                    format!("{name} F={}", u8::from(family.forwarding_preserved))
                })
                .collect();
            described = format!(
                "restart_flags={restart_flags:#x} restart_time={restart_time} families=[{}]",
                families.join(", ")
            );
        }
    }
    println!("upstream OPEN: {described}");
}

/// `reconnect-f-set-mp`: both unicast families, every route in MP_REACH_NLRI.
async fn reconnect_mp(next_hop_v6: Ipv6Addr) {
    const BOTH: [AfiSafi; 2] = [AfiSafi::IPV4_UNICAST, AfiSafi::IPV6_UNICAST];
    let mut commands = control_commands().await;
    let listener = TcpListener::bind("0.0.0.0:179").await.expect("bind :179");
    println!("mock_bgp_gr_peer (reconnect, ForwardingSetMp) listening on :179");

    let mut framed = next_open(&listener).await;
    complete_handshake_with(&mut framed, Some(both_families_capability()), &BOTH).await;
    for prefix in [
        TEST_PREFIX,
        UNREFRESHED_PREFIX,
        TEST_PREFIX_V6,
        UNREFRESHED_PREFIX_V6,
    ] {
        send_update(&mut framed, announce_mp(prefix, next_hop_v6)).await;
    }
    send_update(&mut framed, end_of_rib()).await;
    send_update(&mut framed, end_of_rib_v6()).await;
    println!("first session established; announced four routes in MP_REACH_NLRI and End-of-RIB");

    keep_alive_until(&mut framed, &mut commands, "drop").await;
    drop(framed);
    println!("dropped the first session without a NOTIFICATION");

    expect_command(&mut commands, "resume").await;
    let mut framed = next_open(&listener).await;
    complete_handshake_with(&mut framed, Some(both_families_capability()), &BOTH).await;
    println!("second session established (ForwardingSetMp)");

    send_update(&mut framed, announce_mp(TEST_PREFIX, next_hop_v6)).await;
    send_update(&mut framed, announce_mp(TEST_PREFIX_V6, next_hop_v6)).await;
    println!(
        "re-announced {TEST_PREFIX} and {TEST_PREFIX_V6} in MP_REACH_NLRI; holding End-of-RIB"
    );
    keep_alive_until(&mut framed, &mut commands, "eor").await;
    send_update(&mut framed, end_of_rib()).await;
    send_update(&mut framed, end_of_rib_v6()).await;
    println!("sent both End-of-RIB markers");
    hold_forever(framed).await;
}
