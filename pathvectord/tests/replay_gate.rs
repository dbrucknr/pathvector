//! `[daemon] replay_timeout`, seen from the peer: what the daemon dials,
//! accepts and sends while it holds its sessions and when it lets them go.
//!
//! RFC 4271 §8.2.2 Idle: "In this state, BGP FSM refuses all incoming BGP
//! connections for this peer." A held session is one that has not been given
//! its start event.
//!
//! What a Graceful Restart peer keeps meanwhile is in `gr_restart_gobgp.rs`.

mod common;

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use common::*;
use pathvector_client::{
    DaemonClient as _,
    error::ClientError,
    types::{DaemonInstanceId, ReplayOutcome, SessionState},
};
use pathvector_session::message::BgpMessage;
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpSocket, TcpStream},
};

const ROUTES: [&str; 3] = ["192.0.2.128/25", "198.51.100.0/24", "203.0.113.0/24"];
/// Long enough that no test reaches it.
const LONG: u16 = 600;

/// A site whose daemon holds its sessions for `replay_timeout` seconds.
fn held_site(replay_timeout: u16, peers: impl Into<String>) -> Site {
    let mut site = Site::new(peers);
    site.daemon_lines = format!("replay_timeout = {replay_timeout}\n");
    site
}

const EXPORTING: &str = "export_default = \"accept\"\nconnect_retry_time = 1\n";

fn exporting(peer: &FakePeer) -> String {
    peer.table(EXPORTING)
}

/// A held site whose peer is sent originated routes.
fn held_route_site(replay_timeout: u16, peer: &RoutePeer) -> Site {
    let mut site = held_site(replay_timeout, peer.table(EXPORTING));
    RoutePeer::listen_for(&mut site);
    site
}

async fn originate(daemon: &mut Daemon, prefixes: &[&str]) {
    daemon
        .client
        .originate_routes(prefixes.iter().map(|p| route(p)).collect())
        .await
        .unwrap();
}

async fn complete(daemon: &mut Daemon) -> ReplayOutcome {
    let (instance, _) = daemon.originated().await;
    daemon.client.complete_replay(&instance).await.unwrap()
}

fn set(prefixes: &[&str]) -> Announced {
    prefixes.iter().map(|p| (*p).to_owned()).collect()
}

async fn assert_not_dialled(peer: &FakePeer) {
    assert!(
        !peer.is_dialled_within(QUIET).await,
        "the daemon dialled a held peer"
    );
}

/// Dials the daemon's BGP port from 127.0.0.1, the configured peer's address.
async fn dial_daemon(bgp_port: u16) -> TcpStream {
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, bgp_port));
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        match socket.connect(to).await {
            Ok(stream) => return stream,
            // The listener may start a moment after the management API.
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("cannot reach the daemon's BGP port: {e}"),
        }
    }
}

#[tokio::test]
async fn while_the_controller_is_absent_the_peer_is_not_dialled() {
    let peer = FakePeer::bind().await;
    let site = held_site(LONG, exporting(&peer));
    let mut daemon = site.start().await;

    assert_not_dialled(&peer).await;
    originate(&mut daemon, &ROUTES).await;
    assert_not_dialled(&peer).await;

    let peers = daemon.client.list_peers().await.unwrap();
    assert_eq!(peers[0].session_state, SessionState::Idle);
    let log = daemon.log_text();
    assert!(log.contains("holding BGP sessions"), "{log}");
}

/// The peer's port is closed, so that after the release the daemon is waiting
/// and takes the same inbound connection it refused while holding.
///
/// The port stays closed for the whole test. Released, it could be bound by
/// something that answers: the daemon's dial then fails on what it reads and
/// the session goes to Idle (RFC 4271 §8.2.2, OpenSent, Event 21), where it
/// refuses this test's connection too (#253).
#[tokio::test]
async fn a_held_peer_that_dials_in_is_refused() {
    let closed_port = ClosedPort::bind();
    let closed = closed_port.port();
    let mut site = held_site(
        LONG,
        format!(
            "[[peers]]\naddress = \"127.0.0.1\"\nport = {closed}\nremote_as = {PEER_AS}\n\
             connect_retry_time = 600\n"
        ),
    );
    site.choose_bgp_port = true;
    let mut daemon = site.start().await;

    let mut stream = dial_daemon(daemon.bgp_port).await;
    let mut received = Vec::new();
    let closed_without_a_byte =
        tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut received)).await;
    // A close or a reset, but no OPEN.
    assert!(closed_without_a_byte.is_ok(), "the connection stayed open");
    assert_eq!(received, Vec::<u8>::new());

    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);
    // The first dial has failed by now, or will have in a moment.
    tokio::time::sleep(QUIET).await;
    let session = Session::establish(dial_daemon(daemon.bgp_port).await).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
}

#[tokio::test]
async fn completing_the_replay_sends_it_in_the_first_update() {
    let peer = RoutePeer::bind().await;
    let site = held_route_site(LONG, &peer);
    let mut daemon = site.start().await;
    originate(&mut daemon, &ROUTES).await;
    peer.assert_not_dialled().await;

    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);

    let mut session = peer.accept(&daemon).await;
    // Holding claims nothing: F is clear, as for any first session, and R is
    // as configured (RFC 4724 §4.1, §4.2).
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert_eq!(session.restart_flags() & 0b1000, 0, "R is not set");
    assert_eq!(session.initial_update().await, set(&ROUTES));

    assert_eq!(complete(&mut daemon).await, ReplayOutcome::AlreadyReleased);
}

/// A controller that has sent part of its set and not completed leaves the
/// sessions held; the timeout then sends exactly that part.
#[tokio::test]
async fn a_partial_replay_waits_for_the_timeout() {
    let peer = RoutePeer::bind().await;
    let mut site = held_route_site(5, &peer);
    site.choose_metrics_port = true;
    let started = Instant::now();
    let mut daemon = site.start().await;
    let metrics_port = daemon.metrics_port;
    originate(&mut daemon, &ROUTES[..1]).await;
    peer.assert_not_dialled().await;
    let held = scrape(metrics_port).await;
    assert!(held.contains("pathvectord_sessions_held 1"), "{held}");
    assert!(
        held.contains("pathvectord_replay_timeouts_total 0"),
        "{held}"
    );

    let dialled = peer.dialled().await;
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "dialled before the timeout"
    );
    let mut session = peer.take_over(dialled, &daemon).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert_eq!(session.initial_update().await, set(&ROUTES[..1]));

    let after = scrape(metrics_port).await;
    assert!(after.contains("pathvectord_sessions_held 0"), "{after}");
    assert!(
        after.contains("pathvectord_replay_timeouts_total 1"),
        "{after}"
    );
    assert!(
        daemon
            .log_text()
            .contains("replay timeout passed without CompleteReplay")
    );
    assert_eq!(complete(&mut daemon).await, ReplayOutcome::TimedOut);

    originate(&mut daemon, &ROUTES[1..]).await;
    session.expect_announced(&[ROUTES[1], ROUTES[2]]).await;
}

async fn scrape(port: u16) -> String {
    use tokio::io::AsyncWriteExt as _;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut text = String::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_string(&mut text))
        .await
        .unwrap()
        .unwrap();
    text
}

#[tokio::test]
async fn a_replay_completed_for_an_earlier_process_releases_nothing() {
    let peer = RoutePeer::bind().await;
    let site = held_route_site(LONG, &peer);
    let mut daemon = site.start().await;
    let (earlier, _) = daemon.originated().await;
    daemon.kill();

    let mut daemon = site.start().await;
    originate(&mut daemon, &ROUTES[..1]).await;
    for (claimed, code) in [
        (earlier, "FailedPrecondition"),
        (DaemonInstanceId(String::new()), "InvalidArgument"),
    ] {
        let Err(ClientError::Rpc(status)) = daemon.client.complete_replay(&claimed).await else {
            panic!("{claimed:?} was accepted");
        };
        assert_eq!(format!("{:?}", status.code()), code, "{status:?}");
    }
    peer.assert_not_dialled().await;

    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);
    assert_eq!(
        peer.accept(&daemon).await.initial_update().await,
        set(&ROUTES[..1])
    );
}

/// `RemovePeer` is the daemon's only way to stop a peer.
#[tokio::test]
async fn a_peer_removed_while_held_stays_down() {
    let removed = FakePeer::bind().await;
    let kept = FakePeer::bind_v6().await;
    let site = held_site(LONG, exporting(&removed) + &exporting(&kept));
    let mut daemon = site.start().await;
    originate(&mut daemon, &ROUTES[..1]).await;

    daemon.client.remove_peer(LOOPBACK).await.unwrap();
    // Queued behind the removal, so applied after it.
    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);

    let _session = kept.accept().await;
    assert_not_dialled(&removed).await;
    daemon.wait_for_peer(LOOPBACK, false).await;
}

#[tokio::test]
async fn a_peer_added_while_holding_is_held_too() {
    let peer = RoutePeer::bind().await;
    let mut site = held_site(LONG, "");
    RoutePeer::listen_for(&mut site);
    let mut daemon = site.start().await;
    let mut added = dynamic_peer("127.0.0.2", u32::from(PEER_AS));
    added.port = Some(peer.port());
    added.export_default = Some(true);
    daemon.client.add_peer(added).await.unwrap();
    daemon.wait_for_peer(ROUTE_PEER, true).await;
    originate(&mut daemon, &ROUTES[..1]).await;
    peer.assert_not_dialled().await;

    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);

    assert_eq!(
        peer.accept(&daemon).await.initial_update().await,
        set(&ROUTES[..1])
    );
}

#[tokio::test]
async fn with_no_replay_timeout_the_peer_is_dialled_at_once() {
    let peer = FakePeer::bind().await;
    let site = Site::new(exporting(&peer));
    let mut daemon = site.start().await;

    let mut session = peer.accept().await;
    assert_eq!(session.initial_update().await, Announced::new());
    assert_eq!(complete(&mut daemon).await, ReplayOutcome::NotEnabled);
    let log = daemon.log_text();
    assert!(log.contains("gRPC management API listening"), "{log}");
    assert!(!log.contains("holding BGP sessions"), "{log}");
}

/// RFC 4724 §4.1's Selection_Deferral_Timer runs from when the sessions are
/// started: here the hold outlasts it, and the first update is still deferred
/// for a peer that sends no End-of-RIB.
#[tokio::test]
async fn selection_deferral_is_not_used_up_by_the_hold() {
    let peer = RoutePeer::bind().await;
    let mut site = held_route_site(LONG, &peer);
    site.daemon_lines.push_str("selection_deferral_time = 4\n");
    let mut daemon = site.start().await;
    originate(&mut daemon, &ROUTES[..1]).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let released = Instant::now();
    assert_eq!(complete(&mut daemon).await, ReplayOutcome::Released);
    let mut session = peer.accept(&daemon).await;

    let mut first = session.recv().await;
    while matches!(first, BgpMessage::Keepalive) {
        first = session.recv().await;
    }
    assert!(matches!(first, BgpMessage::Update(_)));
    assert!(
        released.elapsed() >= Duration::from_secs(4),
        "advertised {:?} after the release",
        released.elapsed()
    );
}
