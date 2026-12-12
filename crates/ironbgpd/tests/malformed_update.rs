//! The routes the running daemon holds after a malformed UPDATE, from raw
//! bytes on a real session (RFC 7606; issues #353, #354 and #406).
//!
//! The decoder's own tests (`ironbgp-session`, `rfc7606_*`) prove which
//! approach each defect gets. These prove what that approach is for: no route
//! a broken attribute was replacing stays installed, and a recoverable error
//! removes only the routes its UPDATE carried.
//!
//! Every UPDATE is written out by hand from RFC 4271 §4.3 and RFC 4760 §3.

mod common;

use std::time::{Duration, Instant};

use common::*;
use ironbgp_client::DaemonClient as _;
use ironbgp_session::message::{NotificationError, NotificationMessage, UpdateMsgError};
use tokio::io::AsyncWriteExt as _;

const ORIGIN_IGP: [u8; 4] = [0x40, 0x01, 0x01, 0x00];
/// `AS_SEQUENCE` of the peer's AS, 65002.
const AS_PATH: [u8; 9] = [0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xea];
const NEXT_HOP: [u8; 7] = [0x40, 0x03, 0x04, 192, 0, 2, 1];
/// `MP_REACH_NLRI` announcing 2001:db8:1::/48 via 2001:db8::2.
const MP_REACH: [u8; 31] = [
    0x80, 0x0E, 28, 0x00, 0x02, 0x01, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 0, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01,
];
/// The same prefix replaced through an `MP_REACH_NLRI` whose next hop is 4
/// octets (RFC 7606 §7.11).
const MP_REACH_BAD_NEXT_HOP: [u8; 19] = [
    0x80, 0x0E, 16, 0x00, 0x02, 0x01, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 48, 0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x01,
];
/// COMMUNITY claiming eight octets with four present (RFC 7606 §4).
const COMMUNITY_OVERRUN: [u8; 7] = [0xC0, 0x08, 8, 0xFD, 0xE9, 0x00, 0x01];

/// COMMUNITY of three octets, not a multiple of four (RFC 7606 §7.8).
const COMMUNITY_SHORT: [u8; 6] = [0xC0, 0x08, 3, 0xFD, 0xE9, 0x00];

/// LOCAL_PREF of three octets, not 4 (RFC 7606 §7.5).
const LOCAL_PREF_SHORT: [u8; 6] = [0x40, 0x05, 3, 0x00, 0x01, 0x2C];

/// MULTI_EXIT_DISC 7, to tell a replacement route from the one it replaces.
const MED_7: [u8; 7] = [0x80, 0x04, 4, 0, 0, 0, 7];

/// The daemon's own AS in these tests' config: a peer in it is internal.
const LOCAL_AS: u16 = 65001;

const KEPT: [u8; 4] = [24, 198, 51, 100];
const REPLACED: [u8; 4] = [24, 203, 0, 113];
const LATER: [u8; 4] = [24, 192, 0, 2];

fn update_frame(attrs: &[&[u8]], nlri: &[u8]) -> Vec<u8> {
    let attrs = attrs.concat();
    let mut body = vec![0, 0];
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(nlri);
    let mut frame = vec![0xFF; 16];
    frame.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    frame.push(2);
    frame.extend_from_slice(&body);
    frame
}

async fn send(session: &mut Session, frame: &[u8]) {
    session.writer.get_mut().write_all(frame).await.unwrap();
}

/// The IPv4 prefixes these tests announce, and the one IPv6 prefix.
const V4_PREFIXES: [&str; 3] = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
const V6_PREFIX: &str = "2001:db8:1::/48";

/// Waits until the daemon's Adj-RIB-In and Loc-RIB hold exactly the routes in
/// `expected`.
///
/// Not by best routes: on Linux a route whose next hop the kernel table does
/// not cover is held without being selected. The management API looks up
/// candidates for IPv4 prefixes only, so the IPv6 prefix is told by the
/// peer's Adj-RIB-In count, which covers both families.
async fn wait_for_routes(daemon: &mut Daemon, expected: &[&str]) {
    let v4_expected: Vec<&str> = V4_PREFIXES
        .into_iter()
        .filter(|p| expected.contains(p))
        .collect();
    let count = v4_expected.len() + usize::from(expected.contains(&V6_PREFIX));
    assert_eq!(count, expected.len(), "unknown prefix in {expected:?}");
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let mut v4_held = Vec::new();
        for prefix in V4_PREFIXES {
            if !daemon
                .client
                .list_candidates(prefix)
                .await
                .unwrap()
                .is_empty()
            {
                v4_held.push(prefix);
            }
        }
        let received = daemon.client.get_peer(LOOPBACK).await.unwrap();
        let received = usize::try_from(received.prefixes_received).unwrap();
        if v4_held == v4_expected && received == count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "IPv4 routes are {v4_held:?} of {received} received, expected {expected:?}\n{}",
            daemon.log_text()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A daemon holding 2001:db8:1::/48 and 198.51.100.0/24 from a peer without
/// Graceful Restart, so that a reset removes what the peer sent at once.
async fn daemon_with_routes(peer: &FakePeer) -> (Site, Daemon, Session) {
    let site = Site::new(peer.table("import_default = \"accept\""));
    let mut daemon = site.start().await;
    let mut session = peer.accept_without_graceful_restart().await;
    send(
        &mut session,
        &update_frame(&[&MP_REACH, &ORIGIN_IGP, &AS_PATH], &[]),
    )
    .await;
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &KEPT),
    )
    .await;
    wait_for_routes(&mut daemon, &["198.51.100.0/24", "2001:db8:1::/48"]).await;
    (site, daemon, session)
}

/// RFC 7606 §7.11, §3(j): the broken `MP_REACH_NLRI` travels with classic
/// NLRI. Its prefixes cannot be located, so the session is reset and the older
/// route it was replacing does not survive.
#[tokio::test]
async fn a_broken_mp_reach_beside_classic_nlri_resets_the_session() {
    let peer = FakePeer::bind().await;
    let (_site, mut daemon, mut session) = daemon_with_routes(&peer).await;

    send(
        &mut session,
        &update_frame(
            &[&MP_REACH_BAD_NEXT_HOP, &ORIGIN_IGP, &AS_PATH, &NEXT_HOP],
            &REPLACED,
        ),
    )
    .await;

    assert_eq!(
        session.notification().await,
        NotificationMessage {
            error: NotificationError::UpdateMessage(UpdateMsgError::OptionalAttributeError),
            data: MP_REACH_BAD_NEXT_HOP.to_vec(),
        }
    );
    assert!(session.closed_by_daemon().await);
    wait_for_routes(&mut daemon, &[]).await;
}

/// L2VPN EVPN (AFI 25, SAFI 70, RFC 7432 §7.3 route type 3) with a 4-octet
/// next hop: well formed for its family, which ironbgpd does not implement.
const MP_REACH_EVPN: [u8; 32] = [
    0x80, 0x0E, 29, 0x00, 25, 70, 4, 192, 0, 2, 1, 0, 3, 17, 0, 0, 0xFB, 0xF0, 0, 0, 0, 1, 0, 0, 0,
    0, 32, 192, 0, 2, 1, 0,
];

/// The value of `ironbgpd_bgp_unnegotiated_family_discarded_total` for this
/// peer, family `other` and `kind`, or 0 before its first sample.
async fn other_family_discards(daemon: &Daemon, kind: &str) -> f64 {
    let text = scrape(LOOPBACK, daemon.metrics_port)
        .await
        .expect("the metrics endpoint answers");
    text.lines()
        .find(|line| {
            line.starts_with("ironbgpd_bgp_unnegotiated_family_discarded_total{")
                && line.contains(&format!("peer=\"{LOOPBACK}\""))
                && line.contains("family=\"other\"")
                && line.contains(&format!("kind=\"{kind}\""))
        })
        .map_or(0.0, |line| {
            line.rsplit(' ').next().unwrap().trim().parse().unwrap()
        })
}

/// Issue #525 (RFC 4760 §7, ADR-057): an `MP_REACH_NLRI` of a family ironbgpd
/// does not implement, on a real session. Beside classic NLRI, the IPv4 route
/// is installed; alone with ORIGIN and AS_PATH (the usual shape), nothing
/// happens. Both are counted, no NOTIFICATION is sent, and a later UPDATE is
/// processed on the same session. Before the fix the first was
/// treat-as-withdraw and the second reset the session (RFC 7606 §5.2).
#[tokio::test]
async fn an_unimplemented_family_is_counted_and_the_session_stays_up() {
    let peer = FakePeer::bind().await;
    let mut site = Site::new(peer.table("import_default = \"accept\""));
    site.choose_metrics_port = true;
    let mut daemon = site.start().await;
    let mut session = peer.accept_without_graceful_restart().await;
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &KEPT),
    )
    .await;
    wait_for_routes(&mut daemon, &["198.51.100.0/24"]).await;
    assert_eq!(other_family_discards(&daemon, "announcement").await, 0.0);

    send(
        &mut session,
        &update_frame(
            &[&MP_REACH_EVPN, &ORIGIN_IGP, &AS_PATH, &NEXT_HOP],
            &REPLACED,
        ),
    )
    .await;
    wait_for_routes(&mut daemon, &["198.51.100.0/24", "203.0.113.0/24"]).await;
    send(
        &mut session,
        &update_frame(&[&MP_REACH_EVPN, &ORIGIN_IGP, &AS_PATH], &[]),
    )
    .await;
    // A later UPDATE on the same session is the barrier: the daemon handles a
    // session's UPDATEs in order, so once it is applied the one before it has
    // been too. A reset would have ended the session (no Graceful Restart)
    // and removed every route, and the later one would never arrive.
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &LATER),
    )
    .await;
    wait_for_routes(
        &mut daemon,
        &["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
    )
    .await;
    // Read after the barrier: both discards were counted before it.
    assert_eq!(other_family_discards(&daemon, "announcement").await, 2.0);
    drop(session);
}

/// RFC 7606 §4: an overrunning attribute withdraws the routes of its UPDATE.
/// The session stays up, other routes stay, and later UPDATEs are processed.
#[tokio::test]
async fn an_attribute_overrun_withdraws_only_the_routes_of_its_update() {
    let peer = FakePeer::bind().await;
    let (_site, mut daemon, mut session) = daemon_with_routes(&peer).await;
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &REPLACED),
    )
    .await;
    wait_for_routes(
        &mut daemon,
        &["198.51.100.0/24", "2001:db8:1::/48", "203.0.113.0/24"],
    )
    .await;

    send(
        &mut session,
        &update_frame(
            &[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP, &COMMUNITY_OVERRUN],
            &REPLACED,
        ),
    )
    .await;
    wait_for_routes(&mut daemon, &["198.51.100.0/24", "2001:db8:1::/48"]).await;

    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &LATER),
    )
    .await;
    wait_for_routes(
        &mut daemon,
        &["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"],
    )
    .await;
}

/// RFC 7606 §7.8: a malformed Community is treat-as-withdraw. The route its
/// UPDATE was replacing is removed, not replaced by one without the community
/// that policy may depend on.
#[tokio::test]
async fn a_malformed_community_withdraws_the_route_it_was_replacing() {
    let peer = FakePeer::bind().await;
    let (_site, mut daemon, mut session) = daemon_with_routes(&peer).await;

    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP, &COMMUNITY_SHORT], &KEPT),
    )
    .await;
    wait_for_routes(&mut daemon, &["2001:db8:1::/48"]).await;
}

/// RFC 7606 §7.5: "if the LOCAL_PREF attribute is received from an external
/// neighbor, it SHALL be discarded using the approach of 'attribute
/// discard'". The UPDATE is still processed: the route it carries replaces
/// the one before it and stays installed, without a LOCAL_PREF from the peer.
#[tokio::test]
async fn an_external_peers_malformed_local_pref_is_discarded_and_the_route_stays() {
    let peer = FakePeer::bind().await;
    let (_site, mut daemon, mut session) = daemon_with_routes(&peer).await;

    send(
        &mut session,
        &update_frame(
            &[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP, &MED_7, &LOCAL_PREF_SHORT],
            &KEPT,
        ),
    )
    .await;

    // The replacement, told by its MED, is what the daemon now holds.
    let route = wait_for_med(&mut daemon, "198.51.100.0/24", 7).await;
    assert_eq!(route.local_pref, None, "{route:?}");
    // The session stays up: a later UPDATE is processed too, and nothing
    // else was removed.
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP], &LATER),
    )
    .await;
    wait_for_routes(
        &mut daemon,
        &["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"],
    )
    .await;
}

/// RFC 7606 §7.5: from an internal neighbor a LOCAL_PREF "SHALL be considered
/// malformed if its length is not equal to 4. If malformed, the UPDATE
/// message SHALL be handled using the approach of 'treat-as-withdraw'". The
/// route the UPDATE was replacing is removed.
#[tokio::test]
async fn an_internal_peers_malformed_local_pref_withdraws_the_route() {
    let peer = FakePeer::bind().await;
    let site = Site::new(peer.table_as(u32::from(LOCAL_AS), "import_default = \"accept\""));
    let mut daemon = site.start().await;
    let mut session = peer.accept_as(LOCAL_AS).await;
    let local_pref_100: [u8; 7] = [0x40, 0x05, 4, 0, 0, 0, 100];
    send(
        &mut session,
        &update_frame(&[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP, &local_pref_100], &KEPT),
    )
    .await;
    wait_for_routes(&mut daemon, &["198.51.100.0/24"]).await;

    send(
        &mut session,
        &update_frame(
            &[&ORIGIN_IGP, &AS_PATH, &NEXT_HOP, &LOCAL_PREF_SHORT],
            &KEPT,
        ),
    )
    .await;
    wait_for_routes(&mut daemon, &[]).await;
}

/// Waits until the daemon holds `prefix` with this MED, and returns it.
async fn wait_for_med(daemon: &mut Daemon, prefix: &str, med: u32) -> ironbgp_client::types::Route {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let candidates = daemon.client.list_candidates(prefix).await.unwrap();
        if let Some(route) = candidates.iter().find(|r| r.med == Some(med)) {
            return route.clone();
        }
        assert!(
            Instant::now() < deadline,
            "{prefix} never held with MED {med}: {candidates:?}\n{}",
            daemon.log_text()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The Data field returns the attribute (RFC 4271 §6.3), which in an extended
/// message can be longer than this peer, which did not advertise RFC 8654, may
/// be sent: "the size of the message MUST NOT exceed 4,096 octets" (RFC 8654
/// §5). The NOTIFICATION is still sent, cut to fit.
#[tokio::test]
async fn an_oversized_broken_attribute_still_gets_a_notification_that_fits() {
    let peer = FakePeer::bind().await;
    let (_site, mut daemon, mut session) = daemon_with_routes(&peer).await;

    // MP_UNREACH_NLRI, extended length 5000, IPv6 unicast, every NLRI octet
    // 0xFF: a prefix length of 255 (RFC 7606 §5.3).
    let mut broken = vec![0x90, 0x0F, 0x13, 0x88, 0x00, 0x02, 0x01];
    broken.resize(4 + 5000, 0xFF);
    send(&mut session, &update_frame(&[&broken], &[])).await;

    let notification = session.notification().await;
    assert_eq!(
        notification.error,
        NotificationError::UpdateMessage(UpdateMsgError::OptionalAttributeError)
    );
    // 4096 less the 19-octet header and the code and subcode.
    assert_eq!(notification.data, broken[..4096 - 19 - 2]);
    wait_for_routes(&mut daemon, &[]).await;
}
