//! End-to-end tests for what ironbgpd, as the Receiving Speaker, does with
//! stale routes when a lost session is re-established.
//!
//! RFC 4724 §4.2:
//!
//! > Once the session is re-established, if the "Forwarding State" bit for a
//! > specific address family is not set in the newly received Graceful Restart
//! > Capability, or if a specific address family is not included in the newly
//! > received Graceful Restart Capability, or if the Graceful Restart
//! > Capability is not received in the re-established session at all, then the
//! > Receiving Speaker MUST immediately remove all the stale routes from the
//! > peer that it is retaining for that address family.
//!
//! and otherwise "Once the End-of-RIB marker for an address family is received
//! from the peer, it MUST immediately remove any routes from the peer that are
//! still marked as stale for that address family."
//!
//! Every test loses a real TCP session, checks that the routes are held while
//! it is down, and requires a second establishment.
//!
//! What real peers send in the new OPEN decides which branch applies:
//!
//! | peer | F bit on reconnect | covered by |
//! |---|---|---|
//! | GoBGP 4.12.0 | clear | relayed GoBGP test |
//! | FRR 10.7.1 | clear | FRR restart test |
//! | FRR 10.7.1, `preserve-fw-state` | set | `graceful_restart_phase2.rs` |
//!
//! (GoBGP 4.6.0 and FRR 8.4.4, the e2e peers before, behaved the same.)
//!
//! A scripted mock peer covers each condition of the quoted sentence, and
//! holds End-of-RIB back so that "immediately" and "until End-of-RIB" can be
//! told apart.

use std::time::Duration;

use ironbgp_client::{DaemonClient, types::SessionState};
use ironbgp_e2e::{
    GR_DROPPED_PREFIX, GR_DROPPED_PREFIX_V6, GR_KEPT_PREFIX, GR_KEPT_PREFIX_V6, GrReconnectHarness,
    wait_for_log_lines, wait_for_route, wait_for_route_with_diagnostics, wait_for_route_withdrawn,
};

const BOTH: [&str; 2] = [GR_KEPT_PREFIX, GR_DROPPED_PREFIX];

async fn assert_both_routes_present(h: &mut GrReconnectHarness, when: &str) {
    for prefix in BOTH {
        wait_for_route(&mut h.client, prefix, Duration::from_secs(10))
            .await
            .unwrap_or_else(|e| panic!("{when}: {e}"));
    }
}

/// Drops the session and checks ironbgpd really lost it and kept both routes.
async fn drop_session(h: &mut GrReconnectHarness) {
    assert_both_routes_present(h, "before the session is lost").await;
    h.control("drop");
    h.wait_for_session_loss().await;
    let peer = h.client.get_peer(h.peer.into()).await.expect("get_peer");
    assert_ne!(
        peer.session_state,
        SessionState::Established,
        "the peer holds reconnection back, so the session must be down"
    );
    assert_both_routes_present(h, "while the session is down").await;
}

/// The conditions under which §4.2 requires removal at re-establishment. The
/// mock sends no route and no End-of-RIB on the second session, and the
/// Restart Time is 120 s, so nothing but that rule can remove these routes.
async fn removed_at_reestablishment(scenario: &str) {
    let mut h = GrReconnectHarness::scripted(scenario).await;
    wait_for_log_lines(
        &h.ironbgpd_id,
        "received IPv4 End-of-RIB marker",
        1,
        Duration::from_secs(10),
    )
    .await
    .expect("the first session did not finish its initial update");
    drop_session(&mut h).await;

    h.control("resume");
    let verdict = h.wait_for_reestablishment().await;

    assert!(
        verdict.contains("held_v4=2") && verdict.contains("ipv4=Remove"),
        "{scenario}: {verdict}"
    );
    for prefix in BOTH {
        wait_for_route_withdrawn(&mut h.client, prefix, Duration::from_secs(5))
            .await
            .unwrap_or_else(|e| panic!("{scenario}: not removed at re-establishment: {e}"));
    }
    assert_eq!(
        h.end_of_rib_count(),
        1,
        "{scenario}: the routes must be gone without a second End-of-RIB"
    );
}

#[tokio::test]
async fn forwarding_state_clear_removes_stale_routes_at_reestablishment() {
    removed_at_reestablishment("reconnect-f-clear").await;
}

#[tokio::test]
async fn family_not_listed_removes_stale_routes_at_reestablishment() {
    removed_at_reestablishment("reconnect-family-not-listed").await;
}

#[tokio::test]
async fn capability_not_received_removes_stale_routes_at_reestablishment() {
    removed_at_reestablishment("reconnect-no-capability").await;
}

#[tokio::test]
async fn forwarding_state_set_keeps_stale_routes_until_end_of_rib() {
    let mut h = GrReconnectHarness::scripted("reconnect-f-set").await;
    wait_for_log_lines(
        &h.ironbgpd_id,
        "received IPv4 End-of-RIB marker",
        1,
        Duration::from_secs(10),
    )
    .await
    .expect("the first session did not finish its initial update");
    drop_session(&mut h).await;

    h.control("resume");
    let verdict = h.wait_for_reestablishment().await;

    assert!(
        verdict.contains("held_v4=2") && verdict.contains("ipv4=KeepUntilEndOfRib"),
        "{verdict}"
    );
    // The mock has re-announced one route and is holding End-of-RIB.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_both_routes_present(&mut h, "re-established, before End-of-RIB").await;
    assert_eq!(h.end_of_rib_count(), 1, "End-of-RIB must not be out yet");

    h.control("eor");

    wait_for_route_withdrawn(&mut h.client, GR_DROPPED_PREFIX, Duration::from_secs(5))
        .await
        .expect("End-of-RIB did not remove the route that was not re-announced");
    wait_for_route(&mut h.client, GR_KEPT_PREFIX, Duration::from_secs(5))
        .await
        .expect("the re-announced route did not survive End-of-RIB");
    assert_eq!(h.end_of_rib_count(), 2);
}

/// Real GoBGP, neither speaker restarting: the relay drops the TCP session and
/// lets ironbgpd reconnect.
///
/// GoBGP lists the family with the F bit **clear**, so the stale routes
/// go at re-establishment, and what it still has comes back by ordinary
/// UPDATEs.
#[tokio::test]
async fn gobgp_reconnects_with_forwarding_state_clear_and_stale_routes_are_removed() {
    let mut h = GrReconnectHarness::relayed_gobgp().await;
    for prefix in BOTH {
        h.gobgp_announce(prefix);
    }
    drop_session(&mut h).await;
    // GoBGP's session is down, so no UPDATE can carry this withdrawal.
    h.gobgp_withdraw(GR_DROPPED_PREFIX);
    assert_both_routes_present(&mut h, "after GoBGP forgot one while down").await;

    h.control("resume");
    let verdict = h.wait_for_reestablishment().await;

    let opens = wait_for_log_lines(&h.peer_id, "upstream OPEN:", 2, Duration::from_secs(10))
        .await
        .expect("the relay did not see two OPENs from GoBGP");
    for open in &opens {
        assert!(
            open.contains("ipv4-unicast F=0"),
            "GoBGP is expected to list IPv4 unicast with the F bit clear: {open}"
        );
    }
    assert!(
        verdict.contains("held_v4=2") && verdict.contains("ipv4=Remove"),
        "{verdict}"
    );
    wait_for_route_withdrawn(&mut h.client, GR_DROPPED_PREFIX, Duration::from_secs(5))
        .await
        .expect("the route GoBGP no longer has is still in the Loc-RIB");
    wait_for_route(&mut h.client, GR_KEPT_PREFIX, Duration::from_secs(10))
        .await
        .expect("GoBGP's remaining route did not come back");
}

/// Real FRR restarting without `preserve-fw-state`: it lists the family with
/// the F bit clear, so ironbgpd removes the stale routes at
/// re-establishment.
#[tokio::test]
async fn frr_restart_without_preserved_forwarding_removes_stale_routes_at_reestablishment() {
    let mut h = GrReconnectHarness::restartable_frr(false).await;
    assert_both_routes_present(&mut h, "before the restart").await;

    h.frr_forget_network(GR_DROPPED_PREFIX);
    h.frr_kill_bgpd();
    h.wait_for_session_loss().await;
    assert_both_routes_present(&mut h, "while bgpd is down").await;

    let verdict = h.wait_for_reestablishment().await;

    assert!(
        verdict.contains("held_v4=2") && verdict.contains("ipv4=Remove"),
        "{verdict}"
    );
    wait_for_route_withdrawn(&mut h.client, GR_DROPPED_PREFIX, Duration::from_secs(10))
        .await
        .expect("the route FRR no longer has is still in the Loc-RIB");
    wait_for_route(&mut h.client, GR_KEPT_PREFIX, Duration::from_secs(10))
        .await
        .expect("FRR's remaining route did not come back");
}

/// RFC 4724 §4.2 with every route in MP_REACH_NLRI (RFC 4760), IPv4 and IPv6
/// unicast: "The Receiving Speaker MUST replace the stale routes by the routing
/// updates received from the peer. Once the End-of-RIB marker for an address
/// family is received from the peer, it MUST immediately remove any routes
/// from the peer that are still marked as stale for that address family."
///
/// The mock re-announces one route per family in MP_REACH_NLRI and holds both
/// End-of-RIB markers until `eor`. The re-announced routes must survive their
/// End-of-RIB, the others must go. Before the fix, the IPv4 route refreshed in
/// MP_REACH_NLRI was removed at End-of-RIB.
#[tokio::test]
async fn routes_refreshed_in_mp_reach_survive_end_of_rib() {
    const ALL: [&str; 4] = [
        GR_KEPT_PREFIX,
        GR_DROPPED_PREFIX,
        GR_KEPT_PREFIX_V6,
        GR_DROPPED_PREFIX_V6,
    ];
    let mut h = GrReconnectHarness::scripted_dual_stack("reconnect-f-set-mp").await;
    wait_for_log_lines(
        &h.ironbgpd_id,
        "received IPv6 unicast End-of-RIB marker",
        1,
        Duration::from_secs(10),
    )
    .await
    .expect("the first session did not finish its initial update");
    for prefix in ALL {
        let ironbgpd = h.ironbgpd_id.clone();
        wait_for_route_with_diagnostics(
            &mut h.client,
            prefix,
            Duration::from_secs(10),
            Some(&ironbgpd),
        )
        .await
        .unwrap_or_else(|e| panic!("before the session is lost: {e}"));
    }
    drop_session(&mut h).await;
    h.control("resume");
    let verdict = h.wait_for_reestablishment().await;
    assert!(
        verdict.contains("held_v4=2")
            && verdict.contains("held_v6=2")
            && verdict.contains("ipv4=KeepUntilEndOfRib")
            && verdict.contains("ipv6=KeepUntilEndOfRib"),
        "{verdict}"
    );
    // No wait is needed for the refreshes: the mock sends them before its
    // End-of-RIB on the same connection, and ironbgpd applies one session's
    // UPDATEs in order, so they are in before the End-of-RIB is read.
    for prefix in ALL {
        wait_for_route(&mut h.client, prefix, Duration::from_secs(5))
            .await
            .unwrap_or_else(|e| panic!("re-established, before End-of-RIB: {e}"));
    }
    assert_eq!(h.end_of_rib_count(), 1, "End-of-RIB must not be out yet");

    h.control("eor");

    wait_for_log_lines(
        &h.ironbgpd_id,
        "received IPv6 unicast End-of-RIB marker",
        2,
        Duration::from_secs(10),
    )
    .await
    .expect("the second IPv6 End-of-RIB did not arrive");
    for prefix in [GR_DROPPED_PREFIX, GR_DROPPED_PREFIX_V6] {
        wait_for_route_withdrawn(&mut h.client, prefix, Duration::from_secs(5))
            .await
            .unwrap_or_else(|e| panic!("End-of-RIB did not remove {prefix}: {e}"));
    }
    // Both End-of-RIBs are processed: a refreshed route removed by either
    // would already be gone.
    for prefix in [GR_KEPT_PREFIX, GR_KEPT_PREFIX_V6] {
        let route = h
            .client
            .get_best_route(prefix)
            .await
            .expect("get_best_route");
        assert!(
            route.is_some(),
            "RFC 4724 §4.2: {prefix}, refreshed in MP_REACH_NLRI, was removed at End-of-RIB"
        );
    }
    assert_eq!(h.end_of_rib_count(), 2);
}
