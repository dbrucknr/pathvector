//! End-to-end test for RFC 4271 §5's unrecognized-transitive-attribute
//! relay, over a complete, real two-hop BGP path.
//!
//! Closes the gap identified in Codex's review of PR #49: the existing
//! coverage for "Paths with unrecognized transitive optional attributes
//! SHOULD be accepted and passed along to other BGP peers with the Partial
//! bit... set to 1" is decode-level and daemon-storage-level only. Nothing
//! previously proved the complete decode → daemon storage → RIB →
//! outbound-reconstruction → encode pipeline through a real relay, nor that
//! the Partial bit specifically ends up set on the re-encoded wire bytes a
//! second peer actually receives.

use std::time::Duration;

use ironbgp_e2e::{
    UNKNOWN_TRANSITIVE_ATTR_TEST_PREFIX, UnknownTransitiveAttrHarness, wait_for_docker_log,
    wait_for_route,
};

/// RFC 4271 §5: an unrecognized transitive optional attribute must be
/// accepted, stored, and re-forwarded to other peers with the Partial bit
/// set and its value unchanged. An unrecognized *non-transitive* optional
/// attribute (the negative control) must be quietly dropped, never
/// forwarded. Asserted against the observer's own real-wire decode of
/// ironbgpd's re-advertised UPDATE, not GoBGP CLI text (not precise
/// enough to assert an exact flags octet).
#[tokio::test]
async fn unknown_transitive_attribute_relayed_with_partial_bit_set() {
    let mut h = UnknownTransitiveAttrHarness::new().await;

    // Confirms the route reached ironbgpd's own Loc-RIB (and therefore
    // that decoding + daemon storage of the unrecognized attributes did not
    // reject the whole UPDATE) before checking what the observer received.
    wait_for_route(
        &mut h.client,
        UNKNOWN_TRANSITIVE_ATTR_TEST_PREFIX,
        Duration::from_secs(15),
    )
    .await
    .expect("route did not appear in ironbgpd's own Loc-RIB within 15 s");

    wait_for_docker_log(
        &h.observer_id,
        "SCENARIO_OUTCOME: transitive_present=true partial_bit_set=true value_matches=true \
         nontransitive_present=false",
        Duration::from_secs(15),
    )
    .await
    .expect(
        "RFC 4271 §5: the observer must receive the unrecognized transitive attribute with \
         its value unchanged and the Partial bit now set, and must NOT receive the \
         unrecognized non-transitive attribute at all",
    );
}

/// Issue #525 (RFC 4760 §7, ADR-057): an L2VPN EVPN `MP_REACH_NLRI`, a
/// family ironbgpd does not implement, sent by a real peer on a real
/// session. Beside classic NLRI, the IPv4 route is installed and passed on;
/// alone with ORIGIN and AS_PATH, nothing happens. No NOTIFICATION, and a
/// later UPDATE on the same session reaches the observer: the EVPN-only
/// UPDATE did not reset the session (before the fix, RFC 7606 §5.2 did, and
/// the first UPDATE's IPv4 route was withdrawn).
#[tokio::test]
async fn unimplemented_family_is_discarded_and_the_session_stays_up() {
    let h = UnknownTransitiveAttrHarness::with_roles(
        "unimplemented-family-source",
        "unimplemented-family-observer",
    )
    .await;
    wait_for_docker_log(
        &h.observer_id,
        "SCENARIO_OUTCOME: unimplemented_family mixed_prefix=true later_prefix=true",
        Duration::from_secs(30),
    )
    .await
    .expect("the observer must receive both IPv4 routes");
    // The later route is the barrier: it was sent after the EVPN-only
    // UPDATE, on the same connection, so by now that UPDATE was handled.
    let source = ironbgp_e2e::container_logs_plain(&h.source_id);
    assert!(
        source.contains("sent the EVPN UPDATEs"),
        "the source must have sent its UPDATEs:\n{source}"
    );
    assert!(
        !source.contains("SOURCE_NOTIFICATION") && !source.contains("SOURCE_CLOSED"),
        "the session must stay up, with no NOTIFICATION:\n{source}"
    );
    // Health checks also connect, so count sessions, not connections.
    assert_eq!(
        source.matches("session established").count(),
        1,
        "one session, never re-established:\n{source}"
    );
}
