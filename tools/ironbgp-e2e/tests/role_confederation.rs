//! RFC 9234 OTC across an RFC 5065 confederation, against real speakers.
//!
//! RFC 9234 §5: "If an OTC Attribute is added on egress from the AS
//! Confederation, its value MUST equal the AS Confederation Identifier. Also,
//! on egress from the AS Confederation, an UPDATE MUST NOT contain an OTC
//! Attribute with a value corresponding to any Member-AS Number other than the
//! AS Confederation Identifier."
//!
//! The oracle for the first sentence is FRR's own RFC 9234 implementation: a
//! peer outside the confederation, in the Peer Role, which by ingress rule 2
//! treats as a leak any OTC other than its neighbour's AS, the confederation
//! identifier. See `ConfederationRoleHarness`.

use std::time::Duration;

use ironbgp_e2e::{
    CONFEDERATION_EXTERNAL_ROUTE, CONFEDERATION_FRR_ROUTE, CONFEDERATION_ID,
    ConfederationRoleHarness, frr_route_otc, gobgp_rib_contains, wait_for_frr_rib_entry,
};

/// The external route reaches the external FRR (Peer Role) carrying OTC = the
/// confederation identifier, and FRR accepts it. Before the fix ironbgpd sent
/// its Member-AS Number, which FRR's ingress rule 2 rejects as a leak.
#[tokio::test]
async fn otc_leaving_the_confederation_is_the_identifier_and_frr_accepts_it() {
    let h = ConfederationRoleHarness::new().await;

    wait_for_frr_rib_entry(
        &h.frr_external_id,
        CONFEDERATION_EXTERNAL_ROUTE,
        Duration::from_secs(20),
    )
    .await
    .unwrap_or_else(|e| {
        panic!(
            "{e}: the external FRR (Peer Role) never accepted {CONFEDERATION_EXTERNAL_ROUTE}; \
             an OTC other than {CONFEDERATION_ID} is a leak to it (RFC 9234 section 5 ingress 2)"
        )
    });
    assert_eq!(
        frr_route_otc(&h.frr_external_id, CONFEDERATION_EXTERNAL_ROUTE),
        Ok(Some(vec![Some(u64::from(CONFEDERATION_ID))])),
    );
}

/// The member's route carries OTC = the member's Member-AS Number (added by
/// ironbgpd's ingress rule 3: ironbgpd is the member's Customer). It must not
/// reach GoBGP outside the confederation.
///
/// Control for the absence: the plain `ConfederationHarness` test
/// `route_from_confed_member_relayed_to_external_strips_confed_segments`
/// shows the same route reaching the same GoBGP when no Role adds an OTC.
#[tokio::test]
async fn a_member_otc_route_does_not_leave_the_confederation() {
    let mut h = ConfederationRoleHarness::new().await;

    // Observe that ironbgpd selected the route before judging what it sent.
    // (Its OTC, the member's AS by ingress 3, is not in the management API;
    // the unit test `an_otc_we_add_from_a_member_does_not_leave_the_
    // confederation` checks it.)
    ironbgp_e2e::wait_for_route(
        &mut h.client,
        CONFEDERATION_FRR_ROUTE,
        Duration::from_secs(20),
    )
    .await
    .expect("the member's route reaches ironbgpd's Loc-RIB");
    // And that ironbgpd is exporting out of the confederation in this run:
    // GoBGP's route has reached the external FRR.
    wait_for_frr_rib_entry(
        &h.frr_external_id,
        CONFEDERATION_EXTERNAL_ROUTE,
        Duration::from_secs(20),
    )
    .await
    .expect("the export pipeline ran");

    tokio::time::sleep(Duration::from_secs(5)).await;
    // Each absence below is from a checked observation: a failed or
    // unreadable query is an error, not evidence that the route was withheld.
    assert_eq!(
        gobgp_rib_contains(&h.external_id, CONFEDERATION_FRR_ROUTE).await,
        Ok(false),
        "a route with a Member-AS OTC left the confederation (RFC 9234 section 5)"
    );
    // The external FRR is a Peer: egress 2 keeps any OTC route from it anyway.
    assert_eq!(
        frr_route_otc(&h.frr_external_id, CONFEDERATION_FRR_ROUTE),
        Ok(None)
    );
}
