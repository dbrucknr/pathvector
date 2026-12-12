## 2026-12-12 (ironbgpd: a Graceful Restart route refreshed in MP_REACH_NLRI survives End-of-RIB)

RFC 4724 §4.2: "The Receiving Speaker MUST replace the stale routes by the
routing updates received from the peer. Once the End-of-RIB marker for an
address family is received from the peer, it MUST immediately remove any
routes from the peer that are still marked as stale for that address family."

After a peer's session came back, ironbgpd listed the routes it held stale and
took a route off that list only when the peer refreshed it in the NLRI field.
An IPv4 unicast route refreshed in MP_REACH_NLRI (RFC 4760) lost its stale
mark but stayed on the list, so the End-of-RIB deleted it from the Adj-RIB-In,
the Loc-RIB and the FIB, and withdrew it from every peer. IPv6 was not
affected. End-of-RIB now removes only the routes the Adj-RIB-In still marks
stale, whatever encoding refreshed the others.

New counter `ironbgpd_bgp_gr_stale_routes_removed_total{peer, family, reason}`
counts the stale routes removed at End-of-RIB (`end_of_rib`) or by the RFC
8538 stale timer (`stale_timer`). The log lines for both now carry `afi_safi`
and `reason`.

Tests: `daemon::gr_mp_refresh_tests` (regression for IPv4 and IPv6, every
encoding pair, a property test over random routes, refreshes, withdrawals and
End-of-RIB families, the stale timer when End-of-RIB never comes, and negative
controls), and the e2e `routes_refreshed_in_mp_reach_survive_end_of_rib`
against the scripted GR peer's new `reconnect-f-set-mp` scenario.
