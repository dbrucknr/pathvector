## 2026-12-12 (ironbgp-session, ironbgpd: an MP attribute of a family not implemented is discarded and counted, not a reset — issue #525)

A well-formed `MP_REACH_NLRI` of a family whose next hop and NLRI encodings
ironbgp does not implement (L2VPN EVPN, VPN-IPv4/IPv6, labelled unicast, any
unassigned AFI) failed to decode and was handled as a malformed attribute,
treat-as-withdraw. Beside classic IPv4 NLRI, the IPv4 routes were withdrawn;
in the usual shape, the attribute with ORIGIN and AS_PATH and nothing else,
RFC 7606 §5.2 then reset the session. RFC 7606 §5.3 and §7.11 judge the next
hop and NLRI by the family's own encoding, and RFC 4760 §7 scopes even an
incorrect attribute's effect to its own AFI/SAFI, so this is not a path
attribute error. The decoder now keeps such an attribute as its family
(`PathAttribute::MpReachNlriUndecoded`, or an `MP_UNREACH_NLRI` with no
prefixes), and the daemon's ADR-057 gate discards it like any family the
session did not negotiate: counted in
`ironbgpd_bgp_unnegotiated_family_discarded_total{family="other"}` and logged
at WARN, rate limited, with the peer and AFI/SAFI. Its framing and flags are
still judged and still reset the session when wrong.

Tests: `rfc7606_mp_tests` (both shapes for EVPN, VPN-IPv4, VPN-IPv6, labelled
IPv4 and an unassigned AFI; framing still resets; a malformed IPv6 attribute
beside one still resets; a property over every AFI/SAFI not implemented),
`daemon::unnegotiated_family_tests` (the IPv4 route is installed and
propagated, the counter moves, controls), `malformed_update.rs`
(`an_unimplemented_family_is_counted_and_the_session_stays_up`, a real
session), and the `update_rfc7606` fuzz oracle.
