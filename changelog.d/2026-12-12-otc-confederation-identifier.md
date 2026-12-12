## 2026-12-12 (ironbgpd: OTC leaving a confederation is its identifier, and OTC drops are counted — Closes #527)

RFC 9234 §5: "If an OTC Attribute is added on egress from the AS
Confederation, its value MUST equal the AS Confederation Identifier. Also, on
egress from the AS Confederation, an UPDATE MUST NOT contain an OTC Attribute
with a value corresponding to any Member-AS Number other than the AS
Confederation Identifier." The daemon added the Member-AS Number toward every
peer, so a Peer outside the confederation treated our routes as leaks (ingress
rule 2), and routes carrying a member's OTC left the confederation. The OTC
added toward a peer outside the confederation is now the identifier (toward a
member it stays the Member-AS Number, RFC 5065 §4). A route whose OTC is a
Member-AS Number (ours, or one in its `AS_CONFED_*` segments) is no longer
sent outside the confederation. That route is withheld, because the OTC may not
be changed. Routes RFC 9234 §5 drops are now counted per peer and family:
`ironbgpd_bgp_otc_leak_rejected_total{peer, afi}` and
`ironbgpd_bgp_otc_egress_blocked_total{peer, afi, reason="member_as"}`. Each drop also
gets a WARN line: the first one, then a summary at most once a minute. An e2e
test uses FRR's own RFC 9234 ingress check, from outside the confederation,
as the oracle.
