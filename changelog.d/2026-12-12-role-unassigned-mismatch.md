## 2026-12-12 (ironbgp-session: an unassigned BGP Role is a Role Mismatch, and refused OPENs are counted — Closes #526)

RFC 9234 §4.2: "If the BGP Role Capability is advertised, and one is also
received from the peer, the Roles MUST correspond to the relationships in
Table 2", and differing duplicates MUST be rejected. The session decoded a
received Role Capability with an unassigned value (5-255) as an unknown
capability and then ignored it. A peer that sent only such a value reached
OpenConfirm, and one that sent Provider plus 200 passed as one consistent
Provider. Every code-9 capability now counts: an unassigned value corresponds
to nothing in Table 2, and it takes part in the duplicate rule. Each refusal
increments `ironbgp_session_open_refused_total{peer, reason="role_mismatch"}` (every OPEN refusal is now counted by subcode) and logs a WARN
`BGP Role Mismatch` line with the reason and values. Tests: all 1,536
(local Role, received byte) pairs against Table 2 written out in the test, a
proptest over sets of received Roles, and a loopback-TCP test of the
NOTIFICATION bytes, counter and log line.
