# RFC Requirements — ironbgpd

This crate owns the **daemon integration layer**: the gRPC service, session orchestration,
Update-Send Process, attribute transforms, and policy defaults. It is the only crate in
the workspace that ties all other crates together.

**Status key:** ✅ Implemented and tested | ⚠️ Partial — see notes | ❌ Not started  
**Verified by key:** `test_name` — unit test | `interop:x` — GoBGP interop | `e2e:x` — end-to-end test | `—` — no automated verification

---

## RFC 4271 §9 / §9.1.1 — Import (Phase 1) and Implicit Withdrawal

**Owns:** `daemon/import.rs`: `ImportDecision`, `import_announcement` and
`reapply_import_policy`, the one path (both address families) by which a received
route goes through import policy into the Loc-RIB, on arrival and on re-evaluation.  
**Boundary:** Policy evaluation lives in `ironbgp-policy`; candidate storage and
best-path selection (§9.1.2) live in `ironbgp-rib`; FIB and outbound side effects stay
with the caller (`DaemonState::on_route_update`, `reevaluate_import_for_peer`).  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-9

Clauses implemented (quoted from the RFC text):

- §9: "if the NLRI of the new route is identical to the one the route currently has
  stored in the Adj-RIB-In, then the new route SHALL replace the older route in the
  Adj-RIB-In, thus implicitly withdrawing the older route from service."
- §9.1: Phase 1 returns a preference or "a value denoting that this route is ineligible
  to be installed in Loc-RIB and will be excluded from the next phase of route selection."
- §9.1.2: "The Phase 2 process considers all routes that are eligible in the Adj-RIBs-In."
- RFC 9234 §3/§5: a leaked route "MUST be considered ineligible", with RFC 4271's meaning.

RFC 7606 does not apply: it revises error handling for *malformed* UPDATEs and does not
mention policy. A policy rejection is a well-formed route found ineligible.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| A replacement route replaces the peer's older route in Adj-RIB-In (pre-policy), whether or not policy accepts it, so later re-evaluation judges the latest advertisement | `src/daemon/import.rs` `import_announcement` | ✅ | `import_announcement_keeps_rejected_replacement_in_adj_rib_in`, `rov_invalid_replacement_withdraws_and_reevaluates_replacement_v4`/`_v6` |
| A replacement that import policy rejects withdraws the peer's older Loc-RIB candidate; with no other candidate the FIB gets `Withdrawn` and peers get WITHDRAWN ROUTES / `MP_UNREACH_NLRI` (§9.2) | `src/daemon/import.rs` `ImportDecision::apply` | ✅ | `rejected_replacement_of_sole_best_withdraws_from_fib_and_peers_v4`/`_v6` (issue #80) |
| …and another peer's eligible route takes over: FIB switches next hop, peers get a replacement, never a withdrawal | `src/daemon/import.rs` | ✅ | `rejected_replacement_promotes_other_peers_route_v4`/`_v6` |
| …and a rejected replacement of a non-selected candidate removes it without FIB or peer churn | `src/daemon/import.rs` | ✅ | `rejected_replacement_of_losing_candidate_causes_no_churn_v4`/`_v6` |
| An accepted replacement of a rejected route is installed and advertised | `src/daemon/import.rs` | ✅ | `accepted_replacement_of_rejected_route_is_installed_v4`/`_v6` |
| The same holds for RFC 6811 ROV Invalid and RFC 9234 §5 OTC-leak replacements | `src/daemon/import.rs` | ✅ | `rov_invalid_replacement_withdraws_and_reevaluates_replacement_v4`/`_v6`, `otc_leak_replacement_withdraws_old_route_v4`/`_v6` |
| Model: after any per-peer sequence of accepted/rejected announcements and withdrawals, Loc-RIB candidates == each peer's latest advertisement that passed policy; Adj-RIB-In == latest advertisement; re-evaluation agrees with initial import | `src/daemon/import_reject_tests.rs` | ✅ | `prop_loc_rib_candidates_are_latest_accepted_advertisement_per_peer` |
| Replacements dropped *before* import policy (AS loop, AS 0, invalid NEXT_HOP) also implicitly withdraw the older route | `src/daemon/ingress.rs`, `src/daemon/route.rs` | ✅ | See the next section (issue #138) |
| …and so does a route-reflection loop (RFC 4456 §8 ORIGINATOR_ID / CLUSTER_LIST), with the UPDATE's withdrawals still applied | `src/daemon/ingress.rs`, `src/daemon/route.rs` | ✅ | See RFC 4456 below (issue #308) |

---

## RFC 4271 §9 / §9.1.2 / §6.3 — Announcements Dropped Before Import Policy

**Owns:** `daemon/ingress.rs`: `IngressGate` (pure: AS_PATH and next-hop verdicts),
`IngressDrop` (the reason) and `Disposition` (what the reason does to the peer's older
route). `route.rs` applies the verdict (`withdraw_route`, `import_ineligible`);
`import.rs` re-applies it on soft reconfiguration.  
**Boundary:** No RIB access in `ingress.rs`. Policy stays in `ironbgp-policy`; the
Adj-RIB-In/Loc-RIB reconciliation is the same `ImportDecision::Rejected` path as the
import-policy case above (issue #80).  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-9.1.2

Before issue #138 these announcements were dropped with a bare `continue`, so the older
route the *same peer* advertised for the same NLRI stayed in the Adj-RIB-In, selected,
installed in the FIB and advertised, although the peer had replaced it.

Clauses (quoted from the RFC text):

- RFC 4271 §9: "the new route SHALL replace the older route in the Adj-RIB-In, thus
  implicitly withdrawing the older route from service."
- RFC 4271 §9.1.2: "If the AS_PATH attribute of a BGP route contains an AS loop, the
  BGP route should be excluded from the Phase 2 decision function." Excluded, not
  discarded: the route is *ineligible*, so it replaces the older route (§9) and the peer
  is left with no candidate.
- RFC 5065 §4: "A BGP speaker receiving an AS_PATH attribute containing an autonomous
  system matching its own AS Confederation Identifier SHALL treat the path in the same
  fashion as if it had received a path containing its own AS number."
- RFC 4271 §6.3: "Syntactic correctness means that the NEXT_HOP attribute represents a
  valid IP host address." The error is Invalid NEXT_HOP Attribute (session reset), which
  RFC 7606 §3(e) replaces: "'Treat-as-withdraw' MUST be used for the cases that specify a
  session reset and involve any of the attributes ORIGIN, AS_PATH, NEXT_HOP, ...".
  RFC 7606 §2: the routes are handled "just as if they had been listed in the WITHDRAWN
  ROUTES field", "thus causing them to be removed from the Adj-RIB-In".
- RFC 4271 §6.3 (a): the NEXT_HOP "MUST NOT be the IP address of the receiving speaker";
  if it is, "the error SHOULD be logged, and the route SHOULD be ignored. In this case, a
  NOTIFICATION message SHOULD NOT be sent, and the connection SHOULD NOT be closed." No
  session reset is specified, so RFC 7606 §3(e) does not apply; RFC 7606 §7.3 only covers
  a NEXT_HOP of the wrong length.
- RFC 7607 §2 prohibits AS 0 in AS_PATH and delegates the handling of such an UPDATE to
  RFC 7606, i.e. treat-as-withdraw.

Decisions, and why:

| Reason | Disposition | Adj-RIB-In | Loc-RIB | Basis |
|---|---|---|---|---|
| AS loop (local AS or Confederation Identifier) | `Ineligible` | holds the replacement | no candidate | §9.1.2 "excluded from the Phase 2 decision function"; §9 replacement |
| Own address as NEXT_HOP | `Ineligible` | holds the replacement | no candidate | §6.3 (a) "SHOULD be ignored", read as *not used*; the route still supersedes the older one (§9), so keeping the superseded route would contradict §9 |
| Unspecified, loopback, multicast or broadcast IPv4 NEXT_HOP; unspecified or multicast IPv6 next hop (incl. a multicast link-local) | `TreatAsWithdraw` | removed | no candidate | §6.3 syntax + RFC 7606 §3(e), §2 (RFC 1122 §3.2.1.3 and RFC 4291 §2.5.2 / §2.7 say these are not host addresses) |
| AS 0 in AS_PATH | `TreatAsWithdraw` | removed | no candidate | RFC 7607 §2 → RFC 7606 |
| AS_SET or AS_CONFED_SET in AS_PATH | `TreatAsWithdraw` | removed | no candidate | RFC 9774 §3 |

Notes:

- A syntactically invalid **NEXT_HOP attribute** is treat-as-withdraw for the *whole
  UPDATE*: RFC 7606 §3(e) selects the approach and §2 defines it over the UPDATE
  ("all contained routes"), so every NLRI it announces — classic NLRI field, MP_REACH
  IPv4 and MP_REACH IPv6 — is withdrawn (`handle_update`, before the announcement loops;
  test `invalid_next_hop_attribute_withdraws_every_nlri_of_the_update`). An invalid
  *MP_REACH_NLRI* next hop is not the NEXT_HOP attribute, so it stays scoped to that
  attribute's own NLRI (`invalid_mp_reach_next_hop_withdraws_only_its_own_nlri_v4_good_v6_bad`).
  RFC 4760 §3 carves out the MP-only case: an UPDATE "that carries no NLRI, other than the
  one encoded in the MP_REACH_NLRI attribute, SHOULD NOT carry the NEXT_HOP attribute. If
  such a message contains the NEXT_HOP attribute, the BGP speaker that receives the message
  SHOULD ignore this attribute." RFC 7606 does not remove it, so the attribute is checked
  only when the classic NLRI field uses it
  (`unused_classic_next_hop_is_ignored_when_mp_reach_is_the_only_nlri`).
  Our own address as NEXT_HOP is semantic (§6.3 (a)), so it is per-route `Ineligible`.
- If both an `Ineligible` and a `TreatAsWithdraw` reason apply, treat-as-withdraw wins
  (`IngressDrop::most_severe`).
- An `Ineligible` route stays in the Adj-RIB-In for soft reconfiguration, so every path
  that turns Adj-RIB-In routes into candidates asks the same `IngressGate` first:
  `reapply_import_policy`, and Graceful Restart stale marking (`mark_stale_and_repropagate`
  re-imports each retained route through `ImportPipeline::classify_gated` — gate, BLACKHOLE agreement, import policy (issue #82); RFC 4724 §4.2
  retains routes, it does not make an ineligible one eligible). The gate is built before
  teardown forgets the local address, and `GracefulRestartState::retained_local_v4` keeps our
  last address toward the peer for the life of the retained routes, so own-NEXT_HOP routes stay
  rejected through later soft reconfiguration too
  (`own_next_hop_stays_rejected_through_soft_reconfiguration_in_the_gr_window`). It counts toward
  max-prefix like a policy-rejected route.
- A BLACKHOLE-tagged (RFC 7999) announcement that is dropped is stored like any other
  ineligible replacement (RFC 4271 §9; RFC 7999 §3.3 encourages keeping them) but owns no null
  route: ownership is recorded in `BlackholeBook`, not read off the stored route's communities
  (issue #81 replaced the earlier `holds_blackhole` tag scan, which is why the tag no longer
  has to be discarded). An older BLACKHOLE route superseded by a dropped announcement releases
  its claim, and the null route is withdrawn when no other peer holds the prefix
  (`dropped_replacement_of_a_blackhole_route_withdraws_the_null_route`,
  `dropped_blackhole_announcement_owns_no_null_route_and_its_withdrawal_removes_none`).
- The AS 0 and set rows are also enforced by the session decoder (see
  `crates/ironbgp-session/RFC.md`), so a wire UPDATE reaches the daemon already turned into
  withdrawals; the gate holds them for a session implementation that does not use that
  decoder.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Dropped replacement of the sole best route: FIB `Withdrawn`, peers get WITHDRAWN ROUTES / `MP_UNREACH_NLRI`, no NOTIFICATION (§9, §9.2) | `src/daemon/route.rs` | ✅ | `dropped_replacement_of_sole_best_withdraws_from_fib_and_peers_v4`/`_v6` (AS loop, confederation-ID loop, AS 0, unspecified/loopback/multicast/broadcast NEXT_HOP, own-address NEXT_HOP) |
| …another peer's route takes over, peers never see a withdrawal | `src/daemon/route.rs` | ✅ | `dropped_replacement_promotes_other_peers_route_v4`/`_v6` |
| No earlier route from the peer: no FIB change, nothing sent, other peers' routes untouched | `src/daemon/route.rs` | ✅ | `dropped_announcement_without_earlier_route_is_a_no_op_v4`/`_v6` |
| Adj-RIB-In: removed for treat-as-withdraw, holds the replacement for ineligible routes | `src/daemon/route.rs` | ✅ | `assert_adj_rib_in_v4`/`_v6` in every test above |
| Several NLRI in one UPDATE: an invalid NEXT_HOP attribute withdraws all of them; loops and MP_REACH next hops affect only their own NLRI | `src/daemon/route.rs` | ✅ | `invalid_next_hop_attribute_withdraws_every_nlri_of_the_update`, `invalid_mp_reach_next_hop_withdraws_only_its_own_nlri_v4_good_v6_bad`, `loop_update_with_several_nlri_withdraws_only_prefixes_with_an_earlier_route`, `loop_update_with_several_v6_nlri_withdraws_only_prefixes_with_an_earlier_route` |
| Re-evaluation does not resurrect an ineligible replacement | `src/daemon/import.rs` | ✅ | `reevaluation_keeps_an_ineligible_replacement_out_of_the_loc_rib` |
| Graceful Restart stale marking does not resurrect ineligible (or policy-rejected) routes, including own-NEXT_HOP after the local address is forgotten; eligible routes are still retained | `src/daemon/gr.rs` | ✅ | `graceful_restart_does_not_resurrect_ineligible_routes`, `graceful_restart_does_not_resurrect_policy_rejected_routes`, `graceful_restart_still_retains_eligible_routes` |
| A dropped BLACKHOLE announcement is not retained; its withdrawal removes no other peer's null route | `src/daemon/route.rs` | ✅ | `dropped_blackhole_announcement_is_not_retained_and_withdrawal_removes_no_null_route` |
| An eligible route after a dropped one is installed | `src/daemon/route.rs` | ✅ | `eligible_replacement_of_a_dropped_route_is_installed` |
| A superseded BLACKHOLE route's null route is withdrawn | `src/daemon/route.rs` | ✅ | `dropped_replacement_of_a_blackhole_route_withdraws_the_null_route` |
| Model: after any per-peer sequence of accepted / ineligible / treat-as-withdraw announcements and withdrawals, candidates == latest accepted advertisement, Adj-RIB-In as the table above says, re-evaluation agrees | `src/daemon/ingress_drop_tests.rs` | ✅ | `prop_dropped_announcements_leave_the_peer_with_no_candidate` |
| Verdicts and dispositions as pure values | `src/daemon/ingress.rs` | ✅ | `ingress::tests::*` |
| e2e: real session, AS-loop and 0.0.0.0-NEXT_HOP replacements withdraw the first route, session stays up | `ironbgp-e2e` | ✅ | `as_loop_replacement_withdraws_the_older_route_session_stays_up`, `invalid_next_hop_replacement_withdraws_the_older_route_session_stays_up` |

---

## RFC 4271 §9.2 — Update-Send Process

**Owns:** `propagate_prefix`, `prepare_outbound`, the outbound pump (`daemon/pump.rs`,
`daemon/outbound_queue.rs`) and the UPDATE packers: the pipeline that takes a best-path
change in Loc-RIB, applies export policy and attribute transforms into the Adj-RIB-Out,
marks the prefix owed to the session, and builds UPDATEs from the Adj-RIB-Out as the
session's queue has room (#281).  
**Boundary:** Adj-RIB-Out data structures live in `ironbgp-rib`. Wire serialisation
of UPDATE messages lives in `ironbgp-session`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-9.2

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Mandatory attributes (ORIGIN, AS_PATH, NEXT_HOP) checked on arrival; absent → NOTIFICATION with RFC 4271 §6.3 data field containing missing attr type code | `src/daemon.rs` | ✅ | `missing_origin_returns_notification_data_type_code_1`, `missing_as_path_returns_notification_data_type_code_2`, `missing_next_hop_for_traditional_ipv4_returns_notification_data_type_code_3`, `withdraw_only_update_no_notification_for_missing_attrs`, `malformed_update_missing_origin_sends_notification_to_session` |
| LOCAL_PREF stripped when advertising to eBGP peers | `src/outbound.rs` | ✅ | `test_prepare_outbound_ebgp_strips_local_pref` |
| AS_PATH prepended with local ASN before advertising to eBGP peers | `src/outbound.rs` | ✅ | `test_prepare_outbound_ebgp_prepends_local_as`, `test_propagate_prefix_ebgp_prepends_local_as_in_wire_message` |
| NEXT_HOP rewritten to TCP session local interface address for eBGP peers (RFC 4271 §5.1.3). The default; a per-peer `originated_next_hop = "preserve"` keeps an *originated* route's next hop, a configured deviation (§5.1.3 needs the peer to share a subnet with it, which is not checked) | `src/outbound.rs`, `src/daemon.rs` | ✅ | `test_prepare_outbound_ebgp_rewrites_next_hop`, `test_on_established_ebgp_next_hop_uses_local_addr_not_router_id`, `test_propagate_to_all_peers_ebgp_next_hop_uses_local_addr`, e2e: `ironbgpd_ebgp_next_hop_is_session_local_addr_not_router_id` |
| An originated route SHALL NOT be advertised to a peer using an address of that peer as NEXT_HOP; the speaker's own address is used instead (RFC 4271 §5.1.3, and for `MP_REACH_NLRI` by RFC 4760 §3) | `src/egress.rs`, `src/outbound.rs` | ⚠️ | Only the session's remote address is recognised as the peer's. Where our own address is that one too, the route is not sent; there is no exception for loopback. `daemon/originated_peer_next_hop_tests.rs`, `the_peers_address_is_replaced_by_our_own_or_nothing`, `a_learned_routes_next_hop_is_kept_even_when_it_is_the_peers` |
| iBGP peers pass-through: LOCAL_PREF preserved, AS_PATH unchanged, NEXT_HOP unchanged | `src/outbound.rs` | ✅ | `test_prepare_outbound_ibgp_preserves_attributes` |
| LOCAL_PREF received from an eBGP peer MUST be ignored by the receiving speaker, except confederation Member-AS peers (RFC 4271 §5.1.5, RFC 5065 §5.2) | `src/daemon/route.rs` | ✅ | `test_local_pref_ignored_from_ebgp_peer`, `test_local_pref_honored_from_ibgp_peer`, `test_local_pref_honored_from_confed_member_peer`, `test_ebgp_local_pref_cannot_win_best_path_over_shorter_as_path`. Original eBGP-ignore gap fixed 2026-07-xx (`RFC_AUDIT.md` §5); widened to the RFC 5065 confederation exception 2026-08-04 (`feature/rfc5065-confederation-member-support`). |
| Withdrawal sent to all peers when a best path is removed | `src/daemon.rs` | ✅ | `test_propagate_prefix_sends_withdraw_when_route_removed`, `test_on_terminated_propagates_withdraw_to_other_established_peers` |
| Session loss (RFC 4271 §3.1, §8.2.2): routes with no remaining path are withdrawn and replacements advertised in both address families; IPv6 via `MP_UNREACH_NLRI` / `MP_REACH_NLRI`, only to peers that negotiated IPv6 unicast (RFC 4760 §8) | `src/daemon/peer.rs`, `src/daemon/gr.rs` | ✅ | Fixed 2026-11-25 (issue #160). `session_loss_withdraws_v6_from_every_peer`, `session_loss_advertises_the_v6_replacement`, `session_loss_sends_no_v6_update_to_a_v4_only_peer`, `remove_peer_withdraws_v6`; against buffered announcements and reflector exclusion, `session_loss_is_not_undone_by_a_buffered_v4_announcement` / `_v6_`, `session_loss_withdraws_v4_from_a_non_client_excluded_from_the_replacement` / `_v6_` |
| eBGP split-horizon: route received from eBGP peer not re-advertised back to that peer | `src/daemon.rs` | ✅ | `test_propagate_prefix_ebgp_source_peer_not_readvertised` |
| iBGP split-horizon: route received from iBGP peer not re-advertised to other iBGP peers | `src/daemon.rs` | ✅ | `test_propagate_prefix_ibgp_split_horizon_no_send`, `test_propagate_prefix_ibgp_split_horizon_eviction_sends_withdraw` |
| NLRI batching: announcements with same path attributes packed into fewest UPDATEs within `max_len` | `src/outbound.rs` | ✅ | `test_flush_same_attrs_batched_into_one_message`, `test_flush_splits_when_exceeding_max_len`, `test_flush_withdrawal_split_delivers_all_nlris` |
| Announcement groups with distinct path attributes go into separate UPDATEs | `src/outbound.rs` | ✅ | `test_flush_different_attrs_two_messages` |
| Withdrawals sent before announcements; withdrawal list packed within `max_len` | `src/outbound.rs` | ✅ | `test_flush_withdrawals_before_announces`, `test_flush_withdrawal_split_delivers_all_nlris` |
| Applying the UPDATEs in the order sent yields the Adj-RIB-Out (§3.1 withdrawal and replacement, §9.2): a batch sends only the last announce/withdraw per NLRI, and every route-carrying send drains the peer's coalescing buffer, so nothing overtakes an older decision (issue #159) | `src/outbound.rs` `retain_last_per_nlri`, `src/daemon/route.rs` `flush_peer` | ✅ | `src/daemon/outbound_order_tests.rs`: `event_loop_announce_then_withdraw`, `event_loop_announce_then_session_loss`, `replaced_announcement_sharing_a_group_leaves_the_replacement`, `sent_updates_always_match_adj_rib_out` (property) |
| Every change reaches the peer, as its latest version, however full the session's UPDATE queue (§3.1, §9.2): prefixes are owed until their UPDATE is accepted, each UPDATE is built from the Adj-RIB-Out when it is sent, and a full queue waits for room instead of resetting the session (RFC 9687's SendHoldTimer closes a peer that reads nothing). Each session has its own queue, so nothing built for one reaches the next (#373) | `src/daemon/pump.rs`, `src/daemon/outbound_queue.rs` | ✅ | Since 2026-12-03 (#281 part 2). `daemon::outbound_model_tests` (property; a stale-snapshot mutant fails it), `daemon::outbound_pacing_tests`, `daemon::stalled_peer_tests`, `daemon::session_isolation_tests`, `daemon::tests::stall`. The initial dump still marks the whole table in one pass under the write lock |
| RFC 4760 §3: one `MP_REACH_NLRI` carries only prefixes that share its next hop | `src/outbound.rs` `flush_updates_v6` | ✅ | `v6_prefixes_with_different_next_hops_keep_their_own` |
| RFC 7606 §5.1: `MP_REACH_NLRI` / `MP_UNREACH_NLRI` is the first path attribute of every UPDATE that carries it — IPv6 announcements (learned, reflected, originated, full-table dump), IPv6 withdrawals and the IPv6 End-of-RIB. `send_mp_reach_v6` builds the attribute list with `MP_REACH_NLRI` first, and the session encoder enforces the order on the wire regardless | `src/outbound.rs` `send_mp_reach_v6`, `ironbgp-session` `encode_path_attributes` | ✅ | Fixed 2026-12-02 (issue #310). `daemon/tests/mp_nlri_first_on_wire.rs`: `reflected_ipv6_announcement_puts_mp_reach_first`, `ebgp_ipv6_announcement_to_a_two_octet_peer_puts_mp_reach_first`, `established_ipv6_dump_and_end_of_rib_put_mp_attributes_first` (each encodes the queued UPDATEs with the session codec and reads the attribute order from the bytes) |
| No IPv6 announcement exceeds the negotiated maximum (RFC 4271 §4.1; 4096, or 65535 toward an RFC 8654 §4 peer): each `MP_REACH_NLRI` group is split, repeating attributes and next hop, and measured at the session's AS number width (issue #178) | `src/outbound.rs` `flush_updates_v6` | ✅ | `outbound::v6_size_tests`, `coalesced_ipv6_announcements_stay_within_max_len` |
| A route too large for one UPDATE toward a peer is not advertised (§9.2), its prefix is withdrawn (RFC 8654 §4) and Adj-RIB-Out does not list it, IPv4 and IPv6, measured at the session's AS number width against what the peer advertised (issues #222, #96) | `src/outbound.rs` `UpdatePackerV4`, `UpdatePackerV6`; `src/daemon/pump.rs` `pump_family` | ✅ | `daemon::oversized_route_tests`, `outbound::v4_size_tests`, `outbound::v6_size_tests` |
| RFC 8654 §4 SHOULD: remove attributes eligible for RFC 7606 "attribute discard" to make such a route fit | — | ❌ | Deliberately not done: the eligible attributes (ATOMIC_AGGREGATE, AGGREGATOR and its AS4_AGGREGATOR) total at most 23 octets, none of the ones that make a route large |
| Unrecognized transitive optional attributes stored on ingest (Optional+Transitive flags only; non-transitive quietly dropped) and forwarded unconditionally on egress regardless of peer type, with the Partial bit set (RFC 4271 §5) | `src/daemon/route.rs`, `src/outbound.rs` | ✅ | Fixed 2026-08-03 (`feature/rfc4271-unrecognized-transitive-attribute-storage`). See `RFC_AUDIT.md` §5 and `crates/ironbgp-rib/RFC.md`'s own section for the storage half. `test_handle_update_stores_unrecognized_transitive_attribute`, `test_handle_update_quietly_ignores_unrecognized_non_transitive_attribute`, `unrecognized_transitive_attribute_is_forwarded_with_optional_transitive_flags` |
| e2e (2026-08-05, Codex review of PR #49): the complete decode → daemon storage → RIB → outbound-reconstruction → encode pipeline through a real two-hop relay, not just decode-level and daemon-storage-level unit tests — asserting the exact re-encoded flags octet, which a GoBGP CLI's rendered RIB text cannot express | `tools/ironbgp-e2e/src/bin/mock_bgp_attr_peer.rs`, `tools/ironbgp-e2e/tests/unknown_transitive_attribute.rs` | ✅ | `unknown_transitive_attribute_relayed_with_partial_bit_set` (a `source` mock injects an unrecognized Optional+Transitive attribute, Partial bit clear, plus an unrecognized Optional-only non-transitive negative control; an `observer` mock decodes ironbgpd's re-advertised UPDATE with the real wire codec and confirms the transitive attribute survives with its value unchanged and Partial bit now set, while the non-transitive one is absent entirely) |

---

## RFC 4271 §9.2.1.1 — Minimum Route Advertisement Interval (MRAI)

**Owns:** eBGP MRAI enforcement, per destination, for IPv4 and IPv6 unicast: a
re-announcement of a destination inside the 30-second interval is held back and the
last route selected is announced when the interval expires. Withdrawals bypass MRAI
(documented deviation, below).  
**Boundary:** Wire serialisation lives in `ironbgp-session`. The gate
(`MraiTracker::gate` in `src/daemon/route.rs`) wraps each destination's Adj-RIB-Out
diff: a held-back announcement is rolled back out of the Adj-RIB-Out, so the
Adj-RIB-Out always holds what the peer was actually sent, and the release at expiry
diffs against that.  
**Amendments checked (2026-11-23):** none of RFC 4271's updating RFCs (4724, 6286,
6608, 6793, 7606, 7607, 7705, 8212, 8654, 9072, 9687, 9774) touches §9.2.1.1. RFC 4760
does not exempt MP_REACH_NLRI, and the clause is per destination, so it applies to
IPv6 unicast as well.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-9.2.1.1

| Requirement | File | Status | Verified by |
|---|---|---|---|
| 30 s MRAI for eBGP peers; re-announcement of a destination within the interval held back | `src/daemon/route.rs` | ✅ | `suppressed_replacement_is_sent_when_mrai_expires_v4` (`daemon/mrai_flush_tests.rs`), `destination_sent_just_now_is_not_ready` |
| "the last route selected SHALL be advertised at the end of MinRouteAdvertisementIntervalTimer" — the held-back replacement actually reaches the peer at expiry | `src/daemon/route.rs` | ✅ | `suppressed_replacement_is_sent_when_mrai_expires_v4`, `last_route_selected_during_window_is_the_one_sent_v4` — **fixed 2026-11-23:** the replacement used to be committed to the Adj-RIB-Out before the MRAI check, so the release at expiry diffed to `NoChange` and the peer kept the stale path indefinitely |
| Selection that reverts to the advertised route within the interval sends nothing extra | `src/daemon/route.rs` | ✅ | `replacement_reverted_within_window_never_sends_intermediate_v4` |
| Adj-RIB-Out (and `show adj-rib-out` / advertised counters) reflects what was sent, not what is held back | `src/daemon/route.rs` | ✅ | `adj_rib_out_holds_route_actually_sent_while_suppressed_v4` |
| Same interval for IPv6 unicast (MP_REACH_NLRI) | `src/daemon/route.rs` | ✅ | `suppressed_replacement_is_sent_when_mrai_expires_v6` — **added 2026-11-23**; the IPv6 path previously applied no MRAI at all |
| Held-back destinations released by the MRAI/2 timer; per-destination readiness | `src/daemon/route.rs` | ✅ | `take_ready_releases_only_elapsed_destinations`, `flush_mrai_pending_clears_elapsed_pending`, `regression_flush_mrai_pending_requires_subsequent_flush_pending` |
| Withdrawals bypass MRAI; a withdrawal cancels a held-back announcement | `src/daemon/route.rs` | ⚠️ | `withdrawal_within_window_is_sent_immediately_v4`/`_v6`, `suppressed_replacement_then_withdrawal_sends_only_withdrawal_v4`/`_v6` — **deliberate deviation.** RFC 4271 §9.2.1.1 applies the interval to "advertise feasible routes **and/or withdrawal of unfeasible routes**" (see `RFC_AUDIT.md` §9.2.1.1). The behaviour follows RFC 1771 §9.2.3.1, which RFC 4271 replaced: "To avoid long-lived black holes, the procedure does not apply to the explicit withdrawal of unfeasible routes." Holding back a withdrawal keeps a blackholed path alive at the peer, so ironbgpd accepts the deviation. |
| iBGP MRAI (SHOULD be shorter than eBGP, or not applied, per RFC 4271 §9.2.1.1) | `src/daemon/route.rs` | ✅ | `ibgp_peer_is_not_rate_limited_v4` — option (b), "the procedure [...] SHOULD NOT apply to routes sent to internal peers": the gate is skipped for iBGP peers |

**Not covered:** only `propagate_to_all_peers`/`_v6` (UPDATE processing, policy
changes, origination, FIB-driven next-hop changes, and the MRAI release itself) pass
through the gate. Announcements made by the session-termination
(`on_terminated`), graceful-restart, and selection-deferral release paths call
`propagate_prefix` directly. They are neither rate-limited nor recorded as starting an
interval, and neither is the initial table dump. They commit exactly what they send,
so they cannot strand a peer on a stale path. A withdrawal clears the destination's
last-sent stamp, so a re-announcement right after a withdrawal goes out immediately.

---

## RFC 6793 — Four-Octet AS Number Capability (Outbound Encoding)

**Owns:** Outbound AS_PATH encoding for 2-byte-only peers: substituting 4-byte ASNs with
AS_TRANS (23456) and appending the original path as AS4_PATH (type 17, flags 0xC0 =
optional+transitive) so downstream 4-byte-capable routers can reconstruct the full path.  
**Boundary:** `Asn::TRANS` constant, `AsPath::downgrade_for_two_byte_peer()` and the
`As4Path` construction rule live in `ironbgp-types`. The wire form (two-octet `AS_PATH`/`AGGREGATOR`, AS_TRANS, and a
generated `AS4_PATH`/`AS4_AGGREGATOR` if the daemon did not attach one) and inbound AS4_PATH
merging (receiving from 2-byte peers) are owned by `ironbgp-session`, which the daemon
reaches through the negotiated `AsnWidth`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc6793#section-4

| Requirement | File | Status | Verified by |
|---|---|---|---|
| 4-byte ASNs replaced by AS_TRANS in wire AS_PATH for 2-byte-only peers | `src/outbound.rs` | ✅ | `four_byte_asn_to_two_byte_peer_inserts_trans_and_as4_path` |
| Original 4-byte ASNs preserved in AS4_PATH attribute for 2-byte-only peers | `src/outbound.rs` | ✅ | `four_byte_asn_to_two_byte_peer_inserts_trans_and_as4_path`, `all_four_byte_asns_to_two_byte_peer_full_trans_substitution` |
| No AS_TRANS / AS4_PATH for 4-byte-capable peers | `src/outbound.rs` | ✅ | `four_byte_asn_to_four_byte_peer_no_trans_no_as4_path` |
| No AS4_PATH when all ASNs fit in 2 bytes (no substitution occurred) | `src/outbound.rs` | ✅ | `two_byte_asns_to_two_byte_peer_no_trans_no_as4_path` |
| AS4_PATH appears as last attribute (2-byte speakers can skip unknown optional attributes) | `src/outbound.rs` | ✅ | `as4_path_is_last_attribute_for_two_byte_peer` |
| No AS4_PATH when the only four-byte ASN is in a confed segment (§4.2.2 "MUST NOT send" — nothing non-mappable left after stripping confed) | `src/outbound.rs` `push_as4_side_channel` | ✅ | `no_as4_path_when_the_only_four_byte_asn_is_in_a_confed_segment` |
| AS4_AGGREGATOR for a non-mappable aggregating AS toward a 2-byte peer; never for a mappable AS or a 4-byte peer | `src/outbound.rs` `push_as4_side_channel` | ✅ | `as4_aggregator_only_for_non_mappable_aggregator_toward_two_byte_peer` |
| E2e verification against real 2-byte-only peer (GoBGP `--as2` mode) | — | ❌ | — |

**Deferred:** E2e test against GoBGP in 2-byte-only mode to verify wire format on a live session.

---

## RFC 4760 — Multiprotocol Extensions (Daemon Processing)

**Owns:** Daemon-level processing of MP_REACH_NLRI and MP_UNREACH_NLRI: extracting
prefixes and next-hops from decoded attributes, inserting into Adj-RIB-In + Loc-RIB,
and propagating to peers. Currently only IPv4 unicast and IPv6 unicast are processed;
other address families are silently ignored.  
**Boundary:** MP_REACH_NLRI / MP_UNREACH_NLRI codec lives in `ironbgp-session`. AFI/SAFI
registry lives in `ironbgp-types`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4760

| Requirement | File | Status | Verified by |
|---|---|---|---|
| IPv4 unicast inbound: insert/withdraw into Loc-RIB via traditional fields and MP_REACH_NLRI | `src/daemon.rs` | ✅ | `test_handle_update_mp_reach_announces_ipv4_route`, `test_handle_update_mp_unreach_withdraws_ipv4_route`, interop:gobgp |
| IPv4 unicast outbound: MP_REACH_NLRI (via `announced` field) + MP_UNREACH_NLRI with NEXT_HOP rewrite | `src/outbound.rs` | ✅ | `test_propagate_prefix_sends_update_for_new_route`, `test_propagate_prefix_sends_withdraw_when_route_removed`, interop:gobgp |
| IPv6 unicast inbound: MP_REACH_NLRI / MP_UNREACH_NLRI insert/withdraw into LocRib_v6 | `src/daemon.rs` | ✅ | `test_handle_update_mp_reach_ipv6_inserts_into_loc_rib_v6`, `test_handle_update_mp_unreach_ipv6_withdraws_route` |
| IPv6 unicast outbound: MP_REACH_NLRI with NEXT_HOP rewrite (eBGP); pass-through (iBGP) | `src/daemon.rs` | ✅ | `test_propagate_prefix_v6_ibgp_announces_route`, `test_propagate_prefix_v6_ebgp_with_local_ipv6_rewrites_nexthop` |
| Full-table dump on Established includes IPv6 routes | `src/daemon.rs` | ✅ | `test_on_established_sends_v6_full_table_dump` |
| Unknown AFI/SAFI: silently ignored (no session reset) | `src/daemon.rs` | ✅ | `test_handle_update_mp_unreach_non_ipv4_is_skipped` |
| §8 + RFC 5492 §3: a route, withdrawal or End-of-RIB of a family the session did not negotiate (the base fields without IPv4 unicast; an MP attribute of any other family) changes nothing and is counted; the negotiated part of a mixed UPDATE is applied; no reset or treat-as-withdraw for this alone (ADR-057) | `src/daemon/family_gate.rs`, `src/daemon/route.rs` | ✅ | `daemon::unnegotiated_family_tests` (`classic_ipv4_*`, `mp_ipv6_*`, `mp_ipv4_*`, `mixed_update_*`, `reconnect_uses_only_the_new_sessions_families`, `sustained_unnegotiated_input_keeps_series_and_log_state_bounded`, `negative_controls_fail_their_checks`) |
| RFC 7606 §3(g), §3(d), §5.2, §5.3, §7.11 still apply to an UPDATE carrying an un-negotiated family: judged on the UPDATE as received | `src/daemon/family_gate.rs` (`WireShape`), `src/daemon/route.rs` | ✅ | `malformed_unnegotiated_mp_attributes_still_reset_the_session`, `discard_does_not_mask_the_section_5_2_session_reset`, `discard_does_not_turn_treat_as_withdraw_into_a_reset`, `missing_next_hop_for_discarded_classic_nlri_still_withdraws_the_update` |

---

## RFC 4724 — End-of-RIB Marker, Graceful Restart Helper + Speaker Roles

**Owns:** EOR send/receive; GracefulRestart capability advertisement (helper role); stale-route
retention when a connected peer restarts uncleanly (speaker role).  
**Boundary:** FSM restart detection (R-bit) is in `ironbgp-session`; the daemon owns the
per-family retention decision, deadline timer, and EOR-triggered prune.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4724

| Requirement | File | Status | Verified by |
|---|---|---|---|
| IPv4 EOR (minimum-length UPDATE) sent after full-table dump | `src/outbound.rs`, `src/daemon.rs` | ✅ | `test_on_established_empty_rib_sends_eor_only`, `test_on_established_sends_full_table_dump` |
| IPv6 EOR (empty MP_UNREACH_NLRI for IPv6 unicast) sent for v6-capable peers | `src/outbound.rs`, `src/daemon.rs` | ✅ | `test_on_established_ipv6_capable_peer_receives_both_eors` |
| §2: EOR once per session and family, after every prefix of the initial dump has been handed to the session, however long the queue makes it wait; never after a ROUTE-REFRESH | `src/daemon/outbound_queue.rs` `EndOfRib`, `src/daemon/pump.rs` | ✅ | `each_family_gets_one_end_of_rib_after_its_dump_one_slot_at_a_time`, `on_established_with_a_full_queue_waits_then_sends_the_dump_and_end_of_rib`, `daemon::outbound_pacing_tests`, `daemon::outbound_model_tests` |
| §4 ("once it completes the initial routing update") with §4.2's sweep at the receiver: with `replay_timeout` set, no EOR on any session until the controller declares the originated table complete (`CompleteReplay`), however long the replay outlasts the timeout; then one per session and family. Reading of "complete" stated in ADR-062 — **fixed 2026-12-06 (issue #282)**: a timeout release sent EOR after a partial table, and a peer that kept our routes with F set removed every block not yet replayed | `src/daemon/startup_gate.rs`, `src/daemon/replay.rs`, `src/daemon/outbound_queue.rs` (`awaiting_replay`) | ✅ | `tests/forwarding_state_after_restart.rs` `a_planned_restart_whose_replay_outlasts_the_timeout_withholds_end_of_rib`; `tests/replay_gate.rs` `a_partial_replay_waits_for_the_timeout`, `a_replay_slower_than_the_timeout_gets_its_end_of_rib_from_complete_replay`, `without_complete_replay_end_of_rib_is_never_sent`; `daemon::replay_end_of_rib_tests`; `daemon::replay_tests::end_of_rib_waits_for_complete_replay_past_the_timeout`; ordering behind a slow peer: `end_of_rib_follows_every_route_accepted_before_complete_replay`, `end_of_rib_follows_a_replay_queued_by_a_policy_reevaluation`, `outbound_queue::tests::end_of_rib_follows_every_change_accepted_before_complete_replay` |
| EOR receive-side: detect peer IPv4 EOR (empty UPDATE) and record it | `src/daemon.rs` | ✅ | `test_ipv4_eor_received_is_recorded`, `eor_ipv4_received_from_gobgp_is_recorded` |
| EOR receive-side: detect peer IPv6 EOR (empty MP_UNREACH_NLRI) and record it | `src/daemon.rs` | ✅ | `test_ipv6_eor_received_is_recorded` |
| EOR of a family the session did not negotiate (either §2 form): not recorded, prunes no stale route, releases no deferral; counted (ADR-057) | `src/daemon/family_gate.rs`, `src/daemon/route.rs` | ✅ | `end_of_rib_for_unnegotiated_family_changes_no_state_and_is_counted`, `end_of_rib_for_negotiated_family_is_acted_on`, `an_update_emptied_by_the_discard_is_not_an_end_of_rib`, `empty_mp_unreach_for_ipv4_unicast_is_not_the_ipv4_end_of_rib` |
| EOR receive state cleared on session termination / re-establishment | `src/daemon.rs` | ✅ | `test_eor_state_cleared_on_termination`, `test_eor_state_cleared_on_re_establish` |
| EOR state exposed via management API (`eor_ipv4_received`, `eor_ipv6_received`) | `src/grpc.rs`, `proto/` | ✅ | `eor_ipv4_received_from_gobgp_is_recorded`, `eor_ipv4_received_persists_after_route_churn` |
| GracefulRestart capability advertised so peers send EOR | `src/daemon.rs` | ✅ | `eor_ipv4_received_from_gobgp_is_recorded` |
| §3 helper role: advertise `restart_time > 0` + IPv4/IPv6 unicast families when `graceful_restart_time` is configured | `src/daemon/capabilities.rs`, `src/config.rs` | ✅ | `test_build_local_capabilities_gr_enabled`, `test_build_local_capabilities_gr_disabled`, `test_build_local_capabilities_gr_clamps_at_4095` |
| §4.1: F bit "can be set only if the forwarding state has indeed been preserved" — clear until this process has had an Established session with the peer (startup removes the kernel routes), whatever `restarting` says; an attempt that never establishes changes nothing | `src/daemon/gr_local.rs`, `src/daemon/capabilities.rs`, `src/daemon/bootstrap.rs`, `src/daemon/peer.rs` (`AddPeer`) | ✅ | `daemon::gr_f_bit_tests::{first_open_after_start_does_not_claim_preserved_forwarding, attempt_that_never_established_leaves_the_bits_unchanged, added_peer_not_yet_established_does_not_claim_preserved_forwarding}`, `daemon::gr_local::tests` |
| §4.1: "Unless allowed via configuration" and "set the Forwarding State bit to 1 after a planned restart, and to 0 in all other cases" — opt-in `forwarding_state_after_restart` sets F on the first OPEN after a planned (`retain`, SIGTERM) stop only, recorded in `<config>.planned-restart` and removed by every start; refused unless GR, the replay hold below the Restart Time, `fib_install = false` and `retain` (ADR-027) | `src/planned_restart.rs`, `src/daemon/gr_local.rs` (`first_open_forwarding`), `src/daemon/bootstrap.rs`, `src/validation/daemon.rs` | ✅ | `tests/forwarding_state_after_restart.rs`, `daemon::gr_local::tests`, `daemon::tests::local_capabilities::first_open_gr_capability_on_the_wire_by_forwarding_state`, `validation::tests::forwarding_state_after_restart_*`, e2e `forwarding_state_bird` |
| §3, §4.1: "can be set only if the forwarding state has indeed been preserved", and the restarting speaker "MUST retain ... and MUST mark them as stale" — opt-in `forwarding_state_after_crash` sets F on the first OPEN after any restart whose start read the originated-route store (an origination written and flushed before it is applied, a withdrawal after) back intact before any session; the stored set is held as stale until `CompleteReplay`, never advertised. A missing, damaged, unreadable or invalidated store gives F = 0, and so does a store begun in its place until every configured peer has had a session with the process that began it, whose first OPEN cleared F (§3 "the previous BGP restart" is the peer's; §4.2; ADR-073, amended for #501) | `src/originated_store.rs`, `src/daemon/gr_local.rs`, `src/daemon/bootstrap.rs`, `src/daemon/peer.rs`, `src/grpc.rs` | ✅ | `tests/forwarding_state_after_crash.rs`, `originated_store::tests`, `daemon::store_confirmation_tests`, `daemon::gr_local::tests::first_open_forwarding_after_a_crash_needs_the_setting_and_an_intact_store`, `validation::tests::forwarding_state_after_crash_*`, lab `xrd-restart` `sigkill-retain` |
| §4.1 MUST retain forwarding state "if possible" across our own restart and mark it stale | — | ❌ | Startup removes the `RTPROT_BGP` routes; see `TODO.md` |
| §3 helper role: F-bit correctly encoded in OPEN wire bytes | `crates/ironbgp-session/src/message/open.rs` | ✅ | `test_gr_family_forwarding_preserved_roundtrip` |
| §3 R-bit set only within the restart window (`startup_instant.elapsed() < graceful_restart_time`), judged when the session is spawned. The expiry is local policy: RFC 4724 states none (issue #174) | `src/daemon/capabilities.rs` — `SpawnConfig::capabilities()` | ✅ | `spawn_config_r_bit_set_within_restart_window`, `spawn_config_r_bit_cleared_after_restart_window` |
| §3 R-bit not set when `graceful_restart_time = 0` | `src/daemon.rs` | ✅ | `test_build_local_capabilities_r_bit_ignored_when_gr_disabled` |
| §4.2 MUST NOT: R-bit not set when re-establishing a session unless we restarted; F-bit reflects forwarding state kept since the last session (RFC 8538 §4 SHOULD) — the session switches capability sets itself at Established, so this holds for a connection that replaces an Established one (§4.2) and for `RemovePeer` then `AddPeer` | `crates/ironbgp-session/src/fsm/mod.rs`, `src/daemon/gr_local.rs`, `src/daemon/capabilities.rs` | ✅ | `daemon::gr_f_bit_tests::{reconnect_of_a_running_daemon_claims_preserved_forwarding, connection_replacing_an_established_session_claims_preserved_forwarding, peer_added_again_after_being_established_claims_preserved_forwarding}`, `session_is_given_first_and_reconnect_capabilities_before_start`, `spawn_config_for_a_previously_established_peer` |
| §3 peer's restart_time extracted from peer OPEN and stored in `gr_capable_peers` | `src/daemon.rs` | ✅ | `gr_capable_peer_is_recorded_on_established`, `gr_eor_only_peer_not_recorded` |
| §3 MUST: with more than one GR capability, ignore all but the **last** instance (fixed 2026-07-18; this row was stale until 2026-11-28) | `src/daemon/gr_rules.rs` — `PeerGracefulRestart::from_capabilities` | ✅ | `duplicate_gr_capabilities_do_not_panic_and_last_wins`, `nonzero_gr_then_zero_gr_uses_last_instance_even_though_it_is_zero`, `zero_gr_then_nonzero_gr_uses_last_instance`, `only_the_last_capability_instance_decides` |
| §3 SHOULD — suppress GR capability advertisement if peer's restart_time = 0 | `src/daemon.rs` | ⚠️ | SHOULD only; we log a warning but still advertise — deferred to Phase 2 |
| GR capability roundtrip codec fidelity (arbitrary flags, time, families) | `crates/ironbgp-session/src/message/open.rs` | ✅ | `gr_capability_roundtrips` (proptest) |
| GR capability decoder: truncated input returns error, does not panic | `crates/ironbgp-session/src/message/open.rs` | ✅ | `gr_capability_truncated_input_does_not_panic` (proptest) |
| GR capability decoder: trailing family bytes are dropped, not an error | `crates/ironbgp-session/src/message/open.rs` | ✅ | `gr_capability_trailing_bytes_ignored` (proptest) |
| e2e: GoBGP holds routes during our restart window (blackhole use case) | `tools/ironbgp-e2e/tests/session.rs` | ✅ | `gr_helper_gobgp_holds_routes_during_restart_window` |
| e2e: peer GR restart_time visible via management API | `tools/ironbgp-e2e/tests/session.rs` | ✅ | `gr_capability_negotiated_peer_gr_restart_time_reflects_config` |
| §4.2 MUST: unclean termination of GR-capable peer retains routes in AdjRibIn/LocRib | `src/daemon.rs` | ✅ | `unclean_termination_of_gr_peer_retains_routes` |
| §4 MUST: normal BGP procedures (flush) when the TCP session terminates "due to the sending or receiving of a BGP NOTIFICATION message", unless RFC 8538 is in effect — **sending side fixed 2026-11-27 (issue #203)**: Hold Timer expiry, header errors and FSM errors had retained routes without the N bit | `crates/ironbgp-session/src/transport/mod.rs`, `src/daemon/peer.rs` | ✅ | `daemon::gr_notification_tests` (real session over loopback, both N-bit states), `clean_termination_flushes_immediately` |
| §4.2 MUST: a TCP session that ends with no NOTIFICATION retains the routes | `crates/ironbgp-session/src/transport/mod.rs`, `src/daemon/peer.rs` | ✅ | `daemon::gr_notification_tests::tcp_failure_retains_with_and_without_the_n_bit` |
| §4 / §4.2, our side as the speaker that restarts: `shutdown_mode = "retain"` closes the connection to a Graceful Restart peer that did **not** exchange the RFC 8538 "N" bit **without any NOTIFICATION**, since §4 has it flush on one ("the normal BGP procedures MUST be followed when the TCP session terminates due to the sending or receiving of a BGP NOTIFICATION message") and §4.2 has it "retain the routes" on a TCP termination — **fixed 2026-12-03 (issue #340, ADR-026)**: `retain` sent a Cease, so such a peer flushed. Peers with "N" and peers without Graceful Restart still get the Cease; `withdraw` is unchanged | `src/shutdown/policy.rs` (`closing_commands`), `ironbgp-session` (`SessionCommand::StopForRestart`) | ✅ | `tests/shutdown.rs` (`retain_mode_closes_without_a_notification_to_a_graceful_restart_peer_without_n`, `retain_mode_sends_the_cease_to_a_peer_without_graceful_restart`, `retain_mode_sends_the_cease_when_the_daemon_lists_no_family`), e2e GoBGP `retain_shutdown_leaves_a_graceful_restart_peer_without_n_holding_our_routes_stale` (route kept, stale), `withdraw_shutdown_makes_a_graceful_restart_peer_without_n_drop_our_routes` |
| §4.2 MUST (narrowed by RFC 8538 §4.1 to sessions without the N bit): "a route (from the peer) previously marked as stale MUST be deleted" on a consecutive restart, IPv4 and IPv6, from Adj-RIB-In, Loc-RIB, FIB, blackhole book and peers — **fixed 2026-11-27 (issue #181)** | `src/daemon/peer.rs`, `src/daemon/gr.rs` (`delete_still_stale_routes`) | ✅ | `daemon::gr_consecutive_restart_tests` |
| §4.2 MUST: on re-establishment, remove stale routes at once for a family whose F bit is clear or which is absent from the new GR capability, or if there is no GR capability — IPv4 and IPv6, from Adj-RIB-In, Loc-RIB, FIB, blackhole book and peers, before the initial table dump; also after a NOTIFICATION-triggered restart (RFC 8538 §4) — **fixed 2026-11-28 (issue #215)**: the previous session's capability decided and the F bit was never read | `src/daemon/gr_rules.rs` (`stale_routes_on_reestablishment`), `src/daemon/gr.rs` (`apply_stale_route_verdict`) | ✅ | `daemon::gr_forwarding_state_tests` (every listing × both families, and a real session over loopback), `daemon::gr_rules::tests` (table and properties) |
| §4.2: a family included with the F bit set keeps its stale routes until End-of-RIB, whatever the new Restart Time | same | ✅ | `daemon::gr_forwarding_state_tests::{each_family_is_kept_only_when_listed_with_the_f_bit_set, zero_restart_time_does_not_by_itself_remove_preserved_routes}` |
| One `<AFI, SAFI>` listed twice in a capability — no RFC rule; local choice: preserved only if every entry sets the F bit | `src/daemon/gr_rules.rs` (`GrFamilies`) | ✅ | `conflicting_entries_for_one_family_remove_its_routes`, `daemon::gr_rules::tests::properties` |
| §4.2 MUST: non-GR peer routes always flushed on unclean termination | `src/daemon.rs` | ✅ | `non_gr_peer_always_flushes_on_unclean_termination` |
| §4.2 MUST: per-family GR — only families listed in peer OPEN are retained | `src/daemon.rs` | ✅ | per-family `gr_v4`/`gr_v6` check in `on_terminated` |
| §4.2 MUST: routes not re-announced before peer EOR are pruned; re-announced routes kept | `src/daemon.rs` | ✅ | `eor_prunes_stale_routes_not_refreshed_by_peer` |
| §4.2 IPv6 EOR triggers pruning of stale IPv6 NLRIs | `src/daemon.rs` | ✅ | `prune_stale_nlri_v6` + IPv6 EOR branch |
| §4.2 MUST: GR window expiry without re-establishment flushes all stale routes | `src/daemon.rs` | ✅ | `gr_deadline_expiry_flushes_stale_routes` |
| §4.2 ("If the session does not get re-established within the "Restart Time" that the peer advertised previously") + RFC 8538 §2 (new parameters "apply once the session has transitioned into ESTABLISHED state"): a connection that fails before Established — Connect, OpenSent or OpenConfirm, by TCP failure or any NOTIFICATION including Hard Reset — keeps the retained routes and the original Restart Time deadline. The RFCs do not cover a NOTIFICATION on a connection that never reached Established; keeping the routes is local interpretation, bounded by the Restart Time and stale timer — **fixed 2026-12-02 (issue #218)**: a NOTIFICATION or TCP failure in OpenConfirm flushed them | `crates/ironbgp-session/src/fsm/mod.rs` (`on_open_confirm`), `src/daemon/event_loop/session_control.rs` (`handle_session_terminated`) | ✅ | `daemon::gr_handshake_failure_tests` (real session over loopback, five failures; daemon decision for every termination reason), `ironbgp-session` `fsm::tests::no_failure_before_established_reports_a_terminated_session` |
| §4.2 MUST: retained routes marked stale (`Staleness::GrStale`) — **and stale routes keep their ordinary preference** ("MUST NOT differentiate between stale and other routing information during forwarding"; RFC 9494 §1: "in conventional GR, route preference is not affected") | `src/daemon/gr.rs`, `crates/ironbgp-rib/src/adj_rib_in.rs`, `crates/ironbgp-rib/src/best_path.rs` | ✅ | `daemon::gr_preference_tests::conventional_gr_keeps_stale_higher_local_pref_route_selected`, `stale_marking_keeps_equally_preferred_route_selected`, `ironbgp-rib` `best_path::tests::conventional_gr_*` + `prop_conventional_gr_staleness_never_changes_the_winner`. **Corrected 2026-11-23 (issue #68):** this row previously read "SHOULD: retained routes de-preferred in best-path so a fresh peer wins immediately", backed by tests asserting that a stale LOCAL_PREF-300 route lost to a fresh LOCAL_PREF-100 one. RFC 4724 has no such SHOULD; de-preferencing is RFC 9494 (LLGR) behavior, which is not implemented. |
| §4.2 + RFC 9494 §1: marking routes stale sends no UPDATE (conventional GR resolves the trade-off "in favor of not advertising"); staleness is never part of the advertised route | `crates/ironbgp-rib/src/outbound.rs` (`prepare_outbound{,_v6}` reset staleness) | ✅ | `daemon::gr_preference_tests::{conventional_gr_stale_marking_does_not_readvertise_when_an_alternative_exists, stale_marking_of_sole_route_sends_no_duplicate_update, stale_marking_of_sole_v6_route_sends_no_duplicate_update}`, `stale_mark_sends_no_update_to_established_observer`, `outbound::tests::test_prepare_outbound_never_carries_staleness`. Before issue #68, marking a selected route stale re-sent an identical UPDATE for it to every peer. |
| §4.2 MUST: re-announcement replaces the stale route; End-of-RIB removes the rest; Restart Time expiry falls back to the fresh alternative | `src/daemon/route.rs`, `src/daemon/gr.rs` | ✅ | `daemon::gr_preference_tests::{reannouncement_replaces_stale_route_and_end_of_rib_removes_the_rest, restart_time_expiry_falls_back_to_the_fresh_alternative}` |
| §4.2: retained is not eligible — stale marking re-imports each route through the same pipeline as arrival (ingress gate, BLACKHOLE agreement, import policy): policy-/ROV-/OTC-rejected routes stay out of the Loc-RIB, LOCAL_PREF / communities / next-hop rewrites / ingress OTC survive, a BLACKHOLE route stays a blackhole (RFC 4271 §9.1.1–§9.1.2, RFC 8538 §4.1, RFC 9234 §5). **Issue #82** (the originally reported rejected-route and LOCAL_PREF repros were already fixed on main by #139/#140; the BLACKHOLE-as-unicast half was not) | `src/daemon/gr.rs`, `src/daemon/import.rs`, `crates/ironbgp-rib/src/adj_rib_in.rs` (`mark_all_stale` no longer returns raw routes for re-insertion) | ✅ | `graceful_restart_does_not_admit_a_policy_rejected_route`, `graceful_restart_preserves_local_pref_set_by_import_policy`, `graceful_restart_keeps_otc_leak_rejection_and_ingress_otc_attachment`, `graceful_restart_keeps_rov_rejection`, `graceful_restart_never_turns_a_blackhole_route_into_unicast` (all IPv4 + IPv6) |
| §4.2: full lifecycle — drop (retain + mark stale, still exported), re-establish, refresh replaces, End-of-RIB sweeps the un-refreshed (Loc-RIB, FIB, peers told, null routes), expiry deletes the rest | `src/daemon/gr.rs`, `src/daemon/route.rs` | ✅ | `graceful_restart_lifecycle_retains_refreshes_and_sweeps`, `graceful_restart_retains_refreshes_and_sweeps_null_routes`, `graceful_restart_deadline_expiry_deletes_retained_routes` |
| §4.2: only families in the peer's GR capability are retained; the rest are flushed at once (Adj-RIB-In, Loc-RIB, FIB, other peers) — **fixed 2026-11-24**: previously only the Adj-RIB-In was cleared, so the family's Loc-RIB entries, FIB routes and advertisements lingered until the Restart Time | `src/daemon/peer.rs` (`flush_family_v4/v6`) | ✅ | `graceful_restart_flushes_families_the_peer_did_not_advertise` |
| e2e: unclean disconnect holds routes; window expiry flushes them | `tools/ironbgp-e2e/tests/graceful_restart_phase2.rs` | ✅ | `gr_phase2_routes_held_during_restart_window_then_flushed_on_expiry` |
| e2e: clean disconnect (NOTIFICATION) flushes routes immediately, no GR window | `tools/ironbgp-e2e/tests/graceful_restart_phase2.rs` | ✅ | `gr_phase2_clean_disconnect_flushes_routes_immediately` |
| e2e: peer restart with partial RIB — F bit set keeps both routes through re-establishment, End-of-RIB removes the one not re-announced. Real FRR 8.4.4 with `preserve-fw-state`, `bgpd` killed and restarted. **Corrected 2026-11-28:** until now this test disconnected GoBGP from the network, which sends nothing on TCP, so the session was never lost; the route left by an ordinary UPDATE and the test passed with the End-of-RIB sweep deleted | `tools/ironbgp-e2e/tests/graceful_restart_phase2.rs` | ✅ | `gr_phase2_eor_prunes_stale_routes_not_refreshed_by_peer` |
| e2e: §4.2 removal at re-establishment — F bit clear, family not listed, capability not received; and F bit set keeps the routes while End-of-RIB is held back. Scripted peer; every case drops the TCP connection and requires a second establishment | `tools/ironbgp-e2e/tests/graceful_restart_reconnect.rs`, `tools/ironbgp-e2e/src/bin/mock_bgp_gr_peer.rs` (`reconnect-*`) | ✅ | `forwarding_state_clear_removes_stale_routes_at_reestablishment`, `family_not_listed_removes_stale_routes_at_reestablishment`, `capability_not_received_removes_stale_routes_at_reestablishment`, `forwarding_state_set_keeps_stale_routes_until_end_of_rib` |
| e2e: §4.2 removal at re-establishment against real peers that clear the F bit — GoBGP 4.12.0 (behind a TCP relay that records the OPEN it sends) and a restarted FRR 10.7.1; previously also passed against GoBGP 4.6.0 and FRR 8.4.4 | `tools/ironbgp-e2e/tests/graceful_restart_reconnect.rs`, `mock_bgp_gr_peer.rs` (`relay`) | ✅ | `gobgp_reconnects_with_forwarding_state_clear_and_stale_routes_are_removed`, `frr_restart_without_preserved_forwarding_removes_stale_routes_at_reestablishment` |
| §8.1.1 `IdleHoldTime` and `DampPeerOscillations` per peer (`idle_hold_time`, default 1 s; `max_idle_hold_time`, default 60 s), and RFC 4486 §4's `automatic_retry_limit` (default 10). `ironbgpd check` refuses an `idle_hold_time` that is not under `graceful_restart_time`: RFC 4724 §4.2, "If the session does not get re-established within the "Restart Time" that the peer advertised previously, the Receiving Speaker MUST delete all the stale routes" | `src/config.rs`, `src/validation/peer.rs` | ✅ | `idle_hold_times_of_zero_or_inverted_are_refused`, `rfc4724_4_2_idle_hold_must_be_under_the_restart_time` |
| §8.1 `connect_retry_time` configurable per-peer (TOML: `connect_retry_time`); defaults to 120 s | `src/config.rs`, `src/daemon.rs` | ✅ | `sidecar_round_trips_all_fields`; exercised by fast-retry harness in GR e2e tests |
| §4.1 MUST: Restarting Speaker defers its own route selection until EOR received from all GR-capable peers or a Selection_Deferral_Timer expires | `src/daemon/deferral.rs`, `src/config.rs` (`selection_deferral_time`), `src/outbound.rs` (`propagate_prefix`/`propagate_prefix_v6`'s `deferred` parameter) | ✅ | `daemon::deferral::tests::*`, `outbound::propagate_tests::test_propagate_prefix{,_v6}_deferred_*`, `daemon::selection_deferral_tests::*`. Scoped to **outbound-advertisement-only** deferral (Loc-RIB/FIB computation stays immediate), matching BIRD's real implementation rather than the RFC's literal "defer route selection" text — see `RFC_AUDIT.md`'s RFC 4724 §4.1 entry for the BIRD-source citation and the wait-set-membership design correction found during review. |
| e2e (2026-08-05, review of PR #50): the complete config → OPEN negotiation → real wire-encoded EOR → timer/wait-set → catch-up-dump path, not just `DaemonState`-direct unit tests | `tools/ironbgp-e2e/src/bin/mock_bgp_gr_peer.rs`, `tools/ironbgp-e2e/tests/selection_deferral.rs` | ✅ | `route_withheld_from_observer_until_deferral_timer_expires` (a GR-capable peer that never sends EOR: route reaches Loc-RIB immediately but is withheld from a separate observer peer until the Selection_Deferral_Timer force-releases and flushes it), `restart_time_zero_peer_blocks_release_until_its_own_eor_arrives` (a `restart_time == 0` EOR-only peer still blocks the wait-set until its real, delayed EOR arrives — release happens well before the deliberately much longer timer deadline, distinguishing the wait-set-satisfied path from the timer-expiry path) |
| e2e (2026-08-05, Codex follow-up round on the PR #50 gap closure): the wait-set is evaluated over the **full configured peer set**, not satisfied by any single peer's EOR — a single-source harness can't distinguish "correctly waits on every configured GR peer" from "incorrectly releases on the first EOR" | `tools/ironbgp-e2e/src/bin/mock_bgp_gr_peer.rs` (`eor-immediately` scenario), `tools/ironbgp-e2e/src/lib.rs` (`TwoSourceSelectionDeferralHarness`), `tools/ironbgp-e2e/tests/selection_deferral.rs` | ✅ | `fast_eor_from_one_source_does_not_release_wait_set_for_the_other` (two independent GR peers — one sends EOR immediately, the other withholds it forever — proves the fast peer's EOR is not mistaken for satisfying the slow peer's; release only happens once the Selection_Deferral_Timer itself expires) |

**Deferred:** §3 SHOULD: suppress GR capability when peer's restart_time = 0 (currently logged
as warning only). §4.2 (Receiving Speaker role) and §4.1 (Restarting Speaker's own deferred
route selection) requirements are both implemented and tested. The §5 FSM collision-override
for GR peers is also implemented — see `RFC_AUDIT.md`'s RFC 4724 section.

**Forwarding State bit real peers send** (observed 2026-11-28, from the OPEN ironbgpd
received on an eBGP IPv4 unicast session with Graceful Restart enabled on the peer). It decides
whether ironbgpd keeps that peer's stale routes after re-establishment.

| Peer and configuration | First OPEN | OPEN after a lost session | How the session was lost | Asserted by e2e |
|---|---|---|---|---|
| GoBGP 4.6.0 | clear | clear (IPv6 unicast too) | Hold Timer expiry (network disconnect), with and without `notification-enabled`; TCP drop by relay | ✅ relay |
| GoBGP 4.6.0, `gobgpd -r`, static neighbor | **set** | clear | Hold Timer expiry; the process was not restarted again | — |
| FRR 8.4.4 | clear | clear | network disconnect; `bgpd` SIGKILL and restart | ✅ restart |
| FRR 8.4.4, `bgp graceful-restart preserve-fw-state` | set | set | network disconnect; `bgpd` SIGKILL and restart | ✅ restart |
| BIRD 2.0.12, `graceful restart on` | clear | clear | network disconnect | — |
| BIRD 2.0.12, `graceful restart aware` (default) | no family listed | no family listed | network disconnect | — |

BIRD's restart-recovery mode (`bird -R`) was not tried. With GoBGP or BIRD, a session lost
without a process restart therefore keeps routes only while it is down: they are removed at
re-establishment and learned again. RFC 8538 §4 says both speakers SHOULD set the F bit then.

---

## RFC 8538 — Enhancements to BGP Graceful Restart

**Owns:** N-bit advertisement in the `GracefulRestart` capability; inspection of the
NOTIFICATION that ended a session, in either direction, to decide between immediate flush and
GR window.  
**Boundary:** `TerminationReason::{Notification, NotificationSent}` are produced by
`ironbgp-session`; `on_terminated` in `ironbgpd` applies the RFC 8538 decision logic.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc8538

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §2 N-bit (0x04) set in `restart_flags` whenever `graceful_restart_time > 0` | `src/daemon/capabilities.rs` | ✅ | `build_local_capabilities_sets_n_bit_when_gr_enabled`, `build_local_capabilities_no_n_bit_when_gr_disabled` |
| §2 N-bit not set when `graceful_restart_time = 0` | `src/daemon/capabilities.rs` | ✅ | `build_local_capabilities_no_n_bit_when_gr_disabled` |
| §2 R-bit and N-bit set independently (R-bit only within restart window; N-bit always when GR enabled) | `src/daemon/capabilities.rs` | ✅ | `test_build_local_capabilities_gr_enabled`, `spawn_config_r_bit_set_within_restart_window` |
| §3 Peer N-bit extracted from peer OPEN `restart_flags` on Established, with any Restart Time | `src/daemon/peer.rs` — `on_established` | ✅ | `n_bit_peer_tracked_on_established`, `non_n_bit_peer_not_tracked_on_established` |
| §3 Peer N-bit tracking cleared when peer re-establishes without N-bit | `src/daemon/peer.rs` | ✅ | `n_bit_cleared_when_peer_re_establishes_without_it` |
| §3 Peer N-bit tracking cleared on `remove_peer` | `src/daemon/gr.rs` — `GracefulRestartState::remove_peer` | ✅ | `n_bit_cleared_on_remove_peer` |
| §4 Non-HardReset NOTIFICATION from N-capable peer → GR window (both sides must have N-bit) | `src/daemon/peer.rs` — `on_terminated` | ✅ | `notification_non_hard_reset_with_n_bit_enters_gr_window` (unit); the real binary against a scripted peer (issue #360): `tests/gr_notification.rs` `a_graceful_cease_retains_the_route_until_the_restart_time` (Cease / Other Configuration Change with N both ways: counted `reason="notification"`, retained, removed no earlier than the peer's Restart Time after the NOTIFICATION and within a bound after it), with controls `the_same_cease_without_the_peers_n_bit_flushes_at_once` (RFC 4724 §4), `a_hard_reset_flushes_at_once_with_the_n_bit` (§3.2) and `a_tcp_termination_is_counted_unclean_and_also_retains` (RFC 4724 §4.2; the counter tells it from the NOTIFICATION case). No container peer sends a non-Hard-Reset NOTIFICATION on stop: FRR 10.7.1 closes TCP without one (see the note below), so `gr_phase2_frr_stop_without_notification_opens_gr_window` exercises the RFC 4724 TCP-loss path with the N bit exchanged, not this clause |
| §4 CEASE/HardReset (subcode 9) MUST trigger immediate flush even with N-bit | `src/daemon/peer.rs` — `on_terminated` | ✅ | `notification_hard_reset_always_flushes`, e2e: `gr_phase2_rfc8538_hard_reset_bypasses_gr_window` |
| §4 NOTIFICATION from peer without N-bit → flush immediately (RFC 4724 §4.2 preserved) | `src/daemon/peer.rs` — `on_terminated` | ✅ | `notification_without_peer_n_bit_flushes` |
| §4 WE must have N-bit for notification mode to engage; otherwise flush immediately | `src/daemon/peer.rs` — `on_terminated` | ✅ | `notification_flushes_when_local_daemon_has_no_gr` |
| §4 "generating": Hold Timer expiry, header / FSM / UPDATE errors and automatic resets open a GR window with the N bit and flush without it — **fixed 2026-11-27 (issue #203)** | `crates/ironbgp-session/src/transport/mod.rs` (`local_reason`), `src/daemon/peer.rs` | ✅ | `daemon::gr_notification_tests::{hold_timer_expiry,message_header_error,unexpected_message,update_error_reset,automatic_reset}_retains_only_with_the_n_bit` |
| §4 "generating" / §3.1 / §5.1: peer removal, which deletes the peer's routes and keeps it down, sends its Cease inside a Hard Reset when both speakers set the N bit; unchanged without the bit — **fixed 2026-11-30 (issue #217)**. The encapsulated Cease is "Peer De-configured" (RFC 4486 §4) with no data since 2026-12-03 (issue #226); it was "Administrative Shutdown" with the shutdown communication | `src/daemon/peer.rs` (`SessionCommand::HardStop`), `crates/ironbgp-session/src/fsm/mod.rs` (`hard_reset_if_negotiated`) | ✅ | `daemon::remove_peer_hard_reset_tests` (real session, both N-bit states, with and without a message), e2e: `gr_phase2_rfc8538_remove_peer_makes_gobgp_drop_our_route` |
| §2 the parameters of the last Established session apply to a NOTIFICATION sent before the next one is established | `crates/ironbgp-session/src/fsm/mod.rs` | ✅ | `removal_during_reconnection_goes_by_the_last_established_session`, `fsm::hard_reset_tests::the_last_established_session_decides` |
| §5.1 "Provide user control" for Cease / Administrative Reset (a suggestion) | — | n/a | ironbgpd has no operation that sends Administrative Reset |
| §3.1/§4/§5.1 the maximum-prefix Cease, whose routes are deleted, is sent inside a Hard Reset when both speakers set the N bit (whatever Restart Time the peer gave), and plain otherwise | `src/daemon/max_prefix_cease.rs`, `src/daemon/gr.rs` (`n_bit_exchanged`) | ✅ | `the_cease_is_a_hard_reset_exactly_when_the_n_bit_was_exchanged`, `the_n_bit_of_an_earlier_session_does_not_count`, `max_prefix_hard_reset_stays_down` (real session) |
| §4 a Hard Reset this side sent flushes even with the N bit | `src/daemon/peer.rs` | ✅ | `sent_hard_reset_flushes_with_n_bit` |
| §3/§4 our own planned stop (`shutdown_mode = "retain"`): a peer that exchanged "N" gets the plain Cease, which is "Graceful", and keeps our routes stale; unchanged by issue #340 | `src/shutdown/policy.rs` | ✅ | `tests/shutdown.rs` `retain_mode_sends_no_hard_reset_to_a_peer_that_exchanged_the_n_bit`, e2e GoBGP `retain_shutdown_leaves_a_peer_that_exchanged_n_holding_our_routes_stale` |
| §4.1 consecutive restarts: with the N bit, still-stale routes are retained | `src/daemon/peer.rs` | ✅ | `daemon::gr_consecutive_restart_tests::second_loss_with_n_bit_retains_still_stale_routes` |
| §4.1 MUST support a configurable "stale timer" bounding stale-route retention; suggested default 180 s; MAY be disabled but MUST NOT be by default — **fixed 2026-11-30 (issue #216)**: per peer `stale_route_time`, IPv4 and IPv6, from Adj-RIB-In, Loc-RIB, FIB, blackhole book and peers | `src/config.rs` (`StaleRouteTime`), `src/daemon/stale_timer.rs`, `src/daemon/gr.rs` (`arm_stale_timers`, `on_stale_timer`), `src/daemon/event_loop/` | ✅ | `daemon::gr_stale_timer_tests` (event loop with a paused clock, and a real session over loopback), `daemon::stale_timer::tests`, `stale_route_time_is_bounded_unless_explicitly_disabled` |
| §4.1 / §9 the bound holds after re-establishment without End-of-RIB and across repeated restarts with the N bit. Implementation choice: each route is timed from the loss that made it stale, and the time runs while the session is down as well | `src/daemon/stale_timer.rs` | ✅ | `daemon::gr_stale_timer_tests::{reestablishment_without_end_of_rib_does_not_restart_the_time, repeated_restarts_with_the_n_bit_do_not_restart_the_time, each_route_is_timed_from_the_loss_that_made_it_stale}`, `prop_each_route_is_removed_a_limit_after_it_became_stale` |
| RFC 4271 §9.1.3: when End-of-RIB or the stale timer removes a returned peer's stale route and another becomes best, that peer is advertised it too — **fixed 2026-11-30**: it was left out of the propagation | `src/daemon/gr.rs` (`prune_stale_nlri`) | ✅ | `the_returned_peer_is_told_of_the_route_that_takes_over` |
| §4 "The BGP speaker generating the BGP NOTIFICATION message MUST also follow the rules for the Receiving Speaker": an RFC 9687 Send Hold Timer expiry opens a GR window only when the N bit was exchanged | `src/daemon/peer.rs` — `on_terminated` | ✅ | `send_hold_expiry_with_n_bit_enters_gr_window`, `send_hold_expiry_without_n_bit_flushes` |

**Note on e2e peers:** GoBGP (4.12.0 in e2e; 4.6.0 before) sends `CEASE/Hard Reset` (subcode 9) on all shutdowns
when `notification-enabled = true` — used to validate the §5 Hard Reset bypass path.
FRR 10.7.1 sends **no NOTIFICATION** on `docker stop`: a packet capture of its BGP session
(2026-12-02, N bit exchanged on both sides, restart time 10 s) shows only a TCP FIN after the last
KEEPALIVE, and ironbgpd logs the session as terminated uncleanly. The FRR stop test therefore
checks the RFC 4724 §4.2 TCP-loss path with the N bit exchanged, not RFC 8538 §4's non-Hard-Reset
NOTIFICATION path, which the unit tests and `tests/gr_notification.rs` above cover. (Until 2026-12-02 this note said FRR sends
`CEASE/Administrative-Shutdown` on stop; that was never observed on the wire, for 8.4 or 10.7.1.
FRR 10.7.1 also rejects the `neighbor X graceful-restart-notification` line the harness used to
configure, as an unknown command; it advertises the N bit without it.)

---

## RFC 7999 — BLACKHOLE Community (Discard Action)

**Owns:** Authorization and the discard action. A BLACKHOLE-tagged (0xFFFF029A) announcement
is honored only on a session that agreed to it, for prefixes the peer is authorized to
blackhole (RFC 7999 §3.3). An honored request is stored in Adj-RIB-In, never enters Loc-RIB
(so is never exported), and is programmed as a kernel null route (`RTN_BLACKHOLE`) via
rtnetlink; it is removed when the request is withdrawn, superseded, revoked or its session
ends. Relies on `is_blackhole()` from `ironbgp-types` and `FibWrite::install_blackhole_v4/v6`
from `ironbgp-sys`.  
**Boundary:** The `BLACKHOLE` constant lives in `ironbgp-types`. Kernel programming lives in
`ironbgp-sys`. Authorization lives here: `src/blackhole.rs` (`BlackholeScope`, the validated
config value), `src/daemon/blackhole.rs` (`BlackholeAgreement` → `AuthorizedBlackhole` →
`BlackholeBook`), `src/daemon/import.rs` (`ImportPipeline::classify`).  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc7999  
**Amendments checked (2026-11-24):** no RFC updates 7999; RFC 7606 (error handling for
malformed communities) and RFC 6811 (ROV, §3.3's "MUST ensure ... do not inadvertently block")
are the only cross-references.

**Design (issues #81, #82).** One pipeline — `ImportPipeline::classify_gated` — decides what a
received route *is*, and is used by UPDATE arrival, `set_import_default`, RPKI ROA-change
re-evaluation, Graceful Restart stale marking and (via `retire_routes` /
`BlackholeBook::release_peer`) cleanup:

| Outcome (`ImportDecision`) | Meaning | Loc-RIB | Null route |
|---|---|---|---|
| `Accepted(route)` | ordinary route, post-policy | candidate | — (a held claim by this peer is released) |
| `Blackhole(AuthorizedBlackhole)` | agreed session + prefix covered (RFC 7999 §3.3) | — (peer's unicast candidate evicted) | claimed |
| `Rejected` | ingress gate or import policy said no | — | released |
| `BlackholeDenied(why)` | BLACKHOLE-tagged, not agreed / out of scope / RFC 9234 leak | — | released |

`AuthorizedBlackhole` can only be minted by `BlackholeAgreement::authorize`, and
`BlackholeBook::claim` accepts nothing else, so a null route for an unauthorized prefix does not
type-check. The book records who owns which null route and is refcounted per prefix; `BlackholeChange`
changes (`Install` on the first holder, `Withdraw` on the last) are the only thing that reaches
the FIB port. `program_effects` (`src/daemon/fib.rs`) is the single place best-path and null-route
changes are translated into port calls.

**Why a denied request is not imported as unicast.** RFC 7999 §3.1 says the community "SHOULD be
ignored" by a network not using it, which could be read as "treat as an ordinary route". We
refuse instead: §3.3 says speakers "MUST only accept and honor" such announcements when both
conditions hold, and an ordinary Loc-RIB entry carrying 65535:666 could be selected, programmed
as a forwarding route and exported to other peers — spreading a blackhole beyond the one
session that agreed to it (§3.2). The route stays in Adj-RIB-In.

**ROV exception.** Origin validation is an import-policy term, and an authorized request is
classified *instead of* by the import policy, so RFC 6811 Invalid (a `/32` is longer than any
ROA `maxLength`) and `import_default = "reject"` cannot block it. The explicit scope takes ROV's
place. RFC 9234 §5 leak detection is the one ordinary import rule that still applies.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §3.3 cond. 2: honored only if the session agreed (`blackhole_authorized_prefixes`); default denied (§4) | `src/daemon/blackhole.rs`, `src/daemon/import.rs`, `src/config.rs` | ✅ | `reject_default_blackhole_announcement_has_no_fib_effect`, `agreement_is_per_session`, `unagreed_blackhole_is_denied_even_under_accept_all`, `configuration_becomes_the_session_agreement` |
| §3.3 cond. 1: prefix covered by an equal or shorter authorized prefix; /32 and /128 inside an authorized /24 or /48 | `src/blackhole.rs` | ✅ | `covers_is_equal_or_shorter_scope_prefix`, `blackholes_outside_the_authorized_scope_are_denied`, `authorized_host_blackholes_are_honored_under_reject_default_and_never_exported` (IPv4 + IPv6) |
| §3.3: origin validation must not block a legitimate blackhole | `src/daemon/import.rs` | ✅ | `authorized_blackholes_are_exempt_from_origin_validation` (control: the same host route untagged is ROV-rejected), `authorized_blackhole_is_exempt_from_import_policy` |
| RFC 9234 §5 leak is still ineligible | `src/daemon/blackhole.rs` | ✅ | `route_leak_blackhole_request_is_still_ineligible`, `leak_guard_still_applies_to_authorized_blackholes` |
| Never exported / never a unicast Loc-RIB candidate (§3.2), through arrival, re-evaluation and GR | `src/daemon/import.rs` | ✅ | `reevaluation_never_imports_a_blackhole_route_as_unicast`, `graceful_restart_never_turns_a_blackhole_route_into_unicast`, `accepted_blackholes_remain_blackholes_across_reevaluation`, model property `ipv{4,6}_pipeline_invariants` (no BLACKHOLE-tagged candidate) |
| Kernel null route programmed on announce, removed on withdraw / supersede | `src/daemon/route.rs`, `src/fib.rs` | ✅ | `blackhole_route_programs_kernel_null_route`, `explicit_withdrawal_removes_the_null_route`, `unicast_replacement_of_a_blackhole_removes_the_null_route`; e2e `authorized_ipv4_host_blackhole_is_installed_and_withdrawn`, `authorized_ipv6_host_blackhole_is_installed_withdrawn_and_scoped` (Docker/Linux) |
| Revocation / narrowing of the agreement re-evaluates and removes null routes — no stale kernel entry | `src/daemon/policy.rs` | ✅ | `revoking_or_narrowing_the_agreement_removes_null_routes_without_leaving_stale_ones`, `revocation_during_the_gr_window_removes_retained_null_routes` |
| One null route per prefix across peers; a denied peer's withdrawal removes nothing | `src/daemon/blackhole.rs` | ✅ | `null_route_is_shared_and_withdrawn_only_by_the_last_holder`, `releasing_a_blackhole_the_peer_never_held_is_a_noop` |
| A held null route is not overwritten by a unicast best-path change — from any caller: import, next-hop recomputation (`on_fib_change`), local origination; the Loc-RIB route is restored when the blackhole goes | `src/daemon/fib.rs`, `src/daemon/origination.rs` | ✅ | `unicast_best_path_changes_never_overwrite_a_held_null_route`, `next_hop_recovery_does_not_overwrite_a_held_null_route` (v4+v6), `originating_a_blackholed_prefix_does_not_overwrite_the_null_route`, `blackhole_withdrawal_restores_surviving_peer_unicast_route` |
| Session end / GR expiry / EOR sweep release the peer's null routes (IPv4 + IPv6) | `src/daemon/peer.rs`, `src/daemon/gr.rs` | ✅ | `clean_session_end_removes_the_peers_null_routes`, `graceful_restart_retains_refreshes_and_sweeps_null_routes`, `graceful_restart_expiry_removes_null_routes`, `blackhole_route_removed_for_non_gr_family_on_unclean_termination` |
| Re-evaluation equals fresh import; idempotent; book == authorized stored requests | `src/daemon/import.rs` | ✅ | proptests `ipv4_pipeline_invariants`, `ipv6_pipeline_invariants` |
| Not implemented: §3.2 "SHOULD add NO_ADVERTISE or NO_EXPORT" — moot, a blackhole is never exported at all | — | n/a | — |
| Not implemented: §3.3 "store all updates carrying BLACKHOLE for audit" beyond the Adj-RIB-In (BMP covers the long-term case) | — | ⚠️ | — |

**FIB writer coalescing (issue #266, fixed 2026-11-30):** `FibManager` keeps only the latest
operation per prefix. Each operation therefore has to set the kernel's state whatever route of
the daemon's is there. As first fixed, an install used `NLM_F_REPLACE` and a withdrawal named
no type (`RTN_UNSPEC`); since [#302](https://github.com/dbrucknr/ironbgp/pull/302) the writer records what it added, changes its own route
by appending the new one and then deleting the old, and deletes by every recorded attribute.
Before the first fix a withdrawal named the type,
and `fib_table_delete` matches it for IPv4: a null route released before the writer ran left the
unicast route it was to replace in the kernel, and the reverse left a null route. Verified on a
real kernel for both families by `fib::kernel_tests` (the writer task, every pair of
operations, written one at a time and coalesced) and `kernel_fib_netns` (the adapter); the
coalescing itself by `fib::tests::coalescing`. A kernel write that fails is logged and counted,
not retried.

**Not runnable on macOS:** the e2e tests above need Docker and a Linux kernel
(`CAP_NET_ADMIN` for `RTM_NEWROUTE`); they compile on macOS (`cargo check -p ironbgp-e2e
--tests`) but were not run here. Revocation has no e2e: there is no runtime configuration
reload yet, so the agreement is fixed at `add_peer`.

---

## RFC 1997 — BGP Communities Attribute (Outbound Enforcement)

**Owns:** Enforcing the propagation restriction each well-known community
carries. The `Community` type and `is_no_advertise()`/`is_no_export()`/
`is_no_export_subconfed()` predicates live in `ironbgp-types`; the
enforcement point — `ironbgp_rib::outbound::is_export_suppressed()`,
called from `propagate_prefix`/`propagate_prefix_v6` right after export
policy evaluates a route as `Accept` — lives here and in `ironbgp-rib`.  
**Boundary:** Community match/mutation policy conditions and actions live in
`ironbgp-policy`. Wire encoding lives in `ironbgp-session`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc1997

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `NO_ADVERTISE`: "MUST NOT be advertised to other BGP peers" — suppressed for both iBGP and eBGP peers | `crates/ironbgp-rib/src/outbound.rs`, `src/outbound.rs` | ✅ | `test_propagate_prefix_no_advertise_suppresses_ebgp_announcement`, `test_propagate_prefix_no_advertise_suppresses_ibgp_announcement`, `test_propagate_prefix_v6_no_advertise_suppresses_ebgp_announcement` |
| `NO_EXPORT`: "MUST NOT be advertised outside a BGP confederation boundary" — suppressed for `External` peers, not `Internal`/`ConfedMember` | `crates/ironbgp-rib/src/outbound.rs`, `src/outbound.rs` | ✅ | `test_propagate_prefix_no_export_suppresses_ebgp_but_allows_ibgp`, `test_propagate_prefix_v6_no_export_suppresses_ebgp_but_allows_ibgp` |
| `NO_EXPORT_SUBCONFED`: "MUST NOT be advertised to external BGP peers (this includes peers in other members autonomous systems inside a BGP confederation)" — suppressed for `External` **and** `ConfedMember` peers, not `Internal` | `crates/ironbgp-rib/src/outbound.rs`, `src/outbound.rs` | ✅ | `test_propagate_prefix_no_export_subconfed_suppresses_ebgp_but_allows_ibgp` |
| A route already advertised is withdrawn once it starts carrying a suppressing community | `src/outbound.rs` | ✅ | `test_propagate_prefix_no_advertise_withdraws_previously_announced` |
| Suppression reflects communities *after* export policy runs, not the pre-policy Loc-RIB state — a policy-added well-known community suppresses; a policy-removed one lifts suppression | `src/outbound.rs` | ✅ | `test_propagate_prefix_export_policy_added_no_advertise_suppresses_announcement`, `test_propagate_prefix_export_policy_removes_no_export_allows_ebgp_announcement` |

**RFC 8642 (Policy Behavior for Well-Known BGP Communities) ordering note:**
raised by a PR #42 review comment — RFC 8642 (which updates RFC 1997)
confirms operators routinely add/remove/replace well-known communities via
export policy. `propagate_prefix`/`propagate_prefix_v6` call
`is_export_suppressed()` *after* `export_policy.evaluate(&mut route)` has
already mutated `route` in place, so the check inherently sees post-policy
communities — a `NO_ADVERTISE` added by a policy action suppresses the
announcement even if the Loc-RIB route never carried it, and a `NO_EXPORT`
present on the Loc-RIB route but removed by a policy action no longer
suppresses. This was already the natural consequence of the check's
placement, not a new code change; the two tests above make the ordering an
explicit, regression-guarded contract rather than an implicit accident.
See `crates/ironbgp-policy/RFC.md`'s RFC 1997 section for how `SetCommunities`
(replaces the entire list, well-known or not) relates to RFC 8642's
documentation requirement for the "set" directive.

**Confederation-boundary scoping note (resolved 2026-08-04):** RFC 1997
defines `NO_EXPORT`'s boundary as the confederation boundary, explicitly
noting "a stand-alone autonomous system that is not part of a confederation
should be considered a confederation itself." With RFC 5065 confederation
Member-AS support now implemented (see the RFC 5065 section below),
`is_export_suppressed()` correctly distinguishes the two cases:
`NO_EXPORT` blocks `External` peers only (a `ConfedMember` peer is, by
definition, still inside the confederation boundary); `NO_EXPORT_SUBCONFED`
blocks both `External` and `ConfedMember` peers.

---

## RFC 8212 — Default External BGP Route Propagation Without Policy

**Owns:** The default import/export policy when no policy is configured: reject all routes
from/to eBGP peers. Accept all routes from/to iBGP peers.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc8212

| Requirement | File | Status | Verified by |
|---|---|---|---|
| eBGP peers: reject all received routes when no import policy is configured | `src/daemon.rs` | ✅ | `test_daemon_state_new_ebgp_gets_reject_default_when_omitted`, `test_rfc8212_ebgp_ipv6_reject_without_policy` |
| eBGP peers: reject all outbound routes when no export policy is configured | `src/daemon.rs` | ✅ | `test_resolve_export_ebgp_omitted_defaults_to_reject`, `test_propagate_prefix_sends_withdraw_when_export_policy_rejects` |
| iBGP peers: accept all received routes when no import policy is configured | `src/daemon.rs` | ✅ | `test_resolve_import_ibgp_omitted_defaults_to_accept` |
| iBGP peers: accept all outbound routes when no export policy is configured | `src/daemon.rs` | ✅ | `test_resolve_export_ibgp_omitted_defaults_to_accept` |

---

## RFC 7607 — Codification of AS 0 Processing

**Owns:** Refusing AS 0 in configuration, rejecting a received route that
carries it, and never advertising it.  
**Boundary:** OPEN and received-attribute handling live in `ironbgp-session`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc7607

| Requirement | File | Status | Verified by |
|---|---|---|---|
| AS 0 refused in `local_as`, `confederation_id`, `remote_as` when the config (or dynamic-peer sidecar) is read | `src/config.rs` | ✅ | `as_zero_is_refused_in_every_identity_field`, `non_zero_identities_parse`, `sidecar_entry_with_as_zero_is_skipped` |
| AS 0 and AS_TRANS (23456) refused as `local_as`, `confederation_id` and `remote_as`, from the file, the sidecar and gRPC alike (issue #234; the file did not refuse AS_TRANS before) | `src/validation/asn.rs` | ✅ | `as_zero_and_as_trans_identify_no_speaker`, `only_zero_and_as_trans_are_unusable`, `test_add_peer_rejects_as_zero` |
| Received AS_PATH containing AS 0: treat-as-withdraw, older route removed | `src/daemon/ingress.rs` | ✅ | `ingress_drop_tests.rs`, `prohibited_replacement_removes_the_installed_v4_route` / `_v6_route` (wire → FSM → daemon) |
| Received AGGREGATOR with AS 0: attribute discarded, route kept | `ironbgp-session` decoder | ✅ | `as_zero_aggregator_keeps_the_route_without_the_attribute` |
| §2: "MUST NOT originate or propagate": AS 0 in AS_PATH is not advertised (a previous advertisement is withdrawn); an AS 0 AGGREGATOR is left off; AS4_PATH / AS4_AGGREGATOR are derived from these | `src/egress.rs`, `src/outbound.rs` | ✅ | `as_zero_in_as_path_is_never_advertised`, `as_zero_aggregator_is_omitted_by_both_builders` |

---

## RFC 9774 — Deprecation of AS_SET and AS_CONFED_SET

**Owns:** Never advertising a set, and the daemon-side receive gate.  
**Boundary:** Wire receive handling lives in `ironbgp-session`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9774

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §3: received sets (AS_PATH or AS4_PATH) are withdrawals: the older route leaves Adj-RIB-In, Loc-RIB, FIB and peers, and the UPDATE's own withdrawals still apply — IPv4 and IPv6 | `src/daemon/route.rs`, `src/daemon/ingress.rs` | ✅ | `prohibited_replacement_removes_the_installed_v4_route`, `prohibited_replacement_removes_the_installed_v6_route`, `daemon_gate_withdraws_a_set_route_handed_in_directly`, `as_sets_are_treat_as_withdraw` |
| §3: no advertised UPDATE contains a set, judged on the path as sent (an AS_CONFED_SET stripped toward an external peer does not block the route) | `src/egress.rs`, `src/outbound.rs` | ✅ | `sets_are_judged_on_the_path_that_would_be_sent`, `either_set_type_blocks_and_sequences_do_not`, `originated_route_with_a_set_is_not_advertised` |
| §3: operator exception for a transition period | — | ❌ | not offered (see `TODO.md`) |

---

## RFC 4456 — BGP Route Reflection

**Owns:** Route Reflector configuration, inbound loop detection (ORIGINATOR_ID,
CLUSTER_LIST), RR-aware iBGP split-horizon in the outbound decision, and adding the
reflection attributes to routes as they are reflected.  
**Boundary:** ORIGINATOR_ID / CLUSTER_LIST wire codec lives in `ironbgp-session`.
Route struct fields for carrying the attributes live in `ironbgp-rib`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4456

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `is_rr_client` peer config flag + `cluster_id` daemon config | `src/config.rs` | ✅ | `test_config_rr_client_field_default_false` (config tests) |
| Loop detection: our `cluster_id` anywhere in CLUSTER_LIST (client and non-client iBGP peers) — the route is ignored | `src/daemon/route.rs` (`apply_update`), `src/daemon/ingress.rs` (`ReflectionLoop`) | ✅ | `test_rr_loop_detection_discards_update`, `test_rr_cluster_list_loop_detection_applies_to_non_client_ibgp`, `ingress::tests::our_originator_id_or_cluster_id_is_a_reflection_loop` |
| Loop detection: ORIGINATOR_ID == local BGP ID — the route is ignored | `src/daemon/route.rs` (`apply_update`), `src/daemon/ingress.rs` (`ReflectionLoop`) | ✅ | `test_rr_originator_id_loop_detection_discards_update`, `ingress::tests::our_originator_id_or_cluster_id_is_a_reflection_loop` |
| A looped UPDATE is not discarded (issue #308): its announcements are treated as withdrawn (the RFC 7606 §2 withdrawal mechanism, reused: the UPDATE is well formed, so this is not an RFC 7606 error case; storage choice vs. #138 in `DECISIONS.md` ADR-014), because a replacement takes the older route out of service (RFC 4271 §3.1 (b)), and its WITHDRAWN ROUTES / MP_UNREACH_NLRI are applied (§9). IPv4 NLRI, MP_REACH IPv4 and IPv6. Sole best ⇒ FIB `Withdrawn`, peers get a withdrawal; another peer's route ⇒ it takes over; no earlier route ⇒ nothing | `src/daemon/route.rs` (`apply_update`), `src/daemon/ingress.rs` (`treat_as_withdraw`) | ✅ | `rr_loop_tests::{looped_replacement_of_the_sole_best_route_withdraws_it, looped_replacement_lets_another_peers_route_take_over, looped_announcement_without_an_earlier_route_changes_nothing, withdrawal_in_a_looped_update_is_applied, withdraw_only_update_with_looped_attributes_is_applied, eligible_announcement_after_a_looped_one_is_installed}`, `ingress::tests::treat_as_withdraw_moves_every_announcement_to_its_withdrawal_field` |
| Graceful Restart: a looped refresh of a stale route removes it at once (RFC 4724 §4.2: "MUST replace the stale routes by the routing updates received from the peer"); the End-of-RIB that follows finds nothing still stale, so it changes no FIB entry and sends no UPDATE. IPv4 NLRI, MP_REACH IPv4 and IPv6 | `src/daemon/route.rs` (`apply_update`), `src/daemon/gr.rs` (`prune_stale_nlri`, `prune_stale_nlri_v6`) | ✅ | `rr_loop_tests::looped_refresh_of_a_stale_route_withdraws_it_and_end_of_rib_changes_nothing` |
| An UPDATE that announces nothing has no route to ignore: processed as sent, so RFC 7606 §5.2 still resets the session for a missing ORIGIN | `src/daemon/route.rs` (`apply_update`) | ✅ | `rr_loop_tests::looped_attributes_without_nlri_or_origin_still_reset_the_session` |
| A repeated ORIGINATOR_ID / CLUSTER_LIST: only the first counts (RFC 7606 §3(g): the others "SHALL be discarded") | `src/daemon/ingress.rs` (`ReflectionLoop::find`) | ✅ | `ingress::tests::only_the_first_of_a_repeated_attribute_counts` |
| ORIGINATOR_ID "will be created by an RR in reflecting a route" = source peer's BGP ID; an existing one is kept. Added on reflection, never on receipt | `src/outbound.rs` (`add_reflection_attributes`) | ✅ | `rr_reflection_tests::{reflector_stores_a_route_as_received_and_adds_attributes_on_reflection, reflector_prepends_to_a_received_cluster_list_and_keeps_originator_id, table_dump_from_a_reflector_carries_the_reflection_attributes}` |
| No ORIGINATOR_ID substitute when the source's BGP ID is unknown (not reachable on an Established session): the route is not reflected | `src/outbound.rs` (`add_reflection_attributes`) | ✅ | `rr_reflection_tests::a_route_with_no_known_originator_is_not_reflected` |
| "When an RR reflects a route, it MUST prepend the local CLUSTER_ID to the CLUSTER_LIST"; routes that are not reflected gain neither attribute | `src/outbound.rs` (`add_reflection_attributes`) | ✅ | `rr_reflection_tests::{reflector_prepends_to_a_received_cluster_list_and_keeps_originator_id, replacement_after_session_loss_carries_the_new_originator, repeating_an_announcement_does_not_re_advertise_the_reflected_route, routes_that_are_not_reflected_gain_no_reflection_attributes}` |
| A withdraw-only UPDATE from an iBGP peer is accepted by a reflector (RFC 4271 §4.3, RFC 4760 §4); RFC 7606 §5.2 judges only the attributes the peer sent | `src/daemon/route.rs` (`on_route_update`) | ✅ | `rr_reflection_tests::{withdraw_only_update_from_ibgp_peer_is_accepted_by_a_reflector, withdrawal_through_run_event_loop_keeps_the_reflector_session_up, received_attributes_without_nlri_or_origin_still_reset_the_session}` |
| Client → all other clients: reflect (not back to originating client) | `src/daemon.rs` | ✅ | `test_rr_client_route_reflected_to_other_client` |
| Client → non-client iBGP peers: reflect | `src/daemon.rs` | ✅ | `test_rr_client_route_reflected_to_non_client_ibgp` |
| Non-client iBGP → clients: reflect with correct RR attributes | `src/daemon.rs` | ✅ | `test_rr_non_client_ibgp_route_reflected_to_client`, `test_rr_non_client_ibgp_to_client_injects_rr_attrs` |
| Non-client iBGP → non-client iBGP: blocked (standard split-horizon) | `src/daemon.rs` | ✅ | `test_rr_non_client_ibgp_to_non_client_ibgp_still_blocked` |
| ORIGINATOR_ID + CLUSTER_LIST included in outbound UPDATE attributes | `src/outbound.rs` | ✅ | `test_rr_originator_id_and_cluster_list_set_on_reflected_route` |
| ORIGINATOR_ID + CLUSTER_LIST stored on ingested routes exactly as received (nothing added: RFC 4271 §3.2), IPv4 **and IPv6** (the IPv6 path used to drop both, so reflected IPv6 routes left this RR without them) | `src/daemon/route.rs` (`handle_update`) | ✅ | `rr_tie_break_tests::{ipv6_reflected_routes_store_rr_attributes_and_select_by_originator_id, ipv6_route_reflected_to_another_client_carries_originator_id_and_cluster_list}` |
| §9 tie-breakers (ORIGINATOR_ID for step (f), then shorter CLUSTER_LIST before peer address) applied to ingested routes | `src/daemon/route.rs` → `ironbgp-rib` `best_path` | ✅ | `rr_tie_break_tests::{reflected_routes_are_selected_by_originator_id_not_reflector_id, shorter_cluster_list_is_selected_before_peer_address}`, `rr_reflection_tests::being_a_reflector_does_not_lengthen_the_received_cluster_list_for_selection` |
| RFC 7606 §7.9 / §7.10: ORIGINATOR_ID / CLUSTER_LIST "received from an external neighbor ... SHALL be discarded using the approach of 'attribute discard'". Kept only from `Internal` peers. A `ConfedMember` peer is in "a different Autonomous System" (RFC 4271) and RFC 5065 grants no exception for these attributes, which matches the outbound stripping toward `ConfedMember` | `src/daemon/route.rs` (`handle_update`) | ✅ | `rr_tie_break_tests::{ebgp_originator_id_and_cluster_list_are_discarded, confed_member_originator_id_and_cluster_list_are_discarded}` |
| adj_ribs_out_v6 uses reflecting mode for all iBGP peers when acting as RR | `src/daemon.rs` | ✅ | `test_rr_v6_adj_rib_out_is_reflecting_for_ibgp_peer` |
| adj_ribs_out_v6 reflecting mode preserved after session reconnect | `src/daemon.rs` | ✅ | `test_rr_v6_adj_rib_out_reflecting_restored_after_reconnect` |
| IPv6 split-horizon: non-client iBGP → non-client iBGP blocked in propagation | `src/daemon.rs` | ✅ | `test_rr_v6_split_horizon_blocks_non_client_to_non_client` |
| IPv6 split-horizon: non-client iBGP → non-client iBGP blocked in full-table dump | `src/daemon.rs` | ✅ | `test_rr_v6_established_dump_applies_split_horizon` |
| §6 non-client → non-client exclusion applied on **every** send path (incremental, table dump, session loss, GR stale marking / End-of-RIB prune / deadline expiry, export-policy change), IPv4 and IPv6, including while the source's session is down (routes retained for GR) and for peers on IPv6 transport (issue #168) | `src/outbound.rs` `excluded_by_reflection`, called from `propagate_prefix` / `propagate_prefix_v6` | ✅ | `src/daemon/rr_split_horizon_tests.rs` |
| RFC 4271 §9.1.3: a destination the §6 rule excludes is sent a withdrawal for what it was previously advertised (a non-client's path replacing a client's as best) | `src/outbound.rs` | ✅ | `rr_split_horizon_tests::{update_taking_over_from_client_withdraws_v4_and_v6, session_loss_withdraws_when_non_client_takes_over_v4, gr_expiry_withdraws_when_non_client_takes_over_v4_and_v6, eor_prune_withdraws_when_non_client_takes_over_v4_and_v6}` |

---

## RFC 9003 — Extended BGP Administrative Shutdown Communication (Daemon Integration)

**Owns:** Reading `shutdown_message: Option<ShutdownMessage>` from `PeerConfig` (at most 128
octets, no control characters; refused when the file is read, issue #341); sending the encoded
payload in the `Cease/AdministrativeShutdown` NOTIFICATION of the coordinated shutdown
(`src/shutdown/policy.rs`). `RemovePeer` sends `Cease/PeerDeconfigured` without it
(ADR-024).  
**Boundary:** Wire encoding of the payload (1-byte length + UTF-8, max 128 bytes) lives in
`ironbgp-session::message::notification::encode_shutdown_message`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9003

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `shutdown_message: Option<ShutdownMessage>` in `PeerConfig` | `src/config.rs` | ✅ | `test_sidecar_round_trips_all_fields` |
| §3 "SHOULD NOT be longer than 128 octets" toward a peer not known to support RFC 9003, counted in UTF-8 octets (§2); §6 control characters could forge syslog lines: a `[[peers]] shutdown_message` that breaks either is refused when the file is read and by `ironbgpd check`, as `[daemon] shutdown_message` is — **changed 2026-12-04 (issue #341)**; it used to be cut at 128 bytes, or sent with the control character | `src/config.rs`, `src/shutdown/policy.rs` | ✅ | `a_peers_shutdown_message_is_at_most_128_octets`, `a_peers_shutdown_message_is_measured_in_utf8_octets`, `a_peers_shutdown_message_cannot_carry_a_control_character`, `a_peers_shutdown_message_that_rfc_9003_allows_is_kept_as_written`, `a_peers_shutdown_message_that_rfc_9003_rules_out_is_refused_by_both` |
| §2 "The Error Subcode value MUST be one of the following values: 2 ("Administrative Shutdown") or 4 ("Administrative Reset")": `RemovePeer` sends `Cease/PeerDeconfigured` (RFC 4486 §4), so a configured message is not sent with it, with or without the RFC 8538 N bit — **changed 2026-12-03 (issue #226, ADR-024)**; it used to send `Cease/AdministrativeShutdown` with the message | `src/daemon/peer.rs` | ✅ | `remove_peer_with_shutdown_message_sends_peer_deconfigured_without_it`, `remove_peer_without_shutdown_message_sends_a_bare_cease`, `removal_is_a_hard_reset_exactly_when_the_n_bit_was_exchanged` |

---

## RFC 4271 §8 — Connection Collision Coordination

**Owns:** The FSM-level decision of which session to keep when two peers simultaneously
open connections (collision detection and resolution). In ironbgpd, this is delegated
to the `ironbgp-session` transport layer via `SessionHandle`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-8

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Detect when both the local and remote side open a connection to each other: an inbound connection arriving in OpenSent/OpenConfirm, or the session's own dial completing after an inbound connection was adopted, is staged as a candidate, sent our OPEN at once (RFC 4271 §8.2.1/§8.2.2, so §6.8 can always run), and resolved once its OPEN is read; its BGP Identifier must equal the existing connection's peer | `crates/ironbgp-session/src/transport/mod.rs` (`handle_incoming_connection`, `try_resolve_pending_candidate`) | ✅ | `test_collision_candidate_mismatched_bgp_id_rejected_existing_survives`, `test_collision_candidate_deferred_in_open_sent_rejected_once_primary_id_known`, `two_sessions_that_adopt_inbound_first_both_establish`, `two_sessions_whose_dials_complete_first_both_establish` (in `ironbgp-session`; issues #364, #366) |
| Keep the connection initiated by the router with higher BGP Identifier (RFC 4271 §6.8 rules 2 and 3); with equal identifiers, the router with the larger AS number (RFC 6286 §2.3, fixed 2026-12-03, issues #99, #367: see `crates/ironbgp-session/RFC.md`) | `crates/ironbgp-session/src/transport/mod.rs` (`try_resolve_pending_candidate`) | ✅ | Fixed 2026-07-16 (`RFC_AUDIT.md` §6.8; the comparison used to be inverted). The rule depends on who initiated the candidate (`candidate_wins_collision`): an inbound candidate wins when `local_bgp_id < open.bgp_id`, and the session's own late dial wins when `local_bgp_id > open.bgp_id`. `test_collision_candidate_matching_id_lower_local_adopts_incoming_end_to_end`, `test_collision_candidate_matching_id_higher_local_keeps_existing_rejects_candidate`, `late_dial_loses_the_collision_to_a_higher_id_peer`, `late_dial_wins_the_collision_against_a_lower_id_peer` (in `ironbgp-session`) |
| Send NOTIFICATION Cease / Connection Collision Resolution on the connection closed by collision resolution | `crates/ironbgp-session/src/fsm/mod.rs` (`CollisionDetected` in `on_open_sent`, `on_open_confirm`) | ✅ | Fixed (`RFC_AUDIT.md` §6.8). Whichever connection loses the comparison gets Cease subcode 7. Since #365 every candidate has been sent our OPEN, so a losing candidate also gets it; a candidate that turns out not to be a collision with this session (a different BGP Identifier, or the wrong direction) gets Cease / Connection Rejected (RFC 4486 §4) instead. A dial that completes while Established is closed with nothing sent, since no OPEN went out on it (§8.1.1 `SendNOTIFICATIONwithoutOPEN` is not supported). `test_collision_detected_in_open_sent_resets_to_active`, `test_collision_detected_in_open_confirm_resets_to_active`; end to end `test_collision_candidate_matching_id_lower_local_adopts_incoming_end_to_end`, `test_collision_candidate_matching_id_higher_local_keeps_existing_rejects_candidate` (subcode 7), `test_collision_candidate_mismatched_bgp_id_rejected_existing_survives` (Connection Rejected), `late_dial_success_in_established_is_closed` (in `ironbgp-session`) |
| RFC 4724 §5: when GR capability (≥1 AFI/SAFI) was negotiated for an Established session, a new incoming connection (Event 16/17) must be treated as peer restart — retain routes, drop the *old* connection, move to Connect — not rejected as an ordinary collision | `crates/ironbgp-session/src/transport/mod.rs` | ✅ | Fixed 2026-07-16 (`fix/rfc4271-collision-resolution`, `TODO.md` #17). `handle_incoming_connection`'s `State::Established` arm now checks GR-negotiated status and retains routes/drops the old connection/moves to Connect for GR peers instead of rejecting. See `RFC_AUDIT.md`'s RFC 4724 §5 entry. `test_incoming_connection_while_established_with_gr_matching_id_closes_old_no_notification`, `test_incoming_connection_while_established_with_gr_mismatched_id_rejected` (in `ironbgp-session`) |

---

## RFC 4486 §4 — The Cease Subcode for Each Teardown (Daemon Integration)

**Owns:** Which Cease subcode each teardown the daemon starts sends. The full audit of
every send site, with the clauses, is in `RFC_AUDIT.md` ("Cease subcodes the daemon
sends", 2026-12-03).  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4486#section-4  
**Amendments checked (2026-12-03):** RFC 4486 is updated by RFC 8203 and RFC 9003 (which
obsoletes RFC 8203); both only add the Shutdown Communication to subcodes 2 and 4.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| "If a BGP speaker decides to de-configure a peer, then the speaker SHOULD send ... "Peer De-configured"": `RemovePeer` sends subcode 3, inside a Hard Reset with the RFC 8538 N bit — **fixed 2026-12-03 (issue #226)**; it sent Administrative Shutdown | `src/daemon/peer.rs` | ✅ | `remove_peer_without_shutdown_message_sends_a_bare_cease`, `remove_peer_with_shutdown_message_sends_peer_deconfigured_without_it`, `removal_is_a_hard_reset_exactly_when_the_n_bit_was_exchanged`, `removing_an_established_peer_ends_its_tasks`, `removing_a_peer_in_open_sent_completes_and_ends_its_tasks` |
| "administratively shut down": the coordinated shutdown (SIGTERM, SIGINT) sends subcode 2 with the RFC 9003 message | `src/shutdown/policy.rs` | ✅ | `the_notification_is_an_administrative_shutdown_with_the_reason`, `tests/shutdown.rs` |
| The Cease is delivered, not only written: after it the connection is read until the peer ends its side, so that data the peer sends does not draw a reset (RFC 9293 §3.6.1, SHLD-3) that makes its TCP flush the unread Cease (§3.10.7.4), leaving a Graceful Restart peer to keep our routes as stale (RFC 4724 §4.2). At a stop the wait lasts until 250 ms before `shutdown_deadline`; a peer that has not ended its side by then is logged and counted, and a `withdraw` stop exits 3 (ADR-058, ADR-075; an IOS-XR lab run kept our routes stale once in three stops at the earlier 2.5 s bound) | `ironbgp-session` `src/transport/drains.rs`, `src/shutdown/coordinator.rs`, `src/daemon/bootstrap.rs` | ⚠️ bounded | `ironbgp-session` `tests/close_drain_no_reset.rs` (no reset while draining; control: a reset after a drain gave up); `daemon::shutdown_drain_tests`; `tests/shutdown.rs` `withdraw_stop_exits_3_when_a_peer_has_not_ended_its_side_by_the_deadline`, `withdraw_stop_exits_0_when_the_peer_speaks_during_the_drain_then_ends_its_side`. How long the target router takes at full table is not measured |
| The same SHOULD, **not met on purpose** for one case: `shutdown_mode = "retain"` to a Graceful Restart peer that did not exchange the RFC 8538 "N" bit closes the connection with no NOTIFICATION, because any NOTIFICATION would make that peer flush the routes `retain` exists to keep (RFC 4724 §4, §4.2). RFC 4724 §4.2 itself closes a connection this way ("no NOTIFICATION message should be sent -- the previous TCP session is simply closed"). Issue #340, ADR-026 | `src/shutdown/policy.rs`, `ironbgp-session` (`StopForRestart`) | ⚠️ | Deliberate. `tests/shutdown.rs` `retain_mode_closes_without_a_notification_to_a_graceful_restart_peer_without_n` |
| "Connection Rejected" after accepting a transport connection: a held-down peer's session that reaches Established | `src/daemon/event_loop/batch.rs` | ✅ | `event_loop_idle_hold_blocks_reconnect` |
| "Out of Resources" (MAY): an unconsumed event backlog. A full outbound queue no longer ends a session (#281, PR #379): it waits for room | `src/daemon/event_loop/`, `crates/ironbgp-session/src/transport/mod.rs` | ✅ | `event_loop_sends_stop_to_stalled_peer` |
| "Connection Rejected" for a connection from an address that is not a configured peer ("e.g., the peer is not configured locally") | `src/daemon/peer.rs` (`route_inbound`) | ⚠️ | Not sent (SHOULD): the connection is closed before any OPEN, and RFC 4271 §8.1.1 `SendNOTIFICATIONwithoutOPEN` is not supported. Deliberate |
| "Administrative Reset" (4) and "Other Configuration Change" (6) | — | n/a | No operation resets a session administratively or for a configuration change |

---

## RFC 4486 §4 — Maximum Number of Prefixes (Daemon Integration)

**Owns:** Per-AFI Adj-RIB-In size checking after each UPDATE; sending
`CEASE/MaximumNumberOfPrefixesReached`; deleting the connection's routes with it; keeping the
session down afterwards, or starting it
again after `max_prefixes_restart` seconds. RFC 4271 §6.7 and RFC 4486 §4 require only the
Cease: whether and when to start again is local policy (RFC 4271 §8.1.1
`AllowAutomaticStart`, `IdleHoldTimer`).  
**Boundary:** The `CeaseError::MaximumNumberOfPrefixesReached` subcode constant and NOTIFICATION
wire encoding live in `ironbgp-session`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4486#section-4

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `max_prefixes_v4` / `max_prefixes_v6` / `max_prefixes_restart` in `PeerConfig` | `src/config.rs` | ✅ | `test_sidecar_round_trips_all_fields` |
| After each UPDATE, check IPv4 Adj-RIB-In against `max_prefixes_v4` | `src/daemon/route.rs` | ✅ | `cease_when_limit_exceeded` |
| After each UPDATE, check IPv6 Adj-RIB-In against `max_prefixes_v6` | `src/daemon/route.rs` | ✅ | `cease_when_v6_limit_exceeded` |
| Either limit firing causes CEASE independently | `src/daemon/route.rs` | ✅ | `cease_when_v6_limit_exceeded` |
| No CEASE when count is at or below limit | `src/daemon/route.rs` | ✅ | `no_cease_at_exact_limit`, `no_cease_when_under_limit` |
| Send `CEASE/MaximumNumberOfPrefixesReached` when limit exceeded; with the RFC 8538 N bit exchanged, inside a Hard Reset (see RFC 8538 above) | `src/daemon/route.rs`, `src/daemon/max_prefix_cease.rs` | ✅ | `cease_when_limit_exceeded`, `the_cease_is_a_hard_reset_exactly_when_the_n_bit_was_exchanged` |
| Set idle-hold deadline when `max_prefixes_restart > 0` | `src/daemon/route.rs` | ✅ | `idle_hold_inserted_when_restart_configured` |
| Absent or zero `max_prefixes_restart`: no idle-hold; the peer is latched down | `src/daemon/route.rs` | ✅ | `no_idle_hold_without_restart` |
| A latched session neither redials nor accepts a connection (RFC 4271 §8.2.2 Idle) | `src/daemon/event_loop/`, `src/daemon/peer.rs` | ✅ | `max_prefix_without_restart_time_stays_down`, `max_prefix_with_zero_restart_time_stays_down` |
| Another reset queued for the same peer does not undo the latch | `src/daemon/event_loop/` | ✅ | `stalled_reset_does_not_undo_the_latch_first_event_path`, `stalled_reset_does_not_undo_the_latch_drain_loop_path` |
| Removing the peer completes while it is held down, so it can be added again | `src/daemon/peer.rs` | ✅ | `removing_and_adding_the_peer_clears_the_latch`, `removing_a_peer_cancels_its_pending_restart` |
| The Hard Reset form of the Cease keeps the session down, and restarts it, just as the plain one does | `src/daemon/event_loop/session_control.rs` (`route_reset`) | ✅ | `max_prefix_hard_reset_stays_down`, `max_prefix_hard_reset_restarts_after_the_restart_time` |
| Positive N: session started N seconds after the CEASE, independently of `connect_retry_time` (RFC 4271 §8.1.3 `IdleHoldTimer_Expires`) | `src/daemon/event_loop/timers.rs` | ✅ | `max_prefix_restart_shorter_than_connect_retry`, `max_prefix_restart_longer_than_connect_retry` |
| Do not register a session that reaches Established while held down; stop it with CEASE/Connection Rejected | `src/daemon/event_loop/batch.rs` | ✅ | `event_loop_idle_hold_blocks_reconnect` |
| Same via the coalesced drain loop | `src/daemon/event_loop/batch.rs` | ✅ | `event_loop_idle_hold_blocks_reconnect_in_drain_loop`, `idle_hold_reconnect_is_stopped_when_batch_ends_in_notification` |
| Ignore UPDATEs from a session refused during idle-hold, or otherwise unregistered (RFC 4271 §9) | `src/daemon/route.rs` | ✅ | `update_behind_rejected_established_is_ignored`, `coalesced_update_behind_rejected_established_is_ignored`, `update_from_rejected_session_does_not_rearm_idle_hold`, `update_from_unregistered_session_is_ignored` |
| After the CEASE is decided, later UPDATEs from that session change no table or timer and draw no second NOTIFICATION (RFC 4271 §6.7, §8.2.2), until its `Terminated` (issue #171) | `src/daemon/closing.rs`, `src/daemon/route.rs` | ✅ | `updates_queued_behind_the_cease_change_nothing`, `a_second_over_limit_update_keeps_the_deadline_and_sends_no_cease`, `event_loop_refuses_updates_queued_behind_the_cease`, `a_new_session_is_unaffected`; `prop_nothing_changes_after_the_cease` (property) |
| The same for the daemon's other teardowns: an UPDATE-error reset (§8.2.2 Event 28), a stalled peer's `AutomaticStop` once issued (Event 8) and `RemovePeer` (Event 2) | `src/daemon/closing.rs`, `src/daemon/route.rs` | ✅ | `updates_queued_behind_an_update_error_reset_change_nothing`, `updates_queued_behind_a_stalled_peers_reset_change_nothing`, `event_loop_refuses_updates_queued_behind_a_stalled_peers_reset`, `updates_from_a_peer_being_removed_change_nothing` |
| With the CEASE, every route of the connection is deleted, both families whichever limit tripped (RFC 4271 §8.2.2 `AutomaticStop`, "deletes all routes associated with this connection"), without waiting for `Terminated` | `src/daemon/connection_routes.rs`, `src/daemon/route.rs` | ✅ | `the_exceeding_update_is_never_put_into_service`, `exceeding_one_family_deletes_the_other_too`, `an_unclean_loss_after_the_cease_retains_nothing` |
| Withdrawals and replacements carried by the UPDATE that exceeds the limit reach the FIB, the null routes and other peers | `src/daemon/connection_routes.rs` | ✅ | `a_withdrawal_in_the_exceeding_update_reaches_the_fib_and_peers`, `a_blackhole_withdrawn_by_the_exceeding_update_loses_its_null_route`, `a_route_turned_into_a_blackhole_by_the_exceeding_update_leaves_the_fib`, `another_peers_route_takes_over_from_what_the_exceeding_update_removes`; `prop_the_exceeding_update_leaves_nothing_behind` (property) |
| What the exceeding UPDATE announces is never installed in the FIB or advertised (it is deleted with the connection's other routes) | `src/daemon/connection_routes.rs` | ✅ | `the_exceeding_update_is_never_put_into_service`, `a_blackhole_turned_into_a_route_by_the_exceeding_update_is_not_installed`, `best_changes_collapse_to_what_the_loc_rib_ended_with`, `only_a_null_route_that_ends_up_changed_is_reported` |
| Clear idle-hold deadline when timer expires (event loop) | `src/daemon/event_loop/timers.rs` | ✅ | `event_loop_idle_hold_timer_clears_expired_deadline` |
| `add_peer` populates `peer_max_prefixes_v4/v6` + `peer_max_prefixes_restart` | `src/daemon/peer.rs` | ✅ | `add_peer_populates_max_prefix_maps` |
| `remove_peer` clears all max-prefix maps | `src/daemon/peer.rs` | ✅ | `remove_peer_clears_max_prefix_maps` |
| No limit enforced when `max_prefixes_v4`/`v6` is not configured | `src/daemon/route.rs` | ✅ | `no_limit_when_unconfigured` |
| LocRib reverts correctly when over-limit peer displaces an existing best path | `src/daemon/peer.rs` | ✅ | `displaced_best_path_reverts_after_termination` |
| §4: "An implementation SHOULD impose an upper bound on the number of consecutive automatic retries. Once this bound is reached, the implementation would stop re-trying any BGP connections until some administrative intervention". After `automatic_retry_limit` (default 10; `0` for none) consecutive `max_prefixes_restart` restarts, the next time over the limit latches the peer. A session that ends for any other reason starts the count again. **Added 2026-12-03 (issue #225)** | `src/daemon/prefix_restarts.rs`, `src/daemon/route.rs`, `src/daemon/event_loop/session_control.rs` | ✅ | `rfc4486_4_prefix_limit_restarts_stop_at_the_bound` (fails with the bound removed), `a_session_lost_for_another_reason_starts_the_count_again`, `zero_restarts_without_bound`, `prefix_restarts::tests` |
| The "administrative intervention": `StartPeer` sends the session `Start` (RFC 4271 §8.1.2 `ManualStart`, which also lifts the session's own RFC 4486 §4 bound) and releases a maximum-prefix hold-down, timed or latched, with its count, keeping the peer's settings. Refused while the peer is being removed or the daemon holds sessions for `CompleteReplay`. Its `Start` is queued after any hold-down stop already decided for the session (a maximum-prefix Cease, or the Cease that rejects a held-down session): until that stop is queued, `StartPeer` returns `UNAVAILABLE` (`unqueued_stops.rs`); otherwise the still-Established session would ignore the `Start` (§8.2.2) and stay down after the stop. **Added 2026-12-03 (issue #225)** | `src/daemon/start_peer.rs`, `src/daemon/unqueued_stops.rs`, `src/grpc.rs` | ✅ | `start_peer_releases_a_held_down_peer_and_its_count`, `start_peer_ends_a_timed_hold`, `start_peer_refusals_change_nothing`, `start_peer_starts_the_session_and_maps_refusals`; ordering: `start_peer_is_ordered_after_a_first_event_max_prefix_stop`, `start_peer_is_ordered_after_a_coalesced_max_prefix_stop`, `start_peer_is_ordered_after_rejecting_a_held_down_session` (each fails without it) |

**Clearing a latched peer**: `StartPeer`, which keeps the peer's settings; or restart the daemon,
which reads the peer's limits from the config again; or `RemovePeer` then `AddPeer`. A peer
re-added that way has only the settings `AddPeer` carries, which do not include a prefix limit,
until the daemon restarts. `AddPeer` on its own and `SoftReset` do not clear it. The latch is held
in memory only.

---

## RFC 9234 — Route Leak Prevention Using Roles in UPDATE and OPEN Messages

**Owns:** `PeerConfig.role` config; threading the configured `Role` into each
session's OPEN capabilities (including on reconnect, mirroring how the GR R-bit
survives reconnects); installing `ironbgp-policy`'s OTC terms into each peer's
import/export policy with the corrected role-mapping; extracting/storing the
`ONLY_TO_CUSTOMER` attribute on ingress and re-emitting it on egress; exposing
configured/negotiated Role via gRPC and the CLI.  
**Boundary:** Wire format and role-pair OPEN validation are in `ironbgp-session`.
OTC condition/action logic is in `ironbgp-policy`. OTC storage on `Route<A>` is
in `ironbgp-rib`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9234

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `PeerConfig.role: Option<PeerRole>`, TOML `role = "provider"/"rs"/"rs_client"/"customer"/"peer"` | `src/config.rs` | ✅ | `sidecar_round_trips_all_fields` |
| `Role` capability included in OPEN when `role` configured; omitted (non-strict default) otherwise | `src/daemon/capabilities.rs` | ✅ | `test_build_local_capabilities_includes_role_when_configured`, `test_build_local_capabilities_omits_role_when_none` |
| Role capability built per session spawn and carried in the reconnect capability set (mirrors the GR R-bit lesson) | `src/daemon/capabilities.rs`, `src/daemon/bootstrap.rs` | ✅ | `spawn_config_capabilities_includes_role_when_configured` (unit-level); `session_is_given_first_and_reconnect_capabilities_before_start` (wiring) |
| OTC ingress terms (leak-reject + attach-if-absent) installed per the corrected role mapping | `src/daemon/peering.rs` `install_otc_import_term` | ✅ | `test_install_otc_terms_counts_per_role` (all 5 roles) |
| OTC egress terms (propagation-block + attach-if-absent) installed per the corrected role mapping | `src/daemon/peering.rs` `install_otc_export_term` | ✅ | `test_install_otc_terms_counts_per_role` (all 5 roles) |
| No OTC terms installed when `role` is unconfigured (non-strict default) | `src/daemon/peering.rs` | ✅ | `test_no_role_configured_installs_no_otc_terms` |
| Per-role route-level accept/reject/attach behaviour, all 5 roles, both static and dynamic peers | `src/daemon/peering.rs`, `src/daemon/peer.rs` | ✅ | `test_provider_role_rejects_route_leaked_with_otc_from_customer`, `test_provider_role_accepts_clean_route_without_attaching_otc`, `test_customer_role_attaches_peer_asn_on_ingress`, `test_route_server_role_rejects_leak_accepts_clean_without_attach`, `test_rs_client_role_attaches_peer_asn_on_ingress`, `test_peer_role_rejects_route_with_mismatched_otc_asn`, `test_peer_role_accepts_and_preserves_matching_otc`, `test_peer_role_egress_blocks_leaked_route_and_attaches_clean_one`, `add_peer_with_role_installs_otc_terms_and_peer_roles` |
| Full leak-prevention scenario across three peers (mirrors the 2019 Verizon/Allegheny/Cloudflare incident shape) | `src/daemon/peering.rs` | ✅ | `test_route_leak_prevented_across_two_provider_peers` |
| `peer_roles`/`remove_peer` lifecycle keeps Role config consistent across dynamic add/remove | `src/daemon/peer.rs` | ✅ | `add_peer_with_role_installs_otc_terms_and_peer_roles`, `remove_peer_clears_peer_roles` |
| Ingress: `PathAttribute::OnlyToCustomer` extracted into `Route.otc`, both v4 and v6 | `src/daemon/route.rs` | ✅ | `test_ipv6_ingress_otc_extraction_and_leak_rejection` (v6); the route-leak tests above (v4) |
| Egress: `Route.otc` re-emitted as `PathAttribute::OnlyToCustomer`, both v4 and v6 | `src/outbound.rs` | ✅ | `test_route_leak_prevented_across_two_provider_peers` (asserts the wire attribute) |
| OTC egress terms (propagation-block + attach-if-absent) actually enforced for IPv6, not just IPv4 — `propagate_prefix_v6` now evaluates `export_policies_v6` the same way `propagate_prefix` evaluates `export_policies` | `src/outbound.rs`, `src/daemon/state.rs`, `src/daemon/peering.rs`, `src/daemon/policy.rs` | ✅ | `test_ipv6_egress_otc_block_and_attach` |
| Configured/negotiated Role exposed via gRPC `PeerState.configured_role`/`negotiated_role` | `src/grpc.rs` | ✅ | `test_build_peer_state_includes_configured_and_negotiated_role`, `test_build_peer_state_role_absent_by_default` |
| Real e2e proof: a route pre-carrying OTC from a peer configured `role = "provider"` is rejected; a clean route is accepted | `tools/ironbgp-e2e/tests/role.rs` | ✅ | `leaked_route_is_rejected_clean_route_is_accepted` |
| `set_import_default`/`set_export_default` (gRPC `PolicyService`) preserve installed OTC terms | `src/daemon/policy.rs`, `crates/ironbgp-policy/src/term.rs` `Policy::set_default` | ✅ | `test_set_import_and_export_default_preserve_otc_terms` (OTC); `test_set_import_default_preserves_rpki_rov_term` (same code path, the pre-existing RFC 6811 exposure) |
| RFC 9234 §5 with an RFC 5065 confederation: an OTC added on egress from the confederation is the AS Confederation Identifier; toward a member it is our Member-AS Number (RFC 5065 §4) | `src/daemon/peering.rs` `base_export_policy` (startup and `AddPeer`) | ✅ | Fixed 2026-12-12 (it was the Member-AS toward every peer). `otc_added_toward_an_external_customer_is_the_confederation_identifier`, `otc_added_toward_an_external_peer_is_the_confederation_identifier`, `otc_added_toward_a_member_is_the_member_as`, `otc_toward_an_added_external_customer_is_the_confederation_identifier`; e2e `role_confederation.rs::otc_leaving_the_confederation_is_the_identifier_and_frr_accepts_it` (FRR's ingress rule 2 as the oracle) |
| RFC 9234 §5: "on egress from the AS Confederation, an UPDATE MUST NOT contain an OTC Attribute with a value corresponding to any Member-AS Number other than the AS Confederation Identifier"; the OTC may not be changed, so such a route is not sent outside the confederation. Member-AS Numbers known: ours and those in the route's `AS_CONFED_*` segments (every member that adds an OTC is on the path); ironbgpd has no list of other members | `src/outbound.rs` `member_as_otc` (in `finish_export`, after policy, not operator-modifiable) | ✅ | `a_route_with_a_member_otc_does_not_leave_the_confederation`, `an_otc_we_add_from_a_member_does_not_leave_the_confederation`, `a_route_with_the_identifier_or_an_external_otc_leaves_unchanged`, `a_member_otc_still_reaches_another_member`; e2e `a_member_otc_route_does_not_leave_the_confederation` |
| Routes dropped by RFC 9234 §5 are counted per peer and family and logged (first, then a summary per 60 s): `ironbgpd_bgp_otc_leak_rejected_total{peer, afi}` (ingress 1/2, including a BLACKHOLE request refused as a leak), `ironbgpd_bgp_otc_egress_blocked_total{peer, afi, reason="member_as"}` (confederation egress; egress 2 is a policy rejection and not counted, since export policy also runs for read-only queries) | `src/otc_drops.rs` | ✅ | `an_external_peer_otc_other_than_its_as_is_a_counted_leak`, `a_member_peer_otc_is_checked_against_its_member_as`, `any_otc_from_an_external_customer_is_a_counted_leak`, `a_leaked_blackhole_request_is_a_counted_leak`, `a_route_with_a_member_otc_does_not_leave_the_confederation`, `otc_drops::tests::*` (limiter) |
| Role/OTC application is gated on `is_ebgp` — never applied to an iBGP peer even if `role` is misconfigured, both static and dynamic peers | `src/daemon/peering.rs` `effective_role`, `src/daemon/peer.rs` | ✅ | `test_effective_role_none_when_unconfigured`, `test_effective_role_returns_role_for_ebgp_peer`, `test_effective_role_none_for_ibgp_peer_even_when_configured` (the helper itself); `test_role_ignored_for_ibgp_peer`, `add_peer_ignores_role_for_ibgp_peer` (downstream effect, static and dynamic peers) |

**Deferred:**
- Strict mode (reject when only one side advertises Role) — the RFC makes this
  optional and non-default; tracked as a non-blocking follow-up in `TODO.md`.
- The e2e proof uses a custom mock BGP peer (`tools/ironbgp-e2e/src/bin/mock_bgp_peer.rs`)
  rather than FRR. FRR 8.4.4 (the version pinned in `Dockerfile.frr`) does fully
  support RFC 9234 (`neighbor <addr> local-role <role>`, confirmed directly against
  the built test image), but a well-behaved, RFC-9234-conformant router will never
  produce a genuine leak by construction — role-pair validation at OPEN time makes
  it structurally impossible for two correctly configured routers to leak between
  each other. Reproducing a real leak over the wire requires a peer willing to send
  one on purpose, which is what the mock peer is for.

**Correctness re-verification (2026-07-02):** independently re-checked the OTC
ingress/egress role mapping against the RFC 9234 datatracker text directly (not
from memory of this feature's own earlier development) — confirmed correct,
including the Peer role's symmetric handling (ingress-attach, egress-attach-if-
absent, and egress-block-if-present all apply simultaneously to a Peer session).
Also ran both `ironbgp-fuzz` targets that decode the grown `Capability`/
`PathAttribute` enums (`session_framing`, `session_message`) for 60s each
(~10M executions apiece) — clean, no crashes. This was called for in the original
implementation plan but not actually executed until this reflection pass.

**Two real bugs found and fixed in this same pass (2026-07-02):**
1. `set_import_default`/`set_export_default` used to fully replace the peer's
   `Policy`, silently discarding installed OTC terms (and, it turns out, the
   pre-existing RFC 6811 ROV term too — same code path) with no warning. Proved
   with a throwaway reproduction before fixing: term count dropped from 1 to 0
   after a single `set_import_default` call. Fixed by adding
   `Policy::set_default` (changes only the default action) and using it instead
   of `Policy::new(action)` in both handlers. See `crates/ironbgp-rpki/RFC.md`'s
   RFC 6811 section for the shared ROV-side writeup.
2. Role/OTC application had no eBGP guard, despite the plan's own Non-goals
   section calling for one — confirmed by direct code inspection (no
   `is_ebgp`/`PeerType::External` check anywhere near the `role` handling).
   An operator who set `role` on an iBGP peer would get `Capability::Role` sent
   in OPEN and OTC leak-detection applied to iBGP-learned routes, which could
   incorrectly reject a route that legitimately carries OTC from its original
   eBGP ingestion elsewhere in the network. Fixed by gating `role` on `is_ebgp`.

**Performance:** re-benchmarked `ironbgp-rib`'s `outbound_pipeline` suite
against a clean `main` checkout in an isolated `git worktree` (the most directly
relevant benchmark, since it exercises the OTC egress-attribute emission added
by this feature) — all six size/scenario combinations landed within ~1-2% of
`main`, i.e. noise, not a regression. `select_best` and `loc_rib_insert` showed
the same "no change"/"within noise" result via Criterion's own before/after
comparison. Matches the architectural expectation: OTC storage is lazily
allocated on `RareAttrs` and adds only O(1) checks on the hot path.

---

## RFC 5065 — AS Confederations for BGP (Full Member-AS Support)

**Owns:** Confederation config schema (`DaemonConfig.confederation_id`,
`PeerConfig.confederation_member`, `effective_confederation_member`);
threading `confederation_member`/`confederation_id` into every session
classification and spawn call site; `public_as` resolution
(`confederation_id.unwrap_or(local_as)`) and threading it through the
outbound pipeline; the MED/RR-metadata attribute-stripping split for
`ConfedMember` peers; the RFC 5065 §5 malformed-AS_PATH import checks and
the extended (confederation-ID-aware) loop detection; gRPC/proto surface.  
**Boundary:** AS_PATH segment types, `strip_confed_segments()`,
`prepend_confed()`, and `PeerType::ConfedMember` live in `ironbgp-types`.
Best-path preference (`ConfedMember` ties with `Internal`), split-horizon,
and `prepare_outbound`/`prepare_outbound_v6`'s per-peer-type AS_PATH/
NEXT_HOP/LOCAL_PREF transform live in `ironbgp-rib`. The **authoritative**
`PeerType` classification for live Established sessions is in
`ironbgp-session`'s FSM (`FsmConfig.confederation_member` /
`Fsm::build_session_info`) — see that crate's `RFC.md`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc5065

Prior to this work, RFC 5065 support was pass-through/interop only:
correctly stripping confederation segments from routes relayed from someone
else's confederation, but with zero representation for *originating or
relaying as an actual confederation Member-AS* — `PeerType` had only
`Internal`/`External`/`Local`, and there was no confederation config schema
at all. Flagged as "significant, architectural, not a quick fix" by
`RFC_AUDIT.md`'s 2026-07-16 audit-the-audit finding and filed as its own
initiative (`TODO.md` task #128) rather than folded into the smaller RFC
4271/9234/1997 fixes shipped earlier. Full Member-AS support shipped
2026-08-04 (`feature/rfc5065-confederation-member-support`).

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `DaemonConfig.confederation_id` / `PeerConfig.confederation_member` config schema | `src/config.rs` | ✅ | `sidecar_round_trips_all_fields` |
| `config_peer_type` classifies `ConfedMember` when `confed_member` is set and AS numbers differ; `local_as == remote_as` still wins first (matches BIRD's `is_internal` precedence) | `src/daemon/peering.rs` | ✅ | `test_config_peer_type_confed_member`, `test_config_peer_type_same_as_wins_over_confed_member`, `prop_config_peer_type_internal_iff_equal` |
| `effective_confederation_member` degrades gracefully (warns, treats as plain eBGP) when `confederation_member` is set but `confederation_id` isn't — mirrors `effective_role`'s shape | `src/daemon/peering.rs` | ✅ | (exercised via `add_peer`/session-spawn call sites; no separate config-abort path exists in this codebase for per-peer misconfiguration, matching `effective_role`'s precedent) |
| `confederation_id` threaded through `RibSnapshot`/`DaemonState::new`/`SpawnConfig`/`SessionConfig` to every classification and session-spawn site — the critical fix for the two-place `PeerType` classification gap (FSM for live sessions, `config_peer_type` for pre-Established/post-disconnect) | `src/daemon/state.rs`, `src/daemon/bootstrap.rs`, `src/daemon/peering.rs`, `src/daemon/peer.rs`, `src/daemon/capabilities.rs` | ✅ | Full 726-test suite; see `crates/ironbgp-session/RFC.md` for the FSM half |
| `public_as` (`confederation_id.unwrap_or(local_as)`, but see the correction below — resolved via `effective_session_as`, not a bare `unwrap_or`, once `PeerType` is known) resolved once per propagation site and threaded through `propagate_prefix`/`propagate_prefix_v6` to `prepare_outbound`/`prepare_outbound_v6` | `src/outbound.rs`, `src/daemon/route.rs`, `src/daemon/policy.rs`, `src/daemon/deferral.rs`, `src/daemon/peer.rs`, `src/daemon/gr.rs` | ✅ | Full test suite (mechanical threading, same shape as the `deferred`-parameter PR) |
| OPEN message `my_as` and the `FourByteAsn` capability also carry `public_as` (Confederation Identifier for `External` peers, Member-AS Number for `Internal`/`ConfedMember`) — RFC 5065 §4 covers *all* transactions with a peer, not just AS_PATH | `src/daemon/bootstrap.rs`, `src/daemon/event_loop/session_control.rs`, `src/daemon/peering.rs` (`effective_session_as`, static spawn loop, reconnect capability refresh), `src/daemon/peer.rs` (dynamic `AddPeer`), `src/daemon/capabilities.rs` (`SpawnConfig::capabilities`), `crates/ironbgp-session/src/fsm/mod.rs` (`FsmConfig::public_as`, `make_open`) | ✅ | `test_effective_session_as_external_uses_confederation_id`, `test_effective_session_as_internal_uses_member_as`, `test_effective_session_as_confed_member_uses_member_as`, `test_effective_session_as_external_falls_back_to_local_as_when_unconfigured`, `ironbgp-session`'s `test_sent_open_uses_public_as_not_local_as` |
| MED not stripped for `ConfedMember` (RFC 5065 §5.2); ORIGINATOR_ID/CLUSTER_LIST still stripped for `ConfedMember` (deliberate — RR clusters are scoped to a single AS's internal topology; RFC 5065 is silent on the interaction, and letting RR metadata cross a Member-AS boundary risks cluster-ID collisions without serving RR's loop-prevention purpose) | `src/outbound.rs` `route_to_attributes`/`route_v6_to_attributes` | ✅ | `test_route_v6_to_attributes_ibgp_preserves_med`-style coverage extended to the `strip_med`/`strip_rr_metadata` split |
| AS4_PATH excludes AS_CONFED_SEQUENCE/AS_CONFED_SET (RFC 6793 §§3, 4.2.2) even though the downgraded wire AS_PATH correctly keeps them | `src/outbound.rs` `route_to_attributes`/`route_v6_to_attributes` (`ironbgp_types::As4Path`) | ✅ | `as4_path_excludes_confed_segments_for_two_byte_peer`, `test_route_v6_to_attributes_as4path_excludes_confed_segments`, `as4_path_content_in_both_builders` |
| e2e (2026-08-05, round 2, Codex follow-up review): the above was unit-tested only — nothing proved the real wire codec on both ends produces the expected split: a confed segment surviving the AS_PATH value toward a fellow `ConfedMember` peer (RFC 5065 §5.3) while AS4_PATH excludes it entirely | `tools/ironbgp-e2e/src/bin/mock_bgp_as4path_peer.rs`, `tools/ironbgp-e2e/tests/as4path_confed.rs` | ✅ | `as4_path_excludes_confed_segment_while_wire_as_path_keeps_it` (a four-byte-ASN-capable confed-source sends AS_PATH = [AS_CONFED_SEQUENCE, 4-byte ASN]; a fellow confed-member observer that hasn't negotiated `FourByteAsn` decodes ironbgpd's re-advertised UPDATE and confirms the confed segment survives alongside AS_TRANS substitution, while AS4_PATH carries the real ASN with the confed segment excluded). **Scope correction (2026-08-05, PR #52 review):** the observer's `two-byte-observer` role name refers to capability negotiation only — ironbgpd's AS_PATH encoder always writes 4 bytes per ASN regardless of negotiation (encode-side downgrade is implemented for AGGREGATOR only), so this test proves the logical AS_TRANS/AS4_PATH-split decision, not genuine two-octet-per-ASN wire interop; that remains an open gap (`TODO.md`) |
| LOCAL_PREF accept guard widened from `Internal`-only to `Internal \| ConfedMember` (RFC 4271 §5.1.5's confederation exception, RFC 5065 §5.2) | `src/daemon/route.rs` | ✅ | `test_local_pref_honored_from_confed_member_peer` |
| Loop detection (RFC 4271 §9.1.2) extended to also check the confederation ID, not just `local_as` (RFC 5065 §4) | `src/daemon/route.rs` | ✅ | `test_as_path_loop_detection_drops_confederation_id_in_path`, `test_as_path_loop_detection_confederation_id_absent_does_not_block` |
| e2e (2026-08-05, round 2, Codex follow-up review): the above was unit-tested only | `tools/ironbgp-e2e/src/bin/mock_bgp_fault_peer.rs` (`confederation-id-loop` scenario), `tools/ironbgp-e2e/tests/fault_injection.rs` | ✅ | `confederation_id_in_as_path_is_treated_as_loop_and_dropped` (a plain `External` peer sends a well-formed UPDATE whose AS_PATH contains the confederation identifier; asserts the route never reaches Loc-RIB while the session stays Established) |
| RFC 5065 §5 condition 1: confed segment from an `External` peer is malformed — treat-as-withdraw | `src/daemon/route.rs` | ✅ | `test_malformed_as_path_confed_segment_from_external_peer_is_treat_as_withdraw` |
| RFC 5065 §5 condition 2: an AS_PATH from a `ConfedMember` peer whose first segment is not `AS_CONFED_SEQUENCE` is malformed — treat-as-withdraw. Covers empty AS_PATH too (no exemption: an empty path has no first segment, so it cannot be `AS_CONFED_SEQUENCE`) | `src/daemon/route.rs` | ✅ | `test_malformed_as_path_confed_member_peer_missing_confed_sequence_is_treat_as_withdraw`, `test_malformed_as_path_empty_from_confed_member_peer_is_treat_as_withdraw`, `test_malformed_as_path_confed_member_peer_with_confed_sequence_first_is_accepted` (negative case) |
| Both §5 conditions are treat-as-withdraw, not session-reset (RFC 7606 §3(e)) | `src/daemon/route.rs` | ✅ | `test_malformed_as_path_confed_conditions_are_treat_as_withdraw_not_session_reset` |
| Exception: when the UPDATE has no reachable NLRI at all, treat-as-withdraw would be a no-op — RFC 7606 §5.2 requires session reset instead in that case | `src/daemon/route.rs` | ✅ | `test_malformed_as_path_confed_segment_from_external_peer_no_nlri_resets_session`, `test_malformed_as_path_confed_member_peer_missing_confed_sequence_no_nlri_resets_session`, `test_malformed_as_path_empty_from_confed_member_peer_no_nlri_resets_session` |
| gRPC `proto_peer_type()` includes `ConfedMember` (compiler-forced exhaustive match) | `src/grpc.rs` | ✅ | (compile-time guarantee) |

**End-to-end coverage (2026-08-05, `ironbgp-e2e`):** the requirement
table above is entirely `ironbgpd`-unit-test-level — hand-built
`UpdateMessage`/`Route` structs, no real wire codec, no real peer
implementation. Two gaps that unit tests structurally cannot close:

- Real confederation interop, not just unit-level correctness:
  `ConfederationHarness` (`tools/ironbgp-e2e/src/lib.rs`) stands up
  ironbgpd as a real confederation Member-AS against FRR (configured
  as a fellow Member-AS via FRR's own `bgp confederation identifier`/
  `bgp confederation peers` directives — FRR is confederation-aware,
  unlike a plain eBGP speaker, and its own outbound AS_PATH handling was
  never something this project's tests controlled) and a genuinely
  external GoBGP peer. `tools/ironbgp-e2e/tests/confederation.rs`'s tests
  confirm both sessions establish with the correct visible AS (the
  external GoBGP peer's config expects the confederation identifier in
  ironbgpd's OPEN, not the Member-AS — a `public_as` regression would
  make that specific session fail to establish while the FRR session
  still came up fine), a route from FRR crosses to the external peer with
  confed segments fully stripped (checked against real `gobgp global rib`
  output), a route from the external peer crosses to FRR with a
  prepended confederation segment (checked against real FRR `vtysh show
  bgp` output, which renders confederation segments in parentheses and
  marks the route `confed-external`), and — added 2026-08-05, round 2,
  Codex follow-up review, since the above only covered announcements —
  a withdrawal from the external peer removes the route from FRR's own
  RIB (`withdrawal_from_external_peer_propagates_to_confed_member`, via
  `ConfederationHarness::external_withdraw()` and the new
  `wait_for_frr_rib_withdrawn` helper) — and, added 2026-08-05, round 2,
  Codex follow-up review, the confederation-specific attribute exceptions
  themselves: LOCAL_PREF survives relay from FRR into ironbgpd's own
  Loc-RIB (`local_pref_survives_relay_from_confed_member`, RFC 5065 §5.2),
  NEXT_HOP toward FRR is left unchanged by default
  (extended into `route_from_external_relayed_to_confed_member_prepends_confed_sequence`,
  RFC 5065 §5.1), MED from the external peer survives relay to FRR
  (`med_is_preserved_when_relayed_to_confed_member`, via new
  `ConfederationHarness::external_announce_with_med` — RFC 5065 §5.2,
  unlike ironbgpd's own convention of stripping MED for plain
  `External` peers), and `NO_EXPORT_SUBCONFED` suppresses advertisement to
  FRR (`no_export_subconfed_suppresses_advertisement_to_confed_member`,
  via new `ConfederationHarness::external_announce_no_export_subconfed` —
  RFC 1997, unlike plain `NO_EXPORT` which does not block a fellow
  Member-AS peer).
- RFC 5065 §5's two malformed-AS_PATH conditions over a real BGP session:
  `mock_bgp_fault_peer` gained `rfc5065-confed-segment-with-nlri` and
  `rfc5065-confed-segment-no-nlri` scenarios (`tools/ironbgp-e2e/src/bin/
  mock_bgp_fault_peer.rs`), exercised by
  `rfc5065_confed_segment_with_nlri_treated_as_withdraw_session_stays_up`
  and `rfc5065_confed_segment_no_nlri_resets_session`
  (`tools/ironbgp-e2e/tests/fault_injection.rs`) — proving the real wire
  codec on both ends produces the same treat-as-withdraw/session-reset
  split the unit tests assert on hand-built messages.
- e2e (2026-08-05, round 2, Codex review): condition 1 above only
  exercised an ordinary `External` peer — condition 2 (a peer ironbgpd
  actually classifies as `ConfedMember`, sending an AS_PATH that doesn't
  lead with `AS_CONFED_SEQUENCE`) had no e2e coverage at all.
  `mock_bgp_fault_peer` gained
  `rfc5065-confed-member-wrong-first-segment-with-nlri` and
  `rfc5065-confed-member-wrong-first-segment-no-nlri` scenarios, exercised
  by `FaultInjectionHarness::new_confed_member` (ironbgpd configured
  with `confederation_id`, the fault peer marked `confederation_member =
  true`) via
  `rfc5065_confed_member_wrong_first_segment_with_nlri_treated_as_withdraw_session_stays_up`
  and `rfc5065_confed_member_wrong_first_segment_no_nlri_resets_session`.

Real-teeth verified: the confederation interop test was run with
`strip_confed_segments()` temporarily disabled in `ironbgp-rib`'s
`prepare_outbound` (confirmed it failed — the malformed export never
even reached the external GoBGP peer, since GoBGP itself won't accept
it), restored and reran green; the two fault-injection scenarios were
verified the same way against `daemon/route.rs`'s RFC 5065 §5 check. The
four confederation-attribute assertions (2026-08-05) were each real-teeth
verified independently: LOCAL_PREF by narrowing `daemon/route.rs`'s accept
guard back to `Internal`-only; NEXT_HOP by removing the `next_hop_self`
gate on `prepare_outbound`'s `ConfedMember` branch so it always rewrote;
MED by widening `outbound.rs`'s `strip_med` to include `ConfedMember`; and
`NO_EXPORT_SUBCONFED` by narrowing `is_export_suppressed`'s check back to
`External`-only — each confirmed to fail for the stated reason, then
reverted to a clean (`git diff --stat`-empty) state and reconfirmed green.
The MED assertion needed a second iteration: an initial bare
`route.contains("50")` false-positived against the broken code because
the external peer's own AS number (65099) contains "50" as a substring;
fixed by matching the literal `"metric 50"` FRR renders for the actual
attribute, re-verified RED then GREEN against the corrected assertion.

**Treat-as-withdraw, not session-reset, for RFC 5065 §5 (corrected
2026-08-05 after external code review; see `CHANGELOG.md`):** this section
originally implemented literal session-reset, reasoning that RFC 5065 §5's
citation of RFC 4271 §6.3 was unamended because RFC 5065 is absent from RFC
7606's formal "Updates: 1997, 4271, 4360, 4456, 4760, 5543, 5701, 6368"
header. That reasoning was wrong: RFC 7606 §3 states "This specification
amends Section 6.3 of [RFC4271]" and its §3(e) says "Treat-as-withdraw MUST
be used for the cases that specify a session reset and involve any of the
attributes ORIGIN, AS_PATH, NEXT_HOP, MULTI_EXIT_DISC, or LOCAL_PREF." RFC
5065 §5 doesn't hard-code session-reset itself — it delegates to "the
procedures of [BGP-4], Section 6.3" by reference, and both of its
conditions specify a session reset involving AS_PATH. Since RFC 7606 §3
directly rewrites the referenced procedure's text (not merely the
originating RFC 4271 document), the amendment applies via the reference,
regardless of whether RFC 5065 itself appears in the formal "Updates:"
list — that list names documents whose own text RFC 7606 edits, not every
document that cites RFC 4271 §6.3. The one exception, RFC 7606 §3(j)/§5.2
(session reset when NLRI wasn't successfully parsed), is preserved two
ways: gating the RFC 5065 §5 checks on `notification.is_none()` so an
already-decided §5.2 session-reset (from the earlier missing-mandatory-
attribute block) wins, **and** — found in a follow-up review pass
2026-08-05 — branching *within* the RFC 5065 §5 checks themselves on
`has_reachable_nlri_on_wire`. Treat-as-withdraw only has meaning when
there is announced NLRI to drain; on an UPDATE with a malformed AS_PATH
but zero reachable NLRI, draining an empty list is a silent no-op, which
is exactly the case RFC 7606 §5.2 forbids ("if any path attribute errors
are encountered in such an UPDATE message and if any encountered error
specifies an error-handling approach other than 'attribute discard', then
the 'session reset' approach MUST be used") — so that branch sends a
`MalformedAsPath` NOTIFICATION instead. BIRD's real source (fetched
directly) implements both conditions as withdraw-only, which — now
correctly derived from RFC text rather than from the formal Updates-list
heuristic alone — matches this project's implementation too (for the
has-reachable-NLRI case; BIRD's handling of the no-NLRI edge case was not
separately verified).

**Critical finding caught during planning, not implementation (see
`crates/ironbgp-session/RFC.md`'s RFC 5065 section for the fix):** `PeerType`
is classified in two independent places workspace-wide — this crate's
`config_peer_type` (authoritative only for the pre-Established/
post-disconnect windows) and `ironbgp-session`'s FSM
(`Fsm::build_session_info`, authoritative for every live Established
session). A design that extended only `config_peer_type` would have
shipped a daemon that classifies correctly while a peer is disconnected
and silently misclassifies every live confederation-member session as
plain `External` — caught by a dedicated design-review pass before any
code was written, independently re-verified by reading `fsm/mod.rs`
directly.

**Deferred:** RFC 5065 §4.1's "MAY include/prepend more than one
instance... controlled via local configuration" (SHOULD-level
repeat-prepend-count knob) — no existing precedent anywhere in this
codebase for a "prepend N times" config field. Filed as a follow-up
`TODO.md` item rather than folded into this already-large feature. Also
deferred: the gRPC `AddPeer` RPC does not yet expose a
`confederation_member` field, so dynamically-added peers cannot be
configured as confederation members (static config only, for now).

---

## Configuration validation (issue #234)

**Owns:** What an operator may configure, checked before the daemon starts and when a
peer is added. The wire behaviour each rule protects is in `ironbgp-session`.  
**Boundary:** `src/validation/` (pure rules and the filesystem port) and `src/preflight.rs`.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| RFC 6286 §2.1: the BGP Identifier is a 4-octet **non-zero** integer, so only `0.0.0.0` is refused (RFC 4271 §4.2's "valid IP host address" is relaxed) | `src/validation/daemon.rs` | ✅ | `only_a_zero_bgp_identifier_is_invalid` |
| RFC 6286 §2.2: equality with a peer's identifier is known only from its OPEN | `ironbgp-session` (`validate_open`) | n/a here | Checked on each OPEN (issue #99): see `crates/ironbgp-session/RFC.md` |
| RFC 4271 §4.2: "Hold Time MUST be either zero or at least three seconds", for the daemon default and each peer | `src/validation/daemon.rs` | ✅ | `hold_time_is_zero_or_at_least_three_everywhere` |
| RFC 4271 §8.2.2: ConnectRetryTimer "SHOULD be sufficiently large to allow TCP initialization"; a configured 0 is refused because the session would raise it | `src/validation/peer.rs` | ✅ | `connect_retry_time_of_zero_is_refused` |
| RFC 6793 §3: AS_TRANS (23456) is a placeholder, not an identity | `src/validation/asn.rs` | ✅ | `as_zero_and_as_trans_identify_no_speaker` |
| RFC 7300 §5: Last ASNs "SHOULD NOT" be treated as errors; a warning for the local AS is allowed | `src/validation/daemon.rs` | ✅ | `a_last_asn_is_a_warning_for_the_local_as_and_nothing_for_a_peer` |
| RFC 6996 / RFC 5398: private-use and documentation AS numbers are ordinary identities | `src/validation/asn.rs` | ✅ | `private_and_documentation_as_numbers_are_accepted` |
| RFC 4724 §3: Restart Time is 12 bits (clamped, so a warning) | `src/validation/daemon.rs` | ✅ | `a_restart_time_that_does_not_fit_twelve_bits_is_a_warning` |
| RFC 9234 §4: BGP Roles are for eBGP sessions | `src/validation/peer.rs` | ✅ | `a_role_on_an_ibgp_peer_conflicts` |
| RFC 4456 §4: route reflection is among IBGP peers | `src/validation/peer.rs` | ✅ | `a_route_reflector_client_must_be_internal` |
| RFC 5065 §4: Member-AS Number toward members, Confederation Identifier toward everyone else | `src/validation/peer.rs` | ✅ | `confederation_settings_must_agree_with_each_other` |
| RFC 5925 §8: a required TCP MD5 key must be enforced; it cannot be toward an IPv6 peer | `src/validation/peer.rs` | ✅ | `md5_toward_an_ipv6_peer_cannot_be_enforced`, `add_peer_applies_the_same_rules_as_the_config_file` |
| A peer address appears once, across the file and the sidecar (merged first; the file wins) | `src/validation/peer.rs`, `src/preflight.rs` | ✅ (ADR-015) | `a_peer_address_may_appear_only_once`, `a_peer_in_both_the_file_and_the_sidecar_is_one_peer_and_a_warning` |
| Nothing is bound, spawned or written before the verdict; `check` changes nothing | `src/preflight.rs`, `src/main.rs` | ✅ | `a_refused_start_binds_no_port`, `check_accepts_a_good_configuration_and_changes_nothing` |
