# RFC Requirements — ironbgp-session

This crate owns the **wire protocol layer**: message codec, framing, BGP FSM, and
transport. It reads bytes off the wire and produces structured events; it writes
structured messages back to bytes. It has no routing logic and no RIB state.

**Status key:** ✅ Implemented and tested | ⚠️ Partial — see notes | ❌ Not started  
**Verified by key:** `test_name` — unit test | `proptest` — property test | `interop:x` — GoBGP/BIRD interop | `—` — no automated verification

---

## RFC 4271 §4 — Message Formats

**Owns:** Encode and decode for all four BGP message types: OPEN, UPDATE, NOTIFICATION, KEEPALIVE, plus the common 19-byte header (16-byte marker, 2-byte length, 1-byte type).  
**Boundary:** Path attribute semantics (what the values mean) live in `ironbgp-types`.
Decision-making on received routes lives in `ironbgp-rib`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-4

| Requirement | File | Status | Verified by |
|---|---|---|---|
| 19-byte header: 16-byte all-ones marker, 2-byte length, 1-byte type | `src/message/` | ✅ | `test_header_roundtrip`, `test_header_bad_marker` |
| OPEN message encode/decode: version, my-as, hold-time, bgp-id, optional-params | `src/message/` | ✅ | `test_open_roundtrip`, `test_open_invalid_version`, interop:gobgp |
| §6.2: an OPEN optional parameter whose Parameter Type isn't recognized (only type 2, Capabilities, is understood) → NOTIFICATION(OPEN Error, Unsupported Optional Parameter) | `src/message/open.rs`, `src/transport/mod.rs` | ✅ | Fixed 2026-07-31 (`fix/rfc4271-unrecognized-optional-parameter-and-attribute`). `decode_capabilities` returns `CodecError::UnsupportedOptionalParameter`; `DecodeFailure::classify` maps it to the NOTIFICATION. Confirmed via direct RFC 5492 read that it doesn't revise this clause — RFC 5492's own Unsupported Capability subcode (7) is for a *recognized* Capabilities parameter carrying an unsupported capability, a distinct case. `test_unknown_opt_param_type_is_rejected`, `test_authentication_opt_param_type_1_is_rejected`, `test_unrecognized_opt_param_after_valid_capabilities_still_rejected`, `test_unsupported_optional_parameter_sends_open_message_notification` |
| UPDATE message encode/decode: withdrawn-routes, path-attributes, NLRI | `src/message/` | ✅ | `test_update_roundtrip`, `test_update_empty`, interop:gobgp |
| NOTIFICATION message encode/decode: error-code, error-subcode, data | `src/message/` | ✅ | `test_notification_roundtrip`, `test_notification_cease` |
| KEEPALIVE message encode/decode (header only, no body) | `src/message/` | ✅ | `test_keepalive_roundtrip` |
| Attribute flags: Optional, Transitive, Partial, Extended-Length — wire encode/decode round-trip | `src/message/` | ✅ | `test_attribute_flags_roundtrip`, `test_extended_length_attribute` |
| Attribute flags: reject a *received* attribute whose flags don't match what its type requires (well-known ⇒ Transitive=1; well-known/optional-non-transitive ⇒ Partial=0) — "Attribute Flags Error", UPDATE Message Error subcode 4 | `src/message/update.rs` | ✅ | Fixed 2026-07-17 (`fix/rfc7606-attribute-flags-cluster`), per RFC 7606 §3(c)'s revised remediation (treat-as-withdraw, not session reset; Optional/Transitive only, not Partial — see `RFC_AUDIT.md` §4.3/§3(c)). `expected_optional_transitive` gives the required flags per known type, checked in `decode_path_attributes` before value decode. `test_well_known_attribute_marked_optional_is_treat_as_withdraw`, `test_well_known_attribute_missing_transitive_bit_is_treat_as_withdraw`, `test_optional_transitive_attribute_marked_non_transitive_is_treat_as_withdraw`, `test_correct_flags_do_not_trigger_flags_conflict`, `test_unrecognized_optional_attribute_any_flags_no_conflict` |
| ORIGIN (type 1) encode/decode | `src/message/` | ✅ | `test_attr_origin_roundtrip` |
| AS_PATH (type 2) encode/decode with AS_SEQUENCE and AS_SET segments | `src/message/` | ✅ | `test_attr_aspath_roundtrip`, `test_attr_aspath_with_set` |
| NEXT_HOP (type 3) encode/decode | `src/message/` | ✅ | `test_attr_next_hop_roundtrip` |
| MULTI_EXIT_DISC (type 4) encode/decode | `src/message/` | ✅ | `test_attr_med_roundtrip` |
| LOCAL_PREF (type 5) encode/decode | `src/message/` | ✅ | `test_attr_local_pref_roundtrip` |
| ATOMIC_AGGREGATE (type 6) encode/decode | `src/message/` | ✅ | `test_attr_atomic_aggregate_roundtrip` |
| AGGREGATOR (type 7) encode/decode | `src/message/` | ✅ | `test_attr_aggregator_roundtrip` |
| COMMUNITY (type 8) encode/decode — RFC 1997 | `src/message/` | ✅ | `test_attr_community_roundtrip` |
| EXTENDED_COMMUNITIES (type 16) encode/decode — RFC 4360 | `src/message/` | ✅ | `test_attr_extended_community_roundtrip` |
| LARGE_COMMUNITY (type 32) encode/decode — RFC 8092 | `src/message/` | ✅ | `test_large_communities_roundtrip` |
| RFC 8092 §3: redundant large communities are silently removed on receipt, and a duplicate cannot be encoded | `src/message/update.rs` | ✅ | `tests/large_community_duplicates.rs` |
| RFC 8092 §6: a malformed LARGE_COMMUNITY (length not a non-zero multiple of 12) is handled as treat-as-withdraw | `src/message/update.rs` | ✅ | `rfc7606_7_a_malformed_length_is_treat_as_withdraw` |
| Unknown optional transitive attributes preserved in Partial flag | `src/message/` | ✅ | `test_unknown_optional_transitive_preserved` — codec round-trip only (decode a message, re-encode the *same* message object); the separate RIB-pipeline question of whether an unknown attribute survives being *relayed* through this router to a different peer is `ironbgp-rib`/`ironbgpd`'s concern, tracked in their own `RFC.md`s (fixed 2026-08-03, see `RFC_AUDIT.md` §5) |

**§4.1 padding rejection — fixed 2026-08-03** (`fix/rfc4271-message-padding-rejection`).
"Length field MUST have the smallest value required... padding of extra
data after the message is not allowed" was already enforced for KEEPALIVE
(`decode_with_limit_and_caps` checks `cur.remaining() != 0`) but not for
OPEN or ROUTE_REFRESH — their decoders stopped after reading known/
declared-length fields without confirming the cursor was empty, silently
discarding any trailing padding within the declared header Length. Both
arms now carry the identical check. UPDATE and NOTIFICATION remain
unaffected by design (their trailing fields are defined as "consume the
rest of the message" by the RFC itself). Checked RFC 7606 and RFC 8654
directly for an amendment to this clause — neither mentions padding.
`test_open_with_trailing_padding_is_error`,
`test_open_with_trailing_padding_after_capabilities_is_error`,
`test_route_refresh_with_trailing_padding_is_error`. See `RFC_AUDIT.md`
§4.1 for detail.

---

## RFC 4271 §6.1 — Message Header Error Handling

**Owns:** Sending the RFC-mandated NOTIFICATION before closing the connection when the
19-byte header itself is malformed (bad marker, bad length, unrecognized type) — distinct
from RFC 7606, which only governs attribute-level errors within an otherwise well-framed
UPDATE.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-6.1

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Bad marker (not all-ones) → NOTIFICATION(Message Header Error, Connection Not Synchronized) before close | `src/message/decode_failure.rs` | ✅ | `test_invalid_marker_sends_message_header_notification`; e2e:fault_injection `bad_marker_daemon_stays_healthy` |
| Bad length (outside 19..=4096, or inconsistent) → NOTIFICATION(Message Header Error, Bad Message Length), Data = erroneous length | `src/message/decode_failure.rs` | ✅ | `test_invalid_length_sends_message_header_notification_with_length_in_data`; e2e:fault_injection `bad_length_daemon_stays_healthy` |
| Unrecognized message type → NOTIFICATION(Message Header Error, Bad Message Type), Data = erroneous type | `src/message/decode_failure.rs` | ✅ | `test_unknown_message_type_sends_message_header_notification_with_type_in_data`; e2e:fault_injection `bad_type_daemon_stays_healthy` |
| A fault on one peer's connection must not affect any other peer's session (one `tokio::spawn`ed task per peer) | `src/transport/mod.rs` | ✅ | e2e:fault_injection — every scenario asserts the control peer stays Established throughout |

## RFC 4271 §6.2–§6.4 — Messages That Do Not Decode

**Owns:** What is sent, and how the session ends, when a message's body cannot be read
(issue #101). `DecodeFailure::classify` pairs the codec's error with the message it came
from; `FsmInput::DecodeFailed` chooses by state. An UPDATE with only malformed attributes
is RFC 7606's, below.
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-6

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §6.2 Unsupported Version Number, Data = the 2-octet fallback version (here 4) | `src/message/decode_failure.rs` | ✅ | `unsupported_version_is_answered_with_version_4` |
| §6.2: a recognized but malformed Optional Parameter (a short capability, or a length that overruns) → OPEN Message Error, subcode 0 | `src/message/decode_failure.rs` | ✅ | `malformed_capability_is_open_error_unspecific`, `truncated_optional_parameters_are_open_error_unspecific` |
| §6.1: a Length below an OPEN's (29) or UPDATE's (23) minimum → Bad Message Length with the Length. A ROUTE-REFRESH under 23 likewise (local choice, see RFC 2918) | `src/message/mod.rs` | ✅ | `short_open_is_bad_message_length`, `short_update_is_bad_message_length`, `short_route_refresh_is_bad_message_length`, `each_type_has_its_minimum_length` |
| §6.3 (RFC 7606 §3 (b)): Withdrawn Routes or Total Attribute Length past the message → Malformed Attribute List | `src/message/decode_failure.rs` | ✅ | `update_lengths_past_the_message_are_malformed_attribute_list` |
| §6.3, RFC 7606 §5.3: a syntactically incorrect NLRI or Withdrawn Routes field → Invalid Network Field | `src/message/decode_failure.rs` | ✅ | `syntactically_incorrect_nlri_is_invalid_network_field`, `prop_update_subcode_matches_the_rfc` |
| §6.4: a malformed NOTIFICATION is logged and not answered; the session ends as one that received a NOTIFICATION (RFC 4724 §4) | `src/message/decode_failure.rs`, `src/transport/mod.rs` | ✅ | `malformed_notification_is_not_answered`, `malformed_notification_ends_the_session_as_a_received_one`; daemon `truncated_notification_retains_only_with_the_n_bit` |
| §8.2.2 `OpenSent`/`OpenConfirm`: header and OPEN errors send their own NOTIFICATION; an UpdateMsgErr (Event 28) is an FSM Error | `src/fsm/mod.rs` | ✅ | `open_sent_replies`, `open_confirm_replies`, `undecodable_update_before_established_is_an_fsm_error`, `undecodable_open_in_open_confirm_is_an_open_error` |
| §8.2.2 Established: an undecodable UPDATE sends its UPDATE error; an undecodable OPEN (Event 22) is an FSM Error | `src/fsm/mod.rs` | ✅ | `established_replies`, `undecodable_open_in_established_is_an_fsm_error` |
| §8.2.2 Established lists a header error (Event 21) with the FSM Error events too | `src/fsm/mod.rs` | ⚠️ deliberate | §6.1's "MUST be indicated by sending the NOTIFICATION message with the Error Code Message Header Error" is followed instead |
| §6.2: a staged collision candidate is answered as a connection in `OpenSent` | `src/transport/mod.rs` | ✅ | `candidate_decode_errors_are_answered_as_in_open_sent` |

---

## RFC 4271 §8 — BGP Finite State Machine

**Owns:** The full 6-state FSM (Idle → Connect → Active → OpenSent → OpenConfirm → Established), timer logic (ConnectRetry, Hold, Keepalive), and event dispatch.  
**Boundary:** Connection collision coordination (choosing which session to drop when two
peers simultaneously open) involves `ironbgpd` as the authority on which session to
keep.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4271#section-8

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Idle → Connect on Start event | `src/fsm/mod.rs` | ✅ | `test_manual_start_enters_connect` |
| Connect → OpenSent on TCP connection established | `src/fsm/mod.rs` | ✅ | `test_tcp_connected_sends_open`, interop:gobgp, interop:bird |
| OpenSent → OpenConfirm on valid OPEN received | `src/fsm/mod.rs` | ✅ | `test_receive_open_sends_keepalive_enters_open_confirm`, interop:gobgp, interop:bird |
| OpenConfirm → Established on KEEPALIVE received | `src/fsm/mod.rs` | ✅ | `test_receive_keepalive_enters_established`, interop:gobgp, interop:bird |
| `SessionTerminated` is emitted only for a session that reached Established: no failure in Connect, Active, OpenSent or OpenConfirm reports one, and each still schedules a restart (the IdleHoldTimer on the way to Idle, the ConnectRetryTimer on the way to Active). RFC 4724 §4.2 bounds a Graceful Restart peer's retained routes by "If the session does not get re-established within the "Restart Time""; RFC 8538 §2 applies new parameters "once the session has transitioned into ESTABLISHED state" — **fixed 2026-12-02 (issue #218)**: a NOTIFICATION or TCP failure in OpenConfirm reported one, carrying the previous session's reason | `src/fsm/mod.rs` (`on_open_confirm`) | ✅ | `no_failure_before_established_reports_a_terminated_session`, `test_notification_in_open_confirm_drops_the_connection_without_terminating_a_session`, `test_tcp_failed_in_open_confirm_drops_the_connection_without_terminating_a_session`; daemon end to end: `ironbgpd` `daemon::gr_handshake_failure_tests` |
| Any state → Idle on Hold Timer expiry | `src/fsm/mod.rs` | ✅ | `test_hold_timer_expired_in_established`, `test_hold_timer_expired_in_open_sent` |
| Hold Timer expiry (OpenSent/OpenConfirm/Established) schedules automatic reconnect via the IdleHoldTimer | `src/fsm/mod.rs` | ✅ | `test_hold_timer_expired_in_open_sent`, `test_hold_timer_expired_in_open_confirm`, `test_hold_timer_expired_in_established`; e2e:fault_injection `mid_session_tcp_reset_recovers_cleanly` |
| §8.2.2 `ManualStop`, and a stop carrying a NOTIFICATION (`NotificationToSend`), end in Idle from every state with no reconnect, cancelling one already pending | `src/fsm/mod.rs`, `src/transport/mod.rs` | ✅ | `stopped_session_stays_down`, `administrative_notification_stays_down`, `stop_while_a_retry_is_pending_cancels_it`, `test_notification_to_send_stops_every_state`, `notification_before_established_stops_the_session` |
| A stop with **no** NOTIFICATION (`FsmInput::CloseWithoutNotification`, issue #340). RFC 4271 has no such event: it is §8.2.2's `ManualStop` (Event 2) without "sends the NOTIFICATION message with a Cease". From every state it stops the timers that state runs (ConnectRetryTimer in Connect/Active; HoldTimer in OpenSent; HoldTimer and KeepaliveTimer in OpenConfirm/Established; the RFC 9687 SendHoldTimer on leaving Established; a pending IdleHoldTimer in Idle), drops the connection, emits `SessionTerminated` only from Established, ends in Idle and starts nothing; a staged collision candidate is closed without one too. The peer sees Event 18 (`TcpConnectionFails`), on which RFC 4724 §4.2/§5 has a Graceful Restart Receiving Speaker retain our routes. Departs from RFC 4486 §4's SHOULD (Cease / Administrative Shutdown) on purpose, and only through `SessionCommand::StopForRestart` (next section) | `src/fsm/mod.rs`, `src/transport/mod.rs` | ✅ | `fsm::stop_for_restart_tests::in_established_the_connection_closes_without_a_notification`, `in_every_other_state_it_stops_without_a_notification`, `only_a_manual_start_brings_it_back`; over TCP `tests/stop_for_restart.rs` |
| §8.1.1 automatic restart (local policy): a rejected OPEN (§6.2), a Finite State Machine Error in `OpenSent`, `OpenConfirm` or Established (RFC 6608 §4), and an UPDATE received in Connect or Active leave Idle with the IdleHoldTimer running, like every other teardown the caller did not ask for (issue #164) | `src/fsm/mod.rs` | ✅ | `every_rejected_open_but_unsupported_capability_is_retried`, `fsm_errors_notify_clean_up_and_retry`, `stop_and_notification_cancel_the_retry_left_by_an_error`, `every_automatic_teardown_to_idle_starts_the_idle_hold_timer`; real-TCP `tests/error_recovery.rs` |
| §8.1.1 `IdleHoldTime` / §8.1.3 Event 13 `IdleHoldTimer_Expires`: "IdleHoldTime specifies the length of time the BGP peer is held in the Idle state prior to allowing the next automatic restart." Every automatic restart waits in Idle on the IdleHoldTimer, 1 s by default (`SessionConfig::idle_hold`), and its expiry is an AutomaticStart into Connect (§8.2.2 Idle: "starts the ConnectRetryTimer with the initial value, initiates a TCP connection"). **Fixed 2026-12-03 (issue #108)**: the restart waited the 120 s `ConnectRetryTime` | `src/fsm/mod.rs`, `src/fsm/idle_hold.rs`, `src/transport/mod.rs` | ✅ | `idle_hold_expiry_starts_the_session_in_connect`, `manual_start_in_idle_cancels_a_pending_idle_hold`, `idle_hold_expiry_outside_idle_is_ignored`, `stops_start_no_idle_hold_timer`; real-TCP `lost_session_redials_after_the_idle_hold_with_default_timers` (fails on the previous code) |
| §8.2.2 Idle: "Any other event (Events 9-12, 15-28) received in the Idle state does not cause change in the state of the local system." The ConnectRetryTimer is never left running in Idle, and its expiry there is ignored; Connect and Active stop it on the way to Idle ("if the ConnectRetryTimer is running, stops and resets the ConnectRetryTimer") | `src/fsm/mod.rs` | ✅ | `rfc4271_8_2_2_idle_ignores_connect_retry_expiry` (the previous code restarted on it), `every_automatic_teardown_to_idle_starts_the_idle_hold_timer` |
| §8.1.1 `DampPeerOscillations` (optional): "An example of DampPeerOscillations logic is an increase of the IdleHoldTime value if a BGP peer oscillates connectivity (connected/disconnected) repeatedly within a time period." Each restart after a session that lasted under 60 s, or never established, doubles the hold up to `IdleHoldPolicy::max` (60 s by default); a `ManualStart` or a session that stays up 60 s resets it | `src/fsm/idle_hold.rs`, `src/transport/mod.rs` | ✅ | `repeated_failures_double_the_hold_up_to_the_maximum`, `a_stable_session_resets_damping_and_a_short_one_does_not`, `defaults_are_prompt_and_bounded`; real-TCP `a_peer_that_keeps_failing_is_damped` |
| RFC 5492 §3: after rejecting a peer for a missing required capability, "such peering SHOULD NOT be re-established automatically" | `src/fsm/mod.rs` `restarts_after_rejecting_open` | ✅ | `rfc5492_3_unsupported_capability_is_not_retried`. Applies to the side that sends the NOTIFICATION; receiving one is retried like any NOTIFICATION |
| §8.2.2: the ConnectRetryTimer value "SHOULD be sufficiently large to allow TCP initialization"; never shorter than 1 s, and neither is the IdleHoldTime, so repeated invalid input cannot become a busy loop | `src/transport/mod.rs` `MIN_CONNECT_RETRY_TIME`, `src/fsm/idle_hold.rs` `MIN_IDLE_HOLD_TIME` | ✅ | `zero_retry_time_does_not_spin_on_a_rejected_open`, `zero_retry_time_does_not_spin_on_header_errors`, `zero_retry_time_does_not_spin_on_notifications` |
| §8.1.2 Event 8 `AutomaticStop`: send the NOTIFICATION, go to Idle, restart after the IdleHoldTimer (restart timing is local policy, §8.1.1). Applied in Established only; ignored in other states, though §8.2.2 also acts on it in Connect through OpenConfirm | `src/fsm/mod.rs`, `src/transport/mod.rs` | ⚠️ | `test_established_automatic_stop_schedules_reconnect`, `test_idle_ignores_automatic_stop`, `automatic_stop_reconnects` |
| §8.2.2 Idle refuses incoming connections | `src/transport/mod.rs` | ✅ | `inbound_connection_in_idle_is_closed`; issue #108: `a_redial_during_the_idle_hold_is_refused_promptly` (closed at once, and the session reaches the peer after the hold) |
| §8.2.2 Connect/Active Event 17: an inbound connection adopted while the session's own dial is in flight stays the session's connection. The dial is not abandoned: when it completes later (Event 16) in `OpenSent`/`OpenConfirm` it is "tracked per Connection Collision processing (Section 6.8)" as a staged candidate; in Established §6.8 closes it. A late dial failure is not Event 18 for the adopted connection, so it never sends the session to Active. Previously the late dial silently replaced the adopted connection, which had already sent our OPEN, or its failure moved the session to Active (issue #364) | `src/transport/mod.rs` (`handle_dial_result`) | ✅ | Fixed (issue #364). `late_dial_success_in_connect_keeps_the_inbound_connection`, `late_dial_failure_in_connect_keeps_the_inbound_connection`, `late_dial_success_in_established_is_closed`, `late_dial_failure_in_established_is_ignored` (`src/transport/late_dial_tests.rs`) |
| §6.8: "retain only the connection initiated by the BGP speaker with the higher-valued BGP Identifier" (with equal identifiers, the larger AS number: RFC 6286 §2.3, see below), also when the new connection is the session's own late dial (kept when local > remote) rather than one the peer initiated (kept when remote > local). A losing late dial had our OPEN when it was staged, so, like any losing candidate, it gets Cease / Connection Collision Resolution (RFC 4486 §4) before it is closed; a losing adopted connection gets the same | `src/transport/mod.rs` (`candidate_wins_collision`) | ✅ | Issue #364. `late_dial_loses_the_collision_to_a_higher_id_peer`, `late_dial_wins_the_collision_against_a_lower_id_peer`, `collision_keeps_the_connection_initiated_by_the_higher_id` |
| §8.2.1 "For each incoming connection, a state machine MUST be instantiated" ("Each FSM corresponds to exactly one TCP connection"), and §8.2.2 Connect/Active Event 16/17 "sends an OPEN message to its peer": every §6.8 collision candidate (inbound, or our own late dial) is sent our OPEN when it is staged, so §6.8 can run "Upon receipt of an OPEN message" on both connections. Previously candidates stayed silent until adopted, and two speakers that each held the other's connection as a candidate (after adopting inbound first, or after their own dials completed first) waited on each other until the 240 s `OpenSent` hold timer expired (issue #366, and the Codex review of #365). An adopted candidate is not sent a second OPEN. One that is not kept gets a NOTIFICATION now that it has our OPEN: Cease / Connection Collision Resolution when it loses §6.8 (including §6.8's Established rule), Cease / Connection Rejected (RFC 4486 §4) when it is not a collision (not a reversed pair, or another BGP Identifier), the stop's NOTIFICATION on a deliberate teardown, Hold Timer Expired (§8.2.2 `OpenSent` Event 10) when its OPEN never arrives, and an `OpenSent` FSM error (RFC 6608 §4) when its first message is not an OPEN. A candidate whose primary fails before its OPEN arrives is adopted, not rejected (§6.8: "a connection collision cannot be detected with connections that are in Idle, Connect, or Active states"). When the primary's failure leaves the session in Idle, which ignores Events 17 and 19, the session leaves Idle by Event 5 (`AutomaticStart_with_PassiveTcpEstablishment`, into Active) if an automatic restart is pending, takes the candidate and is Established only on its KEEPALIVE; a held-down session refuses it with Cease / Connection Rejected (issue #165, ADR-063; `src/transport/candidate_idle_tests.rs`). An RFC 4724 §4.2 GR-reconnect candidate (staged in Established) stays silent until adopted: its OPEN is built from the reconnect capabilities only when the FSM restarts, and its peer holds the connection as its primary, so it cannot deadlock | `src/transport/mod.rs` (`stage_collision_candidate`, `close_candidate`, `try_resolve_pending_candidate`), `src/fsm/mod.rs` (`current_open`) | ✅ | Fixed (issue #366). `two_sessions_that_adopt_inbound_first_both_establish`, `two_sessions_whose_dials_complete_first_both_establish` (two real sessions over crossed loopback connections, `src/transport/late_dial_tests.rs`), `test_collision_candidate_whose_primary_died_before_its_open_is_adopted`; the candidate assertions in `late_dial_tests.rs` and the `test_collision_candidate_*` tests in `src/transport/mod.rs` |
| §8.2.2 Connect Event 9: "drops the TCP connection" and "initiates a TCP connection". A dial still in flight is aborted when the retry starts its own | `src/transport/mod.rs` | ✅ | Issue #364. `connect_retry_abandons_the_previous_dial` |
| Keepalive timer fires at ⌊hold-time / 3⌋ seconds | `src/fsm/mod.rs` | ✅ | `test_keepalive_interval_is_third_of_hold_time` |
| NOTIFICATION sent before session close | `src/fsm/mod.rs` | ✅ | `test_bad_peer_as_sends_notification`, `test_unacceptable_hold_time_sends_notification` |
| §8.2.2 Events 9–11: expired timers are serviced however much input is ready, whether or not the peer reads and whether or not events are consumed (issue #102) | `src/transport/mod.rs`, `src/transport/schedule.rs` | ✅ | `overdue_keepalive_is_sent_while_updates_stay_ready`, `hold_timer_expires_under_a_flood_of_non_restarting_messages`, `overdue_connect_retry_is_serviced_while_commands_stay_ready`, `hold_timer_runs_while_a_write_is_blocked`, `keepalives_continue_while_the_event_channel_is_full`, `silent_peer_is_timed_out_while_the_event_channel_is_full`; `every_overdue_timer_is_serviced_within_a_bounded_number_of_turns`, `any_interleaving_stays_up_and_converges` (properties) |
| §8.2.2 Established: sending a KEEPALIVE or UPDATE restarts the KeepaliveTimer | `src/transport/mod.rs` | ✅ | `sending_an_update_restarts_the_keepalive_timer` |
| §4.4: KEEPALIVEs often enough not to expire the peer's HoldTimer, under load | `src/transport/mod.rs` | ✅ | `flooded_and_control_sessions_both_keep_cadence`, `any_interleaving_stays_up_and_converges` |
| §8.2.2: a stop takes effect while writes are blocked or events are not being consumed | `src/transport/mod.rs` | ✅ | `terminated_is_emitted_when_the_notification_cannot_be_written`, `stop_takes_effect_while_a_write_is_blocked`, `stop_takes_effect_while_the_event_channel_is_full` |
| §10: jitter SHOULD be applied to the KeepaliveTimer and ConnectRetryTimer | — | ❌ | — see `TODO.md` |
| §8.2.2 a teardown completes (routes deleted, state Idle, any restart scheduled) when the NOTIFICATION cannot be written | `src/transport/mod.rs` | ✅ | `failed_notification_write_on_automatic_stop_still_terminates_and_reconnects`, `failed_notification_write_on_hold_expiry_still_terminates_and_reconnects`, `failed_notification_write_on_stop_still_terminates_and_stays_down`, `failed_notification_write_in_open_sent_still_reconnects` |
| Hold time of 0 disables hold timer and keepalive | `src/fsm/mod.rs` | ✅ | `test_hold_time_zero_disables_timers` |
| §8.1 ConnectRetry timer is configurable (`SessionConfig.connect_retry_time`); FSM respects value from transport layer | `src/transport/mod.rs` | ✅ | `DEFAULT_CONNECT_RETRY_TIME` constant; exercised by `gr_phase2_eor_prunes_stale_routes_not_refreshed_by_peer` (2 s config) |
| §8.2.2 Events 27/28 (`UpdateMsg`/`UpdateMsgErr`) are handled by *state* before any RFC 7606 recovery: Idle ignores; Connect/Active stop the ConnectRetryTimer, drop TCP, → Idle with the IdleHoldTimer; OpenSent/OpenConfirm send Finite State Machine Error (RFC 6608 subcode 1/2, Data = the 1-octet type of the unexpected message, 2 for UPDATE per §4), drop TCP, → Idle — for a normal UPDATE *and* every malformed-UPDATE outcome (session reset, treat-as-withdraw, attribute discard); no route event leaves the session before Established | `src/fsm/mod.rs`, `src/fsm/recovery.rs`, `src/transport/mod.rs` | ✅ | Fixed (issue #98). `rfc4271_8_2_2_idle_ignores_update_and_every_malformed_recovery_outcome`, `rfc4271_8_2_2_connect_and_active_drop_to_idle_on_update_and_every_malformed_outcome`, `rfc4271_8_2_2_open_sent_sends_fsm_error_for_update_and_every_malformed_outcome`, `rfc4271_8_2_2_open_confirm_sends_fsm_error_for_update_and_every_malformed_outcome`, `rfc4271_8_2_2_route_update_is_never_emitted_outside_established`, `rfc6608_4_fsm_error_data_is_the_unexpected_message_type`, `rfc4271_8_2_2_malformed_update_matches_normal_update_before_established` (FSM matrix, `src/fsm/update_error_tests.rs`); real-TCP/real-codec `open_sent_update_of_every_recovery_outcome_is_an_fsm_error_with_no_route_event`, `open_confirm_update_of_every_recovery_outcome_is_an_fsm_error_with_no_route_event` (`tests/malformed_update_fsm.rs`) |
| §8.2.2 Established Event 27: a recovered (treat-as-withdraw / attribute-discard) UPDATE is processed like any UPDATE and **restarts the HoldTimer** (previously it did not) | `src/fsm/mod.rs` | ✅ | Fixed (issue #98). `rfc7606_2_attribute_discard_is_processed_as_event_27_with_hold_timer_restart`, `rfc7606_2_treat_as_withdraw_emits_withdrawal_and_restarts_hold_timer`; real-TCP `established_recovered_updates_restart_the_hold_timer` |
| §8.2.2 Established Event 28: a session-reset recovery sends the exact Update-error NOTIFICATION (+ Data), drops TCP, deletes routes (`Terminated(OperatorStop)`) and schedules a reconnect | `src/fsm/mod.rs` | ✅ | `rfc4271_8_2_2_established_session_reset_sends_exact_update_error_and_reconnects`, `rfc7606_5_2_missing_nlri_escalates_to_malformed_attribute_list_reset`, `rfc7606_3_h_session_reset_beats_weaker_errors_in_the_same_update`; real-TCP `established_session_reset_sends_exact_notification_then_reconnects` |

---

## RFC 9687 — Send Hold Timer (updates RFC 4271)

**Owns:** The `SendHoldTime` session attribute, `SendHoldTimer`, Event 29 and NOTIFICATION error code 8.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9687

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §4.1 per-connection `SendHoldTime` | `src/fsm/send_hold.rs`, `SessionConfig::send_hold_time` | ✅ | `configured_send_hold_time_applies` |
| §4.2 Event 29 `SendHoldTimer_Expires` | `src/fsm/mod.rs` (`FsmInput::SendHoldTimerExpired`) | ✅ | `send_hold_expiry_in_established_notifies_closes_and_goes_idle`, `send_hold_expiry_outside_established_is_ignored` |
| §4.3 OpenConfirm/Event 26 starts the timer if `SendHoldTime` is non-zero | `src/fsm/mod.rs` | ✅ | `send_hold_timer_starts_on_entering_established_and_not_before` |
| §4.3 Established/Event 29: log, release resources, drop TCP without waiting for the NOTIFICATION, → Idle | `src/fsm/mod.rs`, `src/transport/mod.rs` | ✅ | `peer_that_stops_reading_is_closed_after_the_default_send_hold_time`, `peer_with_a_closed_window_is_disconnected` (real TCP zero window) |
| §4.3 each message sent restarts the timer, including each one of a partly written batch; part of a message does not. Sent means transmitted to the peer (§4.1, §3): on Linux, acknowledged by its TCP, not accepted by the local socket (ADR-067) | `src/transport/sink.rs`, `src/transport/link.rs`, `src/transport/mod.rs`, `ironbgp-sys` `send_queue` | ✅ | `idle_session_behind_a_closed_window_is_closed_after_send_hold_time` (real TCP, KEEPALIVEs only after the window closes; fails without ADR-067), `slow_peer_that_keeps_reading_is_not_disconnected`, `a_written_message_restarts_the_send_hold_timer_once_acknowledged`, `an_acknowledgement_found_at_the_deadline_restarts_the_timer`, `written_but_unacknowledged_messages_let_the_timer_expire`, `prop_acknowledged_messages_are_exactly_those_whose_last_byte_is`, `each_message_of_a_partly_written_batch_restarts_the_timer`, `a_message_found_sendable_at_the_deadline_restarts_the_timer`, `due_send_hold_timer_is_restarted_by_one_message_of_several`, `prop_reported_messages_are_exactly_those_fully_written`, `each_completed_send_restarts_the_send_hold_timer`, `healthy_idle_session_never_expires` |
| §4.3 stopped when `SendHoldTime` or the negotiated `HoldTime` is zero | `src/fsm/send_hold.rs` | ✅ | `send_hold_timer_does_not_run_when_disabled_or_without_a_hold_time`, `zero_hold_time_session_has_no_send_hold_timer`. The OpenConfirm text starts the timer whenever `SendHoldTime` is non-zero; with a zero `HoldTime` there are no KEEPALIVEs to restart it, so it is not started at all |
| §4.3 stopped on any transition out of Established | `src/fsm/mod.rs` | ✅ | `every_exit_from_established_stops_the_send_hold_timer_first` |
| §4.4 non-zero `SendHoldTime` MUST exceed `HoldTime` | `src/fsm/send_hold.rs` | ✅ | `configured_value_must_exceed_hold_time`, `a_running_timer_always_exceeds_hold_time` (property) |
| §5 connection MUST be closed and an error MUST be logged | `src/transport/mod.rs` | ✅ | `send_hold_expiry_logs_an_error_naming_the_error_code` (`tests/send_hold_log.rs`) |
| §6 enabled by default; default is the greater of 8 minutes and 2 × negotiated `HoldTime` | `src/fsm/send_hold.rs` | ✅ | `recommended_value_is_the_greater_of_8_minutes_and_twice_hold_time`, `default_send_hold_time_follows_the_negotiated_hold_time` |
| §6/§9 error code 8, subcode 0, no data | `src/message/notification.rs` | ✅ | `test_send_hold_timer_expired_is_code_8_subcode_0_without_data` |
| §7 SHOULD expose the reason as operational state | `crates/ironbgpd/src/metrics.rs` | ✅ | `terminated_reason_is_labeled_correctly` (`reason="send_hold_timer_expired"`) |
| §4.3 increment `ConnectRetryCounter`, peer oscillation damping | `src/fsm/idle_hold.rs` | ⚠️ | Damping applies to the restart after a send-hold expiry as to any other (`every_automatic_teardown_to_idle_starts_the_idle_hold_timer`); no `ConnectRetryCounter` is kept for any event |

No interoperability test against another implementation has been run for this RFC.

---

## RFC 7606 — Revised Error Handling for BGP UPDATE Messages

**Owns:** Per-attribute error handling policy: when to treat-as-withdraw, when to discard
the attribute, when to reset the session.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc7606

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Malformed ORIGIN: treat-as-withdraw | `src/message/` | ✅ | `test_origin_too_short_is_treat_as_withdraw`, `test_invalid_origin_is_treat_as_withdraw` |
| Malformed AS_PATH: treat-as-withdraw | `src/message/` | ✅ | `test_as_path_unknown_segment_is_treat_as_withdraw`, `test_truncated_asn_in_as_path_is_treat_as_withdraw` |
| Malformed NEXT_HOP: treat-as-withdraw | `src/message/` | ✅ | `test_next_hop_too_short_is_treat_as_withdraw` |
| Malformed LOCAL_PREF from an internal neighbor: treat-as-withdraw (§7.5; from an external neighbor, see the §7.5/§7.9/§7.10 row below) | `src/message/` | ✅ | `test_local_pref_too_short_is_treat_as_withdraw`; `rfc7606_7_5_7_9_7_10_malformed_from_an_internal_neighbor_is_treat_as_withdraw` |
| Unknown optional non-transitive attribute: attribute-discard | `src/message/` | ✅ | `test_rfc7606_unknown_optional_nontransitive_discarded` |
| Missing well-known mandatory attribute: **treat-as-withdraw** | `crates/ironbgpd/src/daemon/route.rs` | ✅ | **Fixed 2026-07-16** (GH [#31](https://github.com/dbrucknr/ironbgp/pull/31), `fix/rfc7606-missing-mandatory-attribute`), originally found 2026-07-16 by `RFC_AUDIT.md`. `handle_update` (`crates/ironbgpd/src/daemon/route.rs:1029-1105`) now withdraws the affected route (Adj-RIB-In and LocRib, both v4 and v6) when ORIGIN/AS_PATH/(traditional-v4) NEXT_HOP is missing, per RFC 7606 §3(d): "If any of the well-known mandatory attributes are not present in an UPDATE message, then 'treat-as-withdraw' MUST be used." A NOTIFICATION/session-reset is sent only for the narrower RFC 7606 §5.2 exception — an UPDATE with no reachable NLRI at all (traditional or MP_REACH, including unsupported AFI/SAFI) plus a missing mandatory attribute, where the message can't be confidently treat-as-withdrawn — closed via a 4-round follow-up (GH [#41](https://github.com/dbrucknr/ironbgp/pull/41), `fix/rfc7606-missing-nlri-session-reset`) after an independent Codex review of #31 found the §5.2 carve-out had been missed at both the daemon and transport layers. Verified by `missing_origin_treated_as_withdraw_no_notification`, `missing_as_path_treated_as_withdraw_no_notification`, `missing_next_hop_for_traditional_ipv4_treated_as_withdraw_no_notification`, `missing_origin_withdraws_preexisting_route_for_same_prefix`, `missing_origin_withdraws_preexisting_v6_route_for_same_prefix`, `withdraw_only_update_no_notification_for_missing_attrs`, `all_mandatory_attributes_present_no_notification`, `missing_origin_with_unsupported_afi_safi_mp_reach_no_notification`, `regression_missing_mandatory_attr_in_drain_loop_treated_as_withdraw`, `malformed_update_missing_origin_no_notification_route_not_installed` (`crates/ironbgpd/src/daemon/mod.rs`) for the treat-as-withdraw path, and `missing_nlri_update_with_attributes_resets_session`, `legacy_empty_update_no_notification` (plus `mp_unreach_only_eor_no_notification`) for the §5.2 session-reset exception and its legitimate NLRI-less no-op cases. See `RFC_AUDIT.md`'s RFC 7606 section and `TODO.md` #19 for the full history. |
| §7.7: AGGREGATOR malformed if length ≠ 6 (4-octet AS number capability not negotiated bilaterally with the peer) or ≠ 8 (negotiated) → attribute discard | `src/message/update.rs`, `src/framing/mod.rs`, `src/transport/mod.rs` | ✅ | Fixed 2026-07-31 (`fix/rfc7606-aggregator-capability-length`). `decode_attr_value`'s `four_byte_asn: bool` parameter (threaded from `decode_path_attributes` → `UpdateMessage::decode` → `BgpMessage::decode_with_limit_and_caps`) picks 6 vs. 8 bytes; `BgpCodec` tracks `four_byte_asn_negotiated` (set when the session establishes, as the RFC 8654 message size limits are) and the transport layer's `SessionEstablished` handler computes it as `peer_capabilities.contains(FourByteAsn) && local config.capabilities.contains(FourByteAsn)`. `test_aggregator_6_bytes_valid_in_two_byte_asn_mode`, `test_aggregator_8_bytes_malformed_in_two_byte_asn_mode`, `test_aggregator_6_bytes_malformed_in_four_byte_asn_mode` (decoder-level, isolated). Also `test_aggregator_decoding_when_four_byte_asn_negotiated_bilaterally`/`test_aggregator_decoding_when_four_byte_asn_not_negotiated` (`tests/transport.rs`) — real-TCP integration tests proving the full chain (peer/local OPEN capabilities → FSM negotiation → `SessionEstablished` → `BgpTransport::set_four_byte_asn` → `BgpCodec`'s actual decode behavior), added per a Codex PR review suggesting the decoder-level tests alone didn't prove the production wiring end to end. |
| **Not amended by RFC 7606** — RFC 4271 §6.3: an unrecognized well-known attribute (unrecognized type code, Optional bit = 0) → NOTIFICATION(UPDATE Error, Unrecognized Well-known Attribute), Data = (type, length, value) — a full session reset, unlike the treat-as-withdraw/discard policies RFC 7606 assigns to the attribute-value errors above | `src/message/update.rs`, `src/transport/mod.rs` | ✅ | Fixed 2026-07-31 (`fix/rfc4271-unrecognized-optional-parameter-and-attribute`). Confirmed via direct RFC 7606 read that its §3 revisions are an explicit, exhaustive (a)-(j) list that never mentions this subcode. `decode_path_attributes` checks the Optional bit for any unrecognized type code (an Optional bit set — a legitimate unrecognized *optional* attribute — is unaffected, still `PathAttribute::Unknown`); `AttributeErrorPolicy::SessionReset` carries the specific `NotificationError`/Data so `handle_malformed_update` doesn't hardcode Malformed Attribute List for every session-reset case. **2026-08-03→08-04 detour:** briefly revised to treat-as-withdraw after checking BIRD's `bgp_decode_attrs` (`proto/bgp/attrs.c`), which uses its `WITHDRAW` path (session stays up) here rather than `REJECT`. Reverted the next day after code review flagged it as a compliance regression — §6.3 is an unamended MUST with no ambiguity for BIRD's differing practice to resolve, unlike areas where the RFC is genuinely silent (e.g. RFC 4724 §4.1's deferral scope, where this project does follow BIRD). `test_unrecognized_well_known_attribute_is_session_reset`, `test_unrecognized_well_known_attribute_extended_length_data_field`, `test_unrecognized_well_known_attribute_sends_correct_notification_and_terminates`. **e2e coverage added 2026-08-05** (review of PR #48, which is docs-only and correctly claimed "real NOTIFICATION bytes on the wire" for other tests but not for `test_unrecognized_well_known_attribute_sends_correct_notification_and_terminates`, which actually uses `MockTransport` with a pre-decoded `MalformedUpdate`): `tests/transport.rs`'s `test_raw_unrecognized_well_known_attribute_sends_real_notification_bytes` sends a hand-rolled raw UPDATE frame over a real loopback TCP socket and decodes the resulting NOTIFICATION with the real `BgpCodec` on the peer's side — the full raw-bytes-in, raw-bytes-out round trip. **Docker/testcontainers e2e coverage added 2026-08-05, round 2** (Codex follow-up review — the lowest-priority of the round-2 follow-ups, since the raw-loopback-TCP test above already proved the real wire codec on both ends; this adds a separate-container peer plus an unaffected control peer, which the loopback test structurally cannot): `tools/ironbgp-e2e/src/bin/mock_bgp_fault_peer.rs` gained an `unrecognized-well-known-attribute` scenario (real OPEN/KEEPALIVE handshake, then an UPDATE carrying the mandatory well-known attributes plus one `PathAttribute::Unknown` with the Optional bit clear) and `tools/ironbgp-e2e/tests/fault_injection.rs`'s `unrecognized_well_known_attribute_resets_session` asserts, via the fault peer's `SCENARIO_OUTCOME:` log line, both the exact `NotificationError` variant and the exact Data field bytes (type, length, value) — plus that `FaultInjectionHarness`'s paired GoBGP control peer stays Established throughout, satisfying Codex's "exact NOTIFICATION plus unaffected control peer" request. Real-teeth verified: temporarily disabled the `flags & FLAG_OPTIONAL == 0` check in `update.rs`, confirmed the test failed (NOTIFICATION never arrived, `wait_for_docker_log` timed out), reverted (clean no-op diff) and reconfirmed passing. **2026-12-04 (issue #407):** Data now starts with the Attribute Flags octet, since the attribute type is both octets (§4.3); it was omitted before, and the tests above expected the omission. |
| §5.1: "The MP_REACH_NLRI or MP_UNREACH_NLRI attribute (if present) SHALL be encoded as the very first path attribute in an UPDATE message" — enforced in the encoder, so it holds for every sender whatever order it builds the attribute list in; other attributes keep their order, and an `AS4_PATH` / `AS4_AGGREGATOR` the encoder adds for a two-octet peer (RFC 6793 §4.2.2) comes after it | `src/message/update.rs` `encode_path_attributes` | ✅ | Fixed 2026-12-02 (issue #310). Hand-written expected bytes in `src/message/mp_nlri_order_tests.rs`: `mp_reach_listed_last_is_encoded_first`, `mp_unreach_listed_last_is_encoded_first`, `mp_reach_stays_first_when_the_encoder_adds_as4_path`, `extended_length_mp_reach_is_encoded_first`, `ipv6_end_of_rib_carries_mp_unreach_first`; `prop_mp_reach_is_the_first_attribute_on_the_wire` (either ASN width) |
| §5.1: "an implementation MUST still be prepared to receive these fields in any position" — `MP_REACH_NLRI` / `MP_UNREACH_NLRI` after other attributes decode cleanly | `src/message/update.rs` | ✅ | `mp_reach_received_last_is_accepted`, `mp_unreach_received_last_is_accepted` |
| §3(j), §5.3, §7.11: an incorrect `MP_REACH_NLRI` / `MP_UNREACH_NLRI` (§5.3: length under 5 / under 3, NLRI length inconsistent with the AFI/SAFI, last NLRI overrunning the attribute, flags inconsistent with RFC 4760; §7.11: unexpected next-hop length) → "the 'session reset' approach (or the 'AFI/SAFI disable' approach) MUST be followed" (§3(j)), whatever other NLRI the UPDATE carries. Session reset is taken (ADR-030): NOTIFICATION UPDATE Message Error / Optional Attribute Error, Data = the whole attribute (RFC 4760 §7, RFC 4271 §6.3), cut to the peer's message limit (RFC 8654 §5) | `src/message/mp_attr.rs`, `src/message/update.rs` | ✅ | Fixed 2026-12-04 (issue #353). `src/message/rfc7606_mp_tests.rs` (each defect alone and beside classic NLRI; `rfc7606_3_j_an_implemented_family_is_parsed_or_reset` is a property); daemon `a_broken_mp_reach_beside_classic_nlri_resets_the_session`, `an_oversized_broken_attribute_still_gets_a_notification_that_fits` (`crates/ironbgpd/tests/malformed_update.rs`); `a_broken_mp_reach_beside_classic_nlri_marks_the_view_out_of_sync` (`ironbgp-bmp`). The next hop and NLRI are judged only for AFI 1 and 2 with SAFI 1 and 2, the encodings implemented; for another family there is no encoding to judge them by, so the attribute is no error at all: it is kept as its family (`PathAttribute::MpReachNlriUndecoded`, or an `MP_UNREACH_NLRI` with no prefixes), the UPDATE decodes clean, classic NLRI beside it stay announced, and the daemon discards and counts it (ADR-057 item 5; fixed 2026-12-12, issue #525: before, it was treat-as-withdraw and the MP-only shape reset the session via §5.2). Tests: `rfc4760_7_an_unimplemented_family_leaves_the_classic_routes_announced`, `rfc4760_7_an_unimplemented_family_alone_is_not_an_error`, `rfc7606_3_j_a_withdraw_error_beside_an_unimplemented_family`, `a_malformed_implemented_family_beside_an_unimplemented_one_still_resets`, property `rfc4760_7_an_unimplemented_family_never_resets_unless_misframed`. Framing and flags are judged for every family (`an_unimplemented_family_with_broken_framing_still_resets`) |
| §4: an attribute length that exceeds the Total Attribute Length, or too few octets left to start an attribute → "the 'treat-as-withdraw' approach MUST be used (unless some other, more severe error is encountered dictating a stronger approach), and the Total Attribute Length MUST be relied upon to enable the beginning of the NLRI field to be located" | `src/message/attr_frame.rs`, `src/message/update.rs` | ✅ | Fixed 2026-12-04 (issue #354). `src/message/rfc7606_length_tests.rs`, including every truncation point of a correct block and the property `rfc7606_4_no_attribute_content_is_a_framing_error`; daemon `an_attribute_overrun_withdraws_only_the_routes_of_its_update`. Stronger approaches that still apply: a broken attribute whose visible type code is `MP_REACH_NLRI` or `MP_UNREACH_NLRI` resets (§3(j), or §3(g) if it is a second one); so does an overrunning attribute with a whole header that is an unrecognized well-known attribute (RFC 4271 §6.3; `rfc7606_4_an_overrunning_unrecognized_well_known_attribute_resets_the_session`), and an UPDATE with no reachable NLRI left to withdraw (§5.2). Leftover octets too few for a header are not judged as an attribute. A Total Attribute Length that exceeds the message is not this case and stays fatal (§3(b)) |
| §7.4 MULTI_EXIT_DISC, §7.8 Community, §7.14 Extended Community, RFC 8092 §6 Large Community: malformed → treat-as-withdraw; for the three community attributes a zero length is malformed | `src/message/update.rs` (`rfc7606_policy`) | ✅ | Fixed 2026-12-04 (issue #406). `src/message/rfc7606_attribute_tests.rs`; daemon `a_malformed_community_withdraws_the_route_it_was_replacing`. A community attribute with no entries is not sent either |
| §7.5 LOCAL_PREF, §7.9 ORIGINATOR_ID, §7.10 CLUSTER_LIST: from an external neighbor → attribute discard; malformed from an internal neighbor → treat-as-withdraw; a zero-length CLUSTER_LIST is malformed | `src/message/update.rs` (`attribute_policy`), `src/framing/mod.rs`, `src/transport/` | ✅ | Fixed 2026-12-05 (issue #406). `BgpMessage::decode_with_limit_and_caps` takes the neighbor's `PeerType`; the transport hands the codec the one in `SessionInfo` when the session is established. A confederation member is internal for LOCAL_PREF and external for ORIGINATOR_ID and CLUSTER_LIST (ADR-059). From an external neighbor a malformed one is discarded whatever is wrong with it, Attribute Flags included (§3(c) "unless the specification for the attribute mandates different handling"). A well-formed one is passed on and the daemon drops it (RFC 4271 §5.1.5; issue #69). `src/message/rfc7606_neighbor_tests.rs` (each subsection from internal, external and confederation-member neighbors, through the Established FSM, with well-formed controls, the §3(c) and §5.2 interactions); `test_empty_cluster_list_is_not_sent`; daemon `an_external_peers_malformed_local_pref_is_discarded_and_the_route_stays`, `an_internal_peers_malformed_local_pref_withdraws_the_route` (`crates/ironbgpd/tests/malformed_update.rs`). An empty CLUSTER_LIST is not sent |

---

## RFC 2918 — Route Refresh Capability for BGP-4

**Owns:** ROUTE-REFRESH message codec and capability advertisement.  
**Boundary:** RFC 7313 (Enhanced Route Refresh) repurposes the reserved byte as a subtype — owned here.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc2918

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Capability code 2 advertised in OPEN | `src/message/` | ✅ | `test_capability_route_refresh_in_open` |
| ROUTE-REFRESH message (type 5) encode/decode with AFI + reserved + SAFI | `src/message/route_refresh.rs` | ✅ | `test_route_refresh_roundtrip` |
| Outbound ROUTE-REFRESH send via `SessionCommand::RouteRefresh` | `src/transport/mod.rs` | ✅ | — |
| `Capability::RouteRefresh` advertised in local OPEN | `crates/ironbgpd/src/daemon.rs` | ✅ | — |
| `route_refresh_peers` populated only when both sides negotiated | `crates/ironbgpd/src/daemon.rs` | ✅ | `on_established_tracks_route_refresh_when_both_sides_negotiated`, `on_established_does_not_track_route_refresh_when_peer_omits_capability` |
| `SoftReset` returns `FAILED_PRECONDITION` if capability not negotiated (RFC 2918 §4) | `crates/ironbgpd/src/grpc.rs` | ✅ | `soft_reset_returns_failed_precondition_when_route_refresh_not_negotiated` |
| §4 receiving: "A BGP speaker may send a ROUTE-REFRESH message to its peer only if it has received the Route Refresh Capability from its peer" — so a received ROUTE-REFRESH is allowed iff **our** OPEN advertised the capability, whether or not the peer advertised it. Without it: FSM Error (RFC 4271 §8.2.2 Established, "any other event"; RFC 6608 subcode 3) | `src/fsm/mod.rs` (Established arm) | ✅ | Fixed 2026-12-02 (#301): until then the peer had to advertise the capability too, so a request from a peer that had not was answered with an FSM Error. `rfc2918_4_a_peer_that_did_not_advertise_the_capability_may_still_request`, `rfc2918_4_without_our_capability_a_refresh_is_an_fsm_error`, `fsm_errors_notify_clean_up_and_retry` |
| §3: Reserved octet "Should be set to 0 by the sender and ignored by the receiver" | `src/fsm/route_refresh.rs` | ✅ | Fixed 2026-12-02 (PR #350 review): a nonzero octet used to be read as an RFC 7313 subtype and the request dropped, although RFC 7313's subtype rules apply only with Enhanced Route Refresh, which is not supported (see RFC 7313 below). Every ROUTE-REFRESH for an advertised family is now a request whatever the octet holds; a nonzero value is logged at debug. `rfc2918_3_a_nonzero_reserved_octet_is_ignored`, `rfc2918_3_4_a_nonzero_reserved_octet_does_not_bypass_the_family_check`, `rfc5492_3_unsupported_enhanced_route_refresh_capability_is_ignored`; over TCP (Reserved 1, 2, 3, 255): `tests/route_refresh.rs` `every_request_for_an_advertised_family_reaches_the_consumer` |
| §4: a request for an <AFI, SAFI> "that the speaker didn't advertise to the peer at the session establishment time via capability advertisement ... shall ignore" | `src/fsm/route_refresh.rs` | ✅ | Ignored (debug log), session stays up. "Advertised" = a Multiprotocol capability in our OPEN on this connection; an OPEN with none advertised IPv4 unicast only (base BGP-4). `rfc2918_4_request_for_a_family_we_did_not_advertise_is_ignored`, `rfc2918_4_the_family_must_be_in_our_open_not_only_the_peers`, `without_multiprotocol_capabilities_only_ipv4_unicast_was_advertised`; `rfc2918_3_4_a_nonzero_reserved_octet_does_not_bypass_the_family_check`; over TCP: `tests/route_refresh.rs` `every_request_for_an_advertised_family_reaches_the_consumer` |
| §4: "Otherwise, the BGP speaker shall re-advertise to that peer the Adj-RIB-Out of the <AFI, SAFI> carried in the message, based on its outbound route filtering policy" | `src/fsm/route_refresh.rs` → `SessionEvent::RouteRefresh` → `crates/ironbgpd/src/daemon/route_refresh.rs` | ✅ IPv4/IPv6 unicast | Fixed 2026-12-02 (#301; before, the request was accepted and nothing was sent). The FSM emits `FsmOutput::RouteRefreshRequested`, the transport `SessionEvent::RouteRefresh(AfiSafi)`, and the daemon re-evaluates every Loc-RIB best route (and every Adj-RIB-Out entry without one) under the peer's **current** export policy, announcing again what is unchanged. Since #281 part 2 (2026-12-03) it marks the family's whole table as owed to the session (`mark_table_v4/_v6`, shared with `dump_family_v4/_v6`) as a follow-up full pass, and the outbound pump sends it as the session's queue has room, building each UPDATE from the Adj-RIB-Out when it goes; a refresh larger than the queue waits for room, it does not reset the peer. A refresh during the initial dump re-sends what the dump already sent (`route_refresh_during_the_dump_re_advertises_what_was_already_sent`). No End-of-RIB is sent after a refresh, as none is required: RFC 2918 defines no completion marker and RFC 4724 §2 defines End-of-RIB for "the initial routing update" (this is a local choice, not an RFC prohibition). Not answered: a family whose Adj-RIB-Out is empty because the peer did not negotiate it (IPv6 unicast); by local choice, a family still held by RFC 4724 §4.1 selection deferral (the gate-open dump sends it: `a_refresh_during_selection_deferral_is_covered_by_the_gate_open_dump`) and a session already being reset (`a_refresh_from_a_closing_session_sends_nothing`). `ironbgpd` `route_refresh_tests.rs`: `rfc2918_4_ipv4_request_re_advertises_the_ipv4_adj_rib_out`, `rfc2918_4_ipv6_request_re_advertises_the_ipv6_adj_rib_out`, `rfc2918_4_re_advertisement_follows_the_export_policy`, `request_for_a_family_not_negotiated_sends_nothing`, `request_for_a_family_we_do_not_advertise_sends_nothing`, `the_event_loop_answers_a_refresh_event`, `a_refresh_larger_than_the_channel_is_bounded_like_a_table_dump` (now: the rest stays owed, no reset). Not verified against a live peer. |
| Families other than IPv4 and IPv6 unicast | — | n/a | Not advertised by `ironbgpd`, so RFC 2918 §4 says to ignore them; the session does. |
| Length of a received ROUTE-REFRESH other than 4 octets of body | `src/message/mod.rs` | ⚠️ local choice | RFC 2918 defines no error handling, and RFC 4271 §6.1 and RFC 7606 do not cover ROUTE-REFRESH. Any other length is answered with Message Header Error / Bad Message Length (`test_route_refresh_with_trailing_padding_is_error`). RFC 5291 ORF entries would lengthen a subtype-0 message, but ORF is not advertised. |

---

## RFC 7313 — Enhanced Route Refresh Capability for BGP-4

**Owns:** `RouteRefreshSubtype` codec — repurposing the reserved byte as `Refresh` (0),
`BeginRefresh` (1), `EndRefresh` (2) subtypes.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc7313

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Subtype 0 (Refresh) — normal ROUTE-REFRESH | `src/message/route_refresh.rs` | ✅ | `test_route_refresh_subtype_refresh_default`, `prop_route_refresh_roundtrip` |
| Subtype 1 (BeginRefresh) encode/decode | `src/message/route_refresh.rs` | ✅ | `test_route_refresh_subtype_begin_refresh` |
| Subtype 2 (EndRefresh) encode/decode | `src/message/route_refresh.rs` | ✅ | `test_route_refresh_subtype_end_refresh` |
| Unknown subtype preserved (not mapped to error) | `src/message/route_refresh.rs` | ✅ | `test_route_refresh_subtype_unknown` |
| Enhanced Route Refresh Capability (code 70) | — | ❌ not advertised | `ironbgpd` does not advertise it (`build_local_capabilities`), and does not implement BoRR/EoRR sending or stale marking. §4: "A BGP speaker that supports the message subtypes ... SHOULD advertise" — so not advertising is correct while they are unsupported. |
| §3 Message Subtype, §4 procedures, §5 error handling on receipt | `src/fsm/route_refresh.rs` | ❌ not implemented | §4's procedures "are applicable only if a BGP speaker has received the 'Enhanced Route Refresh Capability' from a peer" and §5's error handling likewise "only when a BGP speaker has received" it. Enhanced Route Refresh is not supported, and RFC 5492 §3: "If a BGP speaker receives from its peer a capability that it does not itself support or recognize, it MUST ignore that capability" — so a peer's code 70 is ignored and every session uses RFC 2918 §3, under which the octet is Reserved and "ignored by the receiver": BoRR (1), EoRR (2) and other values are treated as ordinary requests (see RFC 2918 above). This is not RFC 7313 compliance; it is RFC 2918-only operation. When Enhanced Route Refresh is implemented, derive sending/receiving markers, the §4 Graceful Restart ordering and §5 length errors from those clauses, including the case where only the peer advertised code 70. `rfc2918_3_a_nonzero_reserved_octet_is_ignored`, `rfc5492_3_unsupported_enhanced_route_refresh_capability_is_ignored` |
| §5: BoRR/EoRR whose length is not 4 → NOTIFICATION ROUTE-REFRESH Message Error (7) / Invalid Message Length (1) with the whole message as Data | — | ❌ n/a | Scoped by §5 to a speaker that "has received the 'Enhanced Route Refresh Capability'". Not implemented: such a message gets Message Header Error / Bad Message Length (see RFC 2918 above). A peer's code 70 is ignored (RFC 5492 §3, unsupported), so §5 does not apply. |

---

## RFC 9003 — Extended BGP Administrative Shutdown Communication

**Owns:** Encoding and decoding the UTF-8 shutdown reason string in the CEASE
NOTIFICATION `data` field, and logging one received.  
**Boundary:** The `AdministrativeShutdown` subcode and NOTIFICATION framing live in
RFC 4486 / RFC 4271; this RFC only governs the `data` payload format.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9003

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `data` field: 1-byte length prefix + UTF-8 string, max 128 bytes | `src/message/notification.rs` | ✅ | `test_rfc9003_encode_decode_roundtrip` |
| §2, §3: a longer string is cut to the whole characters that fit in 128 octets, so the field stays valid UTF-8. §3 allows 255 only toward a peer known to support RFC 9003, which nothing tells us | `src/message/notification.rs` | ✅ | `test_rfc9003_message_truncated_to_128_bytes`, `test_rfc9003_truncation_does_not_split_a_character`, `test_rfc9003_truncation_at_every_offset_into_a_character`, `prop_rfc9003_encode_keeps_longest_whole_character_prefix` |
| Empty `data` returns `None` (not an error) | `src/message/notification.rs` | ✅ | `test_rfc9003_empty_data_returns_none` |
| §2: the Length "represents the length of the Shutdown Communication field in octets", so one past the data is not a communication — **fixed 2026-12-04 (issue #104)**: the octets there were returned as the message | `src/message/shutdown.rs` | ✅ | `rfc9003_2_a_length_past_the_data_is_not_a_communication`, `rfc9003_2_the_length_covers_exactly_that_many_octets` |
| §2: "When the length value is zero, no Shutdown Communication field follows" | `src/message/shutdown.rs` | ✅ | `rfc9003_2_no_data_and_a_zero_length_mean_no_communication` |
| §2: "A receiving BGP speaker MUST NOT interpret invalid UTF-8 sequences"; shortest form required | `src/message/shutdown.rs` | ✅ | `rfc9003_2_invalid_and_overlong_utf8_is_not_interpreted`, `rfc9003_2_multibyte_text_is_counted_in_octets` |
| §2: only subcodes 2 and 4 carry one | `src/message/shutdown.rs` | ✅ | `rfc9003_2_shutdown_and_reset_carry_a_communication` |
| §2 reporting "SHOULD include methods such as syslog": a received communication is logged at info, from any receive path of the session — **added 2026-12-04 (issue #104)** | `src/transport/shutdown_log.rs` | ✅ | `tests/shutdown_communication_log.rs` (the session connection and a collision candidate) |
| §4: invalid UTF-8 is logged as an event, in hexadecimal; the same for a Length past the data | `src/transport/shutdown_log.rs` | ✅ | `tests/shutdown_communication_log.rs` |
| §6: the text is the peer's and could imitate further log lines, so it is logged escaped | `src/transport/shutdown_log.rs` | ✅ | `tests/shutdown_communication_log.rs` |
| RFC 8538 §5.2: a communication inside a Hard Reset "MUST subsequently be processed" | `src/message/shutdown.rs` | ✅ | `rfc8538_5_2_a_hard_reset_carries_the_encapsulated_communication` |
| Octets after those the Length covers | `src/message/shutdown.rs` | ⚠️ local choice | Ignored; RFC 9003 gives them no meaning |
| `AdministrativeShutdown` NOTIFICATION with reason round-trips | `src/message/notification.rs` | ✅ | `test_rfc9003_shutdown_notification_roundtrips` |
| `AdministrativeReset` NOTIFICATION with reason round-trips | `src/message/notification.rs` | ✅ | `test_rfc9003_admin_reset_roundtrips` |

---

## RFC 5492 — Capabilities Advertisement with BGP-4

**Owns:** Optional parameter TLV encoding (type 2 = Capability) in OPEN; parsing capability
list; NOTIFICATION for unsupported capabilities.  
**Boundary:** Individual capability semantics owned by the RFC that defines them.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc5492

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Optional parameter type 2 TLV parsed as capability list | `src/message/` | ✅ | `test_capability_tlv_roundtrip` |
| Multiple Capabilities Optional Parameters in one OPEN (not just one) MUST be accepted and processed identically to a single parameter | `src/message/open.rs` `decode_capabilities` | ✅ | Added 2026-07-16 by `RFC_AUDIT.md` — the outer loop over optional parameters appends every type-2 parameter's capability TLVs into the same flat `Vec`, regardless of how many separate type-2 parameters there are |
| Peer capability we don't recognize MUST be silently ignored — no NOTIFICATION, no session termination | `src/message/open.rs`, `src/fsm/mod.rs` | ✅ | Added 2026-07-16 — unrecognized capability codes decode to `Capability::Unknown` (not an error); grepped the FSM/daemon for any special-casing of `Capability::Unknown` — none exists, it's inert data |
| NOTIFICATION error code 2 subcode 7 (Unsupported Capability) on mismatch | `src/message/` | ✅ | `test_unsupported_capability_notification` |
| §3: a required capability is one the peer "doesn't support" unless it advertises *that* capability — **fixed 2026-12-04 (issue #103)**: the code alone was compared, so a required IPv6 unicast was met by IPv4 unicast. `RequiredCapability` holds only what is compared; see the table below | `src/fsm/required_capability.rs` | ✅ | `rfc4760_8_another_family_does_not_meet_a_required_one`, `rfc4760_8_both_the_afi_and_the_safi_count`, `rfc5492_3_only_the_missing_capabilities_are_named`, `prop_required_families_are_a_subset_of_the_offered_ones`; over TCP `tests/required_capability.rs` |
| §4: identical instances "do not change the meaning" and MUST be accepted | `src/fsm/required_capability.rs` | ✅ | `rfc5492_4_identical_copies_change_nothing` |
| §5: Data field of an Unsupported Capability NOTIFICATION MUST encode each capability "in the same way as it would be encoded in the OPEN message" (full Code/Length/Value, not just the code) | `src/fsm/mod.rs` `encode_unsupported_capabilities` | ✅ | Fixed 2026-07-30 (`fix/rfc5492-unsupported-capability-notification-data`, GH PR #43). `encode_unsupported_capabilities` now reuses `open::encode_capability_value` (made `pub(crate)`, re-exported via `message::mod.rs`) to emit the real `code(1) + length(1) + value` TLV for each capability, matching the OPEN-message encoding exactly rather than a `[code, 0x00]` placeholder. `test_unsupported_capability_notification_encodes_full_capability_tlv` uses `MultiProtocol(IPv6 unicast)` specifically because `RouteRefresh` (the existing test's capability) has a zero-length value and can't distinguish the old placeholder from the correct encoding. |
| Retry without capabilities (when peer's TCP response indicates it doesn't support capabilities advertisement at all) | `src/fsm/mod.rs` | ❌ | — corrected citation 2026-07-16: this deferred item previously described the trigger as "NOTIFICATION error 2/7" (Unsupported Capability), but that's the *wrong* scenario — subcode 7 is what *we* send when *we* require a capability the peer lacks, and RFC 5492 §3 says explicitly "If terminated, such peering SHOULD NOT be re-established automatically" for that case. The retry-without-capabilities behavior is actually keyed on receiving subcode **4** (Unsupported Optional Parameter — RFC 4271's own pre-existing mechanism, triggered when the *peer* doesn't understand the Capabilities Optional Parameter at all): "the speaker SHOULD attempt to re-establish a BGP connection with the peer without sending... the Capabilities Optional Parameter." Still unimplemented either way, but the description now points at the right trigger for whoever picks this up. |

**When a requirement is met, and what repeated instances mean:**

| Requirement | Met when the peer advertises | Several instances (RFC 5492 §4 leaves this to each capability) | Named in Unsupported Capability as |
|---|---|---|---|
| `MultiProtocol(<AFI, SAFI>)` | code 1 with that AFI and SAFI; the reserved octet is ignored (RFC 4760 §8) | one per tuple (RFC 4760 §8); any match counts | that tuple |
| `RouteRefresh`, `ExtendedMessage` | the code (no value) | identical | the empty capability |
| `FourOctetAs` | code 65, any AS. The AS is checked against `peer_as` (RFC 6793) | RFC 6793 says nothing. The first value is the peer's AS and a zero in any is refused (local choice) | our own, else our AS |
| `GracefulRestart` | code 64, whatever its flags, time and families | "ignore all but the last instance" (RFC 4724 §3); presence is unaffected | our own, else empty |
| `Role` | code 9 with an assigned value (RFC 9234 §4.1) | identical are one; differing values are Role Mismatch (§4.2) | not named: Role Mismatch (§4.2 strict mode) |

A required family says nothing about what this side advertises: configure both.
A peer with no Multiprotocol capability does not meet a required IPv4 unicast.
ironbgpd requires no capability and has no setting to.

**Deferred:** Retry-without-capabilities path (see corrected description above,
keyed on subcode 4, not 7) — not yet implemented.

---

## RFC 4760 — Multiprotocol Extensions for BGP-4 (Codec)

**Owns:** MP_REACH_NLRI (type 14) and MP_UNREACH_NLRI (type 15) encode/decode for all
AFI/SAFI combinations this daemon currently supports (IPv4 unicast, IPv6 unicast).  
**Boundary:** AFI/SAFI registry lives in `ironbgp-types`. Daemon-level processing of
multiprotocol routes (inserting into AdjRibIn, propagating) lives in `ironbgpd`.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4760

| Requirement | File | Status | Verified by |
|---|---|---|---|
| MP_REACH_NLRI (type 14): AFI, SAFI, next-hop length, next-hop, SNPA, NLRI | `src/message/` | ✅ | `test_mp_reach_ipv6_roundtrip`, interop:gobgp |
| MP_UNREACH_NLRI (type 15): AFI, SAFI, withdrawn NLRI | `src/message/` | ✅ | `test_mp_unreach_ipv6_roundtrip` |
| IPv6 global unicast next-hop (16-byte form) | `src/message/` | ✅ | `test_mp_reach_ipv6_roundtrip` |
| IPv6 link-local next-hop (32-byte form: global + link-local) | `src/message/` | ✅ | `test_mp_reach_ipv6_link_local_roundtrip` |

---

## RFC 6793 — Four-Octet AS Number Capability

**Owns:** FourByteAsn capability (code 65) negotiation; AS_TRANS substitution in the 2-byte
`my_as` field when the local ASN exceeds 65535; the per-session ASN width (`AsnWidth`,
decided once from the OPEN exchange by `AsnWidth::negotiate`) and everything the wire codec
does with it — two- vs. four-octet `AS_PATH`/`AGGREGATOR` decode and encode, AS_TRANS +
generated `AS4_PATH`/`AS4_AGGREGATOR` toward an OLD peer, `AS4_PATH`/`AS4_AGGREGATOR`
reconstruction (§4.2.3) from an OLD peer, and discard of both from a NEW peer.  
**Boundary:** `Asn` type, `AS_TRANS` constant and the pure path-merge
(`AsPath::reconstruct_with_as4_path`) live in `ironbgp-types`. Deciding *which routes'*
ASNs to downgrade (and building the AS4 attributes up front so UPDATE packing sees their
size) is `crates/ironbgpd/src/outbound.rs`; the codec guarantees the wire form regardless.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc6793

| Requirement | File | Status | Verified by |
|---|---|---|---|
| FourByteAsn capability (code 65) advertised in OPEN | `src/message/` | ✅ | `test_capability_four_byte_asn_in_open`, interop:gobgp |
| When local ASN > 65535, 2-byte `my_as` field set to AS_TRANS (23456) | `src/message/` | ✅ | `test_open_my_as_uses_as_trans_for_4byte_asn` |
| §4.1: width is bilateral — four-octet only if the capability is advertised to *and* received from the peer | `src/message/asn_width.rs`, `src/transport/mod.rs` | ✅ | `four_octets_only_when_both_sides_advertise_the_capability`, `legacy_peer_two_octet_as_path_is_announced_not_withdrawn` |
| §4.1/§4.2: `AS_PATH` decoded with two-octet ASNs from an OLD peer, four-octet from a NEW peer (issue #95) | `src/message/update.rs` `decode_as_path_segments` | ✅ | `issue_95_reproduction_two_octet_as_path_decodes_as_65002`, `multi_segment_legacy_path_is_not_misparsed_as_four_octet`, `all_four_segment_types_decode_at_two_octets`, `maximal_255_asn_segment_decodes_at_both_widths` |
| §4.2.2: `AS_PATH`/`AGGREGATOR` encoded with two-octet ASNs toward an OLD peer (writer half of the codec honours the width) | `src/framing/mod.rs`, `src/message/update.rs` | ✅ | `two_octet_session_encodes_two_octet_as_path`, `updates_to_a_legacy_peer_are_encoded_with_two_octet_asns` |
| §4.2.2: non-mappable ASN written as AS_TRANS; `AS4_PATH` generated (four-octet, confed segments excluded) unless every non-confed ASN is mappable | `src/message/update.rs` `append_missing_as4_attributes` | ✅ | `non_mappable_asn_becomes_as_trans_with_as4_path_generated`, `generated_as4_path_excludes_confed_segments`, `no_as4_path_when_every_asn_is_mappable`, `no_as4_path_when_only_confed_segments_are_non_mappable`, `caller_supplied_as4_path_is_not_duplicated` |
| §4.2.2: non-mappable aggregator → `AGGREGATOR` carries AS_TRANS plus `AS4_AGGREGATOR`; mappable → no `AS4_AGGREGATOR` | `src/message/update.rs` | ✅ | `non_mappable_aggregator_uses_as_trans_and_as4_aggregator`, `mappable_aggregator_is_six_bytes_with_no_as4_aggregator` |
| §4.1: `AS4_PATH`/`AS4_AGGREGATOR` never written on a four-octet session | `src/message/update.rs` `encode_path_attributes` | ✅ | `as4_attributes_are_never_sent_on_a_four_octet_session` |
| §4.1/§6: `AS4_PATH`/`AS4_AGGREGATOR` received from a NEW peer are discarded, the UPDATE continues, and the discard is reported for logging | `src/message/update.rs` `reconcile_as4_attributes` | ✅ | `as4_attributes_from_a_four_octet_peer_are_discarded_and_logged`, `four_octet_peer_keeps_four_octet_as_path_and_as4_path_is_discarded` |
| §4.2.3: reconstruct the true path from `AS_PATH` + `AS4_PATH` (shorter `AS4_PATH` prepended with leading `AS_PATH` hops; longer `AS4_PATH` ignored; leading/adjacent confed segments kept) | `ironbgp-types` `AsPath::reconstruct_with_as4_path`, called from `reconcile_as4_attributes` | ✅ | `as4_path_is_merged_into_as_path_from_an_old_peer`, `as4_path_shorter_than_as_path_is_prefixed_with_the_leading_as_path_hops`, `as4_path_longer_than_as_path_is_ignored`, `leading_confed_segment_survives_the_merge`, types `reconstruct_*` |
| §4.2.3: `AGGREGATOR` vs `AS4_AGGREGATOR` — AS_TRANS ⇒ `AS4_AGGREGATOR` replaces it; otherwise `AS4_AGGREGATOR` *and* `AS4_PATH` are ignored | `src/message/update.rs` | ✅ | `as4_aggregator_replaces_an_as_trans_aggregator`, `non_trans_aggregator_makes_as4_aggregator_and_as4_path_ignored`, `lone_as4_aggregator_is_dropped` |
| §6: confed segments in a received `AS4_PATH` are discarded (not the attribute), logged, UPDATE continues — except `AS_CONFED_SET`, which RFC 9774 makes treat-as-withdraw | `src/message/update.rs` | ✅ | `confed_segments_in_as4_path_are_discarded_and_logged_not_fatal` |
| §6: malformed `AS4_PATH` (length < 6 or odd, zero-length segment, bad type, overrun) / `AS4_AGGREGATOR` (length ≠ 8) → attribute discard | `src/message/update.rs` | ✅ | `malformed_as4_path_is_attribute_discard_and_as_path_is_untouched`, `test_as4_aggregator_too_short_is_attribute_discard` |
| RFC 7606 §7.2: zero-length segment, unknown type, overrun, one-octet underrun in `AS_PATH` → treat-as-withdraw at either width | `src/message/update.rs` | ✅ | `rfc7606_*` in `asn_width_tests.rs` |
| RFC 4271 §4.3: a segment holds ≤ 255 ASNs — longer ones are split on encode, never truncated | `src/message/update.rs` `encode_as_path_segments` | ✅ | `oversized_sequence_splits_into_255_asn_segments_at_both_widths`, `prop_long_sequences_split_at_255_and_roundtrip` |
| Property: encode for an OLD peer then decode as an OLD peer recovers the true path/aggregator | `src/message/prop_tests.rs` | ✅ | `prop_two_octet_encode_then_decode_recovers_the_true_path_and_aggregator` |
| Live interop against a genuine two-octet-only speaker (e.g. GoBGP `--as2`) | — | ❌ | — |

**Known limits (inherent to RFC 6793, not defects):** a non-mappable ASN inside a
confederation segment cannot survive an OLD speaker (§4.2.2 excludes confed segments from
`AS4_PATH`; §7 forbids such Member-AS numbers); an `AS_SET` of more than 255 members cannot be
expressed exactly and is split into several sets on encode; adjacent same-type segments of a
merged path are only re-coalesced at the AS_PATH/AS4_PATH join.

**Deferred:** A live legacy-peer interop test. The unit, property and loopback-TCP tests
use hand-derived RFC bytes, but no real two-octet-only implementation has been run against
this code.

---

## RFC 7607 — Codification of AS 0 Processing

**Owns:** AS 0 in OPEN (both directions) and in received UPDATE attributes.  
**Boundary:** Not advertising AS 0 and rejecting it in configuration are
`ironbgpd`'s. The encoder writes what it is given: a caller of
`SessionHandle::update_sender` is responsible for not originating AS 0.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc7607

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §2: zero as the peer AS in an OPEN → NOTIFICATION OPEN Message Error / Bad Peer AS, whether or not a peer AS is expected; `my_as` or `FourByteAsn` | `src/fsm/mod.rs` `validate_open` | ✅ | `two_octet_open_claiming_as_zero_is_bad_peer_as`, `four_octet_capability_claiming_as_zero_is_bad_peer_as`, `expecting_as_zero_does_not_admit_it`, `prop_open_is_rejected_iff_it_claims_as_zero` |
| Repeated `FourByteAsn` capabilities: a zero in any instance is refused (no RFC defines which instance counts) | `src/fsm/mod.rs` `peer_speaker_as` | ✅ | `any_zero_among_repeated_capabilities_is_bad_peer_as` |
| RFC 6793 §4.1: a non-zero capability value supersedes `my_as = 0` | `src/fsm/mod.rs` | ✅ | `capability_value_supersedes_a_zero_my_as` |
| §2: "A router MUST NOT initiate a connection claiming to be AS 0" — `local_as`, `public_as` or the capability | `src/fsm/mod.rs` `local_speaker_as` | ✅ | `no_connection_is_initiated_while_claiming_as_zero`, `no_open_is_sent_if_the_claim_turns_to_as_zero_after_start` |
| §2: AS 0 in `AS_PATH` → treat-as-withdraw (RFC 7606 §7.2) | `src/message/as_rules.rs` | ✅ | `as_zero_anywhere_in_as_path_is_treat_as_withdraw`, `prop_as_path_verdict` |
| §2: AS 0 in `AGGREGATOR` → attribute discard (RFC 7606 §7.7) | `src/message/as_rules.rs` | ✅ | `as_zero_aggregator_is_discarded_and_the_route_kept`, `only_the_first_aggregator_is_judged` |
| §2: AS 0 in `AS4_PATH` / `AS4_AGGREGATOR` → attribute discard (RFC 6793 §6), applied before the §4.2.3 merge | `src/message/as_rules.rs` | ✅ | `as_zero_in_as4_path_discards_as4_path`, `as_zero_in_an_as4_path_confed_segment_discards_as4_path`, `as_zero_in_as4_aggregator_discards_as4_aggregator`, `as_zero_aggregator_from_a_two_octet_peer_leaves_as4_path_in_use` |

---

## RFC 9774 — Deprecation of AS_SET and AS_CONFED_SET

**Owns:** Treat-as-withdraw for received sets.  
**Boundary:** Not advertising sets is `ironbgpd`'s. As above, the encoder
writes what it is given, and `MalformedUpdate::update` keeps the offending
attribute so it can be inspected.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9774

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §3: `AS_SET` / `AS_CONFED_SET` in `AS_PATH` → treat-as-withdraw | `src/message/as_rules.rs` | ✅ | `either_set_type_in_as_path_is_treat_as_withdraw`, `confed_set_after_a_confed_sequence_is_treat_as_withdraw`, `a_set_in_a_repeated_as_path_is_ignored`, `prop_as_path_verdict` |
| §3: the same in `AS4_PATH`, at either ASN width — stronger than RFC 6793's discard, so it applies (RFC 7606 §3(h)) | `src/message/as_rules.rs` | ✅ | `either_set_type_in_as4_path_is_treat_as_withdraw_at_either_width`, `set_and_as_zero_in_as4_path_is_treat_as_withdraw`, `confed_sequence_in_as4_path_is_still_only_discarded` |
| §3: operator exception for a transition period | — | ❌ | not offered (optional; see `TODO.md`) |

---

## RFC 6286 — Autonomous-System-Wide Unique BGP Identifier

**Owns:** The BGP Identifier checks in `validate_open` and the equal-identifier
collision tie-break.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc6286  
**Amendments checked (2026-12-03):** RFC 6286 updates RFC 4271 and is not updated.

| Requirement | File | Status | Verified by |
|---|---|---|---|
| §2.1/§2.2 (replacing RFC 4271 §6.2's "valid unicast IP host address"): a zero identifier is "Bad BGP Identifier" | `src/fsm/mod.rs` (`validate_open`) | ✅ | `test_bad_bgp_id_sends_notification`, `bad_bgp_identifier_is_rejected_and_retried` |
| §2.1: any non-zero 4-octet identifier is valid, including multicast- and broadcast-shaped ones — **fixed 2026-12-03 (issue #99)**; previously refused under RFC 4271 §6.2 | `src/fsm/mod.rs` (`validate_open`) | ✅ | `test_multicast_and_broadcast_shaped_bgp_ids_are_accepted`, `test_loopback_bgp_id_accepted` |
| §2.2: our own identifier from an internal peer is "Bad BGP Identifier" | `src/fsm/mod.rs` (`validate_open`) | ✅ | `test_ibgp_peer_with_same_bgp_id_is_rejected`, interop:gobgp |
| §3: the whole confederation is one AS, so a fellow Member-AS is internal for §2.2 — **fixed 2026-12-03 (issue #99)** | `src/fsm/mod.rs` (`validate_open`) | ✅ | `test_confederation_member_with_same_bgp_id_is_rejected` |
| §2.2: an external peer may share our identifier | `src/fsm/mod.rs` (`validate_open`) | ✅ | `test_ebgp_peer_with_same_bgp_id_is_allowed` |
| §2.3: with identical identifiers "the connection initiated by the BGP speaker with the larger AS number is preserved", for inbound candidates and our own late dial — **fixed 2026-12-03 (issues #99, #367)** | `src/transport/mod.rs` (`candidate_wins_collision`) | ✅ | `equal_identifiers_keep_the_connection_initiated_by_the_larger_as`; two real speakers in both arrival orders: `equal_identifiers_keep_the_larger_as_connection_{inbound,dial}_first` |
| §2.3 "covers cases in which the 4-octet AS numbers are involved": the four-octet AS (RFC 6793 §4.1) when both OPENs carry the capability, otherwise the two `my_as` fields; of repeated capabilities, the first, which `validate_open` checked | `src/fsm/mod.rs` (`collision_as_numbers`) | ✅ | `equal_identifiers_compare_four_octet_ases_{inbound,dial}_first` (both `my_as` are `AS_TRANS`), `collision_as_numbers_are_the_four_octet_ones_when_both_sides_have_them`, `collision_as_numbers_are_the_two_octet_ones_without_the_capability`, `collision_as_numbers_use_the_validated_instance_of_a_repeated_capability` |

---

## RFC 4724 — Graceful Restart Mechanism for BGP

**Owns:** Graceful Restart capability (code 64) parsing and forwarding via `SessionInfo`.
The FSM restart behavior is deferred.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4724

| Requirement | File | Status | Verified by |
|---|---|---|---|
| GracefulRestart capability (code 64) parsed from OPEN | `src/message/` | ✅ | `test_capability_graceful_restart_parsed` |
| Capability forwarded to `SessionInfo` for upper layers | `src/fsm/mod.rs` | ✅ | `test_session_info_carries_graceful_restart` |
| §4.1 / §4.2 re-establishment: a second capability set, given by the upper layer, is sent in every OPEN after the session has first been Established — including the one on a connection that replaces an Established session. Which R and F bits go in each set is the upper layer's | `src/fsm/mod.rs` (`set_reconnect_capabilities`), `src/transport/mod.rs` (`SessionCommand::SetReconnectCapabilities`) | ✅ | `fsm::reconnect_capabilities_tests` |
| RFC 8654 §4 / RFC 6793: what a connection negotiates (message size limit, AS width) follows the capability set its own OPEN carried, including after the switch | `src/transport/mod.rs` | ✅ | `tests/reconnect_capabilities.rs` |
| Stale timer: retain routes for restart-time seconds during restart | — | ✅ | Owned by `ironbgpd` (GR deadline timer in event loop) — see `crates/ironbgpd/RFC.md` |
| `TerminationReason` (Clean / Unclean) emitted on session close; upper layer uses it to decide GR eligibility | `src/transport/mod.rs` | ✅ | `test_termination_reason_notification_is_clean`, `test_termination_reason_tcp_failed_is_unclean`, `test_termination_reason_manual_stop_is_clean` |
| RFC 4724 §4 / RFC 8538 §4: the reason says whether a NOTIFICATION ended the session, in which direction, and carries it (`Notification`, `NotificationSent`), including one this side generated but could not write; `Unclean` means none in either direction | `src/transport/mod.rs` (`local_reason`) | ✅ | `header_error_is_reported_as_a_sent_notification`, `unexpected_message_is_reported_as_a_sent_notification`, `closed_connection_is_reported_as_unclean`, `failed_notification_write_on_{hold_expiry,automatic_stop}_still_terminates_and_reconnects` |
| EOR (End-of-RIB) marker: empty UPDATE sent after RIB dump | — | ✅ | Owned by `ironbgpd` — see `crates/ironbgpd/RFC.md` |
| §4 / §4.2 / §5 with RFC 8538 §4, stopping for a planned restart (`SessionCommand::StopForRestart`, issue #340): by the last Established session, the connection is closed with **no NOTIFICATION** when Graceful Restart was negotiated (our last GR capability lists a family with a non-zero Restart Time — §4.2 retains "for all the address families that were previously received", §5 needs "one or more AFIs/SAFIs" — and the peer's OPEN carries the capability) and the "N" bit was not exchanged, since §4 has such a peer flush on any NOTIFICATION and retain on a TCP failure. With "N" exchanged the NOTIFICATION is sent as given ("Graceful", RFC 8538 §3/§4); without Graceful Restart too (nothing to retain). Last instance of each capability counts (§3) | `src/fsm/mod.rs` (`stop_for_restart`, `retains_on_tcp_failure`), `src/transport/mod.rs` | ✅ | `fsm::stop_for_restart_tests::closes_without_a_notification_only_for_a_graceful_restart_peer_without_n`, `only_the_last_graceful_restart_capability_counts`, `the_last_established_session_decides`, `before_a_session_is_established_the_cease_is_sent`; `tests/stop_for_restart.rs` (real TCP, all three peers) |

**Deferred:** §3 SHOULD: suppress GR capability when peer's restart_time = 0 (logged as warning in `ironbgpd`; deferred).

---

## RFC 4486 — Subcodes for BGP Cease NOTIFICATION Message

**Owns:** All 10 Cease NOTIFICATION subcodes as named constants and enum variants.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc4486

| Requirement | File | Status | Verified by |
|---|---|---|---|
| Subcode 1: Maximum Number of Prefixes Reached | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 2: Administrative Shutdown | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 3: Peer De-configured | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 4: Administrative Reset | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 5: Connection Rejected | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 6: Other Configuration Change | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 7: Connection Collision Resolution | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 8: Out of Resources | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 9: Hard Reset | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| Subcode 10: BFD Down | `src/message/notification.rs` | ✅ | `test_cease_subcodes_all_defined` |
| RFC 8538 §3.1: a Hard Reset's data is the encapsulated ErrCode, Subcode and Data (`NotificationMessage::into_hard_reset`) | `src/message/notification.rs` | ✅ | `hard_reset_encapsulates_the_notification_it_replaces` |
| RFC 8538 §2/§4: `SessionCommand::HardStop` encapsulates its NOTIFICATION only if both OPENs of the last Established session set the N bit (the last Graceful Restart instance, RFC 4724 §3) | `src/fsm/mod.rs`, `src/transport/mod.rs` | ✅ | `fsm::hard_reset_tests`, `hard_stop_without_the_n_bit_sends_the_notification_as_given_and_stays_down` |
| §4: "It is RECOMMENDED that a BGP speaker behave as though the DampPeerOscillations attribute [BGP-4] were true for this peer when re-trying a BGP connection after the speaker receives a Cease NOTIFICATION message with a subcode of "Administrative Shutdown", "Peer De-configured", "Connection Rejected", or "Out of Resources"." Every automatic restart is damped (RFC 4271 §8.1.1 rows above); a Hard Reset is judged by the subcode it wraps (RFC 8538 §3.1) | `src/fsm/idle_hold.rs` (`refuses_retry`), `src/transport/mod.rs` | ✅ | `only_the_four_rfc4486_subcodes_refuse_retry`; real-TCP `a_peer_that_keeps_failing_is_damped` |
| §4: "An implementation SHOULD impose an upper bound on the number of consecutive automatic retries. Once this bound is reached, the implementation would stop re-trying any BGP connections until some administrative intervention". After `IdleHoldPolicy::cease_retry_limit` (default 10) consecutive restarts ended by one of those four Ceases, the session stays in Idle until `Start` (`ManualStart`); an Established session clears the count. **Added 2026-12-03 (issue #225)** | `src/fsm/idle_hold.rs`, `src/transport/mod.rs` | ✅ | `consecutive_refusals_stop_retries_until_a_manual_start`, `the_bound_counts_only_consecutive_refusals`, `no_limit_never_stops`; real-TCP `rfc4486_4_refused_sessions_stop_at_the_retry_bound_until_started` (fails with the bound removed), `rfc4486_4_a_hard_reset_of_an_administrative_shutdown_is_bounded` |

---

## RFC 6608 — Subcodes for BGP Finite State Machine Error

**Owns:** FSM error subcodes 0 (Unspecified), 1 (Unexpected message in OpenSent),
2 (Unexpected message in OpenConfirm), 3 (Unexpected message in Established).  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc6608

| Requirement | File | Status | Verified by |
|---|---|---|---|
| FSM error subcode 0: Unspecified Error | `src/message/notification.rs` | ✅ | `test_fsm_error_subcodes_all_defined` |
| FSM error subcode 1: Receive Unexpected Message in OpenSent State | `src/fsm/mod.rs` | ✅ | `test_fsm_error_subcodes_all_defined`, `test_unexpected_message_in_open_sent_sends_fsm_error_subcode_1` |
| FSM error subcode 2: Receive Unexpected Message in OpenConfirm State | `src/fsm/mod.rs` | ✅ | `test_fsm_error_subcodes_all_defined`, `test_unexpected_message_in_open_confirm_sends_fsm_error_subcode_2` |
| FSM error subcode 3: Receive Unexpected Message in Established State | `src/fsm/mod.rs` | ✅ | `test_fsm_error_subcodes_all_defined`, `test_unexpected_message_in_established_sends_fsm_error_subcode_3` |
| §4: the FSM Error NOTIFICATION's Data is "a 1-octet, unsigned integer that indicates the type of the unexpected message" (all three states) | `src/fsm/mod.rs`, `src/message/mod.rs` (`BgpMessage::type_code`) | ✅ | Fixed (PR #143 review, Codex): Data was empty. `rfc6608_4_fsm_error_data_is_the_unexpected_message_type`; matrix tests assert `[2]` for UPDATE; real-TCP `open_sent_update_of_every_recovery_outcome_is_an_fsm_error_with_no_route_event` / `open_confirm_…` decode it off the wire |

---

## RFC 8654 — Extended Message Support for BGP

**Owns:** ExtendedMessage capability (code 6); the message size limit of each direction,
4096 or 65535 bytes.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc8654

| Requirement | File | Status | Verified by |
|---|---|---|---|
| ExtendedMessage capability (code 6) decoded from OPEN | `src/message/` | ✅ | `test_capability_extended_message_parsed` |
| §3, §4: what is accepted follows this side's own advertisement on this connection, whatever the peer advertised | `src/transport/mod.rs`, `src/fsm/mod.rs` `local_capabilities` | ✅ | Fixed 2026-11-28 (issue #96): `what_is_accepted_follows_only_our_own_advertisement`, `capabilities_set_for_reconnecting_do_not_apply_to_this_connection`, `reconnect_set_is_what_the_new_connection_negotiates` |
| §4: "A BGP speaker MAY send BGP Extended Messages to a peer only if the BGP Extended Message Capability was received from that peer" | `src/framing/mod.rs`, `src/message/size.rs` | ✅ | Fixed 2026-11-28 (issues #96, #97): `what_is_sent_follows_only_the_peer_advertisement` |
| §4, §6: OPEN and KEEPALIVE never exceed 4096 octets, sent or received | `src/message/size.rs`, `src/message/header.rs` | ✅ | `open_and_keepalive_never_use_the_extended_limit`, `an_extended_open_is_refused_on_receipt` |
| §5: a NOTIFICATION to a speaker that did not advertise the capability "MUST NOT exceed 4,096 octets" (its data is cut) | `src/message/mod.rs` `encode_within` | ✅ | `notification_data_is_cut_to_the_limit`, `an_oversized_notification_is_cut_to_what_the_peer_accepts` |
| RFC 4271 §4.2, RFC 5492 §4: one-octet OPEN lengths are never wrapped; an unrepresentable OPEN is not sent | `src/message/open.rs` `check_lengths` | ✅ | `open_optional_parameters_must_fit_one_octet`, `capability_value_must_fit_one_octet` |
| RFC 9072 extended optional parameters length | — | ❌ | Not implemented: sending more than 255 octets is refused, and a received type-255 parameter is Unsupported Optional Parameters (RFC 9072 §3, an "old speaker") |

---

## RFC 2385 — Protection of BGP Sessions via MD5

**Datatracker:** https://datatracker.ietf.org/doc/html/rfc2385

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `TCP_MD5SIG` key installed on outbound socket before `connect()` | `transport/mod.rs` `tcp_connect` | ✅ | `key_is_installed_before_connecting` |
| Key that cannot be enforced, with `Md5Enforcement::Required` (default): no connection attempt, `ErrorKind::Unsupported` (RFC 5925 §8: required MD5 "must be added to all outgoing segments and validated on all incoming segments"; issue #58) | `transport/tcp_md5.rs` `protect_socket` | ✅ | `required_key_that_cannot_be_enforced_is_an_error`, `required_but_unenforceable_never_connects` |
| `Md5Enforcement::BestEffort` is an explicit opt-in; connects unauthenticated, logs a warning, returns `Md5Protection::Unenforced(reason)` | `transport/tcp_md5.rs` | ✅ | `best_effort_reports_unenforced_with_reason`, `best_effort_connects_when_unenforceable` |
| `BestEffort` does not hide real `setsockopt` failures | `transport/tcp_md5.rs` | ✅ | `best_effort_does_not_hide_os_errors` |
| `TCP_MD5SIG` key on the BGP listening socket for each configured peer, installed before `listen()` (RFC 5925 §8: required MD5 "validated on all incoming segments"; issue #66) | `transport/listener.rs` `BgpListener::bind`, `ironbgpd` `run_bgp_listener` | ✅ | `key_configured_before_bind_is_installed_before_listen`, `static_key_admits_only_the_matching_key` (live, CI), `static_peer_inbound_requires_the_key` |
| Keys added, rotated and removed on the live listening socket; after an add or rotation the socket is replaced, with every key installed before `listen()` | `transport/listener.rs` `ListenerKeys::{set_peer, remove_peer}`, `ironbgpd` `run_command_processor` | ✅ | `dynamically_added_key_is_enforced`, `rotated_key_replaces_the_old_one`, `removed_key_is_no_longer_enforced` (live, CI), `key_change_replaces_the_socket_with_keys_installed_before_listen`, `add_peer_installs_listener_key_before_routing_inbound`, `remove_peer_removes_the_listener_key`, `dynamic_peer_inbound_requires_the_key_until_removed` |
| A connection that completed before a key change carries no key (Linux copies the key at `tcp_v4_syn_recv_sock`); it is closed, not handed over. Barrier: the old socket is shut down (`tcp_disconnect` → `inet_csk_listen_stop`; a late `inet_csk_reqsk_queue_add` sees `sk_state != TCP_LISTEN`) | `transport/listener.rs` `BgpListener::{accept, replace_socket}` | ✅ | `connection_queued_before_a_new_key_is_rejected`, `rotation_installs_the_new_key_and_replaces_the_socket`, `connection_completed_before_a_dynamic_key_is_rejected` (live, CI) |
| A connection screened before its peer's key was set (buffered while replacing the socket, or accepted just before `AddPeer`) is never used | `transport/listener.rs` `AuthStamp`, `ListenerKeys::is_current`; `ironbgpd` `route_inbound` | ✅ | `buffered_connection_is_dropped_when_its_peer_gains_a_key`, `buffered_connection_is_dropped_when_its_peers_key_is_refused`, `accepted_connection_stops_being_current_when_its_peer_gains_a_key`, `connection_accepted_before_add_peer_is_not_routed_to_the_new_session` |
| Listener key that cannot be enforced under `Required`, or any `setsockopt` failure: the peer's inbound connections are closed; `BestEffort` admits them unauthenticated with a warning | `transport/listener.rs` | ✅ | `required_key_that_cannot_be_enforced_rejects_the_peer`, `os_error_rejects_even_a_best_effort_peer`, `best_effort_key_that_cannot_be_enforced_admits_unauthenticated`, `required_key_on_a_host_without_md5_rejects_the_peer` (live), `add_peer_with_unenforceable_required_key_refuses_inbound` |
| `md5_password` TOML field validated (1–80 bytes) and wired into `SessionConfig::tcp_md5` | `ironbgpd` `config.rs`, `daemon/` | ✅ | `test_md5_password_empty_is_rejected`, `test_md5_password_over_80_bytes_is_rejected`, `build_daemon_md5_password_reaches_session_config` |

**Platform note:** keys are only enforced on Linux kernels built with
`CONFIG_TCP_MD5SIG`, for IPv4 peers. Elsewhere `ironbgp-sys` reports
`TcpMd5Error::Unsupported` and the session applies its `Md5Enforcement` policy.
The kernel-level proof (matching keys connect; unsigned and wrong-key SYNs are
dropped) is `crates/ironbgp-sys/tests/tcp_md5_loopback.rs` for the raw adapter and
`crates/ironbgp-session/tests/listener_md5_loopback.rs` for `BgpListener`.

---

## RFC 9234 — Route Leak Prevention Using Roles in UPDATE and OPEN Messages

**Owns:** BGP Role capability (code 9) encode/decode; role-pair correctness
validation during OPEN exchange (`validate_open`); NOTIFICATION subcode 11
(Role Mismatch); the `ONLY_TO_CUSTOMER` path attribute (type 35) encode/decode.  
**Boundary:** Per-peer `Role` configuration lives in `ironbgpd`. OTC-driven
route-leak *policy* (reject-on-leak, attach-on-ingress/egress) lives in
`ironbgp-policy`; this crate only carries the role/attribute on the wire and
enforces role-pair compatibility at session-establishment time.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc9234

| Requirement | File | Status | Verified by |
|---|---|---|---|
| BGP Role capability (code 9): 1-byte value, roles 0–4 | `src/message/open.rs` | ✅ | `test_role_capability_roundtrip_all_defined_values` |
| Unrecognized role value (5–255) decodes without erroring | `src/message/open.rs` | ✅ | `test_role_capability_unrecognized_value_decodes_as_unknown` |
| An unassigned received Role (5–255) is still a Role Capability: with a local Role it corresponds to nothing in Table 2 → Role Mismatch; it takes part in the duplicate rule whether or not we advertise a Role (§4.2) | `src/fsm/mod.rs` `validate_open`, `Capability::received_role_value` | ✅ | Fixed 2026-12-12 (until then it was ignored as if absent). `every_local_and_received_role_pair_follows_table_2` (all 6×256 pairs against Table 2 written out in the test), `any_set_of_received_roles_follows_rfc_9234` (proptest), `tests/role_mismatch.rs` (loopback TCP, NOTIFICATION bytes 2/11, `ironbgp_session_open_refused_total{peer, reason}`, log line) |
| Truncated Role capability body is a decode error, not a panic | `src/message/open.rs` | ✅ | `test_truncated_role_capability_is_error` |
| Role-pair correctness at OPEN exchange (Provider↔Customer, RS↔RS-Client, Peer↔Peer) | `src/fsm/mod.rs` `validate_open` | ✅ | `test_role_pair_matrix` (25 combinations), `every_local_and_received_role_pair_follows_table_2` |
| Non-strict default: Role absent on either side is not a mismatch | `src/fsm/mod.rs` `validate_open` | ✅ | `test_role_absent_on_peer_side_is_not_a_mismatch`, `test_role_absent_locally_is_not_a_mismatch` |
| NOTIFICATION code 2 subcode 11 (Role Mismatch) on incompatible pairs | `src/message/notification.rs` | ✅ | `test_role_mismatch_encodes_as_code_2_subcode_11` |
| `ONLY_TO_CUSTOMER` attribute (type 35), optional+transitive (flags `0xC0`), 4-byte ASN | `src/message/update.rs` | ✅ | `test_only_to_customer_roundtrip`, `test_only_to_customer_encodes_as_optional_transitive` |
| Malformed-length OTC handling: RFC 9234 §5, "The OTC Attribute is considered malformed if the length value is not 4. An UPDATE message with a malformed OTC Attribute SHALL be handled using the approach of 'treat-as-withdraw' [RFC7606]" | `src/message/update.rs` (`rfc7606_policy`) | ✅ | Fixed 2026-07-17 (this row said ❌ from the 2026-07-16 `RFC_AUDIT.md` correction until 2026-12-02): `ATTR_ONLY_TO_CUSTOMER` maps to `TreatAsWithdraw`. `test_only_to_customer_wrong_length_is_treat_as_withdraw`, `test_only_to_customer_too_long_is_error_not_silently_truncated` |
| Peer sends multiple BGP Role Capability instances: RFC 9234 §4.2, identical values "considers them to be a single BGP Role Capability"; "not all of them have the same value" → "MUST reject the connection using the Role Mismatch Notification" | `src/fsm/mod.rs` `validate_open` | ✅ | Fixed 2026-07-18 (this row said ❌ from the 2026-07-16 `RFC_AUDIT.md` finding until 2026-12-02): every peer Role is compared, and differing values are rejected before the role-pair check. `test_role_identical_duplicates_are_not_a_mismatch`, `test_role_differing_duplicates_are_a_mismatch_even_if_first_is_compatible` |

**Strict mode** (§4.2, optional and not the default): this crate applies it when
`RequiredCapability::Role` is configured, sending Role Mismatch to a peer without a
Role (`rfc9234_4_2_strict_mode_refuses_a_missing_role_with_role_mismatch`).
ironbgpd has no setting for it; see `TODO.md`.
AS-confederation-aware OTC — the RFC itself says NOT RECOMMENDED, matching this
project's existing confederation scope boundary.

---

## RFC 5065 — AS Confederations for BGP (Session Layer)

**Owns:** `FsmConfig.confederation_member` / `SessionConfig.confederation_member` —
the per-session flag that makes `Fsm::build_session_info` classify the peer as
`PeerType::ConfedMember` instead of `PeerType::External`. This is the
**authoritative** classification for every live Established session; a
daemon-side classifier alone would only cover the pre-Established/
post-disconnect windows. Also owns `FsmConfig.public_as` /
`SessionConfig.public_as` — the AS number `make_open` places in the OPEN
message's `my_as` field, resolved by the caller (`ironbgpd`) per RFC 5065
§4 ("MUST use its AS Confederation Identifier in all transactions with peers
that are not members of its confederation... this number is used in OPEN
messages... MUST use its Member-AS Number in all transactions with peers
that are members of the same confederation").  
**Boundary:** AS_PATH segment types, `strip_confed_segments()`, and
`prepend_confed()` live in `ironbgp-types`. Confederation config schema
(`confederation_id`, `confederation_member`), best-path/outbound handling, and
the RFC 5065 §5 malformed-AS_PATH import checks all live in `ironbgpd`/
`ironbgp-rib` — this crate's decoder has no visibility into which peer
sent an UPDATE relative to confederation membership, so those relationship-
dependent checks cannot live here.  
**Datatracker:** https://datatracker.ietf.org/doc/html/rfc5065

| Requirement | File | Status | Verified by |
|---|---|---|---|
| `Fsm::build_session_info` classifies `ConfedMember` when `confederation_member` is set and `peer_as != local_as` | `src/fsm/mod.rs` | ✅ | `test_session_info_confed_member_peer_type_when_configured` |
| `local_as == peer_as` still classifies `Internal` even if `confederation_member` is also set | `src/fsm/mod.rs` | ✅ | `test_session_info_same_as_wins_over_confed_member` |
| `make_open`'s `my_as` (and the caller-supplied `FourByteAsn` capability) uses `public_as`, not `local_as` — required so a genuinely `External` session under a configured confederation advertises the Confederation Identifier, not the private Member-AS Number (RFC 5065 §4) | `src/fsm/mod.rs` | ✅ | `test_sent_open_uses_public_as_not_local_as` |

Shipped 2026-08-04 (`feature/rfc5065-confederation-member-support`). Real-teeth
verified: reverted the fix, confirmed
`test_session_info_confed_member_peer_type_when_configured` failed with
`left: External, right: ConfedMember`, then restored and reran the full
343-test suite green.

**Fixed 2026-08-05** after external code review of PR #51 found that
external OPENs still advertised the private Member-AS Number, not the
Confederation Identifier — RFC 5065 §4's OPEN-message requirement had only
been applied to AS_PATH generation, not to the session's own `my_as`/
`FourByteAsn` capability. Added `FsmConfig.public_as`/`SessionConfig.public_as`,
resolved by `ironbgpd` (`effective_session_as`) at every session-spawn
and reconnect-capability-refresh call site. Real-teeth verified: reverted
`make_open` to use `local_as`, confirmed `test_sent_open_uses_public_as_not_local_as`
failed (`left: 65001, right: 64512`), then restored and reran the full
344-test suite green.

**End-to-end coverage (2026-08-05, `ironbgp-e2e`):** the unit test above
proves `make_open` picks the right field; it doesn't prove a real
implementation on the other end of the wire actually accepts it.
`ConfederationHarness`'s
`confederation_sessions_establish_with_correct_visible_as` (see
`crates/ironbgpd/RFC.md`'s RFC 5065 section for the full 3-node topology)
peers ironbgpd against a real GoBGP process configured to expect the
Confederation Identifier — a `public_as` regression would make that
session fail to establish (Bad Peer AS) while an otherwise-identical
Member-AS session to FRR still came up fine, so this test would have
caught the original finding directly.
