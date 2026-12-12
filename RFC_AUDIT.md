# RFC Compliance Audit Log

This file logs systematic, clause-by-clause audit passes over each RFC this
project claims to implement. It answers a different question than the other
two RFC docs in this repo:

- **`RFC_REQUIREMENTS.md`** (root) — one-line-per-RFC index of aggregate
  status (✅/⚠️/❌), for a quick "what's the overall coverage" glance.
- **Per-crate `RFC.md`** — "what we built and how it's tested," organized by
  requirement, populated *while building* a feature.
- **This file** — "has anyone actually gone back through the spec text
  clause-by-clause and checked it against the code, and what did they find."
  Neither of the other docs captures that a requirement was never on the
  checklist in the first place — which is exactly what hid two real bugs
  found in July 2026 (a missing RFC 4271 §6.1 NOTIFICATION and a missing
  ConnectRetryTimer re-arm on `HoldTimerExpired`) through 289 pre-existing
  unit tests and prior e2e runs. Both only surfaced via deliberate
  fault-injection testing, not a spec re-read — this audit is the spec
  re-read that should have caught them sooner.

**This audit is diagnostic only.** It finds and records; it does not fix.
Bug fixes get their own scoped PR with a regression test, decided on their
own merits — not bundled into audit output. Every finding lands in exactly
one of three buckets:

- **Confirmed correct** — code and tests both verified against the actual
  clause text, not just a same-area test with a plausible-sounding name.
- **Confirmed gap** — a specific missing/wrong code path, pointed to by file
  and function, not a vague suspicion. Gets a `TODO.md` entry linking back
  to its row here.
- **Needs investigation** — evidence points one way but isn't conclusive.
  Stays here only, as an open question, until resolved one way or the other.

## Roadmap

Prioritized by risk (state-machine-shaped code that's hard to test
exhaustively) and blast radius, not by RFC number:

1. **RFC 4271 (full)** — substantially complete. Core protocol; already
   proven to hide bugs in exactly this way.
2. **RFC 4724 (Graceful Restart)** — substantially complete. Was audited
   once before (see project history), but that pass predates this log and
   wasn't recorded clause-by-clause; this fresh pass found 3 new gaps.
3. **RFC 9234 (Route Leak Prevention/Roles)** — substantially complete.
   Was the newest substantial feature going in; found 2 real gaps
   alongside an otherwise well-built core leak-detection mechanism.
4. RFC 7606 (revised UPDATE error handling) — directly adjacent to the
   §6.1 fix; worth confirming there's no similar gap between them.
5. The already-flagged ⚠️ items in `RFC_REQUIREMENTS.md`: RFC 5492
   (capabilities), RFC 6793 (4-octet AS), RFC 4271 §9.1/§9.2 (decision
   process/MRAI — partially covered by #1), RFC 6396 (MRT write side).
6. RPKI (RFC 6810/6811/8210) and the BMP scaffold (RFC 7854) — lower
   priority; less state-machine-shaped.
7. Attribute/encode-only RFCs (1997, 4360, 8092, SAFI-constant RFCs, 6996,
   1930, 5065) — lowest audit value; mostly static encode/decode already
   covered by round-trip tests and proptests. Quick pass, not deep.

---

## RFC 4271 — A Border Gateway Protocol 4 (BGP-4)

**Audit started:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc4271 (not relied on
from memory), read section by section; every MUST/SHOULD/MAY cross-checked
against implementation in `ironbgp-session`, `ironbgp-rib`,
`ironbgpd`, and against what the existing test suite actually exercises
(not just what a test's name implies).
**Status:** In progress — §4 (Message Formats) complete below; §1–3, §5–10
not yet covered by this pass.

### §4.1 — Message Header Format

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Marker MUST be all-ones | Confirmed correct | `header.rs:59` checks `marker != MARKER` before anything else | `test_decode_header_invalid_marker`, `test_invalid_marker_sends_message_header_notification` |
| Length MUST be ≥19 and ≤4096 (or ≤65535 under RFC 8654) | Confirmed correct | `header.rs:63` bounds-checks against `max_len` | `test_decode_header_length_too_small`, `test_decode_header_length_too_large`, `test_decode_header_length_valid_in_extended_mode` |
| Type MUST be a recognized code | Confirmed correct | `MessageType::from_u8` rejects unknown codes | `test_decode_header_unknown_type`, `test_unknown_message_type_sends_message_header_notification_with_type_in_data` |
| Length field MUST have the smallest value required — "padding of extra data after the message is not allowed" | **Confirmed gap. Fixed 2026-08-03 — see TODO.md #12** (`fix/rfc4271-message-padding-rejection`). | `decode_with_limit_and_caps`'s `Open` and `RouteRefresh` match arms now each check `cur.remaining() != 0` immediately after their respective decode call, mirroring the pre-existing `Keepalive` check, returning `CodecError::InvalidLength(total_len)` if trailing bytes remain. Confirmed via direct RFC 7606/RFC 8654 text checks that neither amends this clause (no mention of "padding" in either). `Update` and `Notification` remain correctly unaffected, as already noted here: both are required by the RFC itself to consume the rest of the message. | `test_open_with_trailing_padding_is_error`, `test_open_with_trailing_padding_after_capabilities_is_error`, `test_route_refresh_with_trailing_padding_is_error` |

**Summary so far:** 4 clauses reviewed — 4 confirmed correct (1 after a fix).

### §4.2 — OPEN Message Format

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Hold Time MUST be either zero or at least three seconds (i.e. 1 and 2 are the only invalid non-zero values) | Confirmed correct | `fsm/mod.rs:680` — `if peer.hold_time == 1 \|\| peer.hold_time == 2` sends `NotificationError::OpenMessage(OpenMsgError::UnacceptableHoldTime)`; code read directly, single unambiguous condition covering both invalid values symmetrically | `test_unacceptable_hold_time_sends_notification` (`fsm/mod.rs:1144`) exercises hold_time=1 only, not 2 — code inspection makes a typo-style asymmetry unlikely here (one `if` condition, not two separate match arms like the `HoldTimerExpired` bug), but a second test asserting hold_time=2 is also rejected would make this fully test-proven rather than proven-by-inspection |
| BGP Identifier MUST be assigned to the sender and the same for every local interface and peer | Confirmed correct | `crates/ironbgpd/src/daemon/mod.rs:701,974` — `local_bgp_id` is read once from `cfg.daemon.bgp_id` at startup and threaded through to RIB/session construction (`local_bgp_id` field, `daemon/mod.rs:163`); every peer session is built from the same `DaemonState`/`Rib` instance, so all peers see the same value | `test_rr_originator_id_falls_back_to_local_bgp_id_when_peer_bgp_id_unknown` and the broader RR/OriginatorId test suite indirectly confirm a single consistent value; no test explicitly spins up 2+ peers and asserts identical `bgp_id` in both OPENs, but the single-assignment-point code structure makes this low-risk |
| Minimum OPEN message length is 29 octets | Confirmed correct | Not an explicit checked constant — enforced structurally: `OpenMessage::decode` (`open.rs:39-49`) reads version(1)+my_as(2)+hold_time(2)+bgp_id(4)+opt_len(1) = 10 fixed bytes; header(19)+10 = 29. Any declared header Length below 29 leaves too few body bytes, so a fixed-field `read_u16`/`read_ipv4addr` call hits `CodecError::Truncated` before the message can be assembled | `test_decode_header_length_too_small` combined with the field-level `Cursor::read_*` truncation checks; no single test constructs a 20-28 byte OPEN specifically, but the mechanism is structural rather than a fallible explicit check, so the residual risk is low |

**§4.2 summary:** 3 clauses reviewed — all confirmed correct (2 with a minor
test-coverage caveat noted above, not a code concern).

### §4.3 — UPDATE Message Format

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| For well-known attributes, the Transitive bit MUST be 1; for well-known and optional-non-transitive attributes, the Partial bit MUST be 0 ("Attribute Flags Error", also enumerated as UPDATE Message Error subcode 4 in §4.5/§6.3) | **Confirmed gap. Fixed 2026-07-17 — see TODO.md #12** (`fix/rfc7606-attribute-flags-cluster`, per RFC 7606 §3(c)'s revised remediation — treat-as-withdraw, not session reset, and Optional/Transitive only, not Partial). | `decode_attr_value` (`update.rs:332-543`) receives the `flags` byte for every attribute but only ever uses it for the `Unknown` (unrecognized type) fallback case (line ~536, to preserve flags for possible re-transmission) — for every *known* type (ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF, OTC, ATOMIC_AGGREGATE, AGGREGATOR, COMMUNITY, etc.) the flags bits are read off the wire and then never checked against what that attribute type is supposed to have. `UpdateMsgError::AttributeFlagsError` exists in `notification.rs:190` (needed to decode a NOTIFICATION a peer might send us) but grepping the whole workspace shows it is only ever *constructed* in two proptest `Arbitrary` generators (`message/prop_tests.rs:171`, `framing/prop_tests.rs:151`) for round-tripping NOTIFICATIONs we might receive — never by our own UPDATE decoder. A peer sending, e.g., ORIGIN with the Optional bit set, or LOCAL_PREF marked non-transitive, would have that attribute silently accepted as-is. | A test sending each of ORIGIN/AS_PATH/NEXT_HOP with a flags byte violating its required flags (e.g. ORIGIN with `FLAG_OPTIONAL` set instead of `FLAG_TRANSITIVE`), asserting `AttributeFlagsError` is produced — then wire up the check. **Caveat:** RFC 7606 (§4) revises which UPDATE Message Errors trigger session reset vs. "treat-as-withdraw"; the RFC 7606 audit pass (roadmap #4) should confirm whether it changes the *severity* of an Attribute Flags Error specifically, since this pass only confirms the base RFC 4271 requirement is unimplemented, not what the correct modern remediation looks like. |
| Withdrawn Routes and NLRI SHOULD NOT contain the same prefix in one UPDATE; if they do, a BGP speaker MUST be able to process it and SHOULD treat it as if WITHDRAWN did not contain that prefix (i.e., net effect = announced) | ~~Needs investigation~~ **Confirmed correct (2026-12-02, issue #231)** | `handle_update` (`crates/ironbgpd/src/daemon/route.rs`) processes `msg.withdrawn` first (line 904, calling `adj_rib_in.withdraw`/`loc_rib.withdraw`) and applies `msg.announced` afterward in a later, unified loop (line 1133, via `all_announced`) — this ordering means a same-prefix overlap would naturally resolve to "announced," matching the RFC's SHOULD. However, this is a byproduct of code order, not an explicit same-prefix check, and no test exercises this exact scenario (a single UPDATE with the same prefix in both `withdrawn` and `announced`) — so per this audit's own standard, "looks right by inspection" isn't enough to mark it confirmed. **Resolved 2026-12-02:** `process_update` still withdraws the traditional Withdrawn Routes before it applies any announcement, so the prefix ends up announced with the UPDATE's attributes; tests now prove it in the RIBs, in the FIB writer's last instruction and toward another peer (sent the replacement, never a withdrawal). RFC 4760 §3 says the same overlap involving MP_REACH_NLRI / MP_UNREACH_NLRI "is undefined", so nothing is required there. | `daemon/tests/withdrawn_and_announced.rs`: `a_prefix_both_withdrawn_and_announced_is_announced`, `…_replaces_the_earlier_route`, `…_stays_installed_and_advertised` |
| "Note that the value of [the] trailing bits is irrelevant" (Withdrawn Routes and NLRI; repeated by RFC 4760 §5 for MP_REACH/MP_UNREACH) | **Confirmed gap outside the wire decoder. Fixed 2026-11-25 (issue #71)** | Not on the original 2026-07-16 clause list; added after the 2026-11-23 review (RIB-5). The decoders (`decode_nlri_v4`/`_v6`, `message/update.rs`) did mask, but `Nlri::new`/`parse` keep host bits and `LocRib`/`AdjRibIn`/`AdjRibOut` keyed hash maps on the value as supplied while the best-path prefix tree masked it: one destination could be stored twice, never compete with itself, and be invisible to `longest_match`. Reachable in the daemon through `OriginateRoute`, which parses the operator's prefix unmasked. Every RIB now keys on a `CanonicalNlri` whose only constructor masks; `originate_routes`/`withdraw_originated_routes` (both families) mask at the management boundary. | `crates/ironbgp-rib/tests/canonical_prefix.rs` (unit + property, confirmed failing before the fix), `canonical::tests`, `issue_71_*` tests in `ironbgpd` |
| Minimum UPDATE message length is 23 octets | Confirmed correct | Same structural argument as OPEN's 29-octet minimum (§4.2): `withdrawn_len`/`attrs_len` reads (`update.rs:148,154`) require 2+2 bytes to exist in the body; insufficient bytes surface as `CodecError::Truncated` before a message can be assembled. No explicit constant-check, but no code path can produce a message shorter than 23 octets and have it parse successfully. | — |
| NLRI length is derived by subtraction (`total_len - 23 - attrs_len - withdrawn_len`), not an explicit field | Confirmed correct | `decode_nlri_list_v4(cur)` (`update.rs:159,206-212`) consumes the outer cursor until `cur.remaining() == 0` — since `withdrawn`/`attributes` are parsed via bounded `fork()` sub-cursors that advance the parent cursor by exactly their declared lengths, whatever remains in the parent cursor after both forks *is* exactly the RFC's subtraction formula, by construction rather than by explicit arithmetic | `test_update_roundtrip`, `test_update_empty`, interop:gobgp (per `crates/ironbgp-session/RFC.md` §4) |

**§4.3 summary:** 5 clauses reviewed — 3 confirmed correct (one resolved from
needs-investigation on 2026-12-02, issue #231), 2 confirmed gaps (both since
fixed).

### §4.4 — KEEPALIVE Message Format

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| KEEPALIVE consists of only the message header, no body (implies Length MUST always be exactly 19 for this type) | Confirmed correct | `decode_with_limit`'s `Keepalive` arm explicitly checks `cur.remaining() != 0` and errors — `Open` and `RouteRefresh` gained the identical check per the §4.1 fix above (2026-08-03) | `test_decode_header_keepalive`, `test_encode_keepalive_produces_19_bytes` |

**§4.4 summary:** 1 clause reviewed — confirmed correct.

### §4.5 — NOTIFICATION Message Format

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Error Code / Error Subcode / Data layout; Data length derivable as `Message Length - 21` | Confirmed correct | `notification.rs:19-23` reads code(1)+subcode(1) then `read_remaining()` for Data — Data is defined as "whatever's left," so full-cursor consumption here is correct by design (not incidental, unlike OPEN/ROUTE_REFRESH's now-fixed §4.1 gap) | `test_notification_roundtrip`, `test_notification_cease` |
| Minimum NOTIFICATION length is 21 octets | Confirmed correct | Same structural argument as §4.2/§4.3: code+subcode reads require 2 bytes to exist in the body; insufficient bytes error out via `Truncated` before assembly | — |
| Error Code/Subcode enumeration (Message Header 1, OPEN 2, UPDATE 3, Hold Timer Expired 4, FSM Error 5, Cease 6) matches RFC table | Confirmed correct | Cross-checked `notification.rs`'s `NotificationError`/`*Error` enums and `from_u8`/`as_u8` mappings against the RFC 4271 §4.5 table verbatim — codes and subcodes match, including the RFC-noted gaps (subcode 5 under OPEN Message Error is `[Deprecated]` and subcode 7 under UPDATE Message Error is `[Deprecated]`, both correctly absent from the active mapping) | `test_notification_roundtrip` plus the various `*_sends_notification` tests across `fsm/mod.rs` exercising individual subcodes |

**§4.5 summary:** 3 clauses reviewed — all confirmed correct.

### §4 (Message Formats) running total

15 clauses reviewed across §4.1–§4.5 — 13 confirmed correct, 2 confirmed
gaps (the needs-investigation row resolved 2026-12-02, issue #231).

---

## §5 — Path Attributes

**Scope this pass:** §5 general rules plus §5.1.1–§5.1.7 (per-attribute usage
rules). Cross-checked against `ironbgp-session` (attribute codec),
`ironbgp-rib` (`Route`, `RareAttrs`, `best_path.rs`, `outbound.rs`), and
`ironbgpd` (`daemon/route.rs`, `outbound.rs`).

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Mandatory table: ORIGIN/AS_PATH/NEXT_HOP mandatory for both eBGP and iBGP when NLRI present | **Correction (2026-07-16): verdict revised from "Confirmed correct" to Confirmed gap** — see the RFC 7606 section below | `handle_update` (`crates/ironbgpd/src/daemon/route.rs:1011-1049`) checks `has_origin`/`has_as_path`/(NEXT_HOP for traditional v4) and sends `MissingWellKnownAttribute` with the correct type code in Data — this part is genuinely correct against the *raw RFC 4271 text*, which is why this row was originally marked confirmed-correct during the RFC 4271 pass. But RFC 7606 §3(d) (audited afterward, see below) explicitly revises this exact clause: a missing well-known mandatory attribute MUST now be handled via "treat-as-withdraw", not session-reset-via-NOTIFICATION. This project sends a NOTIFICATION and tears down the session, which was correct under RFC 4271 alone but is superseded and wrong once RFC 7606 (which this project otherwise heavily relies on and correctly implements for other attributes) is taken into account. Left visible here, not deleted, as a reminder that a "confirmed correct" verdict is only as good as the set of RFCs checked at the time — this is exactly why the roadmap always planned a dedicated RFC 7606 pass after RFC 4271, rather than treating RFC 4271 alone as sufficient. | See RFC 7606 section below for full detail |
| Unrecognized transitive optional attributes SHOULD be accepted and MUST be passed to other peers with Partial bit set to 1; unrecognized non-transitive attributes MUST be quietly ignored and not passed along | **Confirmed gap. Fixed 2026-08-03 — see TODO.md #13** (`feature/rfc4271-unrecognized-transitive-attribute-storage`). | `Route<A>`'s `RareAttrs` companion had no field of any kind for an opaque/unrecognized attribute, so any unrecognized attribute — transitive or not — was unconditionally dropped the moment a route was accepted into the RIB. Checked what a real-world implementation does before scoping the fix: BIRD (`proto/bgp/attrs.c`) already stores unknown attributes generically as opaque bytes and re-exports transitive ones with Partial set — confirming this was "just" a data-model gap. Added `ironbgp_types::UnknownAttribute { type_code, value }` (no dependency edge needed between `ironbgp-rib` and `ironbgp-session` — both already depend on `ironbgp-types`); `RareAttrs.unknown: Vec<UnknownAttribute>` follows the existing lazy-allocate pattern; `handle_update` stores only Optional=1,Transitive=1 attributes (quietly drops the rest, per this exact clause); `route_to_attributes`/`route_v6_to_attributes` forward them unconditionally regardless of peer type (like OTC). Note the *existing* `crates/ironbgp-session/RFC.md` row "Unknown optional transitive attributes preserved in Partial flag ✅" was accurate only at the codec round-trip level and never claimed to cover the RIB-pipeline path this finding was about — that distinction is now moot since the RIB pipeline is fixed too. | `test_handle_update_stores_unrecognized_transitive_attribute`, `test_handle_update_quietly_ignores_unrecognized_non_transitive_attribute`, `unrecognized_transitive_attribute_is_forwarded_with_optional_transitive_flags` |
| LOCAL_PREF received from an external (eBGP) peer MUST be ignored by the receiving speaker (§5.1.5) — distinct from the already-implemented "MUST NOT send LOCAL_PREF to eBGP peers" outbound rule | **Confirmed gap — highest severity finding so far. Fixed 2026-07-18 — see TODO.md #13** (`fix/rfc4271-local-pref-ebgp-ignore`). The RFC 4271 §5.1.5 confederation exception ("except in the case of BGP Confederations [RFC3065]") is deliberately not handled — see TODO.md item #22 for why. | `handle_update`'s attribute loop (`crates/ironbgpd/src/daemon/route.rs:944-964`) captures `PathAttribute::LocalPref(lp)` into a local variable with no `peer_type` check at all, and it's applied to the built route unconditionally (line 1154-1156: `if let Some(lp) = local_pref { builder = builder.local_pref(lp); }`). `RouteBuilder::build()` (`crates/ironbgp-rib/src/route.rs:409-422`) does not strip it based on peer type either — pure passthrough. `best_path.rs:167-169`'s comparator reads `.local_pref` uniformly for every route regardless of where it came from. **Practical impact:** an eBGP peer can attach an arbitrary LOCAL_PREF (e.g. `u32::MAX`) to a route it sends us, and since LOCAL_PREF is the *first* tie-break step in the decision process (RFC 4271 §9.1.1, ahead of AS_PATH length, ORIGIN, MED, etc.), that peer can force its own route to win best-path selection against routes we'd otherwise prefer — exactly the outcome this MUST exists to prevent. This is the class of bug the RFC calls out by name as a reason for the rule, not a theoretical edge case. `crates/ironbgpd/RFC.md` was updated to add this as a ❌ row (previously not tracked at all — the existing rows only covered the *outbound*, eBGP-peer-facing side of LOCAL_PREF handling). | A test sending an UPDATE from an eBGP-typed peer with an explicit LOCAL_PREF attribute, asserting the resulting route's `local_pref` is `None` (falls back to default) rather than the peer-supplied value — then gate the `PathAttribute::LocalPref` match arm (or the `builder.local_pref(lp)` call) on `peer_type == PeerType::Internal`. |
| AS_PATH: iBGP speaker SHALL NOT modify AS_PATH when advertising to internal peers; eBGP speaker prepends own AS (with segment-type rules for AS_SET vs AS_SEQUENCE vs empty) | Confirmed correct | `prepare_outbound`/`prepare_outbound_v6` (`crates/ironbgp-rib/src/outbound.rs:27-73`) only call `.prepend()` inside the `PeerType::External` branch; the iBGP branch never touches `as_path` | `test_prepare_outbound_ebgp_prepends_local_as`, `test_prepare_outbound_ibgp_preserves_attributes` (per `crates/ironbgpd/RFC.md`) — note this pass didn't re-verify the AS_SET-vs-AS_SEQUENCE-vs-empty segment-type branching inside `AsPath::prepend` itself; that's in `ironbgp-types`, out of scope for this pass |
| NEXT_HOP: default behavior is to use the local session interface address for eBGP; third-party/multihop-passthrough NEXT_HOP forms are optional (MAY/SHOULD) and not required | Confirmed correct (the default), **updated 2026-12-02**: a per-peer opt-out now exists (#280, ADR-018 in `DECISIONS.md`; its item 6, per-peer readback, is not implemented and is tracked in #359) | `prepare_outbound` rewrites NEXT_HOP to `local_next_hop` for every eBGP peer by default — exactly the RFC's stated *default* ("By default... use the IP address of the interface that the speaker uses to establish the BGP connection to peer X"). That was recorded here as "the third-party forms are simply not implemented", and it left a route originated with a chosen next hop silently rewritten toward eBGP while the RPC succeeded (#280). The default is unchanged and still the RFC's. A peer can now be set, per address family, to `originated_next_hop = "preserve"`: a route this speaker **originated** then keeps its next hop toward that peer. That is a **configured deviation, not RFC-authorised**: §5.1.3 allows a third-party NEXT_HOP toward an eBGP peer only if "peer X shares a common subnet with this address", the daemon does not know its peers' subnets and does not check, and the multihop "propagate" clause covers only learned routes. `OriginateRoute` also takes an exact-next-hop requirement, refused before commit when an established peer would be sent this route with another, so a successful RPC never means this route was advertised with a different next hop (it does not constrain a competing learned route for the same prefix, nor require the originated route to win best-path selection), and the next hop actually advertised is returned and listed. Preserve does not weaken the SHALL NOT row below | `ironbgp-rib` outbound tests (`default_rewrites_an_originated_route_toward_ebgp`, `preserve_*`, `v6_*`), `daemon/originated_next_hop_setting_tests.rs`, `crates/ironbgpd/tests/originated_next_hop.rs` |
| A route SHALL NOT be advertised to a peer using that peer's own address as NEXT_HOP | **(Holds under `originated_next_hop = "preserve"` too, tested 2026-12-02.) Correction (2026-11-30): verdict revised from "Confirmed correct" to Confirmed gap. Fixed the same day** (session address only) | The clause is about routes "originated by a BGP speaker". The earlier verdict only looked at the eBGP rewrite to our own address; toward internal and confederation peers an originated next hop is sent as given, so originating with a peer's address sent that peer its own address, in both address families. `propagate_prefix`/`propagate_prefix_v6` now substitute our own address, as §5.1.3 says to for an internal peer, and withhold the route if there is none, including when our own address is the peer's too (both ends of a session on one address); no loopback exception, for want of an RFC basis. A peer's addresses other than the one the session is with are not known, so they are not recognised | `daemon/originated_peer_next_hop_tests.rs`, `the_peers_address_is_replaced_by_our_own_or_nothing` |
| A BGP speaker SHALL NOT install a route with itself as the next hop | ~~Needs investigation~~ **Confirmed gap, open — [#318](https://github.com/dbrucknr/ironbgp/issues/318)** (resolved 2026-12-02, issue #231) | `is_valid_next_hop_v4` (`crates/ironbgpd/src/daemon/route.rs:843-849`) rejects a *received* route whose NEXT_HOP equals our own address at RIB-ingest time — but this pass didn't check the FIB-installation layer (`fib.rs`) itself for an equivalent guard on routes that reach installation via other paths (e.g. locally-originated routes, or routes whose next-hop resolves to a local address through recursive lookup rather than being literally equal to it). **Resolved 2026-12-02:** there is no such guard. Ingress (`IngressGate::check_next_hop`, `daemon/ingress.rs`) compares NEXT_HOP with the session's own address only, and the writer resolves against the resolving table, which has no `local` routes, so another of the host's addresses resolves through its connected subnet and becomes the gateway. Re-checked on Linux 7.2 in a throwaway namespace: `ip route add 100.64.0.0/24 via 10.66.0.1` with `10.66.0.1/24` on the host is accepted for IPv4; IPv6 refuses it ("Gateway can not be a local address"). Same finding as the §5.1.3 row under §9.1.2 below | [#318](https://github.com/dbrucknr/ironbgp/issues/318) |
| The same attribute (by type code) cannot appear more than once in one UPDATE's Path Attributes field | Confirmed correct | `decode_path_attributes` (`update.rs:291,308-316`) tracks a `seen: [bool; 256]` array and treats a repeat as a decode error (RFC 7606 §7.3 duplicate-attribute handling) | Already covered under the existing RFC 7606 rows in `crates/ironbgp-session/RFC.md` |
| Sender SHOULD order attributes ascending by type; receiver MUST handle out-of-order attributes | Confirmed correct | `decode_path_attributes` is a `match type_code` inside a `while` loop with no ordering assumption of any kind — attributes are processed in whatever order they arrive on the wire | Implicit in every existing UPDATE decode test, none of which special-case attribute order |
| ATOMIC_AGGREGATE: SHOULD NOT be removed when propagating; MUST NOT make NLRI more specific when re-advertising a route carrying it | ~~Needs investigation~~ **Confirmed correct (2026-12-02, issue #231)** | `atomic_aggregate: bool` is a `RareAttrs` field and is round-tripped when present (confirmed: it's read at ingest and re-emitted in `route_to_attributes`) — the "MUST NOT make NLRI more specific" clause relates to §9.1.4 (Overlapping Routes)/aggregation, which this pass hasn't reached yet; deferred to the §9 pass (roadmap item, task #108) rather than guessed at here. **Resolved 2026-12-02:** nothing makes a prefix more specific. The daemon has no aggregation or de-aggregation; a route is stored and advertised under the prefix it was received with (canonical masking keeps the length), and `route_to_attributes`/`route_v6_to_attributes` emit ATOMIC_AGGREGATE whenever it was received, for every peer type. No policy action removes it | `daemon/tests/atomic_aggregate_propagation.rs`: `a_received_atomic_aggregate_is_propagated_with_its_prefix_unchanged` (internal and external peer; fails with the attribute removed from the encoder) |
| AGGREGATOR: optional transitive, MAY be added on aggregation, SHOULD use speaker's own BGP Identifier as the IP | Confirmed correct (for the round-trip/pass-through case; aggregation itself is out of scope) | `aggregator: Option<Aggregator>` round-trips through `RareAttrs` the same way as `atomic_aggregate`; this project doesn't perform route aggregation itself (no §9.2.2.2 implementation), so the "SHOULD use own BGP Identifier" clause has no applicable code path to check — noted as N/A rather than confirmed against an actual aggregation feature | N/A unless/until route aggregation is implemented |

**§5 summary:** 11 clauses reviewed — 9 confirmed correct (2 of those as
deliberate, non-gap scope choices; 2 fixed after being confirmed gaps, one
of which was this audit's most severe finding to date), 2 needs
investigation. *Resolved 2026-12-02 (issue #231):* ATOMIC_AGGREGATE is
confirmed correct; the self-next-hop row is a confirmed gap, open as #318.

---

## §6.2 — OPEN Message Error Handling

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Unsupported Version Number → NOTIFICATION with Data = fallback version | **Confirmed gap — fixed 2026-12-04 (issue #101)** | The decoder refused the OPEN before the FSM's version check and no NOTIFICATION was mapped; the FSM check also sent empty Data. `DecodeFailure::classify` now answers with Data `00 04`, as does `validate_open` | `unsupported_version_is_answered_with_version_4`, `test_unsupported_version_in_open_sends_notification` |
| Bad Peer AS → NOTIFICATION(OPEN Error, Bad Peer AS) | Confirmed correct | `fsm/mod.rs:670-677` checks `resolve_as(peer) != expected` | `test_bad_peer_as_sends_notification` (per `crates/ironbgp-session/RFC.md`) |
| Unacceptable Hold Time (1 or 2 seconds) → NOTIFICATION | Confirmed correct | Already verified in the §4.2 pass above | `test_unacceptable_hold_time_sends_notification` |
| Bad BGP Identifier: syntactically incorrect (not a valid unicast host address) → NOTIFICATION | ~~Confirmed correct~~ **Superseded: RFC 6286 §2.2 replaces this clause; fixed 2026-12-03 (issue #99)**. Only zero, or our own identifier from an internal peer, is now Bad BGP Identifier; multicast- and broadcast-shaped identifiers are accepted. See "RFC 6286 — the BGP Identifier" below. Original note: | `fsm/mod.rs:651-655` rejects `Ipv4Addr::UNSPECIFIED`, multicast, and `BROADCAST` *before* the separate same-as-us collision check at line 663 — confirmed by tracing `test_bad_bgp_id_sends_notification`'s test peer (`my_as: 65002`) against `default_config()`'s `local_as: 65001`: they differ, so the test is genuinely exercising the syntactic-validity branch, not accidentally passing through the collision branch | `test_bad_bgp_id_sends_notification` |
| Unrecognized Optional Parameter (parameter type, not capability code) → NOTIFICATION(OPEN Error, Unsupported Optional Parameters) | **Confirmed gap. Fixed 2026-07-31 — see TODO.md #14** (`fix/rfc4271-unrecognized-optional-parameter-and-attribute`). | `decode_capabilities` now returns `CodecError::UnsupportedOptionalParameter { param_type }` for any Parameter Type other than 2, mapped to NOTIFICATION(OPEN Error, `OpenMsgError::UnsupportedOptionalParameter`) in `header_error_notification`. Confirmed via direct RFC 5492 read that it doesn't revise this clause — it only adds the separate, finer-grained Unsupported Capability subcode for an individual capability inside an already-recognized Capabilities parameter. | `test_unknown_opt_param_type_is_rejected`, `test_authentication_opt_param_type_1_is_rejected`, `test_unrecognized_opt_param_after_valid_capabilities_still_rejected`, `test_unsupported_optional_parameter_sends_open_message_notification` |
| Recognized-but-malformed Optional Parameter → subcode 0 (Unspecific) | **Confirmed gap — fixed 2026-12-04 (issue #101)** | A short capability or an overrunning length was dropped with no NOTIFICATION. Now OPEN Message Error, subcode 0 | `malformed_capability_is_open_error_unspecific`, `truncated_optional_parameters_are_open_error_unspecific` |

**§6.2 summary:** 5 clauses reviewed — 3 confirmed correct, 1 confirmed gap
(new), 1 confirmed gap (already tracked under the existing §6.1 deferred
note), 1 needs investigation. *Resolved 2026-12-02 (issue #231):* the malformed
Optional Parameter row is a confirmed gap in the same bucket, tracked by #101.
*2026-12-04:* #101 fixed both gaps and the rest of the bucket; see
`crates/ironbgp-session/RFC.md`, "Messages That Do Not Decode".

## §6.3 — UPDATE Message Error Handling (partial pass)

This section overlaps significantly with the §4.3/§5 findings above, which
already established that the 5 RFC 7606-covered attribute-value error cases
(ORIGIN/AS_PATH/NEXT_HOP/MED/LOCAL_PREF-shaped decode failures) correctly
use modern treat-as-withdraw handling rather than the raw RFC 4271 NOTIFICATION
behavior — that's *compliant*, since RFC 7606 supersedes this section for
those specific cases, not a gap. This pass adds two clauses not yet covered:

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Unrecognized **well-known** attribute (Optional bit = 0, but the type code itself isn't recognized) → NOTIFICATION(UPDATE Error, Unrecognized Well-known Attribute) — distinct from an ordinary unrecognized optional attribute, which is meant to be accepted | **Confirmed gap. Fixed 2026-07-31 — see TODO.md #14** (`fix/rfc4271-unrecognized-optional-parameter-and-attribute`). A 2026-08-03 follow-up briefly revised this to treat-as-withdraw to match BIRD's practice, then **reverted back to session-reset 2026-08-04** after code review flagged it as a compliance regression — see the note below. | `decode_path_attributes` now checks the Optional bit for any type code `expected_optional_transitive` doesn't recognize: Optional bit set still decodes cleanly as `PathAttribute::Unknown` (unchanged, per §5); Optional bit clear produces an `AttributeErrorPolicy::SessionReset` error carrying `UpdateMsgError::UnrecognizedWellKnownAttribute` and a Data field of (type, length, value), per §6.3's exact text. Confirmed via direct RFC 7606 read that its §3 revisions are an explicit, exhaustive (a)-(j) list that never mentions this subcode, so it remains a full RFC 4271 session reset rather than treat-as-withdraw. **On the 2026-08-03→08-04 back-and-forth:** checking BIRD's source (`bgp_decode_attrs`, `proto/bgp/attrs.c`) found it uses `WITHDRAW` (session stays up) here, not `REJECT` — and this project briefly switched to match it, on the reasoning that BIRD extends RFC 7606's blast-radius-minimization philosophy to a clause RFC 7606 doesn't explicitly cover. A code review (Codex) on that PR correctly flagged this as a compliance regression: §6.3 is an unamended MUST, not an area the RFC leaves ambiguous, so "a specific other implementation does X" isn't a valid basis for deviating from unambiguous RFC text absent an actual amending RFC. Reverted to literal-RFC-4271 session-reset; BIRD's differing practice is noted here for reference only, not followed. This project still imitates BIRD for genuinely underspecified/ambiguous areas (e.g. RFC 4724 §4.1's Restarting-Speaker deferral scope) — the distinction is whether the RFC text itself leaves room for interpretation. **Correction 2026-12-04 (issue #407):** the Data field omitted the Attribute Flags octet, which §4.3 makes part of the attribute type; fixed, with the expected bytes rewritten. The same check now applies to an attribute whose length overruns (RFC 7606 §4). | `test_unrecognized_well_known_attribute_is_session_reset`, `test_unrecognized_well_known_attribute_extended_length_data_field`, `test_unrecognized_well_known_attribute_sends_correct_notification_and_terminates` |
| NEXT_HOP semantic correctness for one-hop eBGP: MUST be the sender's session IP, or share a common subnet with the receiver | **Confirmed gap, low severity** | `is_valid_next_hop_v4` (`crates/ironbgpd/src/daemon/route.rs:843-849`) only rejects unspecified/loopback/multicast/broadcast/self-address — it doesn't check either of the RFC's precise criteria (matches sender's IP, or shares a subnet with us). Note the RFC's own remediation for a semantically-incorrect NEXT_HOP is lenient regardless ("error SHOULD be logged, and the route SHOULD be ignored... NOTIFICATION SHOULD NOT be sent, connection SHOULD NOT be closed") — so this isn't a security-severity issue, just a looser acceptance criterion than the RFC's precise text; it also happens to match how "third-party next-hop" is commonly and intentionally used in real deployments (e.g. route-server/shared-media setups), so tightening this may not even be desirable without a config toggle. | Decide (not just implement) whether this should be tightened at all — if so, a config-gated stricter check plus a test with a NEXT_HOP that's neither the sender's address nor same-subnet, asserting the route is dropped |

**§6.3 summary (partial):** 2 new clauses reviewed, both confirmed gaps (one
low-severity/debatable). The remaining §6.3 clauses (Malformed Attribute
List for oversized withdrawn/attribute lengths, AS_PATH syntactic
validation, NLRI syntactic validation, Optional Attribute Error for
non-RFC-7606-covered optional attributes) are not yet independently
re-verified this pass — the structural/framing-level ones almost certainly
fall into the same already-tracked deferred `CodecError` bucket as the
§6.2 Unsupported Version finding above, but that should be *confirmed*,
not assumed, in a follow-up pass.

---

## §6.4 — NOTIFICATION Message Error Handling

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| A received NOTIFICATION that itself has an error (e.g. unrecognized Error Code/Subcode) must NOT be answered with another NOTIFICATION — SHOULD be logged only | Confirmed correct | A malformed/undecodable NOTIFICATION hits the generic body-level `CodecError` path (`transport/mod.rs`'s `Some(Err(e))` arm), which — per the §6.1/§6.2 findings above — only maps the 3 header-layer errors to a reply NOTIFICATION and otherwise just `tracing::warn!`s and drops the connection; there's no code path that would construct a NOTIFICATION *in response to* a received NOTIFICATION regardless of what's wrong with it. A successfully-decoded NOTIFICATION with an unrecognized Error Code/Subcode also can't trigger a reply — receiving *any* `BgpMessage::Notification` just terminates the session (see the FSM's `NotificationReceived`-shaped inputs), it never dispatches to a "reply" path. This is actually a case where the already-known, already-deferred generic-CodecError behavior happens to be exactly RFC-correct for this specific clause, not a coincidence worth re-litigating. *2026-12-04 (#101): the generic path is gone; the no-reply rule is now explicit in `DecodeFailure::classify`.* | `malformed_notification_is_not_answered`, `a_notification_is_never_answered` |

**§6.4 summary:** 1 clause reviewed, confirmed correct.

## §6.5 — Hold Timer Expired Error Handling

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Hold Timer expiry → NOTIFICATION with Error Code Hold Timer Expired, connection closed | Confirmed correct | All 3 `HoldTimerExpired` arms in `fsm/mod.rs` (lines 330, 421, 503) construct `NotificationError::HoldTimerExpired` specifically (not a generic/wrong code) before `CloseTcpConnection` | `test_hold_timer_expired_in_open_sent`, `test_hold_timer_expired_in_open_confirm`, `test_hold_timer_expired_in_established` (already well-established from the fault-injection-testing work) |
| The NOTIFICATION "is sent" (§6, §6.5, §8.2.2) — it must reach the wire, not just the socket | Confirmed gap, fixed 2026-12-05 (#253) | The FSM chose the right NOTIFICATION, but the transport dropped the socket as soon as the kernel had taken it. If the peer's data was still unread, Linux reset the connection (RFC 1122 §4.2.2.13) and discarded what it had not yet sent, the NOTIFICATION among it. This happened whenever the NOTIFICATION was queued behind UPDATEs the peer had not read and the peer then sent anything. Found as the unexplained "Closed, no NOTIFICATION" in `no_gap_reaches_the_hold_time_during_a_long_dump` under load. Now the session shuts down its sending side and reads until the peer ends the connection, within `CLOSE_FLUSH_TIMEOUT`. RFC 9687 §4.3's Send Hold Timer close still aborts at once | `close_delivers_notification::a_cease_queued_behind_updates_survives_data_the_peer_sends_after_the_close` (fails without the fix: connection reset, no Cease); control `..._reaches_a_peer_that_says_nothing_more` |
| The same, for a session that retires (peer removal, daemon shutdown): RFC 9293 §3.6.1 "a host is permitted to continue sending data in the open direction on a half-closed connection", and data "received after CLOSE is called" SHOULD draw a RST (SHLD-3) | Confirmed gap, fixed 2026-12-05 (#344, ADR-058) | The fix above left retirement out: `finish()` shut down the sending side, discarded only what had already arrived, and dropped the socket. A peer that sent anything after that, with the NOTIFICATION still unsent behind UPDATEs, got a reset instead. That matters for routes: a Graceful Restart helper that loses the connection without the Cease or Hard Reset keeps our routes as stale (RFC 4724 §4.2), where removal (`HardStop`, RFC 8538 §3.2) or the withdraw-mode Hard Reset meant them gone. Now the retired session hands its connection to a `CloseDrains`, which reads it until the peer ends it or the close deadline passes, and logs and counts an expiry; `Retired` is still reported as soon as the NOTIFICATION is written. Daemon shutdown waits for every drain at once within the sessions' budget | `retire_delivers_notification::a_retired_sessions_cease_survives_data_the_peer_sends_after_retired` (fails without the fix: `Connection reset by peer`, no Cease, although `Retired` said `Written`); control `a_retired_sessions_cease_reaches_a_peer_that_says_nothing_more`; daemon `shutdown_drain_tests::{withdraw,retain}_shutdown_delivers_*` (fail without the fix: no NOTIFICATION). Real router (FRR helper stale vs removed): lab #283 |
| §8.2.2 Established, Event 26: a received KEEPALIVE "restarts its HoldTimer" — including one that has arrived when the timer falls due | Confirmed gap, fixed 2026-12-05 (#253) | Before expiring, `on_hold_timer` reads messages that have already arrived (`HoldGrace`), but only those tokio's reactor has already reported. In a starved process the timer could fall due before the reactor had polled again, and the session expired with the peer's KEEPALIVE in the socket. Instrumented stress failures showed 19 bytes, one KEEPALIVE, waiting for up to 0.8 s. Now the session yields once per expiry, so the reactor turns before the grace read | `hold_timer_unseen_keepalive::a_keepalive_in_the_socket_when_the_hold_timer_falls_due_restarts_it` (fails without the fix: `HoldTimerExpired`); control `the_same_stall_without_a_keepalive_expires_the_hold_timer` |

**§6.5 summary:** 3 clauses reviewed: 1 confirmed correct, 2 gaps found and fixed.

## §6.6 — Finite State Machine Error Handling

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Any FSM error (e.g. an unexpected event/message for the current state) → NOTIFICATION with Error Code Finite State Machine Error | Confirmed correct | `on_open_sent`'s catch-all `MessageReceived(_)` arm (`fsm/mod.rs:360-369`) sends `FsmErrorOpenSent` for any message type other than the one expected in that state; per RFC 6608 (already tracked ✅) the subcode is state-specific (`FsmErrorOpenSent`/`FsmErrorOpenConfirm`/`FsmErrorEstablished`) rather than the RFC 4271-only generic `FsmError`, which is a superset/refinement, not a violation | RFC 6608's existing test coverage (already ✅ in `crates/ironbgp-session/RFC.md`) |
| §8.2.2 OpenSent: a NOTIFICATION that is not a version error is Event 25 (`NotifMsg`, §8.1.5), one of "any other event (Events 9, 11-13, 20, 25-28)", to which the local system "sends the NOTIFICATION with the Error Code Finite State Machine Error"; a version error is Event 24 (`NotifMsgVerErr`), which drops the connection and goes Idle with no NOTIFICATION. OpenConfirm (Event 25) and Established (Events 24 and 25) send nothing | **Confirmed gap — fixed 2026-12-09 (issue #391).** | `on_open_sent` and the collision candidate's first-message handler closed on any NOTIFICATION without a reply. Now Event 25 gets FSM Error, RFC 6608 §4 subcode 1, Data 3 (the NOTIFICATION type); Event 24 still gets nothing. §6.4 does not forbid the reply: it bars reporting an error *in* the received NOTIFICATION, and a malformed one still gets nothing (`reply_in_open_sent`). RFC 6608, 7606 and 8538 do not amend these clauses. The peer closes after its NOTIFICATION (§4.5), so the reply is usually unread; it is sent because the RFC lists it | `fsm/notification_received_tests.rs`; `transport::tests::error_paths::open_sent_answers_a_notification_by_its_rfc_4271_event`, `candidate_that_sends_a_notification_in_place_of_its_open` |
| (Secondary observation, not a gap) Non-message `FsmInput` variants that don't apply to a given state fall through to a silent `_ => vec![]` no-op in some state handlers | Confirmed correct, reasoned rather than gap | The RFC's "unexpected event" language is about receiving a *protocol message* that doesn't belong in the current state (which the message-reception catch-alls above already handle) — internal plumbing events like a stray timer tick that doesn't apply to the current state aren't "BGP events" in the sense this clause is concerned with, so a silent no-op there is a reasonable interpretation, not a violation | — |

**§6.6 summary:** 2 clauses reviewed, both confirmed correct.

## §6.7 — Cease

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Terminating a session because a locally-configured prefix-count upper bound was exceeded MUST send NOTIFICATION(Cease, MaximumNumberOfPrefixesReached) | Confirmed correct | `crates/ironbgpd/src/daemon/route.rs:288-328` checks `adj_rib_in.len() > limit` after each UPDATE and sends exactly this NOTIFICATION; this implementation goes further than the bare RFC requirement by also supporting an `max_prefixes_restart` idle-hold delay (a common real-world BGP extension beyond the RFC text) | `cease_when_limit_exceeded`, `cease_when_v6_limit_exceeded`, `idle_hold_inserted_when_restart_configured`, `no_idle_hold_without_restart`, `no_limit_when_unconfigured` (all per `crates/ironbgpd/RFC.md`) — this is one of the more thoroughly-tested corners of the codebase |
| A BGP peer MAY close its connection at any time via NOTIFICATION(Cease) in the absence of a fatal error | Confirmed correct | Administrative shutdown already sends `NotificationError::Cease(CeaseError::AdministrativeShutdown)` on `ManualStop` (`fsm/mod.rs:341-350`, RFC 9003-covered elsewhere) | Existing RFC 9003 test coverage |

**§6.7 summary:** 2 clauses reviewed, both confirmed correct — this is a
genuinely solid corner of the codebase, worth noting since not every finding
in this audit has been a gap.

## §6.8 — BGP Connection Collision Detection

**This section contains the most severe finding of the audit to date —
verified with extra care (mechanical re-derivation from the RFC's literal
numbered steps, cross-checked against the existing test's own behavior)
given how surprising and consequential it is.**

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Detect simultaneous connections (collision) when both sides are in OpenConfirm (or OpenSent, optionally) for the same peer | Confirmed correct | `handle_incoming_connection` (`transport/mod.rs:617-675`) matches on `self.fsm.state()`, treating `OpenSent`/`OpenConfirm` as collision-candidate states and `Idle`/`Connect`/`Active` as not (matching the RFC's explicit "collision cannot be detected with connections in Idle, Connect, or Active" note) and `Established` as "always reject the new one" | — |
| **Retain the connection *initiated by* the BGP speaker with the higher-valued BGP Identifier** | **Confirmed gap — inverted logic, high severity.** **Fixed 2026-07-16 — see TODO.md #15** (`fix/rfc4271-collision-resolution`, merged). | `handle_incoming_connection`'s `should_close_outbound = local_bgp_id > peer_id` (line 634-637) is backwards. Mechanically working through the RFC's own numbered procedure in this codebase's terms (where "the existing connection" is always the locally-*initiated*/outbound one, and "the newly received OPEN" is always the incoming one, confirmed via the function's own doc comment): Rule 2 says local_id < remote_id ⇒ close the *existing* (outbound), accept the *new* (incoming); Rule 3 says otherwise (local ≥ remote) ⇒ close the *new* (incoming), keep the *existing* (outbound). The code's condition does the **opposite of both**: it closes the outbound when *local* is higher (Rule 3 says keep it then) and keeps the outbound when *local* is lower (Rule 2 says close it then). This isn't a reading-comprehension slip on the implementer's part that happens to be harmless — I mechanically re-derived it twice, including working a concrete two-node example (A initiates Connection1 to B, B initiates Connection2 to A; whichever side has the lower ID should end up on Connection2 per RFC, but the code makes both sides converge on Connection1, initiated by the *lower*-ID side) and confirming it against the *existing test's own asserted outcome*: `test_collision_in_open_confirm_peer_bgp_id_higher_rejects_incoming` sets up a scenario where the **peer's** ID is higher, and asserts the session reaches `Established` over the **outbound** connection (see its final comment: "Complete the handshake — session keeps the outbound and reaches Established" — right after asserting `"expected Established after peer-wins collision"`). That is precisely backwards from the RFC: when the peer's ID is higher, the RFC says keep the **peer-initiated (incoming)** connection, not our own outbound one. The test locks in the inverted behavior as if it were the intended, correct outcome — which is exactly why this has never been caught. **Interop consequence, not just a labeling issue:** because the logic is self-consistent when two `ironbgpd` instances talk to each other (both sides independently invert, and still agree on one surviving connection — see the worked derivation in the initial investigation), this would not show up as a crash or an obviously-broken session between two instances of this daemon. But against a *correctly*-implemented peer (GoBGP, BIRD, FRR, or any standards-compliant implementation) in a genuine simultaneous-connect race, each side would compute a *different* required survivor and each would close the connection the other side is trying to keep — a mutually-destructive collision resolution that could prevent the session from ever establishing in that specific race window, rather than gracefully converging on one connection as intended. Existing e2e interop suites don't appear to exercise a genuine simultaneous-connect race against GoBGP/BIRD/FRR specifically (the only test citing this is the in-process unit test above), so this has had no opportunity to surface. | Fix: invert the condition (`should_close_outbound` should be true when `local_bgp_id < peer_id`, matching RFC Rule 2) — then rewrite `test_collision_in_open_confirm_peer_bgp_id_higher_rejects_incoming`'s own assertion (its scenario, peer ID higher, should result in the **incoming** connection surviving, not the outbound one — the test's name will also need to change, since "peer_bgp_id_higher_rejects_incoming" describes the *current, wrong* behavior). A real-teeth verification (break the fix, confirm the corrected test fails, restore) is especially warranted here given how this exact kind of self-consistent-but-inverted bug can silently pass review. An e2e test with a genuine simultaneous-connect race against a real GoBGP/BIRD/FRR peer would give the strongest possible proof this actually interops correctly, beyond the unit level. |
| Send NOTIFICATION(Cease, ConnectionCollisionResolution) on the connection closed as a result of collision resolution | **Confirmed gap** | Both `on_open_sent`'s and `on_open_confirm`'s `CollisionDetected` FSM arms (`fsm/mod.rs:354-358`, `446-454`) only emit `StopHoldTimer`/`StopKeepaliveTimer`/`CloseTcpConnection` — no `SendMessage` at all, let alone the `Cease`/`ConnectionCollisionResolution` NOTIFICATION (which does already exist as a codec-level type, `CeaseError::ConnectionCollisionResolution`, RFC 4486 subcode 7 — it's just never constructed anywhere outside tests/round-trip code). The existing `crates/ironbgpd/RFC.md` row claiming this was ✅ had `—` (no test) in its "Verified by" column, which should have been a signal — corrected to ❌ as part of this pass. | A test asserting `CollisionDetected` produces a `SendMessage(Notification(Cease/ConnectionCollisionResolution))` output before `CloseTcpConnection`, then wire up the missing `FsmOutput` in both arms |
| Connection collision cannot be detected with connections in Idle, Connect, or Active states | Confirmed correct | Already covered above (first row) | — |
| A collision with an existing `Established` connection causes the new connection to be closed (absent config otherwise) | Confirmed correct | `handle_incoming_connection`'s `State::Established` arm (line 666-673) unconditionally rejects the incoming connection — no config toggle exists to change this, which matches the RFC's default ("unless allowed via configuration") without needing to implement the optional override | — |
| A dial of ours that completes after an inbound connection was adopted in Connect is a second connection, "tracked per Connection Collision processing (Section 6.8) until an OPEN message is received" (§8.2.2 `OpenSent`, Events 16/17), resolved by the initiator's BGP Identifier, and closed in Established | **Confirmed gap — fixed 2026-12-02 (issue #364).** | The `recv_connect` arm of the session loop set `link` to the late dial unconditionally, silently dropping the adopted inbound connection that already carried our OPEN (the peer saw an OPEN, then a close with no NOTIFICATION), and turned a late dial *failure* into `TcpFailed` for the live connection. Found from a `replay_gate` flake (14/40 under load). `handle_dial_result` now stages the late dial as a §6.8 candidate (`OpenSent`/`OpenConfirm`), closes it (Established), or ignores its failure; `candidate_wins_collision` keeps the connection initiated by the higher BGP Identifier whichever side initiated the candidate. | `crates/ironbgp-session/src/transport/late_dial_tests.rs` |
| §6.8 resolves a collision "Upon receipt of an OPEN message"; §8.2.1 instantiates an FSM "for each incoming connection", which sends our OPEN on Event 16/17 (§8.2.2 Connect/Active). So a staged collision candidate must be sent our OPEN, not held silent until adopted | **Confirmed gap — fixed 2026-12-02 (issue #366, Codex review of #365).** | Staged candidates (inbound, and since #364 our own late dial) were sent nothing until adopted. Two ironbgp speakers that each held the other's connection as a candidate — both adopting inbound first, or both adopting their own dial first — each waited for an OPEN only the other's adoption would send, until the 240 s `OpenSent` hold timer. Codex reproduced it with two real sessions; the existing tests sent both OPENs by hand and so could not see it. `stage_collision_candidate` now sends the primary's OPEN (`Fsm::current_open`) on every §6.8 candidate, adoption withholds the duplicate, and a candidate that is not kept gets the NOTIFICATION it is now owed (§6.8 Cease / Connection Collision Resolution, RFC 4486 Connection Rejected, Hold Timer Expired, or the stop's). GR-reconnect candidates (RFC 4724 §4.2) are unchanged. | `two_sessions_that_adopt_inbound_first_both_establish`, `two_sessions_whose_dials_complete_first_both_establish` (`crates/ironbgp-session/src/transport/late_dial_tests.rs`) |

**§6.8 summary:** 4 clauses reviewed — 2 confirmed correct, 2 confirmed gaps
(one of which — the inverted BGP-ID comparison — is the most severe and
highest-confidence finding of this audit so far, corrected in both
`crates/ironbgpd/RFC.md` and the aggregate `RFC_REQUIREMENTS.md` §8 row).
A fifth clause, the late outbound dial, was added 2026-12-02 (issue #364):
a confirmed gap, fixed. A sixth, that a staged candidate is sent our OPEN,
was added the same day (issue #366): a confirmed gap, fixed.

## §7 — BGP Version Negotiation

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Version negotiation itself (retrying with progressively lower version numbers on Unsupported Version Number) is a MAY-level feature; the only MUST is that future BGP versions retain the OPEN/NOTIFICATION message format | Confirmed correct — not applicable | This implementation only supports version 4 (`BGP_VERSION` constant, checked in `open.rs:39-43`) and makes no attempt at multi-version retry logic — since the retry mechanism itself is optional (MAY) and there is only one version to support, there's nothing to implement here. The one MUST (retain message format across versions) is trivially satisfied since there's only one version in play. This does compound with the already-noted §6.2 gap (Unsupported Version Number NOTIFICATION's Data field isn't populated), which would matter more if a real version-negotiation retry loop existed on either end — but since neither this implementation nor typical modern peers attempt version renegotiation in practice (BGP-4 has been the only deployed version for decades), this is low priority. | — |

**§7 summary:** 1 clause reviewed, confirmed correct (not applicable).

### RFC 4271 running total so far (§4, §5, §6.2–§6.8, §7)

29 clauses reviewed — 20 confirmed correct, 6 confirmed gaps, 3 needs
investigation. The two most severe findings are the inverted connection-
collision BGP-ID comparison (§6.8) and the un-ignored eBGP LOCAL_PREF (§5.1.5)
— both filed in `TODO.md`, neither fixed as part of this diagnostic pass.

---

## §8 — BGP Finite State Machine

**Scope this pass:** §8.1 (events — mostly optional/discretionary features,
scanned rather than exhaustively derived) and a targeted check of `on_idle`,
`on_connect`, `on_active` (the three states this audit hadn't yet looked at
directly — `on_open_sent`/`on_open_confirm`/`on_established` were already
covered by the fault-injection-testing work and the collision-detection deep
dive above). The full ~1200-line §8.2.2 per-state event table was not
re-derived clause-by-clause this pass — see the honesty note at the end of
this section.

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §8.1.2: only Event 1 (ManualStart) and Event 2 (ManualStop) are mandatory administrative events; Events 3-8 (Automatic* variants tied to DampPeerOscillations/IdleHoldTime/etc.) are all optional | Confirmed correct — scope choice, not a gap | This implementation has `ManualStart`/`ManualStop` and doesn't implement automatic start/stop, peer-oscillation damping, or delay-open — all legitimately optional per the RFC's own text, same category of deliberate scope choice as third-party NEXT_HOP (§5) and multi-version negotiation (§7) | — |
| §8.1.3/8.1.4: mandatory timer/TCP events (ConnectRetryTimer_Expires, HoldTimer_Expires, KeepaliveTimer_Expires, TCP success, TcpConnectionFails) vs. optional ones tied to TrackTcpState/DelayOpen | Confirmed correct | All mandatory timer/TCP events have direct `FsmInput` equivalents (`ConnectRetryTimerExpired`, `HoldTimerExpired`, `KeepaliveTimerExpired`, `TcpConnected`, `TcpFailed`) already extensively tested; optional ones (DelayOpenTimer, granular TCP-state tracking) aren't modeled, consistent with not implementing DelayOpen | — |
| `on_idle`: only `ManualStart`/`ConnectRetryTimerExpired` transition out (to Connect); everything else ignored | Confirmed correct | `fsm/mod.rs:245-256` — the `ConnectRetryTimerExpired` arm here is what makes the earlier `HoldTimerExpired` fix (fault-injection-testing work) actually complete a reconnect cycle: without `on_idle` handling this input, arming the retry timer on hold-timeout would be a no-op. Already proven end-to-end by `mid_session_tcp_reset_recovers_cleanly` (e2e). | — |
| `on_connect`: TCP success → OpenSent; TCP failure → Active + restart ConnectRetryTimer; ConnectRetryTimer_Expires → re-initiate + restart timer; ManualStop → clean stop | Confirmed correct | `fsm/mod.rs:258-272` — matches the RFC's Connect-state behavior structurally | — |
| `on_active`: TCP success → proceed; ConnectRetryTimer_Expires → back to Connect + re-initiate; ManualStop → clean stop | Confirmed correct | `fsm/mod.rs:274-287` | — |

**Honesty note:** this pass did not re-derive the full §8.2.2 per-state event
table (all 6 states × ~10 applicable events each) clause-by-clause against
the RFC prose — that table is enormous (~1200 lines) and this codebase's
core state-transition behavior (Idle→Connect→OpenSent→OpenConfirm→
Established, hold/keepalive timers, NOTIFICATION-before-close) has already
been extensively exercised by the fault-injection-testing work (which found
and fixed the `HoldTimerExpired`/`ConnectRetryTimer` bug) and by this pass's
own collision-detection deep dive (§6.8). Marking the remaining untouched
corners "confirmed correct" without actually re-deriving them would defeat
the point of this audit — they're left as an open item for a future pass
rather than assumed.

**§8 summary:** 5 clauses reviewed, all confirmed correct — plus the §6.8
collision-detection findings (2 confirmed gaps) already logged above under
§6.8, which this section doesn't re-count.

## §9.1 — Decision Process

### §9.1.1 — Phase 1: Calculation of Degree of Preference

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| iBGP-learned route: LOCAL_PREF attribute value is the degree of preference (or local policy overrides it) | Confirmed correct | Already covered under §5.1.5 above — LOCAL_PREF from iBGP peers is correctly honored | See §5 findings |
| eBGP-learned route: degree of preference is computed from local policy, not taken from the wire; if the eBGP peer sent a LOCAL_PREF, it has no bearing here | This directly reinforces the existing §5.1.5 finding, not a new one | This is the same underlying issue as the already-logged §5.1.5 gap (eBGP LOCAL_PREF not ignored) — this clause adds confirmation that the RFC's *positive* requirement (compute preference from policy) exists alongside the *negative* one (ignore the wire value). Checked: `ironbgp-policy` does have a `SetLocalPref` action (`action.rs:78-94`), so operators *can* assign a computed preference to eBGP routes via import policy — the mechanism for the "compute from local policy" half of this clause already exists and is unaffected by the wire-capture bug. | Same fix as the §5.1.5 finding closes this too |
| The computed degree-of-preference value MUST be used as LOCAL_PREF in any iBGP re-advertisement | ~~Needs investigation, minor~~ **Confirmed gap, open — [#369](https://github.com/dbrucknr/ironbgp/issues/369)** (2026-12-02, issue #231) | When policy explicitly sets `local_pref` via `SetLocalPref`, it correctly flows to `route_to_attributes` and gets attached on the wire to iBGP peers (`prepare_outbound`'s iBGP branch doesn't touch `local_pref` at all, so a policy-assigned value survives). When *no* policy sets it (the common/default case), the route's `local_pref` stays `None`, and no `LocalPref` attribute is attached to the iBGP-bound UPDATE at all — the receiving iBGP peer then defaults it to 100 on their own side, which happens to produce the same *numeric* outcome as an explicit `LocalPref(100)` would, but isn't literally "using the computed value as LOCAL_PREF in the readvertisement" as the RFC's text describes. Low practical impact given the numeric outcome matches in the default case. **Resolved 2026-12-02:** the question is not whether a peer would notice. RFC 4271 §5.1.5: "LOCAL_PREF is a well-known attribute that SHALL be included in all UPDATE messages that a given BGP speaker sends to other internal peers"; RFC 7606 does not revise sending. `route_to_attributes`/`route_v6_to_attributes` (`crates/ironbgpd/src/outbound.rs`) emit it only `if let Some(lp) = route.local_pref`, and nothing fills in a value for an internal peer. Reproduced with a temporary daemon test (not kept, since it asserts the defect): a route from an external peer, no import policy setting LOCAL_PREF, reached an internal peer as `[Origin, AsPath, NextHop]`. An originated route without `local_pref` takes the same path. The receiver's default of 100 matches what this speaker's own decision process assumed (`LocalPref::DEFAULT`), but that is the receiver's choice, not ours | Send LOCAL_PREF to every internal (and confederation-member) peer, using the degree of preference the decision process used (`LocalPref::DEFAULT` when none was set), with a test that an iBGP-bound UPDATE always carries it |

**§9.1.1 summary:** 3 clauses reviewed — 1 confirmed correct, 1 reinforcing
an already-logged gap (not double-counted), 1 minor needs-investigation,
resolved 2026-12-02 (issue #231) as a confirmed gap: LOCAL_PREF is not always
sent to internal peers.

### §9.1.2 / §9.1.2.1 / §9.1.2.2 — Phase 2: Route Selection, Resolvability, Tie-Breaking

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §9.1.2.1: exclude routes with unresolvable NEXT_HOP from Phase 2 | Confirmed correct (cross-referenced, not re-derived fresh) | This is already extensively covered by the existing FIB-integration/oracle work (`NextHopOracle`, `is_valid_next_hop_v4/v6`, Step 1 of the comparator rejecting unreachable NEXT_HOP) tracked and tested elsewhere in this project (TODO.md history items on FIB write-failure counters, IGP metric oracle, etc.) | Existing test suite for `NextHopOracle`/Step 1 |
| §5.1.3: "The immediate next-hop address is determined by performing a recursive route lookup operation for the IP address in the NEXT_HOP attribute"; §9.1.2: a change of it MUST rerun Phase 2 | **Confirmed gap, fixed 2026-11-30** (reproduced on Linux 7.0.14) | `NEXT_HOP` itself was passed to the kernel as the gateway, so a route behind a gateway was advertised and never installed. The writer now uses the resolving route's gateway and interface and follows changes. A route that cannot be installed is still advertised; §9.1.3's condition that the Routing Table can forward it is then not met, which is surfaced (`ironbgpd_bgp_fib_routes_uninstalled`) rather than enforced (open, [#317](https://github.com/dbrucknr/ironbgp/issues/317)). Routes through nexthop objects are not resolved ([#186](https://github.com/dbrucknr/ironbgp/issues/186)); a link-local next hop is not installed ([#62](https://github.com/dbrucknr/ironbgp/issues/62)). [#299](https://github.com/dbrucknr/ironbgp/issues/299) | `fib::kernel_tests`, `kernel_fib_netns::a_resolved_next_hop_can_be_installed`; nexthop objects remain |
| §9.1.2 / §9.1.2.1: exclude a route that "would become unresolvable if it were installed", e.g. one resolving through itself | **Confirmed gap, fixed 2026-11-30** (read in source, then reproduced) | Not checked before. A route covering its `NEXT_HOP` more specifically than the gateway route that resolves it is now not selected, and logged. A longer prefix is not held against an attached subnet that resolves `NEXT_HOP`: an interpretation, since no route is followed to forward there. A route with the same prefix, table and metric as the resolving one is excluded either way. The reason first recorded was that the kernel would replace that route (reproduced: both were then lost); **that reproduction predates the ownership change** (#302, the §3.2 row below), since which the writer adds with exclusive creation and the resolving route is kept (rechecked 2026-12-01 on Linux 7.0.14, IPv4 and IPv6, with the exclusion removed). With a lower metric it is excluded unless the subnet is attached: the route would be preferred, and a lookup of `NEXT_HOP` would then match it (checked likewise). The attached-subnet exemption, both same-prefix exclusions and BGP routes never resolving are existing behaviour pending explicit acceptance (`DECISIONS.md`, ADR-009). Mutual recursion between two BGP routes cannot arise because BGP routes never resolve. The exclusion applies only where routes are installed into the table next hops are resolved in (`next_hop_table`, or every table with `0`): "installed in the routing table" is that table, and a write elsewhere leaves resolution as it was. Applying it across separate tables rejected feasible routes (reproduced, IPv4 and IPv6, fixed 2026-11-30). | `test_selection_asks_the_oracle_about_the_candidates_own_prefix`, `a_route_that_would_become_its_own_resolver_is_recognised`, `only_a_write_into_the_resolving_table_can_take_over_a_next_hop`, kernel `ipv{4,6}_route_installed_beside_the_resolving_table_is_written` |
| §5.1.3: "A BGP speaker SHALL NOT install a route with itself as the next hop" | **Confirmed gap, open** (reproduced on Linux 7.0.14, IPv4; the kernel refuses it for IPv6) | A `NEXT_HOP` equal to one of the host's own addresses inside a connected subnet resolves to itself and the kernel accepts it. Older than #299. Ingress rejects only the session's own address (§6.3 (a)); originated routes are the likely case. [#318](https://github.com/dbrucknr/ironbgp/issues/318) | Knowing the host's addresses (the snapshot holds one table, not `local`) |
| §3.2: "the Routing Table is used for resolution of the next-hop addresses specified in BGP updates" | **Confirmed gap, fixed 2026-11-30** (reproduced on Linux 7.0.14) | The table BGP routes were installed into was the only one resolved against, so an empty table of its own held back routes the host could forward. `next_hop_table` now names the resolving table, and is required when `fib_table` is neither 254 nor 0. Mapping the RFC's one Routing Table onto Linux tables is an interpretation; policy rules are not followed ([#186](https://github.com/dbrucknr/ironbgp/issues/186)), and a default route resolves (§9.1.2.1). [#300](https://github.com/dbrucknr/ironbgp/issues/300) | `config::tests`, `next_hop_table_config`, fixture scenarios `split` and `refused` |
| §3.2: "whether a BGP route should override a route to the same destination installed by another source, is a local policy decision" | **Policy chosen and enforced 2026-11-30** (the opposite behaviour reproduced on Linux 7.0.14) | Writes used `NLM_F_REPLACE` and deletes named no gateway or type, so a static, IGP or other speaker's route at the same prefix, table and metric was taken over and then removed, and startup removed every `RTPROT_BGP` route. The daemon now never overrides; ownership is its own record. A blocked route stays advertised: §9.1.3 asks that the destination "may be forwarded appropriately by the Routing Table", which the other route does, unless it discards. Whether to keep advertising is open: [#317](https://github.com/dbrucknr/ironbgp/issues/317). [#61](https://github.com/dbrucknr/ironbgp/issues/61) | `kernel_fib_netns::{a_static_route,another_bgp_speakers_route}_survives_the_writer`, `fib::owned::tests`, fixture `check_ownership` |
| §9.1.2.2 tie-break order: (a) shortest AS_PATH, (b) lowest ORIGIN, (c) lowest MED same-neighbor-AS, (d) eBGP over iBGP, (e) lowest IGP metric, (f) lowest BGP Identifier, (g) lowest peer address | **Confirmed gap — (f) and (g) conflated. Fixed 2026-07-18 — see TODO.md #16** (`fix/rfc4271-bestpath-tiebreak-f-g`). Also caught and corrected a mislabeled `crates/ironbgp-rib/RFC.md` row that claimed BGP-Identifier tie-break was already ✅ tested, citing a test that actually only proved peer-IP ordering. | `best_path.rs`'s comparator implements (a)-(e) correctly (Steps 4-8 in the existing table, already ✅), then has its own extra "Step 9: oldest eBGP route" (see next row), then a single final "Step 10: Lowest peer IP address" (`best_path.rs:232-233`, `peer_b.cmp(peer_a)`) — comparing **peer IP address only**. This conflates the RFC's two *distinct* final criteria: (f) lowest **BGP Identifier** (the router-id from the peer's OPEN message) and (g) lowest **peer address** (the session's source IP) into a single peer-IP-only comparison, skipping (f) entirely. These are not always the same value — a router's BGP Identifier is commonly a loopback address, unrelated to the physical/session IP used for a given peering — so whenever two candidate routes tie all the way down to this point but their BGP-Identifier ordering and peer-IP ordering *disagree* (concretely: peer A has session IP 10.0.0.5 but BGP Identifier 1.1.1.1; peer B has session IP 10.0.0.2 but BGP Identifier 9.9.9.9 — RFC's (f) prefers A, since 1.1.1.1 < 9.9.9.9, but a peer-IP-only comparison prefers B, since 10.0.0.2 < 10.0.0.5), this implementation would pick a different winner than RFC 4271's literal algorithm specifies. This only matters in the (rare) case of a genuine full tie through step (e); most route comparisons resolve earlier. | A test with two routes tied through IGP metric and route age, but with BGP Identifier ordering and peer-IP ordering deliberately set to disagree, asserting the RFC's (f)-then-(g) order is followed rather than peer-IP-only |
| §9.1.2.2 note: "BGP implementations MAY use any algorithm that produces the same results" | Confirmed correct as a general principle, doesn't excuse the above | This MAY clause is about implementation technique (e.g. this codebase's single-pass comparator vs. the RFC's iterative "remove from consideration" pseudocode), not about skipping or reordering the criteria themselves — the (f)/(g) conflation above is a genuine divergence in *results* for the disagreeing-orderings case, not just a different-but-equivalent algorithm | — |
| (Extra, non-RFC step) "Step 9: oldest eBGP route" inserted between (e) and (f)/(g) | Confirmed correct — deliberate, common real-world deviation, not a gap | This specific step does not appear anywhere in RFC 4271's literal (a)-(g) list — it's a widely-implemented real-world BGP practice (preferring the older/more-stable eBGP route to reduce oscillation) that several major vendor implementations include, generally regarded as an acceptable, intentional deviation rather than a compliance defect, similar in spirit to this project's existing MRAI-withdrawal design choice (see §9.2.1.1 below) | — |
| §9.1.4 Overlapping Routes / ATOMIC_AGGREGATE "MUST NOT make NLRI more specific" | ~~Not yet reviewed this pass~~ **Confirmed correct (2026-12-02, issue #231)** — see the ATOMIC_AGGREGATE row under §5 | This project doesn't perform route aggregation (§9.2.2.2 not implemented, already noted under the §5 AGGREGATOR finding), so the specific "more specific NLRI" scenario this clause guards against has no applicable code path — tentatively N/A, but not independently confirmed this pass | Confirm there's no de-aggregation/more-specific-splitting logic anywhere that this would apply to |

**§9.1.2 summary:** 4 clauses reviewed (plus 1 not yet reviewed) — 3
confirmed correct (1 of those explicitly a deliberate non-RFC addition, not
a violation), 1 confirmed gap (the (f)/(g) conflation).

### §9.1.3 — Phase 3: Route Dissemination

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| A route SHALL NOT be installed in Adj-RIB-Out unless its destination and NEXT_HOP can be forwarded per the Routing Table; if excluded, the previously-advertised route MUST be withdrawn via UPDATE | Confirmed correct (cross-referenced) | Covered by the existing, extensively-tested FIB-reachability-change handling (`test_on_fib_change_withdraws_when_next_hop_goes_down`, `test_on_fib_change_reannounces_when_next_hop_recovers`, per `crates/ironbgp-rib/RFC.md`'s Step 1/Step 8 citations) — a NEXT_HOP going unreachable correctly triggers a withdrawal, not just a skip | Existing FIB-integration test suite |

**§9.1.3 summary:** 1 clause reviewed, confirmed correct.

## §9.2 — Update-Send Process

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §9.2.1.1: MinRouteAdvertisementIntervalTimer applies to "advertisement **and/or withdrawal**" of routes to a common destination set — the RFC's literal text does *not* exempt withdrawals | **Confirmed gap — in the documentation's RFC citation, not necessarily in the design decision itself** | `crates/ironbgpd/RFC.md` (before this pass) asserted "Withdrawals bypass MRAI (RFC 4271 §9.2.1.1 **explicit exemption**)" — I fetched and read the actual §9.2.1.1 text directly rather than trusting this citation, and it says the opposite: "Two UPDATE messages sent by a BGP speaker to a peer that advertise feasible routes **and/or withdrawal of unfeasible routes** to some common set of destinations MUST be separated by at least MinRouteAdvertisementIntervalTimer." There is no "explicit exemption" language anywhere in this section. The underlying *design decision* (send withdrawals immediately, unthrottled) is defensible on real-world safety grounds — delaying a withdrawal keeps a stale/blackholed route reachable for longer, a real operational cost that arguably outweighs strict adherence here — but the documentation overstated its RFC basis, claiming an explicit textual exemption that doesn't exist. Corrected the citation in `crates/ironbgpd/RFC.md` (✅ → ⚠️) as part of this pass; the underlying behavior itself is left as "needs a documented rationale, not a code change" rather than "confirmed gap requiring a fix," since I can't rule out this is intentional, defensible, real-world-informed engineering — just not what the raw RFC text says. | Either (a) find the actual justification (operational-safety reasoning, a related errata, or common-practice citation) and rewrite the doc's claim honestly instead of citing a nonexistent "explicit exemption," or (b) reconsider whether withdrawals should in fact respect MRAI per the literal text — this is a judgment call, not an obvious bug, so it shouldn't be fixed reflexively |
| MRAI enforcement itself (30s eBGP window, per-NLRI suppression/flush) | ~~Confirmed correct~~ **Confirmed gap, fixed 2026-11-23** | Originally marked well-tested on the strength of `mrai_suppresses_ebgp_announcement_within_window`, `mrai_passes_after_window_elapsed`, `flush_mrai_pending_clears_elapsed_pending`. Those tests only re-computed the elapsed-time comparison or drained an empty pending set, and none checked what reached a peer. In fact a replacement held back by MRAI was committed to the Adj-RIB-Out before the check, so the release at expiry diffed to `NoChange` and the peer kept the stale path forever, violating "the last route selected SHALL be advertised at the end of MinRouteAdvertisementIntervalTimer". The IPv6 path applied no MRAI at all. Fixed with `MraiTracker::gate` (`crates/ironbgpd/src/daemon/route.rs`) and proven by `crates/ironbgpd/src/daemon/mrai_flush_tests.rs`. See `CHANGELOG.md` 2026-11-23. | Same |
| iBGP MRAI SHOULD be ≥5s (or SHOULD NOT apply the eBGP procedure to iBGP at all — RFC offers this as an explicit either/or) | Confirmed correct — already tracked as a known, deliberate deferral | `crates/ironbgpd/RFC.md` already documents this as deferred (❌), and `RFC_REQUIREMENTS.md`'s §9.1/§9.2 rows are already ⚠️ reflecting it — nothing new to add here, this pass just confirms the existing tracking is accurate | Already tracked |
| §9.2: "A BGP speaker SHOULD NOT advertise a given feasible BGP route from its Adj-RIB-Out if it would produce an UPDATE message containing the same BGP route as was previously advertised" | **Confirmed gap, fixed 2026-12-05** | Found from a one-off CI failure of `repeating_an_announcement_does_not_re_advertise_the_reflected_route` on #435. That test passed only when both announcements fell in the same second. `propagate_prefix`/`propagate_prefix_v6` compared the new route with the Adj-RIB-Out's copy using `Route`'s derived `==`. That compares `received_at`, a local timestamp in seconds that is never encoded. So a peer that repeated an unchanged route in a later second had it re-advertised, unchanged, to every other peer. They now compare with `Route::advertises_same`, which ignores `received_at`, `peer_bgp_id` and `staleness`, and compares every encoded field | Done: `rr_reflection_tests::a_repeat_received_in_a_later_second_is_not_re_advertised` (fails in every run without the fix) and `route::tests::advertises_same_ignores_only_what_is_never_encoded` |

**§9.2 summary:** 4 clauses reviewed — 2 confirmed gaps (one a documentation
citation, not necessarily the underlying design; one fixed 2026-12-05), 2
confirmed correct (one an already-known, already-tracked deferral).

## §10 — BGP Timers

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| ConnectRetryTimer, HoldTimer, KeepaliveTimer are all configurable per-connection; Hold Time of 0 disables Hold/Keepalive timers | Confirmed correct | Already extensively covered under §4.2/§6.2/§8 above and by the fault-injection-testing work — `test_hold_time_zero_disables_timers`, `DEFAULT_CONNECT_RETRY_TIME`, per-peer `connect_retry_time` config | Existing test suite, no new gaps found |
| KeepaliveTimer recommended at 1/3 of Hold Time | Confirmed correct | `test_keepalive_interval_is_third_of_hold_time` (already ✅ per `crates/ironbgp-session/RFC.md`) | Same |

**§10 summary:** 2 clauses reviewed, both confirmed correct — no new
findings; this section is fully subsumed by work already covered elsewhere
in this audit.

### RFC 4271 running total (§4, §5, §6.2–§7, §8, §9, §10)

42 clauses reviewed — **28** confirmed correct (revised down from 29 — see
the missing-mandatory-attribute correction above, moved to confirmed gap
after the RFC 7606 pass below), **9** confirmed gaps, 5 needs
investigation. *Resolved 2026-12-02 (issue #231):* of those 5, 2 are
confirmed correct (§4.3 same prefix withdrawn and announced, §5.1.6
ATOMIC_AGGREGATE) and 3 are confirmed gaps, all open (§5.1.3 self next hop,
#318; §6.2 malformed Optional Parameter, #101; §5.1.5/§9.1.1 LOCAL_PREF to
internal peers) — 30 confirmed correct, 12 confirmed gaps, none left to
investigate. **RFC 4271 audit considered substantially complete** —
remaining unaudited: §1-§3 (definitional/overview, low value), the full
§8.2.2 per-state event table (already extensively exercised by testing,
explicitly not re-derived clause-by-clause — see honesty note above), and
§9.1.4 (overlapping routes, tentatively N/A pending confirmation).

**All 9 confirmed gaps, for reference:** (1) OPEN/ROUTE_REFRESH accept
trailing padding (§4.1); (2) no Attribute Flags Error detection (§4.3);
(3) unrecognized transitive-optional attributes can't survive a relay
(§5); (4) eBGP LOCAL_PREF not ignored (§5.1.5 — most severe of the
"silent policy corruption" class); (4b) missing well-known mandatory
attribute triggers session-reset instead of RFC 7606's treat-as-withdraw
(§5/§6.3 — corrected after the RFC 7606 pass, see below; arguably the
most operationally severe finding of the whole audit given how easily
triggered it is); (5) unrecognized OPEN optional
parameters silently skipped (§6.2); (6) unrecognized well-known
attributes accepted as ordinary unknowns (§6.3); (7) connection
collision BGP-ID comparison inverted (§6.8 — most severe overall,
interop-breaking in a specific race); (8) tie-break steps (f)/(g)
conflated into peer-IP-only (§9.1.2.2). All filed in `TODO.md` (#12-#15),
none fixed as part of this diagnostic audit.

---

*(Sections §1–3 not covered — low value, mostly definitional.)*

**Cross-reference note:** the RFC 4271 §6.8 finding above ("A collision with
an existing Established connection causes the new connection to be closed" —
marked Confirmed correct) needs a caveat discovered during the RFC 4724 pass
below: that verdict is only correct for **non-GR** sessions. RFC 4724 §5
overrides this specific behavior for GR-negotiated sessions, and this
implementation doesn't make that distinction at all. See the RFC 4724
section's §5 finding below for detail — not re-litigated here to avoid
duplicating the same evidence in two places.

---

# RFC 4724 — Graceful Restart Mechanism for BGP

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc4724 (843 lines,
much shorter than RFC 4271), read in full; cross-checked against
`ironbgp-session` (capability codec, FSM), `ironbgp-rib` (stale-route
marking/best-path de-preference), and `ironbgpd` (`daemon/gr.rs`,
`daemon/peer.rs`, `daemon/capabilities.rs` — the bulk of the GR logic lives
here). This project had already implemented substantial GR functionality
across several earlier work sessions (R-bit lifetime, Phase 2 "Receiving
Speaker" stale-route retention, EOR send/receive, per-family retention,
GR-deadline-expiry flush) with an existing, extensive test suite — this
pass re-verifies that work against the actual RFC text fresh, rather than
trusting the existing `crates/ironbgpd/RFC.md` checklist at face value, and
specifically looks for the class of requirement that's easy to miss
entirely: things the checklist never had a row for in the first place.

**Overall finding: the *Receiving Speaker* role (§4.2 — holding a peer's
routes as stale when the peer restarts) is thoroughly implemented and
well-tested. The *Restarting Speaker* role (§4.1 — deferring our own route
selection when *we* restart) has no implementation at all.** These are two
distinct, independent halves of the RFC that a full implementation needs
both of, and the existing documentation's "helper role, speaker role"
framing doesn't clearly separate them, which likely contributed to §4.1
never being tracked as a gap.

## §2 — Marker for End-of-RIB

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| IPv4 unicast EOR = minimum-length UPDATE; other AFI/SAFI EOR = UPDATE with only MP_UNREACH_NLRI, empty withdrawn, for that AFI/SAFI | Confirmed correct (cross-referenced, not re-derived fresh) | Already extensively tested per `crates/ironbgpd/RFC.md`: `test_on_established_empty_rib_sends_eor_only`, `test_on_established_ipv6_capable_peer_receives_both_eors`, `test_ipv4_eor_received_is_recorded`, `test_ipv6_eor_received_is_recorded` — this pass read the RFC text directly and confirms the format description matches what these tests exercise | Existing test suite |

**§2 summary:** 1 clause reviewed, confirmed correct (well pre-existing
test coverage).

## §3 — Graceful Restart Capability

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| R-bit: set when the speaker has restarted; peer MUST NOT wait for EOR from a speaker with R=1 before advertising | Confirmed correct (cross-referenced) | R-bit lifetime already implemented and tested (`spawn_config_r_bit_set_within_restart_window`, etc.); the "peer must not wait for EOR from an R=1 speaker" half is a *receiving*-side behavior this project implements when *we* are the receiver — not independently re-verified this pass, but consistent with the existing `gr_capable_peers`/EOR-wait logic described in `crates/ironbgpd/RFC.md` | — |
| F-bit: only set if forwarding state was genuinely preserved during restart | ~~Confirmed correct (cross-referenced)~~ **Confirmed gap, fixed 2026-11-28** | The F bit was clear only with `restarting = true`; by default a restarted daemon claimed forwarding state it had just removed. The cited tests asserted that behaviour. See the §4.1 pass below | `daemon::gr_f_bit_tests` |
| A BGP speaker MUST NOT include more than one instance of the Graceful Restart Capability; if the peer does anyway, the receiver **MUST ignore all but the *last* instance** | **Confirmed gap. Fixed 2026-07-18 — see TODO.md #17** (`fix/rfc4724-rfc9234-capability-duplicates`). | `peer.rs:383-402`'s `.find_map(\|c\| ...)` iterates the peer's advertised capabilities in wire order and returns the **first** `GracefulRestart` capability with `restart_time > 0` — the opposite of "ignore all but the last." The existing tests (`duplicate_gr_capabilities_do_not_panic_and_first_wins`, `zero_gr_then_nonzero_gr_uses_first_nonzero`) directly name and assert the current (non-compliant) "first wins" behavior. Real-world likelihood is low — a peer sending 2+ GR capability instances is itself an RFC violation on the sender's part — but the receiver-side handling is backwards when it happens. Corrected the misleading `crates/ironbgpd/RFC.md` row (which had claimed this as ✅) to ⚠️. | Reverse the `find_map` to take the last match instead of the first (e.g. iterate and overwrite rather than short-circuit on first `Some`), then rename the tests to describe correct ("last wins") behavior |
| Zero <AFI,SAFI> tuples in the capability ⇒ sender can't preserve forwarding state for any family, but still supports Receiving-Speaker procedures; Restart Time is irrelevant in this case | Confirmed correct | `families: Vec<GracefulRestartFamily>` naturally supports an empty vec with no special-casing needed elsewhere in the pipeline; proptest fuzzing already covers arbitrary family lists including empty ones (`gr_capability_roundtrips`) | Existing proptest suite |

**§3 summary:** 4 clauses reviewed — 3 confirmed correct, 1 confirmed gap.

## §4.1 — Procedures for the Restarting Speaker

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| MUST retain forwarding state (if possible) and mark stale; MUST NOT differentiate stale vs. other info during forwarding | ~~Confirmed correct — by architecture~~ **Confirmed gap, open** (re-assessed 2026-11-28) | Retaining is possible: the `RTPROT_BGP` routes survive the process, and startup deletes them. The F bit being honest about that does not satisfy the MUST. See `TODO.md` | Retain and mark stale across a restart |
| MUST set R-bit in OPEN after restart | Confirmed correct (already established, prior work) | `spawn_config_r_bit_set_within_restart_window` | Existing test suite |
| F-bit set only if forwarding state was genuinely preserved | Confirmed correct (already covered under §3 above) | — | — |
| **MUST defer route selection for an address family until (a) EOR received from all GR-capable peers (excluding restarting ones) or (b) the Selection_Deferral_Timer expires; an implementation MUST support a configurable timer for this** | **Fixed — see `daemon/deferral.rs`, `selection_deferral_time` config.** Scoped to **outbound-advertisement-only** deferral (Loc-RIB/FIB computation stays immediate) rather than the RFC's literal "defer route selection" — this matches BIRD's real implementation, confirmed by reading `nest/proto.c`'s doc comment directly: BIRD "implements graceful restart recovery by deferring export of routes to protocols until routing tables are refilled," not by deferring Loc-RIB computation itself. Applies on **every** startup when configured nonzero, independent of the `restarting` flag (which only controls the R-bit) — a startup with incomplete peer state is a risk regardless of whether the restart was planned. | `SelectionDeferral` struct (`daemon/deferral.rs`): per-family (`v4_released`/`v6_released`) one-way latch, `recompute()` implements the wait-set over the **full configured peer set** (not just currently-established peers — an early design draft got this wrong and was caught in review: at daemon startup zero peers are established yet, so an established-only wait-set would let one fast peer's EOR falsely satisfy the wait-set before a slow peer even attempts its TCP connection), `force_release()` implements timer-expiry path (b). `propagate_prefix`/`propagate_prefix_v6` (`outbound.rs`) gained a `deferred: bool` parameter — when deferred, returns `NoChange` before touching `loc_rib`/`adj_rib_out`/`export_policy` at all, so there's nothing to reconcile once the gate opens. `on_established`'s initial dump is independently gated per family; `recompute_selection_deferral` (triggered on EOR receipt, peer establishment, and permanent peer removal) runs a gate-open catch-up (full dump + EOR) for every currently-established peer once a family releases. **Wait-set membership correction (Codex PR review, 2026-08-04):** §3 explicitly recommends advertising GracefulRestart with `restart_time == 0` (no `<AFI,SAFI>` families) purely to signal EOR intent, and §4.1's exclusion is for peers that "do not advertise the graceful restart capability" at all — not for `restart_time == 0` peers. The first cut of `extract_gr_capability()` collapsed `restart_time == 0` to the same "no capability" bucket used for `gr_capable_peers` (the stale-route-retention set, correctly `restart_time > 0`-gated), so an EOR-only peer was wrongly excluded from the wait-set and released the gate before its EOR arrived — exactly the incomplete-RIB startup churn this feature exists to prevent. Fixed by tracking "advertised GR capability at all" (`RibSnapshot::gr_advertised_peers`, new field) separately from `gr_capable_peers`; `extract_gr_capability()` now returns a `bool` advertised flag alongside `restart_time`, and extracts the R-bit regardless of `restart_time` (previously lost for the zero-time case, `gr_peer_restarting` was wrongly never set for an EOR-only-but-restarting peer either). | `daemon/deferral.rs` unit tests (wait-set membership rules, one-way latch, force-release), `outbound.rs` deferred-gate tests (NoChange + AdjRibOut untouched for both Announce- and Withdraw-shaped decisions), `daemon/mod.rs::selection_deferral_tests` (gate blocks propagation until EOR then catches up; unestablished configured peer keeps the gate closed; **an EOR-only (`restart_time == 0`) GR peer keeps the gate closed until its own EOR**; forced release overrides an unsatisfied wait-set; `selection_deferral_time == 0` is a true no-op). |

**§4.1 summary:** 4 clauses reviewed — 4 confirmed correct (the former gap
is now fixed).

## §4.2 — Procedures for the Receiving Speaker

This is the half of RFC 4724 this project has invested the most engineering
effort in, and it shows — this pass didn't find any new gaps here beyond
what's already tracked, and confirms the existing extensive test suite
(`crates/ironbgpd/RFC.md`'s ~15 rows under this section, all ✅, covering
per-family retention, EOR-triggered pruning, GR-deadline-expiry flush,
stale-route de-preference in best-path, and clean-vs-unclean termination
handling) genuinely matches the RFC text on a fresh read.

> **Correction (2026-11-23, issue #68):** the "stale-route de-preference in
> best-path" item above was not RFC behavior and should not have been
> confirmed. RFC 4724 §4.2 says the router "MUST NOT differentiate between
> stale and other routing information during forwarding" (RFC 8538 §4.1
> keeps the sentence), and RFC 9494 §1 says "in conventional GR, route
> preference is not affected" — depreferencing is Long-Lived GR behavior.
> The comparator ranked any fresh route above any stale one before
> `LOCAL_PREF`, and the test proving it cited §4.2. Fixed: staleness is now a
> `Staleness` enum that `prefer` does not read, and is reset on the
> advertised copy (marking had also been re-sending identical UPDATEs). This
> is the CLAUDE.md failure mode exactly — a test name citing an RFC for
> behavior the RFC does not require.

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| On (undetected) TCP termination + new incoming connection from a GR-capable peer: MUST treat as termination of the old session, close old, keep new, **no NOTIFICATION sent** | See the §5 finding below — this is the FSM-level mechanism for this clause, and it's missing | — | See §5 below |
| On detected TCP termination for a GR-capable peer: retain routes for all previously-negotiated families, mark stale; delete any *already*-stale routes from a prior restart (handles consecutive restarts; RFC 8538 §4.1: only without the N bit) | ~~Confirmed correct~~ **Confirmed gap, fixed 2026-11-27 (issue #181)** | Retention and marking were implemented; deletion never was. The cited test refreshed nothing and asserted the route survived a second loss without the N bit, which the clause prohibits | `daemon::gr_consecutive_restart_tests` |
| Our own R-bit MUST NOT be set unless we ourselves have restarted | Confirmed correct | Covered by the R-bit lifetime logic already verified under §3/§4.1 | — |
| If session doesn't re-establish within peer's advertised Restart Time, MUST delete all stale routes from that peer | Confirmed correct | `gr_deadline_expiry_flushes_stale_routes`, e2e `gr_phase2_routes_held_during_restart_window_then_flushed_on_expiry` | Existing test suite |
| On re-establishment: if F-bit not set for a family, or family absent from the new capability, or GR capability absent entirely ⇒ MUST immediately remove all stale routes for that family | ~~Confirmed correct (cross-referenced)~~ **Confirmed gap, fixed 2026-11-28 (issue #215)** | `on_established` decided from the families of the *previous* session's capability and never read the F bit or the new capability. See the 2026-11-28 pass below | `daemon::gr_forwarding_state_tests`, `daemon::gr_rules::tests` |
| MUST send EOR after completing initial update (including the no-routes case) | Confirmed correct | Already covered under §2 | — |
| MUST replace stale routes with new updates as they arrive; MUST immediately remove any still-stale routes once peer's EOR is received | Confirmed correct | `eor_prunes_stale_routes_not_refreshed_by_peer`, `gr_phase2_eor_prunes_stale_routes_not_refreshed_by_peer` (e2e) | Existing test suite |
| MAY support a configurable upper-bound timer on stale-route retention (independent of Restart Time) — **RFC 8538 §4.1 makes this MUST** | ~~Confirmed correct~~ **Confirmed gap, fixed 2026-11-30 (issue #216)** | The Restart Time deadline is removed at re-establishment, so a peer that came back and never sent End-of-RIB kept its stale routes. The Restart Time is not the "stale timer". See the 2026-11-30 pass below | `daemon::gr_stale_timer_tests`, `daemon::stale_timer::tests` |

**§4.2 summary:** 8 clauses reviewed. This pass recorded all as confirmed
correct; three of those verdicts were wrong (see the rows struck through above
and the 2026-11-27 pass below).

> **Correction (2026-11-24, issues #81/#82):** "all confirmed correct" held for
> the clauses as tested, but two things the §4.2 text implies were wrong in the
> code, both found by tracing what the *stale marking path does with the
> Adj-RIB-In* rather than by re-reading the clauses:
>
> 1. *Retained ≠ eligible.* `mark_stale_and_repropagate` reinserted the raw,
>    **pre-policy** Adj-RIB-In routes as Loc-RIB candidates (`AdjRibIn::mark_all_stale`
>    returned clones "for `LocRib` re-insertion"), so policy-/ROV-/OTC-rejected
>    routes entered the Loc-RIB and LOCAL_PREF/OTC rewrites were lost. #139/#140
>    had already routed the stale routes back through import policy; the remaining
>    hole was BLACKHOLE-tagged routes, which that path imported as ordinary
>    unicast. Fixed by one classification pipeline shared with arrival
>    (`ImportPipeline::classify_gated`); `mark_all_stale` no longer returns routes.
>    RFC 4724 §4.2 only requires "retain" and "mark them as stale"; RFC 4271
>    §9.1.1–§9.1.2 still decide eligibility; RFC 8538 §4.1 changes neither.
> 2. *Only advertised families are retained.* §4.2: "retain the routes received from
>    the peer for all the address families that were previously received in the
>    Graceful Restart Capability". For a family the peer did **not** list,
>    `on_terminated` cleared the Adj-RIB-In and withdrew blackhole null routes but
>    left the peer's Loc-RIB entries, FIB routes and advertisements in place until
>    the Restart Time expired. Fixed (`flush_family_v4/v6`).
>
> A third item was noted here as the RFC 8538 §4.1 consecutive-restart rule not
> being distinguished. The deletion itself was missing; see the 2026-11-27 pass.

---

## RFC 4724 §4 / RFC 8538 §4 — session loss and consecutive restarts (2026-11-27, issues #203 and #181)

**Method:** fetched RFC 4724 and RFC 8538 and read §4, §4.2 and RFC 8538 §2–§5. RFC 4724's only
update is RFC 8538; RFC 8538 has none. RFC 4724's one verified erratum (7915) concerns its
"Updates" metadata. Each path was reproduced by a failing test before the fix.

The clauses:

* RFC 4724 §4: "the normal BGP procedures MUST be followed when the TCP session terminates due to
  the sending or receiving of a BGP NOTIFICATION message."
* RFC 8538 §4: with the "N" bit, on receiving a NOTIFICATION other than a Hard Reset the speaker
  "MUST follow the rules for the Receiving Speaker"; "The BGP speaker generating the BGP
  NOTIFICATION message MUST also follow the rules for the Receiving Speaker."; after a HOLDTIME
  expiry it "should generate the relevant BGP NOTIFICATION message" but "subsequently MUST follow
  the rules for the Receiving Speaker".
* RFC 8538 §4.1, replacing RFC 4724 §4.2: "If the "N" bit has not been exchanged with the peer,
  then to deal with possible consecutive restarts, a route (from the peer) previously marked as
  stale MUST be deleted."

| Finding | Confidence | Resolution |
|---|---|---|
| Hold Timer expiry, message header errors and FSM errors in Established were reported as `Unclean`, so routes were retained without the N bit | Confirmed gap (reproduced) | Fixed: `TerminationReason::NotificationSent` |
| The converse: UPDATE-error resets (RFC 7606 session reset) and `AutomaticStop` were reported as `OperatorStop`, so routes were flushed with the N bit. An earlier fix and its tests had chosen this deliberately, from RFC 4271 alone | Confirmed gap (reproduced) | Fixed: same variant |
| Still-stale routes were never deleted on a consecutive restart | Confirmed gap (reproduced) | Fixed: `delete_still_stale_routes` |
| Operator stop, peer removal and the maximum-prefix Cease flush but do not send a Hard Reset, although §4 then applies the Receiving Speaker rules to us | Confirmed gap (read from code) | Maximum prefixes fixed 2026-11-28 (pass below); peer removal, ironbgpd's only operator stop, fixed 2026-11-30 (issue #217, pass below) |
| §4.2 re-establishment removal (F bit, family or capability absent) and the §4.1 stale timer | Confirmed gaps | Removal fixed 2026-11-28 (issue #215, pass below); stale timer fixed 2026-11-30 (issue #216, pass below) |

---

## RFC 4724 §4.2 — stale routes at re-establishment (2026-11-28, issue #215)

**Method:** fetched RFC 4724, 8538, 9494 and 5492 and read RFC 4724 §3–§4.2, RFC 8538 §2–§4.1,
RFC 9494 §3.1 and §4–§4.2 and RFC 5492 §4. RFC 4724 is updated by RFC 8538 only. RFC 8538 §4.1
changes other sentences of §4.2, not this one. RFC 4724's errata concern its "Updates" metadata
and a section cross-reference. Tests were written first and failed on the unfixed code.

The clauses:

* RFC 4724 §4.2: "Once the session is re-established, if the "Forwarding State" bit for a specific
  address family is not set in the newly received Graceful Restart Capability, or if a specific
  address family is not included in the newly received Graceful Restart Capability, or if the
  Graceful Restart Capability is not received in the re-established session at all, then the
  Receiving Speaker MUST immediately remove all the stale routes from the peer that it is retaining
  for that address family."
* RFC 8538 §4: "If the Forwarding State bit is not set, then, according to the procedures in
  Section 4.2 of [RFC4724], the relevant routes will be flushed".
* RFC 4724 §3: with several instances of the capability, "the receiver of the advertisement MUST
  ignore all but the last instance".

| Case | Result | Evidence |
|---|---|---|
| Capability not received / family not included / F bit clear ⇒ remove at once | **Confirmed gap, fixed** | `daemon::gr_forwarding_state_tests` |
| F bit set ⇒ keep until End-of-RIB | Confirmed correct | same |
| Only the last capability instance counts | Confirmed correct | `only_the_last_capability_instance_decides` |
| One `<AFI, SAFI>` twice in one capability | **No RFC rule.** RFC 4724 §3 and RFC 5492 §4 speak of repeated capabilities, not repeated tuples. Local choice: preserved only if every entry sets the F bit | `conflicting_entries_for_one_family_remove_its_routes` |
| RFC 9494 Long-Lived Graceful Restart (its own F bit, for the LLGR period) | Not implemented; no effect on this rule | — |

The `gr_phase2` fixtures re-established with the F bit clear and asserted that the routes were still
there to be swept by End-of-RIB: the CLAUDE.md failure mode, a test describing behaviour the cited
section prohibits. They now set the bit.

Found alongside: the F bit this speaker sends is set after a restart unless `restarting = true` is
configured (RFC 4724 §4.1). Fixed in the pass below.

**e2e, added 2026-11-28.** The one e2e test of the End-of-RIB sweep,
`gr_phase2_eor_prunes_stale_routes_not_refreshed_by_peer`, never lost its session: a Docker
network disconnect sends nothing on TCP, and the test finished before the Hold Timer. The daemon
logged one "session established", the withdrawn route left by an ordinary UPDATE, and the test
still passed with the sweep removed from the daemon. It had been cited above as evidence. It now
restarts a real FRR, and `graceful_restart_reconnect.rs` covers each removal condition. Both
require the loss and the second establishment to be seen, and were checked against daemons with
no removal on a clear F bit, no End-of-RIB sweep, and removal despite a set F bit. The F bit
GoBGP, FRR and BIRD send is tabulated in `crates/ironbgpd/RFC.md`.

---

## RFC 7999 — BLACKHOLE Community (audited 2026-11-24, issues #81/#82)

**Method:** read RFC 7999 §3.1–§3.3, §4 and §6 directly (no amending RFC; RFC 7606 and
RFC 6811 are cross-referenced by §3.3), then traced every code path that reads the
BLACKHOLE community. The pre-existing implementation and tests had been derived from the
community's *meaning* ("discard this prefix"), not from the §3.3 conditions on honoring it.

| Clause | Confidence | Notes | What closed / would close it |
|---|---|---|---|
| §3.3 MUST only accept and honor under two conditions: prefix covered by an equal-or-shorter authorized prefix; receiving party agreed on the session | **Confirmed gap — fixed** | `handle_update` tested only for the community, before import policy, so any peer — under import default Reject too — installed a kernel null route. Nothing modeled "agreement" or "authorized prefix". | `blackhole_authorized_prefixes` (validated `BlackholeScope`), `BlackholeAgreement::authorize` → `AuthorizedBlackhole`; regression tests in `issue_81_82_tests.rs` fail on the pre-fix tree |
| §3.3 MUST ensure origin validation does not inadvertently block legitimate blackholes | **Confirmed correct after the fix** | Before: ROV never saw blackholes (bypass) — correct by accident, wrong by being unconditional. After: structural exemption (authorized requests are classified instead of by the import policy); a control test shows the same untagged host route *is* ROV-rejected. | `authorized_blackholes_are_exempt_from_origin_validation` |
| §3.3 / §4 default: do not discard traffic without an explicit directive | **Confirmed gap — fixed** | Default was "honor". Now default is denied. | `reject_default_blackhole_announcement_has_no_fib_effect` |
| §3.2 SHOULD keep a blackhole local (NO_ADVERTISE / NO_EXPORT) | **Confirmed correct** | An honored blackhole never enters the Loc-RIB, so it is never exported. The bug was the *re*-evaluation path: `reapply_import_policy` and GR stale marking imported the stored raw route as unicast, and the next propagation exported it. | `reevaluation_never_imports_a_blackhole_route_as_unicast`, `graceful_restart_never_turns_a_blackhole_route_into_unicast`, property `ipv{4,6}_pipeline_invariants` |
| §3.3 error handling: malformed community ⇒ RFC 7606 treat-as-withdraw | **Confirmed correct (not changed here)** | Handled at the wire layer; the community attribute length check is in `ironbgp-session`. | — |
| Null-route ownership: a route that was never installed must not remove a null route | **Found while fixing** | The old code inferred "this peer owns a null route" from the stored route's community, which is wrong for any route that was dropped/denied, and could not tell two peers asking for the same prefix apart. | `BlackholeBook` (per-prefix holder set; kernel route withdrawn only by the last holder) |

---


## §5 — Changes to BGP Finite State Machine

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Idle state: resource initialization excludes whatever's needed to retain routes per §4.2 | Confirmed correct — by architecture | Route retention (`gr.rs`'s stale-tracking) lives entirely in `ironbgpd`, independent of `ironbgp-session`'s FSM state — Idle-state FSM resource cleanup in `ironbgp-session` has no interaction with route retention at all, satisfying this by construction/separation of concerns | — |
| NOTIFICATION or TcpConnectionFails when GR **not** negotiated: normal immediate flush (unchanged from base RFC 4271) | Confirmed correct | This is the pre-existing, non-GR default behavior, already covered generally | — |
| **TcpConnectionFails specifically (not NOTIFICATION) when GR **was** negotiated: retain routes per §4.2 rather than deleting them outright** | ~~Confirmed correct~~ Receiving side only; a NOTIFICATION *sent* retained routes until 2026-11-27 (issue #203) | This exact distinction (unclean/TCP-failure → retain for GR peers; NOTIFICATION/clean → flush immediately) is precisely what `unclean_termination_of_gr_peer_retains_routes` and `clean_termination_flushes_immediately` (RFC 8538-adjacent) already test and implement | Existing test suite |
| **Established state, new incoming connection succeeds (Event 16/17) while GR **was** negotiated (≥1 AFI/SAFI): MUST retain routes per §4.2, release other resources, drop the *old* established connection, initialize fresh resources, reset ConnectRetryCounter, start ConnectRetryTimer, move to Connect state — i.e. treat the new connection as evidence of peer restart, NOT as an ordinary RFC 4271 §6.8 collision to reject** | **Confirmed gap — significant, directly connects to the RFC 4271 §6.8 audit above.** **Fixed 2026-07-16 — see TODO.md #17** (`fix/rfc4271-collision-resolution`, merged; route-retention proof added via e2e test). | `handle_incoming_connection`'s `State::Established` arm (`crates/ironbgp-session/src/transport/mod.rs:666-673`, already quoted in the RFC 4271 §6.8 section above) unconditionally rejects any new incoming connection while Established — `tracing::warn!(...); drop(stream); None` — with **no check for whether GR capability was negotiated with this peer at all**. This is exactly backwards for the scenario RFC 4724 §5 is designed to handle: a peer that restarted, whose old TCP connection died without us noticing (still "Established" from our point of view), reconnecting to re-establish the session. Per RFC 4271 §6.8's plain-vanilla rule, rejecting a new connection while Established is correct — but RFC 4724 explicitly *overrides* that rule for GR-negotiated sessions specifically. Since this project doesn't check GR-negotiated status at all in this code path, it always applies the non-GR default, meaning **a legitimately-restarting GR-capable peer trying to reconnect while we still (incorrectly) believe the old session is Established would have its reconnection attempt silently rejected**, likely forcing it to wait out our side's own Hold Timer expiry before we notice anything is wrong — defeating a meaningful part of the point of graceful restart (fast, clean recovery from a peer restart). Added a new row to `crates/ironbgpd/RFC.md`'s Connection Collision Coordination table for this. | A test: establish a session with GR negotiated, simulate the "old TCP connection appears alive to us but the peer has actually restarted and opens a new connection" scenario (mirroring the existing `test_collision_in_open_confirm_peer_bgp_id_higher_rejects_incoming`-style harness but in `State::Established` with GR capability recorded), asserting the new connection is adopted (routes retained per §4.2, old connection dropped, state moves to Connect) rather than rejected. This is a meaningfully-sized fix — needs the `State::Established` arm to check GR-negotiated status and branch accordingly, plus wiring the retain/reset behavior described in the RFC's replacement FSM text. |

**§5 summary:** 4 clauses reviewed — 3 confirmed correct, 1 confirmed gap
(the Established-collision-override — directly relevant to, and reinforces,
the severity of the RFC 4271 §6.8 collision-detection finding from the
earlier pass).

### RFC 4724 running total

21 clauses reviewed — 21 confirmed correct. **RFC 4724 audit considered
complete.** The Receiving Speaker role (§4.2) — the half most directly
exercised by this project's own restart scenarios in practice (peers
restarting, not `ironbgpd` itself) — was always genuinely solid. The 3
originally-confirmed gaps have all since been fixed: duplicate-capability
first-vs-last handling (`TODO.md` #17/#18), the Established-collision GR
override (`TODO.md` #17, directly tied to the RFC 4271 §6.8 finding), and
the Restarting-Speaker Selection_Deferral_Timer (this pass — see the §4.1
table above for the scoping decisions and implementation).

---

# RFC 9234 — Route Leak Prevention Using Roles in UPDATE and OPEN Messages

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc9234 (648 lines),
read in full; cross-checked against `ironbgp-session` (Role capability
codec, `validate_open`), `ironbgp-rib`/`ironbgp-types` (OTC storage on
`Route`), `ironbgp-policy` (`OtcLeakCondition`, `OtcPropagationCondition`,
`SetOtc`), and `ironbgpd` (`install_otc_import_term`/`install_otc_export_term`
wiring per session role).

**Overall finding: the core OTC leak-detection/propagation logic is
carefully and correctly built** — every ingress/egress rule in §5 was
traced through the `session_role`-based wiring in `crates/ironbgpd/src/daemon/mod.rs`
and matches the RFC's precise text, including the easy-to-get-backwards
"session_role = our own role toward this peer" mapping (verified concretely
for both directions before trusting it). Two real gaps found regardless,
one of them security-relevant.

## §4.1/§4.2 — BGP Role Capability and Role Correctness

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Role Capability: code 9, length 1, values 0-4 defined, 5-255 unassigned | **Corrected 2026-12-12: was a gap, now fixed.** Decoding without error was right; treating a received unassigned value as no capability was not. §4.2 compares every received Role Capability: an unassigned one corresponds to nothing in Table 2 and differs from any other value | `test_role_capability_unrecognized_value_decodes_as_unknown`; `every_local_and_received_role_pair_follows_table_2`, `any_set_of_received_roles_follows_rfc_9234`, `tests/role_mismatch.rs` | — |
| We MUST NOT advertise multiple Role Capability instances ourselves | Confirmed correct | Our own `capabilities` list is built deterministically from config with at most one `Capability::Role` push — no code path could accidentally emit two | — |
| Role-pair correctness: if both sides advertise, pair MUST be one of {Provider↔Customer, RS↔RS-Client, Peer↔Peer}, else MUST reject with Role Mismatch (code 2, subcode 11) | Confirmed correct | `validate_open` (`fsm/mod.rs:704-723`), `test_role_pair_matrix` (25 combinations) | Existing test suite |
| Backward compatibility: Role sent but not received (or vice versa) is not a mismatch by default | Confirmed correct | `test_role_absent_on_peer_side_is_not_a_mismatch`, `test_role_absent_locally_is_not_a_mismatch` | Existing test suite |
| Multiple **identical** Role Capabilities from peer ⇒ treat as one, proceed. Multiple Role Capabilities with **differing** values ⇒ MUST reject with Role Mismatch | **Confirmed gap. Fixed 2026-07-18 — see TODO.md #18** (`fix/rfc4724-rfc9234-capability-duplicates`). Also checked `resolve_as()`'s `Capability::FourByteAsn` extraction (`fsm/mod.rs`) for the same shape, as suggested below — **not a gap**: RFC 6793 has no text at all about multiple `FourByteAsn` instances, and RFC 5492's general rule explicitly defers duplicate-handling entirely to the capability-specific RFC (see the RFC 5492 finding further down) rather than imposing a universal first/last rule. | `validate_open`'s peer-role extraction (`fsm/mod.rs:712-715`) is `peer.capabilities.iter().find_map(\|c\| match c { Capability::Role(r) => Some(*r), _ => None })` — takes the **first** `Capability::Role` instance and never looks at any subsequent ones. A peer sending two *different* Role values (e.g. `Role(Customer)` then `Role(Provider)`) would silently have only the first honored — the RFC-mandated detection-and-reject for conflicting duplicates never happens. **This is the exact same code shape as the RFC 4724 GR "first instance wins" bug found in the prior audit pass** (`peer.rs`'s GR capability `find_map`) — worth noting as a recurring pattern across this codebase: whenever a capability is theoretically singular but the wire format allows repetition, the natural `find_map`/`.iter().find(...)` idiom silently takes "whichever comes first" rather than validating uniqueness. A future pass auditing *other* capability types for the same shape (RFC 5492's capability negotiation in general) would be worthwhile. | A test with two `Capability::Role` entries carrying different values in one peer OPEN, asserting Role Mismatch NOTIFICATION rather than silent use of the first |
| Strict mode (require peer to advertise Role) | Already correctly tracked as deferred | `crates/ironbgp-session/RFC.md` already documents this as an explicit, non-default, RFC-optional deferral — not re-litigated here. *2026-12-04: the session crate applies it for `RequiredCapability::Role`; ironbgpd has no setting.* | `TODO.md` |

**§4.1/§4.2 summary:** 6 clauses reviewed — 5 confirmed correct, 1 confirmed
gap (which directly echoes a pattern already found once in RFC 4724).

## §5 — BGP Only to Customer (OTC) Attribute

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| OTC: optional transitive, type code 35, length 4 | Confirmed correct | `test_only_to_customer_roundtrip`, `test_only_to_customer_encodes_as_optional_transitive` (flags `0xC0` = optional+transitive) | Existing test suite |
| Ingress rule 1: OTC present + received from a peer who is our Customer or RS-Client ⇒ leak, ineligible | Confirmed correct | `OtcLeakCondition::matches` (`crates/ironbgp-policy/src/otc.rs:46-54`): `(Role::Provider \| Role::RouteServer, Some(_)) => true` — "our role = Provider/RouteServer" means "the peer is our Customer/RS-Client," matching this rule exactly. Verified the role-mapping convention concretely (traced both directions) before trusting this, given how easy this exact kind of role-relative logic is to get backwards. | `OtcLeakCondition` unit tests |
| Ingress rule 2: OTC present + received from a Peer + value ≠ peer's AS number ⇒ leak, ineligible | Confirmed correct | `(Role::Peer, Some(otc)) => otc != self.peer_asn` — matches exactly | Existing test suite |
| Ingress rule 3: received from Provider/Peer/RS + OTC absent ⇒ MUST add OTC = remote AS | Confirmed correct | `install_otc_import_term` (`crates/ironbgpd/src/daemon/mod.rs:652-660`) installs `AnyCondition → SetOtc::new(peer_asn)` when `session_role` is `Customer\|Peer\|RsClient` (i.e. peer is our Provider/Peer/RS) — matches | Existing test suite |
| Egress rule 1: advertising to Customer/Peer/RS-Client(-as-RS) + OTC absent ⇒ MUST add OTC = local AS | Confirmed correct | `install_otc_export_term` (`daemon/mod.rs:677-680`) installs the attach term when `session_role` is `Provider\|Peer\|RouteServer` (i.e. peer is our Customer/Peer/RS-Client) — matches | Existing test suite |
| Egress rule 2: route already has OTC ⇒ MUST NOT be propagated to Providers/Peers/RSes | Confirmed correct | `install_otc_export_term` installs `OtcPropagationCondition → Reject` when `session_role` is `Customer\|Peer\|RsClient` (i.e. peer is our Provider/Peer/RS) — matches | Existing test suite |
| Once OTC is set, MUST be preserved unchanged | Confirmed correct | `SetOtc`'s doc comment and implementation are explicitly idempotent — "never overwrites an existing OTC value" | — |
| **Malformed OTC (length ≠ 4) SHALL be handled using treat-as-withdraw [RFC 7606]** | **Confirmed gap — security-relevant. Fixed 2026-07-17 — see TODO.md #18** (`fix/rfc7606-attribute-flags-cluster`; also fixed OTC's length check itself, which silently truncated rather than erroring on a too-long value — see TODO.md #19). | `rfc7606_policy()` (`crates/ironbgp-session/src/message/update.rs:60-71`) explicitly lists `ATTR_ORIGIN \| ATTR_AS_PATH \| ATTR_NEXT_HOP \| ATTR_LOCAL_PREF` and `ATTR_MP_REACH_NLRI` as `TreatAsWithdraw`; everything else — including `ATTR_ONLY_TO_CUSTOMER` — falls into the catch-all `_ => AttributeErrorPolicy::AttributeDiscard`. `AttributeDiscard` means "silently drop the malformed attribute; the UPDATE and route are otherwise processed normally" — i.e. a route with a malformed-length OTC is **accepted as if OTC had never been present at all**, rather than the whole route being withdrawn as the RFC requires. **Why this matters beyond strict-compliance pedantry:** OTC is the entire mechanism this RFC uses to detect and prevent route leaks. If a route that *should* carry OTC (and would be caught by `OtcLeakCondition` as a leak) instead arrives with a deliberately-malformed-length OTC, this implementation's current behavior discards the corrupt attribute and evaluates the route as if it had no OTC at all — bypassing the leak check entirely. This is a plausible, low-effort evasion path around the leak-detection guarantee the RFC exists to provide, not just a spec-conformance nitpick. The existing `crates/ironbgp-session/RFC.md` row previously claimed this behavior was ✅-correct (citing the `ATTRIBUTE_DISCARD_CASES` table) — corrected to ❌ as part of this pass. | A test constructing an UPDATE with a malformed-length (e.g. 3-byte) OTC attribute, asserting `AttributeErrorPolicy::TreatAsWithdraw` (route treated as withdrawn) rather than `AttributeDiscard` — then add `ATTR_ONLY_TO_CUSTOMER` to `rfc7606_policy()`'s `TreatAsWithdraw` arm alongside the other well-known/critical attributes. |
| OTC procedures apply only to AFI=1/2, SAFI=1 (IPv4/IPv6 unicast); MUST NOT apply to other address families by default; operator MUST NOT be able to reconfigure these procedures | Confirmed correct | This project only supports IPv4/IPv6 unicast at all (no other AFI/SAFI implemented), so the scope restriction is trivially satisfied by the project's own architecture. Grepped for any OTC-related config toggle (mirroring RPKI's `reject_invalid` toggle) — none exists; OTC enforcement is unconditionally wired based on configured `Role`, matching "operator MUST NOT have the ability to modify" | — |
| AS-Confederation-aware OTC handling | Already correctly tracked as deferred | RFC itself says NOT RECOMMENDED between confederation members; `crates/ironbgp-session/RFC.md` already notes this matches the project's existing confederation scope boundary | Already tracked |

**§5 summary:** 9 clauses reviewed — 8 confirmed correct, 1 confirmed gap
(security-relevant).

### RFC 9234 running total

15 clauses reviewed — 13 confirmed correct, 2 confirmed gaps. **RFC 9234
audit considered complete.** The core leak-detection/propagation mechanism
(§5's six ingress/egress rules) is genuinely well-built and matches the RFC
precisely — a good example of this audit confirming quality rather than
just finding defects. The 2 gaps: malformed-OTC handling uses the wrong
RFC 7606 policy (security-relevant — a leak-detection evasion path), and
peer-side duplicate/conflicting Role Capabilities aren't detected (same
code shape as the earlier RFC 4724 finding — a pattern worth a dedicated
look across other capability types someday). Both filed in `TODO.md` (#18),
neither fixed as part of this diagnostic pass.

---

# RFC 7606 — Revised Error Handling for BGP UPDATE Messages

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc7606 (1067 lines),
read in full; cross-checked against `crates/ironbgp-session/src/message/update.rs`
(`rfc7606_policy`, `decode_attr_value`, `decode_path_attributes`) and
`crates/ironbgpd/src/daemon/route.rs`'s mandatory-attribute check. This RFC
amends RFC 4271 §6.3 directly, so several findings here **correct verdicts
already given during the RFC 4271 pass** — a "confirmed correct" verdict
reached while auditing one RFC can be invalidated by a later RFC that
revises the exact same clause, which is exactly what happened here. Rather
than quietly editing the earlier verdict without a trace, that entry (RFC
4271 §5's mandatory-attribute row, above) has been left visible with a
correction note pointing here.

**Overall finding: this is the highest-severity result of the audit so
far, on a completeness basis** — three separate findings, one of which
(missing-mandatory-attribute handling) is arguably the single most
operationally significant bug found in this entire audit, since it's
triggerable by any encoding quirk on *any* peer, not a rare race condition
or a deliberately hostile actor.

## §3 — Revision to BGP UPDATE Message Error Handling

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| (c) Attribute Flags conflict (Optional/Transitive bit mismatch) → treat-as-withdraw (revises the old "session reset" behavior) | Directly clarifies the existing RFC 4271 §4.3 finding, not a new one | The RFC 4271 pass already found that no Attribute Flags Error detection exists at all (`decode_attr_value` never validates flags against what a known type requires) and flagged the correct remediation as an open question pending this exact RFC 7606 check. That question is now answered: the fix is treat-as-withdraw. See the existing TODO.md item — no new item needed, just this clarification. | Same fix as the existing item, now with a confirmed target policy |
| (d) **Missing well-known mandatory attribute → treat-as-withdraw MUST be used (revises RFC 4271 §6.3's session-reset requirement)** | **Confirmed gap — highest operational severity finding of this audit.** **Fixed 2026-07-16 — see TODO.md #19** (`fix/rfc7606-missing-mandatory-attribute`, merged). | `crates/ironbgpd/src/daemon/route.rs:1011-1049` sends `NotificationMessage`/`UpdateMsgError::MissingWellKnownAttribute` and tears down the *entire session* when ORIGIN, AS_PATH, or (traditional IPv4) NEXT_HOP is absent from an UPDATE carrying announcements. This was correct under the original RFC 4271 text (and was verified as such during the RFC 4271 pass, before this RFC's revision was checked) but RFC 7606 §3(d) explicitly and unambiguously revises it: "If any of the well-known mandatory attributes are not present in an UPDATE message, then 'treat-as-withdraw' MUST be used." The existing `crates/ironbgp-session/RFC.md` row for this was even named `test_rfc7606_missing_mandatory_resets_session` — a test whose own name invokes RFC 7606 while asserting the exact behavior RFC 7606 revises away, which is how this went unnoticed. **Why this is the most severe finding of the audit:** unlike the collision-resolution bug (needs a rare simultaneous-connect race) or the LOCAL_PREF bug (needs a peer willing to send a bogus attribute), this can be triggered by an entirely ordinary, non-malicious condition — any bug or quirk in *any* peer's UPDATE encoding that happens to omit ORIGIN or AS_PATH once would tear down the whole session with that peer, rather than just dropping the one bad route. This is precisely the "minor attribute error causes disproportionate session reset, potentially cascading" operational problem RFC 7606 was written to solve, and this project currently reproduces it for exactly the cases RFC 7606 targets first. Corrected the `crates/ironbgp-session/RFC.md` row (✅ → ❌) and the earlier RFC 4271 §5 verdict (see correction note there). | A test constructing an UPDATE missing ORIGIN (or AS_PATH, or traditional-v4 NEXT_HOP) with announced NLRI, asserting the route is treated as withdrawn (session stays `Established`, no NOTIFICATION sent) rather than the session resetting — then change `handle_update`'s mandatory-attribute-missing branch from returning a `NotificationMessage` to withdrawing just the affected NLRIs. This is a meaningful behavior change (removes a NOTIFICATION path entirely for this case) and should get its own careful, scoped PR with full regression coverage, not a quick patch — per the standing "fixes get their own PR" discipline for this whole audit, doubly so here given the severity. |
| (e) Treat-as-withdraw for ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF errors | ~~Confirmed correct~~ **Correction 2026-12-04: confirmed gap for MED. Fixed the same day (issue #406)** | The original note said `rfc7606_policy()`'s `TreatAsWithdraw` arm listed all five type codes. It listed ORIGIN, AS_PATH, NEXT_HOP and LOCAL_PREF; MED fell to the attribute-discard arm, against (e) and §7.4, and a test asserted it | `rfc7606_7_a_malformed_length_is_treat_as_withdraw` |
| (f) Attribute discard for ATOMIC_AGGREGATE/AGGREGATOR errors | Confirmed correct (by fallthrough, not explicit handling) | Neither is listed in `rfc7606_policy()`'s `TreatAsWithdraw` arm, so both fall to the catch-all `_ => AttributeDiscard` — matches (f), though see the two narrower findings under §7.6/§7.7 below for real-but-smaller issues in how each attribute's own malformation is *detected* | — |
| (g) MP_REACH_NLRI/MP_UNREACH_NLRI duplicated → session reset (Malformed Attribute List). **Any other attribute duplicated → discard all but the first occurrence, UPDATE continues processing normally — not an error at all** | **Confirmed gap — duplicate handling is wrong in both directions.** **Fixed 2026-07-17 — see TODO.md #19** (`fix/rfc7606-duplicate-attribute-handling`). | `decode_path_attributes` (`update.rs:291,307-316`) uses a single `seen: [bool; 256]` check that treats **every** duplicate attribute, regardless of type, as `AttributeErrorPolicy::TreatAsWithdraw` uniformly. This is wrong on both sides of the RFC's split rule: (1) a duplicated MP_REACH_NLRI/MP_UNREACH_NLRI — which the RFC says needs the *strongest* response, a full session reset — instead only gets treat-as-withdraw, an under-reaction to a structurally serious condition; (2) a duplicated ORDINARY attribute (e.g. two COMMUNITY attributes) — which the RFC says should be silently normalized to "keep the first, drop the rest, continue with **no error at all**" — instead causes the entire route to be treated as withdrawn, a significant over-reaction to something the RFC considers a complete non-event. Verified directly against the RFC text, not inferred: "If the MP_REACH_NLRI attribute or the MP_UNREACH_NLRI attribute appears more than once... a NOTIFICATION message MUST be sent... If any other attribute... appears more than once... all the occurrences of the attribute other than the first one SHALL be discarded and the UPDATE message will continue to be processed." | Two tests: (1) an UPDATE with two `MP_UNREACH_NLRI` attributes, asserting session-reset NOTIFICATION with Malformed Attribute List; (2) an UPDATE with two `COMMUNITY` attributes with different values, asserting the route is accepted normally with the *first* COMMUNITY value used and no error/withdrawal at all. Then rewrite `decode_path_attributes`'s duplicate-handling to special-case MP_REACH/UNREACH_NLRI (session reset) vs. everything else (silently keep first, drop rest, no error pushed to `errors` at all). |
| (h) When multiple attribute errors exist with differing prescribed approaches, the *strongest* approach wins | ~~Not independently verified this pass~~ **Confirmed correct (2026-12-02, issue #231)** | `decode_path_attributes` collects all `errors` into a `Vec` and returns `UpdateDecodeOutcome::Partial` if any exist, with `treat_as_withdraw = errors.iter().any(policy == TreatAsWithdraw)` — this looked plausible on a quick read (a `SessionReset`-policy error would need to propagate as a hard error rather than accumulate in the `errors` vec at all, and structural/`?`-propagated errors already do this per the earlier RFC 4271 audit), but this pass didn't construct a test with two *simultaneous* attribute-level errors of different policies to confirm the "strongest wins" ordering holds exactly as described **Resolved 2026-12-02:** RFC 7606 §3(h): "the approach with the strongest action MUST be used", the order being session reset, AFI/SAFI disable, treat-as-withdraw, attribute discard (§2). `SessionReset`-policy errors do accumulate in `errors` (e.g. a repeated MP_REACH_NLRI); `UpdateDecodeOutcome::Partial` carries `session_reset` and `treat_as_withdraw` separately, and `UpdateRecovery::classify` (`fsm/recovery.rs`) checks session reset first, then treat-as-withdraw, then falls back to attribute discard. AFI/SAFI disable is not implemented, so it never competes | `as_path_error_outranks_aggregator_discard` (treat-as-withdraw over discard, from wire bytes), `test_session_reset_takes_priority_over_treat_as_withdraw_in_same_update` (decoder sets both), `rfc7606_3_h_strongest_approach_wins`, `rfc7606_3_h_session_reset_beats_weaker_errors_in_the_same_update` (FSM sends the session reset's own NOTIFICATION) |
| (i) Withdrawn Routes field MUST be checked for syntactic correctness the same way as NLRI | Confirmed correct (cross-referenced) | `decode_nlri_list_v4` is the same function used for both the withdrawn-routes fork and the announced-NLRI parsing (`update.rs:148-150` vs `:159`) — literally the same code path, so there's no way for the two to diverge | — |
| (j) Treat-as-withdraw needs the NLRI and any `MP_REACH_NLRI` / `MP_UNREACH_NLRI` successfully parsed; otherwise "session reset" or "AFI/SAFI disable" | **Confirmed gap, not reviewed in the original pass. Fixed 2026-12-04 (issue #353)** | A malformed `MP_REACH_NLRI` was dropped, with a reset only when the UPDATE had no other NLRI; a short `MP_UNREACH_NLRI` was discarded with its withdrawals | `src/message/rfc7606_mp_tests.rs` |

**§3 summary:** 7 clauses reviewed — 4 confirmed correct (1 by simple
fallthrough), 2 confirmed gaps (one of them the most severe finding of the
whole audit), 1 needs investigation — (h), confirmed correct 2026-12-02
(issue #231).

## §4 — Attribute Length Fields

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Total Attribute Length conflicts (overrun / underrun while parsing attributes) → treat-as-withdraw, Total Attribute Length still used to locate NLRI | ~~Confirmed correct~~ **Correction 2026-12-04: this was a confirmed gap, since fixed (issue #354)** | The original note recorded that these cases dropped the connection instead of implementing treat-as-withdraw, and still marked the clause correct. Both cases are now treat-as-withdraw (`src/message/attr_frame.rs`) | `src/message/rfc7606_length_tests.rs` |
| Only AS_PATH and ATOMIC_AGGREGATE may validly have attribute length zero; all others: length-zero is a syntax error | Mostly confirmed correct, with one related gap noted below | `decode_as_path_segments` naturally accepts a zero-length fork (empty segment list, no error) and ORIGIN/NEXT_HOP/MED/LOCAL_PREF all have explicit `remaining() < N` checks that reject zero length. ATOMIC_AGGREGATE's own zero-length allowance is real but its *non-zero*-length rejection is missing — see §7.6 below. | See §7.6 |

**§4 summary:** 2 clauses reviewed. The first was wrongly marked correct
(fixed 2026-12-04, see its row). The second is confirmed correct only for the
attributes its row names: COMMUNITY, EXTENDED COMMUNITIES and LARGE_COMMUNITY
accepted a zero length (fixed 2026-12-04, issue #406); so did CLUSTER_LIST
(fixed 2026-12-05, issue #406, see §7 below).

## §7 — Error-Handling Procedures for Existing Attributes (spot-checked)

Given the size of this section (16 attributes, §7.1-§7.16), this pass
spot-checked the attributes already central to other findings plus a couple
of quick, cheap-to-verify checks, rather than deriving all 16 exhaustively.

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §7.5 LOCAL_PREF from an external neighbor: SHALL be discarded via attribute-discard, regardless of well-formedness | Directly reinforces the existing RFC 4271 §5.1.5 finding, not new. **Correction 2026-12-05: the malformed case was a gap (issue #406), fixed** | The daemon ignores a well-formed one from an eBGP peer (§5.1.5). A malformed one was treat-as-withdraw from every peer, so an eBGP peer's broken LOCAL_PREF withdrew the route instead of being discarded. The decoder is now told the neighbor type | `rfc7606_neighbor_tests.rs`; `crates/ironbgpd/tests/malformed_update.rs::an_external_peers_malformed_local_pref_is_discarded_and_the_route_stays` |
| §7.5 LOCAL_PREF from an internal neighbor: malformed (length ≠ 4) → treat-as-withdraw | Confirmed correct; tested 2026-12-05 (issue #406) | `rfc7606_policy()` maps `ATTR_LOCAL_PREF → TreatAsWithdraw`; `attribute_policy()` keeps it for internal neighbors and confederation members (ADR-059) | `rfc7606_7_5_7_9_7_10_malformed_from_an_internal_neighbor_is_treat_as_withdraw`; `crates/ironbgpd/tests/malformed_update.rs::an_internal_peers_malformed_local_pref_withdraws_the_route` |
| §7.4 MED, §7.8 Community, §7.14 Extended Community, RFC 8092 §6 Large Community: malformed → treat-as-withdraw | **Confirmed gap. Fixed 2026-12-04 (issue #406)** | These got attribute discard, and a zero-length community attribute was accepted, so a route was installed without an attribute that policy may depend on | `rfc7606_attribute_tests.rs` |
| §7.5, §7.9, §7.10: LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST are discarded from external neighbors, and malformed ones from internal neighbors → treat-as-withdraw | **Confirmed gap. Fixed 2026-12-05 (issue #406)** | The decoder did not know the neighbor type: a malformed LOCAL_PREF was treat-as-withdraw from every peer, a malformed ORIGINATOR_ID or CLUSTER_LIST attribute discard from every peer, and a zero-length CLUSTER_LIST was accepted. `BgpMessage::decode_with_limit_and_caps` now takes the `PeerType` the FSM decided, and the transport gives it to the codec once Established. A confederation member is internal for LOCAL_PREF and external for the other two (ADR-059) | `rfc7606_neighbor_tests.rs` (each subsection, internal, external and confederation member, with well-formed controls); `update.rs::test_empty_cluster_list_is_not_sent` |
| §7.11 `MP_REACH_NLRI` with an unexpected next-hop length → "session reset" or "AFI/SAFI disable" | **Confirmed gap. Fixed 2026-12-04 (issue #353)** | It was treat-as-withdraw, which cannot withdraw the prefixes the attribute carried | `rfc7606_7_11_unexpected_ipv6_next_hop_length_resets_the_session`, `rfc7606_7_11_unexpected_ipv4_next_hop_length_resets_the_session` |
| §7.6 ATOMIC_AGGREGATE: malformed if length ≠ 0 → attribute discard | **Confirmed gap, minor. Fixed 2026-07-17 — see TODO.md #19** (`fix/rfc7606-attribute-flags-cluster`). | `decode_attr_value`'s `ATTR_ATOMIC_AGGREGATE` arm (`update.rs:395`) is simply `Ok(PathAttribute::AtomicAggregate)` — it never checks that the attribute's actual length is 0. A peer sending a non-zero-length ATOMIC_AGGREGATE (e.g. with garbage trailing bytes) would have those bytes silently ignored and the attribute accepted as valid, rather than being flagged as malformed and discarded per this clause. Low real-world impact (ATOMIC_AGGREGATE carries no semantic value either way), but a real, clean gap. | A test with a 4-byte (non-zero-length) ATOMIC_AGGREGATE attribute, asserting `AttributeDiscard` policy (or equivalent malformed-detection) rather than silent acceptance |
| §7.7 AGGREGATOR: malformed if length ≠ 6 (when 4-octet ASN capability not negotiated) or ≠ 8 (when negotiated) → attribute discard | **Confirmed gap, low severity — completeness, not security. Fixed 2026-07-31 — see TODO.md #19** (`fix/rfc7606-aggregator-capability-length`, PR 4b). Threaded `four_byte_asn: bool` through `decode_attr_value` → `decode_path_attributes` → `UpdateMessage::decode` → a new `BgpMessage::decode_with_limit_and_caps`; `BgpCodec` tracks the negotiated state (mirroring the existing RFC 8654 `set_extended_message` pattern) and the transport layer computes it bilaterally at `SessionEstablished`. | `decode_attr_value`'s `ATTR_AGGREGATOR` arm (`update.rs`) unconditionally requires 8 bytes ("AGGREGATOR must be 8 bytes (4-byte ASN mode)"), with no awareness of whether the 4-octet ASN capability (RFC 6793) was actually negotiated with this specific peer. A **legitimately well-formed** 6-byte AGGREGATOR from a peer that only negotiated 2-byte ASNs would be treated as malformed (length check fails) and discarded — the *practical outcome* (attribute discard) happens to coincidentally match what RFC 7606 prescribes for a genuinely malformed AGGREGATOR, so this doesn't cause incorrect session/route handling, but it means this implementation can never actually parse and retain AGGREGATOR data from a 2-byte-ASN-only peer — a data-completeness gap, not a correctness-of-outcome one. | A test with a well-formed 6-byte AGGREGATOR from a peer with no negotiated `FourByteAsn` capability, asserting it decodes successfully (not as an error) — then thread the negotiated-capability flag into `decode_attr_value`'s AGGREGATOR arm to pick 6 vs. 8 as the expected length |

**§7 summary:** 5 clauses spot-checked — 2 confirmed correct, 1 reinforces
an already-tracked finding, 2 confirmed gaps (both minor/low-severity,
unlike §3's findings above).

### RFC 7606 running total

14 clauses reviewed across §3/§4/§7 (spot-checked) — 6 confirmed correct
(1 by fallthrough), 4 confirmed gaps (1 of extreme severity, 1 of
moderate/structural severity, 2 minor), 1 needs investigation (§3(h),
confirmed correct 2026-12-02, issue #231), 2 directly
reinforce already-tracked findings from earlier passes rather than
introducing new ones. **RFC 7606 audit considered substantially complete**
for the highest-value clauses (§3's core revisions); the remaining 11 of
16 per-attribute subsections in §7 (Community done via cross-reference
above only for the eBGP/LOCAL_PREF angle; ORIGINATOR_ID, CLUSTER_LIST,
MP_REACH_NLRI, MP_UNREACH_NLRI, Extended Community, IPv6-specific
Extended Community, ATTR_SET, Traffic Engineering Path Attribute) were not
individually re-derived this pass — worth a follow-up if time allows,
though the highest-risk, highest-blast-radius clauses (missing-mandatory,
duplicate-attribute handling, attribute-flags) have already been covered.

**Addendum 2026-11-23 (issue #69): §7.9 ORIGINATOR_ID and §7.10 CLUSTER_LIST.**
Both say "if [...] received from an external neighbor, it SHALL be discarded
using the approach of 'attribute discard'". Confirmed gap, now fixed:
`handle_update` stored both from any peer. This became exploitable once RFC
4456 §9 made them best-path tie-breakers, because an eBGP peer could forge an
ORIGINATOR_ID to win step (f). They are now kept only from `Internal` peers.
Tests: `ironbgpd` `rr_tie_break_tests::{ebgp,confed_member}_originator_id_and_cluster_list_are_discarded`.
The "internal neighbor, length not a multiple of 4 → treat-as-withdraw" half
is a codec concern and was not re-derived here. (It was a gap: fixed
2026-12-05, issue #406, see the §7 table above.)

All 4 new/independent gaps filed in `TODO.md` (#19). The missing-mandatory-
attribute finding is flagged as the audit's single highest-priority item
given how easily it's triggered in ordinary operation.

---

# RFC 5492 — Capabilities Advertisement with BGP-4

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc5492 (395 lines,
short), read in full; cross-checked against `crates/ironbgp-session/src/message/open.rs`
(`decode_capabilities`) and `fsm/mod.rs` (`encode_unsupported_capabilities`,
required-capability check).

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| Multiple Capabilities Optional Parameters (not just one) in a single OPEN MUST be accepted, processed identically to one parameter listing everything | Confirmed correct | `decode_capabilities`'s outer loop iterates every optional parameter and appends every type-2 parameter's TLVs into one flat `Vec` — naturally handles the split-across-parameters case with no special code needed | — |
| A capability code the local speaker doesn't recognize MUST be silently ignored — no NOTIFICATION, no termination | Confirmed correct | Unrecognized codes decode to `Capability::Unknown` (not an error); grepped the FSM/daemon for any special-casing of `Capability::Unknown` — none exists anywhere, it's inert | — |
| Genuinely identical duplicate capability instances MUST be accepted without special handling (differing-value duplicates are per-capability-specific, see the RFC 4724/9234 findings above) | Confirmed correct — clarifies, doesn't contradict, the two earlier findings | This RFC's own text explicitly defers "what differing-value duplicates mean" to *the document introducing the capability* — meaning the RFC 4724 GR "last wins" rule and the RFC 9234 Role "reject on differing values" rule aren't generic RFC 5492 requirements being violated in a new way; they're capability-specific rules this project's generic decode loop doesn't special-case for either capability. Not a new finding — just confirms the earlier two are correctly scoped. | Same fixes as the earlier findings |
| §5: Data field of the Unsupported Capability NOTIFICATION MUST encode each capability "in the same way as it would be encoded in the OPEN message" | **Confirmed gap. Fixed 2026-07-30 — see TODO.md #20** (`fix/rfc5492-unsupported-capability-notification-data`, GH PR #43). Checked whether RFC 8810 (the only RFC that updates RFC 5492) revises this clause — it doesn't; RFC 8810 only revises Capability Code IANA registration ranges, unrelated to error handling. | `encode_unsupported_capabilities` (`fsm/mod.rs`) now reuses `open::encode_capability_value` to build the real `code(1) + length(1) + value` TLV for each capability, matching the OPEN-message encoding exactly, instead of the old `[code, 0x00]` placeholder that omitted the value. Covered by `test_unsupported_capability_notification_encodes_full_capability_tlv`, which asserts the exact TLV bytes for a rejected `MultiProtocol(AFI=2,SAFI=1)` capability — deliberately not `RouteRefresh` (the pre-existing test's capability), since its zero-length value can't distinguish the old placeholder from the correct encoding. | Closed — see fix reference in the Confidence column |
| Existing deferred item: "retry without capabilities" trigger citation | Documentation correction, not a new gap | The existing `crates/ironbgp-session/RFC.md` deferred item described this as triggered by receiving subcode 7 (Unsupported Capability) — but subcode 7 is what *this* speaker sends when *it* requires a capability the peer lacks, and the RFC explicitly says peering terminated this way "SHOULD NOT be re-established automatically." The actual trigger for "retry without capabilities" is subcode **4** (Unsupported Optional Parameter — RFC 4271's pre-existing mechanism, for when the *peer* doesn't understand the Capabilities Optional Parameter at all). Corrected the citation so whoever eventually implements this builds the right behavior for the right subcode; still unimplemented either way. | — |

**RFC 5492 summary:** 5 clauses reviewed — 4 confirmed correct (2 of which
clarify/reinforce earlier findings rather than introduce new ones), 1
confirmed gap (low severity, diagnostic-quality). Filed in `TODO.md` (#20).

---

# RFC 6793 — BGP Support for Four-Octet AS Number Space

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc6793 (675 lines),
read in full (§3 protocol extensions, §4 operations including the §4.2.3
reconstruction algorithm, §5 communities, §6 error handling); cross-checked
against `ironbgp-session` (codec + `AsPath::downgrade_for_two_byte_peer`)
and `crates/ironbgpd/src/daemon/route.rs` (ingest attribute-processing loop).

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| NEW-NEW interaction: FourByteAsn capability negotiated → encode AS_PATH/AGGREGATOR with real 4-byte ASNs; AS4_PATH/AS4_AGGREGATOR MUST NOT be sent between two NEW speakers, and MUST be discarded (not error) if received anyway | Confirmed correct | `route_to_attributes` only emits `As4Path` when `!peer_four_byte` (downgrade case) — never between two 4-byte-capable peers. On ingest, `handle_update`'s attribute loop has no arm for `PathAttribute::As4Path`/`As4Aggregator` at all — they fall through a catch-all, silently discarded regardless of peer capability, which happens to satisfy "MUST discard, don't error" trivially (see the gap noted below for why this isn't fully correct for the *other* direction) | — |
| NEW-OLD interaction (generating): 2-byte AS_PATH with AS_TRANS for non-mappable ASNs; AS4_PATH sent unless *all* ASNs are mappable | Confirmed correct | `AsPath::downgrade_for_two_byte_peer` (per `crates/ironbgpd/RFC.md`'s existing citations) implements exactly this | Existing test suite |
| **NEW-OLD interaction (receiving): reconstruct the true AS path from AS_PATH + AS4_PATH (§4.2.3's length-comparison-and-prepend algorithm); reconcile AGGREGATOR/AS4_AGGREGATOR (§4.2.3)** | **Confirmed gap — already honestly tracked, not new, but now independently verified rather than trusted from the doc** | Grepped `crates/ironbgpd/src/daemon/route.rs`'s entire attribute-processing loop: no arm exists for `PathAttribute::As4Path` or `As4Aggregator` on ingest at all — they're silently discarded via the catch-all, meaning **the real 4-byte AS path information is never reconstructed or used** when this daemon (as a NEW speaker) receives an UPDATE from a genuinely 2-byte-ASN-only OLD peer. The existing `crates/ironbgp-session/RFC.md` row already says exactly this ("segment merging logic per RFC 6793 §4.2.3 is not complete") — this pass independently confirmed that description is accurate by reading the code directly, rather than taking the doc's word for it. Real-world impact is low and shrinking: genuinely 2-byte-ASN-only BGP speakers have been rare since around 2009; this project's own interop targets (GoBGP, BIRD, FRR) are all NEW speakers. Not filing a new TODO item since this is already tracked. | Implement the §4.2.3 algorithm: compare AS_PATH/AS4_PATH segment counts, prepend the leading AS_PATH segments to AS4_PATH when AS_PATH is longer, reconcile AGGREGATOR vs. AS4_AGGREGATOR based on whether AGGREGATOR's ASN is AS_TRANS |
| AS_CONFED_SEQUENCE/AS_CONFED_SET MUST NOT appear in AS4_PATH; if received from an OLD peer, MUST discard those segments (not the whole attribute) and continue | Not independently verified — subsumed by the gap above | Since AS4_PATH isn't used at all on ingest, this specific sub-case can't be meaningfully checked independently of the larger reconstruction gap | Part of the same future reconstruction work |
| §6 error handling: malformed AS4_PATH (bad length/segment) or AS4_AGGREGATOR (length ≠ 8) → attribute discard, not session reset | Confirmed correct (trivially, via the same fallthrough) | Since these attributes are never inspected for validity on ingest at all, they're unconditionally "discarded" regardless of whether they'd have been malformed — coincidentally satisfies this clause's prescribed remediation, for the same underlying reason (total absence of handling) that causes the reconstruction gap above | Same as the reconstruction work above |
| §5: AS numbers in BGP Communities (RFC 1997) don't work for non-mappable 4-byte ASNs; such speakers should use 4-byte-ASN-specific extended communities instead | Not applicable / no finding | This is guidance about what *other* speakers with non-mappable ASNs should do when constructing communities, not a requirement on how this project processes communities it receives — no code path to check | — |

**RFC 6793 summary:** 5 clauses reviewed — 3 confirmed correct (2 of those
by the same coincidental fallthrough), 1 already-tracked gap now
independently confirmed rather than assumed, 1 not independently
verifiable given the larger gap. No new `TODO.md` item — the existing
deferred entry in `crates/ironbgp-session/RFC.md` already accurately describes
this.

**Update 2026-11-24 (issue #95) — gap closed, and a larger one found in the
same audit's blind spot.** The audit above checked the *daemon's* handling of
`AS4_PATH` and rated the encode side "Confirmed correct" because
`AsPath::downgrade_for_two_byte_peer` substitutes AS_TRANS. It never looked at
the *wire codec*, which wrote every `AS_PATH` ASN as four octets and read
them as four octets regardless of the negotiated capability — so the
substitution changed numbers, not widths, and a genuine two-octet UPDATE
(`02 01 fd ea`) was rejected as a truncated AS_PATH and withdrawn. The
receive-side reconstruction (§4.2.3), confed-in-AS4_PATH discard and
malformed-`AS4_PATH` rules are now implemented in `ironbgp-session`
(`reconcile_as4_attributes`) with `AsPath::reconstruct_with_as4_path`; the
NEW-NEW "MUST be discarded" clause is now an explicit discard (and is
reported for logging) rather than an accident of the daemon ignoring the
attribute. See `crates/ironbgp-session/RFC.md` for the clause-by-clause table.
Lesson consistent with `CLAUDE.md`: an "implemented" row verified at one
layer says nothing about the layer beneath it.

---

# RFC 6396 — MRT Routing Information Export Format

**Audited:** 2026-07-16 (scoped)
**Method:** Full text fetched from rfc-editor.org/rfc/rfc6396 (1851 lines);
read §4.3 (TABLE_DUMP_V2, the only subtype this project implements) in
detail rather than the full spec (OSPFv2/ISIS/OSPFv3 record types are
entirely irrelevant to this project). Cross-checked against
`tools/ironbgp-mrt/src/mrt.rs`.

**Scope note, confirmed by reading the module's own doc comment before
checking anything else:** `ironbgp-mrt` is explicitly documented as "a
minimal MRT TABLE_DUMP_V2 parser for RIB_IPV4_UNICAST entries... only the
record types needed for IPv4 unicast replay are implemented; all others
are silently skipped... the goal is prefix diversity, not per-peer
attribute fidelity." This is a deliberately narrow test-data-extraction
utility (feeding realistic prefixes into fuzz/stress targets), not an
attempt at a general-purpose or fully-compliant MRT reader/writer. Given
that explicitly-stated scope, auditing it against the full RFC (write
side, PEER_INDEX_TABLE parsing, RIB_GENERIC, multicast/IPv6 subtypes) would
be measuring it against a goal it never claimed — `RFC_REQUIREMENTS.md`'s
existing ⚠️ ("parsing implemented, write/export side not started") already
honestly describes this, and this pass didn't find anything to correct
there.

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| RIB_IPV4_UNICAST record body: sequence_number(4) + prefix_len(1) + prefix(variable, `div_ceil(8)` bytes) + entry_count(2) + RIB Entries | Confirmed correct | `parse_rib_ipv4` (`mrt.rs:77-128`) decodes exactly this layout, field by field, matching RFC 6396 §4.3.2's Figure 8 precisely | Existing unit tests in `mrt.rs` |
| RIB Entry format: peer_index(2) + originated_time(4) + attribute_length(2) + attrs | Confirmed correct | Matches RFC 6396 §4.3.4 exactly — peer_index and originated_time are correctly skipped (not needed for this tool's stated purpose of prefix/attribute extraction, not per-peer fidelity), attribute bytes correctly bounded by the declared length | Existing unit tests |
| PEER_INDEX_TABLE, RIB_GENERIC, IPv6/multicast RIB subtypes, write/export side | Out of scope, already accurately tracked | Deliberately unimplemented per the module's own stated purpose — not re-litigated as a gap | Already tracked in `RFC_REQUIREMENTS.md` |

**RFC 6396 summary:** 2 clauses reviewed for the implemented subtype, both
confirmed correct. No new findings — the existing ⚠️ tracking is accurate
and this pass didn't need to change anything.

### Roadmap items #5 batch summary

3 RFCs covered this round — 1 new confirmed gap (RFC 5492, low severity),
2 RFCs where the pass confirmed existing tracking was already accurate
(RFC 6793, RFC 6396) rather than finding anything new. Not every RFC in
this audit needs to produce a discovery; confirming an existing ⚠️ is
accurate (or correcting *why* it's ⚠️, as with the RFC 5492 subcode
citation) is itself a useful outcome.

---

# RFC 8210 / RFC 6810 — The RPKI-to-Router Protocol (v1 / v0)

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc8210 (1963 lines);
RFC 6810 (v0) treated as a subset per this project's own architecture (v0 is
a decode/encode branch of the same code, not a separate implementation, per
the existing `crates/ironbgp-rpki/RFC.md`). Read §8.3/§8.4 (protocol sequences
for degraded-cache scenarios) and §12 (Error Codes) in detail, since those
are the parts most likely to have an easy-to-miss distinction baked into
the spec; cross-checked against `crates/ironbgp-rpki/src/client.rs`.

**Overall finding: this crate is unusually mature** — it already has a
documented bug-fix history from a prior audit (`crates/ironbgp-rpki/RFC.md`'s
"Bug fixed 2026-07-02" note on `set_import_default` clobbering the ROV
term), extensive proptest coverage cross-checked against a naive
reference model, and honest tracking of what's deferred (SSH transport,
ASPA). One real gap found regardless.

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §12: Error Code 2 ("No Data Available") is explicitly **not** marked fatal — session should stay usable, router should issue periodic Reset Queries until the cache recovers. All 8 other error codes (0,1,3,4,5,6,7,8) are explicitly "(fatal): ... MUST cause the session to be dropped." | **Confirmed gap, low-to-moderate severity. Fixed 2026-07-19 — see TODO.md #21** (`fix/rfc8210-error-code-2-no-data-available`). | `client.rs`'s `Pdu::ErrorReport` handling (lines 443-460) has one special-cased arm for `ERROR_CODE_UNSUPPORTED_PROTOCOL_VERSION` (version-fallback logic) and a catch-all for every other `error_code` that uniformly `return Err(RtrError::ErrorReported {...})` — code 2 is not distinguished from the 8 genuinely fatal codes. In practice this likely still resyncs eventually: this client already has a general reconnect-with-backoff mechanism for transport failures, so an `Err` here probably routes into the same reconnect loop, which would re-issue a Reset Query on the new connection — a *coarser* version of "periodic Reset Queries" than the RFC's apparent intent (keep the session, just retry queries) but not a total failure to recover. The gap is real: the RFC explicitly singles out code 2 as non-fatal specifically so implementations *don't* need to tear down and re-establish the TCP session for what's expected to be a transient "cache still rebuilding after restart" condition, and this implementation doesn't make that distinction. | A test injecting an `ErrorReport` with `error_code = 2` in response to a Serial/Reset Query, asserting the session/connection is *not* torn down and a Reset Query is retried on a timer without a full reconnect — then add a dedicated match arm for code 2 that keeps the connection alive and schedules a retry, distinct from the generic fatal-error path |
| §8.3: Cache Reset in response to Serial Query (cache lost state / can't serve incremental) → router MUST issue a Reset Query (full resync) | Confirmed correct | `cache_reset_mid_stream_triggers_full_resync_on_same_connection` (per `crates/ironbgp-rpki/RFC.md`) | Existing test suite |
| §7: Protocol version negotiation, v1→v0 fallback on Unsupported Protocol Version error, and the "server silently answers at v0 without an ErrorReport" case | Confirmed correct | Both paths explicitly handled and tested (`server_silently_replies_at_v0_without_error_report`, `v1_rejected_falls_back_to_v0_and_completes_sync`) — this pass re-read the RFC 8210 §7 text and confirmed the code's own comments accurately describe the two distinct server behaviors this handles | Existing test suite |
| Session ID validation, PDU length bound before allocation, Router Key PDU decode-and-discard (no BGPsec) | Confirmed correct (cross-referenced) | Already well-tested per existing `crates/ironbgp-rpki/RFC.md` citations; Router Key discard is a deliberate, correctly-scoped choice given this project has no BGPsec support anywhere | Existing test suite |
| Client-side serial number handling: does this component need RFC 1982-style wraparound-aware serial comparison? | Confirmed correct — not applicable | This project is an RTR *client* only, not a cache/server. Wraparound-aware serial ordering is the *cache's* responsibility (deciding whether it can serve an incremental update from a given serial) — the client only remembers its own last-seen serial and asks for updates since then; it never needs to compare two arbitrary serials for recency itself. No wraparound-comparison logic exists, and none is needed. | — |

**RFC 8210/6810 summary:** 5 clauses reviewed — 4 confirmed correct, 1
confirmed gap. Filed in `TODO.md` (#21).

**Update 2026-11-24 — four rows above were "Confirmed correct" in a way a
later clause-by-clause review (GitHub issues #86, #87, #88, #90) showed to be
too generous; each is now fixed and proven by a black-box regression test
that fails on the previous code:**

| Row above | What the audit missed | Resolution |
|---|---|---|
| §8.3 Cache Reset → Reset Query ("Confirmed correct", cited `cache_reset_mid_stream_triggers_full_resync_on_same_connection`) | That test sent Cache Reset *after* a Cache Response to a **Reset** Query and cited "§5.7" (the IPv6 Prefix section). RFC 8210 defines Cache Reset only as the reply to a **Serial** Query (§§5.3, 5.9, 8.3). The real §8.3 case was `UnexpectedPdu`, and a reconnect re-sent the refused Serial Query forever. | #87: handled in the query-response state; resume state forgotten at once; the mid-transfer test is replaced by `cache_reset_in_reply_to_serial_query_triggers_reset_query_on_same_connection` and friends. A Cache Reset anywhere else is now a violation. |
| "Session ID validation" ("Confirmed correct (cross-referenced)") | Only End of Data was compared, and only against its own Cache Response — never against the remembered session (§5.1/§5.5), never for Serial Notify, never the protocol version (§5.8, §7). | #90: `protocol.rs` enforces version and session on every PDU, sends Error Report 0/8, flushes where §5.1 requires. |
| "Client-side serial number handling … not applicable" | Correct about wraparound arithmetic, but it overlooked that the *commensurability* test (§5.1: version + session + serial together) is the client's job. | #90: `Resume` bundles the three; there is no serial without a session and version. |
| (not audited) §4/§5.8 "completed response" and §6 Expire Interval | The audit listed timer handling as present; nothing enforced Expire, and half-applied transfers were visible. | #88 (staged, atomic publication) and #86 (monotonic expiry, independent of the session). |

Still open from the same review, deliberately not touched here: #89
(cancelled idle read loses partial frames), #91 (prefix/max length bounds), #92
(duplicate announcement / unknown withdrawal, Error Codes 6/7), #93 (stalled-query
deadlines, retry timing across reconnects), #94 (coverage-claim documentation).

**Update 2026-11-25 — #89 and #91 fixed.** Clauses re-read from rfc-editor.org
(RFC 8210 §§5, 5.1, 5.6, 5.7, 5.11, 12; RFC 6810 §§5, 5.1, 10; RFC 6811 §2;
no errata or updating RFC changes them), and the 8210bis-29 draft consulted.

| Area | What was wrong | Resolution |
|---|---|---|
| §5.1 Length-delimited framing | The original audit never considered *when* a read can be abandoned: the idle `select!` dropped a half-finished `read_exact`, losing consumed bytes (#89). Tests only ever wrote whole PDUs. | Framing state moved into a pure decoder (`frame.rs`) owned by the connection; black-box tests split a Serial Notify at every offset while the timer fires. |
| §5.1/§5.6/§5.7 field ranges | "PDU length bound … confirmed correct" covered the PDU's size only. Prefix Length and Max Length were never range-checked: Max Length < Prefix Length was installed and, being *covering* under RFC 6811 §2, turned routes `Invalid` (#91). | Valid-by-construction `Vrp<A>`; violations are Error Report 0 and drop the session. |

Design points the RFCs leave open, recorded so they are not mistaken for
requirements: address bits beyond the Prefix Length are cleared rather than
refused (8210bis would refuse them, for protocol version 2 only; note that
draft names the code "1 (Corrupt Data)" although Corrupt Data is 0), and the
resume serial is forgotten after a refused record.

Noticed then: RFC 8210 §12 also defines codes 4 and 5 (and 0) for an
unsupported protocol version, an unsupported PDU type and a corrupt Length; the
client ended the session for these without sending a report. Fixed in the update
below.

**Update 2026-11-25 — Error Reports for undecodable PDUs.** Clauses re-read from
rfc-editor.org (RFC 8210 §§5.1, 5.2, 5.11, 7, 12; RFC 6810 §§5.1, 5.10, 10; no
errata found and no RFC updates RFC 8210).

| Area | What was wrong | Resolution |
|---|---|---|
| §12 codes 0, 4, 5 | The earlier audit counted error codes only as things *received*; nothing checked which the router has to *send*. | Each decode failure maps to a code in one function; black-box tests send raw bytes and parse the reply independently of the codec. |
| §5.2/§7 "regardless of the Protocol Version field" | Not previously noticed: the decoder rejected an unknown version before the state machine could apply the Serial Notify exemption, so a version 2 Serial Notify during negotiation ended the session. The existing test only used versions 0 and 1. | The 12-byte notify of an unknown version is skipped while negotiating. |
| §7 vs §12 code 4 | Code 4 reads as the code for any unknown version, but §7 gives a PDU "for a different Protocol Version" after negotiation code 8. | 4 while negotiating, 8 after; the version rule is applied before the type or Length is judged. |

Design points the RFCs leave open: terminating rather than downgrading on an
unrecognized version during negotiation (§7 allows either); forgetting the resume
serial after codes 0 and 5, keeping it after 4, 8 and a broken Error Report.
Still open: see `TODO.md` 21a.

**Update 2026-12-04 — #92 fixed.** RFC 8210 §§5.3, 5.5, 5.6, 12 and RFC 6810 §§5.6, 10 re-read
from rfc-editor.org (RFC 8210 has no updating RFC). A duplicate announcement or a withdrawal of
an unknown record was tolerated; it is now reported as code 7 or 6. See `DECISIONS.md` ADR-028.

---

# RFC 6811 — BGP Prefix Origin Validation

**Audited:** 2026-07-16
**Method:** Full text fetched from rfc-editor.org/rfc/rfc6811 (563 lines),
read in full including the §2.1 pseudo-code; cross-checked against
`crates/ironbgp-types/src/aspath.rs` (`AsPath::origin_as`), `crates/ironbgp-policy/src/rpki.rs`,
and `crates/ironbgp-rpki/src/table.rs`.

**This section contains a genuinely new, previously-unnoticed finding,
verified carefully given its subtlety.**

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| §2 validation algorithm (Covered/Matched/Valid/Invalid/NotFound, iterate all covering VRPs not just longest-match) | Confirmed correct | `roa_table.rs`'s validate logic already cross-checked against a naive reference model via `proptest: family_table_agrees_with_naive_model`, plus dedicated tests for the "less-specific ROA validates when more-specific doesn't" and "multiple overlapping ROAs, no match is Invalid not NotFound" cases the pseudo-code implies | Existing extensive test suite |
| §3: MUST support four-octet AS numbers | Confirmed correct | ROA table and `Asn` type are 4-byte throughout (RFC 6793 already separately audited) | — |
| §2: "Route Origin ASN" derivation — **final AS_PATH segment determines this, with a specific three-way rule, not a generic backward search**: (1) final segment is `AS_SEQUENCE` → rightmost ASN of that segment; (2) final segment is `AS_CONFED_SEQUENCE`/`AS_CONFED_SET`, **or the AS_PATH is empty** → substitute **the BGP speaker's own AS number**; (3) final segment is any other type (e.g. a terminal `AS_SET`) → the distinguished value "NONE" (can never Match any VRP) | **Confirmed gap — new finding, not previously tracked. Fixed 2026-07-19 — see TODO.md #21** (`fix/rfc6811-origin-as-confederation-segments`). **Second, deeper gap in the same PR, caught by Codex's review**: the fix's own consumer (`RoaValidityCondition::matches`) treated the "NONE" sentinel as "exempt from ROV" instead of applying §2's Invalid/NotFound coverage rule — see TODO.md #21's addendum for the fix (routes the "NONE" case through the normal VRP lookup using ASN 0, per the RFC pseudo-code's own AS0 exclusion, instead of short-circuiting). | `AsPath::origin_as()` (`crates/ironbgp-types/src/aspath.rs:307-312`) is `self.segments.iter().rev().find_map(\|seg\| match seg { Sequence(asns) => asns.last().copied(), _ => None })` — this walks **backward through all segments looking for the first `Sequence`-type segment**, silently skipping over `Set`/`ConfedSequence`/`ConfedSet` segments if they're at the end, rather than applying the RFC's specific substitution rule for those cases. Concretely: (a) if the AS_PATH ends in a confederation segment (a real, supported scenario — this project implements RFC 5065 confederations), the RFC says use **this speaker's own AS number**, but the code instead returns whatever ASN is in the **nearest preceding plain `Sequence` segment** — a materially different (and likely wrong) AS number gets checked against the VRP database, which could flip a Valid/Invalid/NotFound verdict incorrectly in either direction. (b) if the AS_PATH ends in a plain (non-confederation) `Set` segment, the RFC says the result must be "NONE" (never matches any VRP), but the code again searches backward and may return an earlier segment's ASN instead of the required non-matching sentinel. (c) for an empty AS_PATH, the RFC says substitute the local ASN; the code returns `None` — lower practical impact since import-policy ROV is only invoked on peer-received routes, which structurally always carry at least one ASN in a real deployment, but still technically divergent from the RFC text. This function is not RPKI-specific — it's a shared `ironbgp-types` utility also used by `crates/ironbgp-rib/adj_rib_in.rs` and `crates/ironbgp-policy/action.rs` — so this isn't confined to just the ROV path. | Three tests: (1) an AS_PATH ending in `ConfedSequence`, asserting `origin_as()` returns the *locally configured* ASN (this requires threading the local ASN into the function, which it currently doesn't take as a parameter — a real API change, not a one-line fix); (2) an AS_PATH ending in a plain `Set`, asserting `origin_as()` returns a value that can never Match any VRP (`None`, or a dedicated sentinel, rather than an earlier segment's ASN); (3) an empty AS_PATH, asserting the local-ASN substitution. This is a genuine, if narrow (confederation + ROV together), correctness gap worth its own scoped PR rather than a quick fix, since it changes the function's signature. |

**RFC 6811 summary:** 3 clauses reviewed — 2 confirmed correct (one very
thoroughly, via existing proptest-vs-naive-model coverage), 1 new confirmed
gap. Filed in `TODO.md` (#21).

---

# RFC 7854 — BGP Monitoring Protocol (BMP)

**Audited:** 2026-07-16 (confirmation only)
**Method:** Read `crates/ironbgp-bmp/RFC.md` directly rather than the full RFC
text, since the crate's own documentation is unambiguous and there is no
code to check against the spec.

**Finding: nothing to audit.** `ironbgp-bmp` is honestly, completely
unimplemented — every requirement row is ❌, with an explicit "Deferred:
Everything" note and a numbered implementation plan already sketched for
whenever this work is picked up. Fetching and reading the full RFC 7854
text to produce a fresh clause-by-clause requirements list would just
duplicate the existing, already-accurate stub document without finding
anything, since there's no implementation to check it against. Confirmed
`RFC_REQUIREMENTS.md`'s ❌ status is accurate; no changes needed.

---

### RPKI/BMP round summary

RFC 8210/6810: 1 gap (Error Code 2 handling). RFC 6811: 1 gap (origin-ASN
derivation for confederation/Set-terminal paths — genuinely new, not
previously suspected, found by reading the RFC's precise definitions
rather than assuming the "obvious" backward-search implementation was
equivalent to them). RFC 7854 (BMP): confirmed already-accurate, no code
to find anything in. Both new gaps filed in `TODO.md` (#21).

---

# Audit-the-audit: is anything not tracked that should be?

**Prompted by the user asking directly** whether `RFC_REQUIREMENTS.md`
itself might be missing RFCs, rather than only checking RFCs already on
the list. This is a different, valuable question from everything above —
this audit had only ever asked "is the code right for the RFCs we already
claim to implement," never "are we claiming the right set of RFCs in the
first place." Two real answers came out of asking it, on top of the
originally-planned encode-only batch (below).

| Finding | Confidence | Notes | What would close this out |
|---|---|---|---|
| **RFC 7607 (Codification of AS 0 Processing) is genuinely implemented but has zero presence anywhere in `RFC_REQUIREMENTS.md` or any crate's `RFC.md`** | Confirmed gap in tracking, not in code | Grepped the workspace for "7607" — found real, working enforcement: `crates/ironbgpd/src/grpc.rs:355` rejects AS 0 / AS_TRANS in a peer's configured `remote_as`, and `crates/ironbgpd/src/daemon/route.rs:1053-1063` drops any UPDATE whose AS_PATH contains reserved AS 0 (with an explicit "Finding L" test at `daemon/mod.rs:6954-6982`). The *code* is correct and tested — this is purely a documentation/tracking gap, the exact inverse of most other findings in this audit (implemented-but-forgotten rather than assumed-but-wrong). | Add a row for RFC 7607 to `RFC_REQUIREMENTS.md` and `crates/ironbgpd/RFC.md` reflecting what's already true: ✅ |
| **RFC 1997's well-known community *values* (`NO_EXPORT`, `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED`) are defined and decodable, but their mandated *behavior* is never enforced anywhere in the outbound propagation path** | **Confirmed gap — overclaiming, not just untracked. Fixed 2026-07-30 — see TODO.md #22** (`fix/rfc1997-well-known-community-enforcement`). | RFC 1997 itself (fetched and quoted directly, not assumed): "NO_EXPORT... containing this value MUST NOT be advertised outside a BGP confederation boundary"; "NO_ADVERTISE... MUST NOT be advertised to other BGP peers"; "NO_EXPORT_SUBCONFED... MUST NOT be advertised to external BGP peers." `crates/ironbgp-types/src/community.rs` has the constants and `is_no_export()`/`is_no_advertise()`/`is_well_known()` helper predicates — but grepping `crates/ironbgpd/src/outbound.rs` and all of `ironbgp-rib` for any call to these predicates in the actual propagation path (`propagate_prefix`/`prepare_outbound`/`AdjRibOut::insert`) turns up **nothing** — they're only ever referenced in tests that check the predicate methods themselves return the right boolean, never used to gate whether a route actually gets advertised. A peer sending a route tagged `NO_EXPORT` or `NO_ADVERTISE` today would have it propagated completely normally. `RFC_REQUIREMENTS.md` currently marks RFC 1997 ✅ — this is the same "SAFI-constant/wire-format-only, behavior not wired up" pattern already seen for RFC 3107/4364/4761/7432/5575 (those are honestly marked as such in their own row's text; this one isn't). | Wire `is_no_export()`/`is_no_advertise()`/`is_well_known()` (with confederation-awareness for the SUBCONFED variant) into the outbound propagation decision, alongside a test sending a route with each well-known community and asserting it's correctly suppressed for the relevant peer types — then correct `RFC_REQUIREMENTS.md`'s row from ✅ to ⚠️ (or ❌, depending how the fix is scoped) until this lands |
| **RFC 5065 confederation support is asymmetric: pass-through (strip confederation segments before external advertisement) is implemented and tested, but originating/relaying as an actual confederation member (prepending the Member-AS Number into `AS_CONFED_SEQUENCE` toward fellow confederation members, and the Confederation Identifier into `AS_SEQUENCE` toward genuine externals) has no representation at all in the peer-type model** | **Confirmed gap — significant, architectural, not a quick fix** | `PeerType` (`crates/ironbgp-types/src/peer_type.rs`) has exactly three variants: `Internal`, `External`, `Local` — there is no fourth category for "a peer in a different Member-AS of the same confederation," which RFC 5065 §4.1(b) treats as a distinct relationship with its own AS_PATH modification rules (prepend Member-AS into `AS_CONFED_SEQUENCE`, don't touch LOCAL_PREF/NEXT_HOP the way plain eBGP does). `prepare_outbound` (`crates/ironbgp-rib/src/outbound.rs`) only branches on `PeerType::External` vs. not — there's no code path that could apply confederation-member-specific treatment even if a peer were somehow marked as one. `AsPath::strip_confed_segments()` (`crates/ironbgp-types/src/aspath.rs:488-501`) correctly *removes* confed segments for the genuine-external case (§4.1(c)(1), tested), but never performs the RFC's next step for that same case — prepending the Confederation Identifier into the now-external-facing `AS_SEQUENCE` (§4.1(c)(2)-(4)) — and `prepare_outbound`'s eBGP prepend uses `local_as` generically, with no distinct "Confederation Identifier vs. Member-AS Number" config concept to prepend the *right* number in the *right* case. **Practical severity depends entirely on deployment shape**: if this daemon is only ever used to *interoperate* with someone else's confederation (receive/pass through routes that already carry confed segments from an upstream network), this gap has no practical effect — that specific case is what's tested and it's correct. It only matters if an operator tries to run *multiple instances* of this daemon as the actual member routers of *their own* confederation, which may not be this project's intended use case at all. Flagging honestly without assuming which way that cuts. | This is a genuine architecture question, not a bug fix — needs a decision on whether "be a confederation member" is in scope at all before any code changes. If yes: a fourth `PeerType` variant (or a separate `is_confederation_member` peer flag), a distinct config field for Confederation Identifier vs. local Member-AS, and the full §4.1(b)/(c) prepend logic. If the answer is "out of scope, interop-only is the intended scope," then correct `RFC_REQUIREMENTS.md`'s ✅ to reflect that explicit boundary rather than implying full RFC 5065 support. |
| RFC 4360 (Extended Communities) and RFC 8092 (Large Communities) — **8092 verdict corrected 2026-12-04, see the note under this table**: checked both for a similar "well-known value with mandated enforcement" trap (the same shape as the RFC 1997 finding above) | Confirmed correct — genuinely clean | Fetched both texts directly and grepped for "MUST NOT be advertised"/"well-known" — neither RFC defines any universally-reserved value with mandated router behavior the way RFC 1997 does; both are purely encode/decode format extensions with community-specific semantics (e.g. Route Target) that are themselves scoped to other, separately-tracked RFCs (VPN/EVPN, already correctly marked as out-of-scope elsewhere). Nothing further to find here. | — |
| RFC 5575 (FlowSpec) is cited in this project's docs for a SAFI constant, but RFC 5575 was formally obsoleted by RFC 8955 in 2020 | Minor citation staleness, not a functional gap | This project's FlowSpec "support" is a SAFI constant only (already honestly documented as "encoding deferred" — no real FlowSpec NLRI parsing exists), so the obsoleted citation doesn't affect any actual behavior. Worth a citation update purely for hygiene, not worth a `TODO.md` item on its own. | Update the citation to RFC 8955 next time that row is touched |

**Correction (2026-12-04).** The RFC 8092 check above looked only for
well-known values and missed two requirements. §3, "Duplicate BGP Large
Community values MUST NOT be transmitted", was not met on any path (fixed,
issue #79). §6, treat-as-withdraw for a malformed attribute (length not a
non-zero multiple of 12), was not met either (fixed, issue #406).

**Audit-the-audit summary:** asking "what's missing from the index itself"
found one pure documentation gap (RFC 7607 — code's already right) and two
real overclaiming cases (RFC 1997, RFC 5065) where the tracked ✅ status
implies more than the code actually does. Both are filed in `TODO.md`
(#22). This kind of check — auditing the tracking system's own coverage,
not just re-verifying what's already on the list — seems worth repeating
periodically rather than treating this RFC-by-RFC audit as ever fully
"done."

---

# Encode-only RFCs (1997, 4360, 8092, SAFI constants, 6996, 1930)

**Audited:** 2026-07-16
**Method:** Spot-checked rather than exhaustively re-derived, per the
roadmap's own framing of this tier as lowest-value (mostly static
encode/decode already covered by round-trip tests and proptests). RFC
1997/4360/8092 covered above under the audit-the-audit section (1997 had
a real finding; 4360/8092 confirmed clean). RFC 5065 covered above as
well (real finding). Remaining: the SAFI-constant RFCs (3107, 4364, 4761,
7432, 5575) and RFC 6996/1930 (private/reserved AS number ranges).

| Clause | Confidence | Notes | What would close this out |
|---|---|---|---|
| SAFI constants for MPLS (3107), BGP/MPLS VPN (4364), VPLS (4761), EVPN (7432), FlowSpec (5575) | Confirmed correct — honestly scoped | All five are already explicitly documented in `crates/ironbgp-types/RFC.md` as "SAFI constants, encoding deferred" — this project defines the numeric constants for interop/round-trip purposes but doesn't implement any of the real NLRI semantics for these address families. This is an accurate, non-overclaiming existing description (unlike the RFC 1997/5065 cases above) — nothing to correct. | — |
| RFC 6996 (private 4-byte AS reservation) and RFC 1930 (2-byte private AS range guidelines) | Confirmed correct | These are almost entirely declarative range-definition RFCs (which numbers are reserved for private use) rather than behavioral ones — the existing `Asn` type's range constants and associated tests already cover the numeric ranges correctly per the existing `crates/ironbgp-types/RFC.md` citations | Existing test suite |

**Encode-only batch summary:** genuinely low-yield as expected for this
tier on its own — but the audit-the-audit pass that accompanied it (RFC
1997, RFC 5065) was the highest-value part of this round.

---

*(All items on the original roadmap have now been covered at least once:
RFC 4271, RFC 4724, RFC 9234, RFC 7606, RFC 5492/6793/6396, RPKI/BMP, and
the encode-only tier. Remaining open threads: the "needs investigation"
rows scattered through earlier sections (all given a verdict on 2026-12-02,
issue #231 — see the rows themselves), the newly-found RFC 1997/5065
gaps, and a possible future pass specifically hunting for more
"tracked-but-overclaiming" cases the way this round found two.)*

---

# AS-number rules: RFC 6793, 7607, 9774 (issues #109–#111)

**Audited and fixed:** 2026-11-25
**Method:** Each clause re-read from the RFC text (7607, 9774, 6793, 7606, and
5492 §4 for repeated capabilities); tests written from the text and run against
the unfixed code first.

| Clause | Finding | Resolution |
|---|---|---|
| RFC 6793 §4.2.2: confed segments MUST be excluded from AS4_PATH | Public helper returned a copy of the whole path. The daemon builders stripped them already | `As4Path` type, one constructor |
| RFC 7607 §2: zero peer AS in OPEN → Bad Peer AS | Accepted when `peer_as` was unset, or set to 0 | Checked before the expected-AS match |
| RFC 7607 §2: MUST NOT initiate a connection claiming AS 0 | Not enforced | FSM and config |
| RFC 7607 §2: AS 0 in AGGREGATOR / AS4_PATH / AS4_AGGREGATOR is malformed | Accepted | Attribute discard |
| RFC 7607 §2: MUST NOT originate or propagate | Not enforced on send | `egress.rs` |
| RFC 7607 index entry (2026-07-16, "genuinely implemented") | **Overclaimed**: that audit checked only configured `remote_as` and received AS_PATH, and marked the RFC ✅ | Corrected |
| RFC 9774 §3 (published 2025; no earlier audit covered it) | Not implemented in either direction | Receive and send defaults; no operator exception |
| RFC 7606 §2: treat-as-withdraw covers the UPDATE's routes | `make_treat_as_withdraw` dropped existing MP_UNREACH_NLRI | Kept |

**Interpretations, where the text does not settle it:**
- RFC 9774 §3 against RFC 6793: a set in AS4_PATH withdraws even where 6793
  alone would discard the attribute (four-octet session) or the segment
  (AS_CONFED_SET), by RFC 7606 §3(h).
- Differing repeated FourByteAsn capabilities: no RFC says which counts; any
  zero instance is refused. Differing non-zero instances still use the first
  (see `TODO.md`).
- A non-mappable AS only inside a confederation segment yields no AS4_PATH.

---

## Timer supervision (RFC 4271 §4.4/§8.2.2/§10) and RFC 9687 (2026-11-25, issue #102)

**Method:** read RFC 4271 §4.4, §8.2.2, §10, RFC 9687 in full and RFC 8538
§4, then wrote tests for each clause and ran them against the old code. The
§8 and §10 passes above checked which events exist and what they do, not
whether they are ever delivered while the session is busy.

| Finding | Confidence | Resolution |
|---|---|---|
| §8.2.2 Events 9–11 were starved: the `biased;` `select!` polled commands and messages ahead of the timers (a KEEPALIVE was sent only after 5,000 of 5,000 ready UPDATEs) | Confirmed gap (reproduced) | Fixed: timers and input alternate |
| Socket writes and event sends were awaited inline, so a non-reading peer or a stalled consumer suspended every timer and command | Confirmed gap (reproduced) | Fixed: the session loop waits in one place; writes and event delivery are polled alongside timers |
| A failed NOTIFICATION write skipped the rest of the teardown, so `Terminated` was never delivered | Confirmed gap (reproduced) | Fixed, on `main` first by PR #167 |
| §8.2.2 "Each time the local system sends a KEEPALIVE or UPDATE message, it restarts its KeepaliveTimer": UPDATEs did not | Confirmed gap (reproduced) | Fixed |
| RFC 9687 (`SendHoldTimer`) not implemented at all | Confirmed gap | Implemented; see `crates/ironbgp-session/RFC.md` |
| RFC 9687 §4.3 "Each time the local system sends a BGP message, it restarts the SendHoldTimer": the first implementation restarted it only when the whole write buffer had drained, so a peer taking one message per 100 s from a batch was closed at 480 s. The test then named for the clause used a mock that wrote its whole queue at once. The same rule left a sent KEEPALIVE or ROUTE-REFRESH suppressing the next | Confirmed gap (found in review of PR #161, reproduced) | Fixed before merge: the writer reports each message as its last byte is written |
| RFC 9687 §4.1/§3: the connection is dropped "because no BGP messages can be transmitted to its peer", and a zero window stops a KEEPALIVE crossing "the network socket". The fix above counted a message as sent when the local socket took it, so on an idle session each KEEPALIVE behind a closed window restarted the timer until 64 KiB of them filled the socket (28.7 h at a 90 s `HoldTime`) | Confirmed gap (issue #204, reproduced with a real zero window) | Fixed 2026-12-07 on Linux (ADR-067): sent means acknowledged by the peer's TCP (`SIOCOUTQ`). `send_hold_zero_window::idle_session_behind_a_closed_window_is_closed_after_send_hold_time` never closed in 30 s before; macOS unchanged, `TODO.md` |
| §10 jitter SHOULD on KeepaliveTimer / ConnectRetryTimer | Confirmed gap (read from code) | Open, `TODO.md` |
| Hold Timer expiry is reported as `Unclean`, so the daemon retains a GR peer's routes without the N bit, although this side sent a NOTIFICATION and RFC 8538 §4 describes retention after Hold Timer expiry for N-bit speakers | Needs investigation (read from code, not tested) | Confirmed and fixed 2026-11-27 (issue #203), below |

---

## RFC 4724 §4.1 — the Forwarding State bit we send (2026-11-28, issue #221)

**Method:** fetched RFC 4724 and RFC 8538 and read RFC 4724 §3–§4.2 and RFC 8538 §4. RFC 4724 is
updated by RFC 8538 only, which changes neither §3 nor §4.1. Tests read our OPEN off a real session
over loopback and were run against the unfixed code first: five of six failed.

The clauses:

* RFC 4724 §3: the F bit indicates "whether the forwarding state for routes that were advertised
  with the given AFI and SAFI has indeed been preserved during the previous BGP restart".
* RFC 4724 §4.1: "Unless allowed via configuration, the "Forwarding State" bit for an address
  family in the capability can be set only if the forwarding state has indeed been preserved for
  that address family during the restart."
* RFC 4724 §4.2: "The presence and the setting of the "Forwarding State" bit for an address family
  depend upon the actual forwarding state and configuration."
* RFC 8538 §4: "Once the session is re-established, both BGP speakers SHOULD set their Forwarding
  State bit to 1."

| Finding | Confidence | Resolution |
|---|---|---|
| With `restarting = false` (default), the first OPEN after a restart set F, after startup had removed the kernel routes | Confirmed gap (reproduced) | Fixed: F is clear until this process has had an Established session with the peer |
| A `Terminated` from OpenConfirm (never Established) replaced the capabilities with R=0, F=1 | Confirmed gap (reproduced) | Fixed: only an Established session switches the sets |
| With `restarting = true`, a connection replacing an Established one (§4.2) was answered with R=1, F=0: the daemon's capability refresh could not arrive before that OPEN | Confirmed gap (reproduced) | Fixed: the session switches sets itself |
| With `restarting = true`, `RemovePeer` then `AddPeer` inside the restart window sent R=1, F=0 to a peer already re-established | Confirmed gap (reproduced) | Fixed: the daemon remembers which peers it has been Established with |
| No configuration forces F | Permitted ("Unless allowed via configuration" is an allowance) | — |
| No kernel route writer (non-Linux, no privilege): a reconnect still sets F | **Interpretation.** Nothing in the forwarding plane changed between the sessions, and the first OPEN claims nothing | — |
| §4.1 "MUST retain, if possible, the forwarding state" | Confirmed gap (read from code) | Open, `TODO.md` |
| R bit is judged when a session is spawned, so a peer first reached after the restart window still gets it | **Not an RFC gap.** RFC 4724 states no expiry, and §4.1 says the Restarting Speaker MUST set the bit to re-establish the session. Expiring it for sessions spawned later is local policy | Issue #174 covers the comments and rows that attribute the expiry to §3 |

The tests `test_build_local_capabilities_f_bit_true_when_stable` and the earlier audit row it
supported treated "not configured as restarting" as proof that forwarding state was intact: the
CLAUDE.md failure mode again.

---

## A session the daemon is ending (RFC 4271 §6.7/§8.2.2, RFC 4486 §4) (2026-11-28, issue #171)

**Method:** read RFC 4271 §6.7 and §8.2.2 (Established state) and RFC 4486 §4;
checked RFC 7606, 8538 and 9003 for amendments (none changes the maximum-prefix
requirement; RFC 8538 §5.1 only suggests a Hard Reset for it). The §6.7 pass
above checked that the Cease is sent, not what happens before the session task
has acted on it. Then wrote tests and ran them against the old code.

| Finding | Confidence | Resolution |
|---|---|---|
| UPDATEs queued behind the one that exceeded the limit still changed Adj-RIB-In, Loc-RIB, FIB, null routes and other peers' Adj-RIB-Out, drew a second Cease and moved the restart deadline | Confirmed gap (reproduced) | Fixed: `daemon/closing.rs` |
| The same after an UPDATE-error reset, an outbound-overflow `AutomaticStop` and `RemovePeer` | Confirmed gap (reproduced) | Fixed, same mechanism |
| The UPDATE that exceeds the limit returns before the FIB is programmed or anything is propagated. Routes it also withdraws have left the Loc-RIB by teardown, so the FIB, the kernel null routes and other peers keep them | Confirmed gap (IPv4 FIB and Adj-RIB-Out reproduced with a temporary test; null routes read from code) | Fixed, below |

---

## The UPDATE that exceeds the prefix limit (RFC 4271 §6.7/§8.2.2, RFC 4486 §4) (2026-11-28)

**Method:** re-read RFC 4271 §6.7, §8.2.2 (Established state) and §9, and RFC
4486 §4. Then wrote tests for both families and ran them against the old code,
with a test FIB that models the kernel's delete-by-route-type and the FIB
writer's one pending call per prefix.

§6.7 and RFC 4486 §4 require the Cease and say nothing about routes. §8.2.2
does: the section names the prefix limit as a reason for `AutomaticStop`, whose
steps include "deletes all routes associated with this connection". An UPDATE
is "processed" only on Event 27, which keeps the connection Established. So the
over-limit UPDATE's announcements are deleted with everything else; they are
not advertised first and withdrawn afterwards.

| Finding | Confidence | Resolution |
|---|---|---|
| A prefix the exceeding UPDATE withdraws stayed in the FIB and in other peers' Adj-RIB-Out; a withdrawn blackhole's null route stayed programmed (IPv4 and IPv6) | Confirmed gap (reproduced) | Fixed: `daemon/connection_routes.rs` |
| The same for a route it replaces: turned into a blackhole request, turned from one into unicast, or worsened so that another peer's route takes over | Confirmed gap (reproduced) | Fixed, same mechanism |
| The connection's routes stayed in the tables until `Terminated`. A `Terminated` for an unclean loss, arriving after the Cease was decided, entered Graceful Restart helper mode and retained them | Confirmed gap (reproduced at the daemon, by passing `Unclean` after the Cease; the transport race itself was not) | Fixed: they are deleted with the Cease |
| The FIB writer keeps one pending call per prefix, so a null-route withdrawal replaces a null-route install the writer has not yet made, and the unicast route that install was to replace stays in the kernel | ~~Needs investigation~~ **Confirmed gap, fixed 2026-11-30** (reproduced on Linux 7.0.14, IPv4; IPv6 is not affected) | The cause is the delete: IPv4 `fib_table_delete` matches the route type it names. Withdrawals now name none. Also reproduced and fixed: the reverse (unicast withdrawn, null route left), and a null route from a previous run surviving startup cleanup. [#266](https://github.com/dbrucknr/ironbgp/issues/266) |

### The Cease itself, with the RFC 8538 "N" bit (2026-11-28, review of pull 264)

**Method:** fetched RFC 8538 and read §2–§5.1. A review found that the pass
above made the deletion immediate while the NOTIFICATION stayed a plain Cease.
§4: with the "N" bit, "The BGP speaker generating the BGP NOTIFICATION message
MUST also follow the rules for the Receiving Speaker", for anything but a Hard
Reset. §5.1 suggests a Hard Reset for this subcode; §3.1 gives its encoding; §4
says it SHOULD NOT go to a peer that did not send the bit.

| Finding | Confidence | Resolution |
|---|---|---|
| With the N bit exchanged, the connection's routes were deleted but the Cease was not a Hard Reset, so both speakers owed Graceful Restart retention | Confirmed gap (reproduced) | Fixed: `daemon/max_prefix_cease.rs`; the gap predates pull 264, which flushed at `Terminated` |
| The stay-down rule recognised the Cease by its subcode alone, so wrapping it would have reconnected the session | Found while fixing (mutation-checked) | `route_reset` recognises both forms |
| A peer's N bit was forgotten when its Restart Time was 0, although that peer still retains our routes | Confirmed gap (read from code, covered by test) | Fixed: `on_established` records the bit by itself |

---

## Outbound message bounds (2026-11-28, issues #96, #97, #222)

**Method:** read RFC 8654 in full, RFC 9072 §2–3 and RFC 7606 §2, §7.6, §7.7,
then wrote tests for each clause and ran them against the old code.

| Finding | Confidence | Resolution |
|---|---|---|
| RFC 8654 §3/§4: the limit was bilateral. A peer was refused an extended message we had advertised we could receive | Confirmed gap (reproduced) | Fixed: each direction follows its receiver's advertisement |
| The receive limit and AS number width were derived from the configured capabilities, not the ones in the OPEN | Confirmed gap (reproduced) | Fixed by the issue #221 change, which reached `main` first: `Fsm::local_capabilities` is what the OPEN said |
| Nothing bounded what was sent: oversized messages were written, and OPEN lengths wrapped | Confirmed gap (reproduced) | Fixed: `BgpCodec` encodes only what can be sent |
| RFC 8654 §5: a NOTIFICATION could exceed 4096 octets toward a peer without the capability | Confirmed gap (reproduced) | Fixed: data cut to fit |
| RFC 8654 §4/§6: OPEN and KEEPALIVE were accepted up to 65535 octets in extended mode. `test_decode_header_length_valid_in_extended_mode` asserted this for a KEEPALIVE header | Confirmed gap (read from code) | Fixed; the test now uses an UPDATE header |
| RFC 8654 §4: an oversized IPv4 route was sent; for IPv6 it was withheld but stayed in Adj-RIB-Out; neither reached an extended peer unless we had advertised too | Confirmed gap (reproduced) | Fixed |
| RFC 8654 §4 SHOULD (attribute discard) | Deviation | Not done; see `crates/ironbgpd/RFC.md` |

---

## RFC 8538 §4.1 — the stale timer (2026-11-30, issue #216)

**Method:** fetched RFC 4724 and RFC 8538 and read RFC 4724 §4–§4.2 and RFC 8538
§3–§9. RFC 4724 is updated by RFC 8538 only, which the RFC index shows as neither
updated nor obsoleted; RFC 9494 does not update it.

* RFC 8538 §4.1, replacing RFC 4724 §4.2: "an implementation MUST support a
  (configurable) timer, called the "stale timer", that imposes this upper bound.
  A suggested default value for the stale timer is 180 seconds. An
  implementation MAY provide the option to disable the timer (i.e., to provide
  an infinite retention time) but MUST NOT do so by default."
* RFC 8538 §9: "To mitigate the consequent risk that an attacker could use
  repeated session resets to prevent stale routes from ever being deleted, we
  make the stale timer mandatory".

**Choices the text leaves open**, taken here:

* The time is per route and starts at the session loss that makes it stale. "The
  amount of time a router retains the stale routes" begins there, and §9 rules
  out starting it again at a later reset.
* It runs while the session is down, so it can end a retention before the peer's
  Restart Time does.
* A re-announced route is no longer stale (RFC 4724 §4.2 "MUST replace the stale
  routes by the routing updates received"); if lost again it gets a new period.
* It applies with and without the "N" bit.
* `0` disables it, as for the daemon's other timers.

| Finding | Confidence | Resolution |
|---|---|---|
| No stale timer: nothing bounded retention after re-establishment without End-of-RIB, or across repeated restarts with the N bit | Confirmed gap (reproduced) | Fixed: `daemon/stale_timer.rs` |
| When End-of-RIB removed a stale route and another peer's route became best, the returned peer was not advertised it: the removal propagated to every peer but that one, from which split horizon had until then withheld the prefix (RFC 4271 §9.1.3) | Found while fixing (reproduced) | Fixed: `prune_stale_nlri` includes the established peer |

---

## RFC 8538 — Hard Reset on peer removal (2026-11-30, issue #217)

**Method:** fetched RFC 8538 (§2–§6), RFC 4486 §4 and RFC 9003 §2. The RFC index
lists no update to RFC 8538; RFC 4486 is updated by RFC 9003 (which obsoletes
RFC 8203, the reference RFC 8538 §5.2 names).

* RFC 8538 §4: "The BGP speaker generating the BGP NOTIFICATION message MUST
  also follow the rules for the Receiving Speaker." (Requirement.)
* §3.1: "When the "N" bit has been exchanged, a Hard Reset message is used to
  indicate to the peer that the session is to be fully terminated."
* §4: "A BGP speaker SHOULD NOT send a Hard Reset to a peer from which it has
  not received the "N" bit."
* §2: new Graceful Restart parameters "apply once the session has transitioned
  into ESTABLISHED state."
* §5.1: Hard Reset is *suggested* for Cease subcodes 2 and 3. "These
  suggestions are only that -- suggestions, not requirements."
* §5.2: with a shutdown communication, "the subcode of the outermost Cease MUST
  be Hard Reset, with the Administrative Shutdown or Administrative Reset
  subcodes encapsulated within."

**Choices:** removal keeps the subcode it already sent (2) rather than RFC 4486's
"Peer De-configured" ([#226](https://github.com/dbrucknr/ironbgp/issues/226);
**changed 2026-12-03**: removal now sends subcode 3, see "Cease subcodes the
daemon sends" below);
the session task decides, so no daemon bookkeeping can lag the wire; no
Administrative Reset setting, there being nothing that sends it.

| Finding | Confidence | Resolution |
|---|---|---|
| `RemovePeer` deleted the peer's routes and sent a plain Cease, so an N-bit peer retained ours | Confirmed gap (reproduced) | Fixed: `SessionCommand::HardStop` |
| `encode_shutdown_message` cut at 128 octets without regard to character boundaries, so a long non-ASCII message could be sent as invalid UTF-8 (RFC 9003 §2) | ~~Found while reading~~ **Confirmed gap, fixed 2026-11-30** (pull 274) | Cut to the whole characters that fit in 128 octets |
| A received shutdown communication, plain or inside a Hard Reset (§5.2), is not decoded or reported as text | ~~Found while reading~~ **Confirmed gap, fixed 2026-12-04** (issue #104) | Logged by `ironbgp-session` (`transport/shutdown_log.rs`) |
| `decode_shutdown_message` accepted a Length longer than the data and returned what was there (RFC 9003 §2); its test asserted it | **Confirmed gap, fixed 2026-12-04** (issue #104) | `ShutdownCommunication::parse` reports it as truncated; `decode_shutdown_message` returns `None` |

---

## A handshake that fails during the restart window (RFC 4724 §4.2, RFC 8538 §2) (2026-12-02, issue #218)

**Method:** fetched RFC 4724 and RFC 8538 from rfc-editor.org and read RFC 4724
§4, §4.2 and §5 and RFC 8538 §2–§4.1. The RFC index lists RFC 8538 as the only
update to RFC 4724; RFC 8538 has none.

* RFC 4724 §4.2: "When the Receiving Speaker detects termination of the TCP
  session for a BGP session with a peer that has advertised the Graceful Restart
  Capability, it MUST retain the routes [...]" and "If the session does not get
  re-established within the "Restart Time" that the peer advertised previously,
  the Receiving Speaker MUST delete all the stale routes from the peer that it is
  retaining."
* RFC 4724 §5, Idle state: "initializes all BGP resources for the peer
  connection, other than those resources required in order to retain routes
  according to section "Procedures for the Receiving Speaker"".
* RFC 8538 §2: new Graceful Restart parameters "apply once the session has
  transitioned into ESTABLISHED state". RFC 8538 §4.1 changes only the
  consecutive-restart and stale-timer sentences of RFC 4724 §4.2, not the
  Restart Time one.

**Where the text is silent:** RFC 4724 §4 ("the normal BGP procedures MUST be
followed when the TCP session terminates due to the sending or receiving of a
BGP NOTIFICATION message") and RFC 8538 §3.2 (a Hard Reset terminates "the BGP
session following the standard procedures in [RFC4271]") speak of a BGP session.
Neither says what a NOTIFICATION on a connection that never reached Established
does to routes retained from an earlier session. The RFC 4271 procedures release
the connection's own resources, and this connection has none. **Interpretation:**
every handshake failure, Hard Reset included, keeps the retained routes and the
original deadline; the Restart Time and the stale timer still bound them.
Recorded as ADR-016 in `DECISIONS.md`.

| Finding | Confidence | Resolution |
|---|---|---|
| A NOTIFICATION or TCP failure in OpenConfirm emitted `SessionTerminated` (with the previous session's reason, which the transport only updates in Established), and the daemon flushed the retained routes | Confirmed gap (reproduced: the three OpenConfirm cases of `daemon::gr_handshake_failure_tests` fail against `main`) | Fixed in the session (no event before Established) and in the daemon (a `Terminated` while a restart window is open and nothing is Established is ignored) |
| Failures in Connect, Active and OpenSent, and Hold Timer expiry or an FSM Error in OpenConfirm | Confirmed correct (no event was emitted) | Pinned by `no_failure_before_established_reports_a_terminated_session` and the OpenSent real-session tests |

---

## Restart after a protocol error (RFC 4271 §8.1.1/§8.2.2) (2026-11-30, issue #164)

**Method:** fetched and read RFC 4271 §6, §8.1.1 and §8.2.2, RFC 6608 §3–§4,
RFC 5492 §3 and RFC 4486 §4. Behaviour was reproduced with a real session over
loopback TCP (`crates/ironbgp-session/tests/error_recovery.rs`).

* RFC 4271 §8.2.2 (OpenSent, OpenConfirm, Established) ends each error with
  Idle and the ConnectRetryTimer at zero. §8.1.1: "The term "automatic" refers
  to a start being issued to the BGP peer connection FSM when such logic determines that the
  BGP peer connection should be restarted." So whether to restart is ours.
* RFC 5492 §3, on terminating for a missing capability: "If terminated, such
  peering SHOULD NOT be re-established automatically."
* RFC 4486 §4 RECOMMENDS damping and a retry bound after some received Cease
  subcodes. Neither is done (issue #225).

| Finding | Confidence | Resolution |
|---|---|---|
| A rejected OPEN, an unexpected message in OpenSent or OpenConfirm, and an unexpected message or unnegotiated ROUTE-REFRESH in Established left Idle with no restart | Confirmed gap (reproduced) | Fixed |
| UPDATE in Connect or Active, and a KEEPALIVE in OpenConfirm with no stored OPEN, left Idle with no restart. Neither is reachable through the transport | Confirmed gap (read from code) | Fixed |
| `connect_retry_time = 0` redialled thousands of times a second after a header error or a NOTIFICATION | Confirmed gap (reproduced) | Fixed: one-second floor |
| Header errors and undecodable OPENs | Confirmed correct (retried, via `TcpFailed`) | Regression tests added |
| A version-3 OPEN gets no NOTIFICATION (§6.2 MUST) | Confirmed gap (reproduced) | Open, see `TODO.md` |
| A staged collision candidate is installed on a session that has gone to Idle | Confirmed gap (read from code; failing-first tests) | **Fixed 2026-12-06 (#165, ADR-063).** The candidate has a state machine of its own (§8.2.1): with an automatic restart pending the session leaves Idle by Event 5 into Active, takes the candidate (Event 17), answers its OPEN with a KEEPALIVE and is Established only on its KEEPALIVE; a held-down session refuses it with Cease / Connection Rejected (RFC 4486 §4). `src/transport/candidate_idle_tests.rs` |

---

## RFC 4456 §8 — a route-reflection loop and the route it replaces (2026-12-02, issue #308)

**Method:** fetched and read RFC 4456 §8, RFC 4271 §1.1, §3.1 and §9, and RFC
7606 §2, §3(g), §5.2, §7.9 and §7.10 from rfc-editor.org.

* RFC 4456 §8: "A router that recognizes the ORIGINATOR_ID attribute SHOULD
  ignore a route received with its BGP Identifier as the ORIGINATOR_ID." And:
  "If the local CLUSTER_ID is found in the CLUSTER_LIST, the advertisement
  received SHOULD be ignored."
* RFC 4271 §3.1: a route is withdrawn from service by "(b) a replacement route
  with the same NLRI". §9: withdrawn routes "SHALL be removed from the
  Adj-RIB-In", independent of the UPDATE's attributes.
* RFC 7606 does not revise the §8 loop rule. §7.9 / §7.10 discard the two
  attributes from an external neighbor and treat a wrong length from an
  internal one as malformed; §3(g) keeps only the first of a repeated attribute.

| Finding | Confidence | Resolution |
|---|---|---|
| A looped UPDATE returned early: the route it replaced stayed in Adj-RIB-In and Loc-RIB and stayed advertised, and its withdrawals were ignored | Confirmed gap (failing-first daemon tests) | Fixed: announcements of a looped UPDATE are treated as withdrawn (`ingress::treat_as_withdraw`), withdrawals are applied |
| "Ignored" read as treat-as-withdraw (removed from Adj-RIB-In) rather than as an ineligible replacement kept there, which issue #138 chose for an AS_PATH loop | Interpretation | Nothing of a looped route is stored, so it never counts toward max-prefix and never needs a re-evaluation gate. Both readings take the older route out of service. Recorded as `DECISIONS.md` ADR-014 |
| An UPDATE that announces nothing has no route to ignore | Interpretation | Processed as sent, so RFC 7606 §5.2 still resets the session for a missing ORIGIN |
| The check runs only on a reflector (`rr_clients` non-empty). §8's ORIGINATOR_ID sentence applies to any "router that recognizes the ORIGINATOR_ID attribute", so a client could check it too | Found while reading | Not changed here |

## Cease subcodes the daemon sends (RFC 4486 §4, RFC 9003 §2, RFC 8538) (2026-12-03, issue #226)

**Method:** fetched RFC 4486, RFC 9003, RFC 8203, RFC 8538 and RFC 4271 from
rfc-editor.org. The RFC index lists RFC 4486 as updated by RFC 8203 and RFC
9003 (RFC 9003 obsoletes RFC 8203) and nothing else; RFC 8538 updates RFC 4724
and is not updated. Every production site that builds a Cease was listed with
`grep CeaseError::` and read.

* RFC 4486 §4: "If a BGP speaker decides to administratively shut down its
  peering with a neighbor, then the speaker SHOULD send a NOTIFICATION message
  with the Error Code Cease and the Error Subcode "Administrative Shutdown"."
  "If a BGP speaker decides to de-configure a peer, then the speaker SHOULD
  send a NOTIFICATION message with the Error Code Cease and the Error Subcode
  "Peer De-configured"." "If a BGP speaker decides to disallow a BGP
  connection (e.g., the peer is not configured locally) after the speaker
  accepts a transport protocol connection, then the BGP speaker SHOULD send
  ... "Connection Rejected"." Collision resolution: "the subcode SHOULD be set
  to "Connection Collision Resolution"." "If a BGP speaker runs out of
  resources (e.g., memory) and decides to reset a session, then the speaker
  MAY send ... "Out of Resources"." Maximum prefixes: "MUST send ... "Maximum
  Number of Prefixes Reached"."
* RFC 9003 §2: "Subcode: The Error Subcode value MUST be one of the following
  values: 2 ("Administrative Shutdown") or 4 ("Administrative Reset")."
* RFC 8538 §3.1: "When the "N" bit has been exchanged, a Hard Reset message is
  used to indicate to the peer that the session is to be fully terminated",
  encapsulating the original ErrCode, Subcode and Data. §5.1 suggests Hard
  Reset for subcodes 1-3 and "Provide user control" for 4 ("suggestions, not
  requirements"). §5.2: with a shutdown communication "the subcode of the
  outermost Cease MUST be Hard Reset, with the Administrative Shutdown or
  Administrative Reset subcodes encapsulated within."

| Send site | Situation | Subcode before | Subcode now | Clause |
|---|---|---|---|---|
| `ironbgpd` `RemovePeer` (`daemon/peer.rs`) | Peer removed at runtime | 2 Administrative Shutdown, with `shutdown_message` | **3 Peer De-configured, no data**; inside Hard Reset (9) with the N bit | RFC 4486 §4; RFC 9003 §2 (no message with 3); RFC 8538 §3.1, §5.1 |
| `ironbgpd` coordinated shutdown (`shutdown/policy.rs`) | SIGTERM / SIGINT | 2, with `shutdown_message` | 2, unchanged; Hard Reset in `withdraw` mode | RFC 4486 §4 "administratively shut down"; RFC 9003 §2; RFC 8538 §5.2 |
| `ironbgpd` max-prefix (`max_prefix_cease.rs`) | Prefix limit exceeded | 1 | 1, unchanged; inside Hard Reset with the N bit | RFC 4486 §4 (MUST); RFC 8538 §5.1 |
| `ironbgpd` held-down peer reaching Established (`event_loop/batch.rs`, `hold_down`) | Connection from a peer held down after max-prefix | 5 Connection Rejected | 5, unchanged | RFC 4486 §4 "disallow a BGP connection ... after the speaker accepts a transport protocol connection" |
| `ironbgpd` outbound overflow, stalled consumer (`event_loop/batch.rs`, `timers.rs`, `automatic_stop`) | Outbound UPDATE channel overflowed | 8 Out of Resources | 8, unchanged | RFC 4486 §4 "runs out of resources ... MAY" |
| `ironbgp-session` event backlog (`transport/mod.rs`) | Session events not consumed | 8 | 8, unchanged | RFC 4486 §4 |
| `ironbgp-session` `ManualStop` (`fsm/mod.rs`, OpenSent/OpenConfirm/Established; `transport/mod.rs` for a staged candidate) | `SessionHandle::stop`, an operator stop | 2 | 2, unchanged | RFC 4486 §4 "administratively shut down" |
| `ironbgp-session` `CollisionDetected` (`fsm/mod.rs`) and losing candidates (`transport/mod.rs`) | RFC 4271 §6.8 loser | 7 | 7, unchanged | RFC 4486 §4; RFC 4271 §6.8 |
| `ironbgp-session` candidate that is not a collision (`transport/mod.rs`) | Wrong direction or another identifier | 5 | 5, unchanged | RFC 4486 §4 |
| Inbound connection from an unconfigured address (`daemon/peer.rs`, `route_inbound`) | Not a configured peer | none (closed) | none, unchanged | RFC 4486 §4 SHOULD not met: no OPEN was sent and RFC 4271 §8.1.1 `SendNOTIFICATIONwithoutOPEN` is not supported; recorded in `crates/ironbgpd/RFC.md` |
| — | Administrative Reset (4), Other Configuration Change (6) | never sent | never sent | No operation resets a session administratively or for a configuration change |

| Finding | Confidence | Resolution |
|---|---|---|
| `RemovePeer` sent Administrative Shutdown (2), plain and inside a Hard Reset | Confirmed gap (failing-first daemon tests) | Fixed: Peer De-configured (3). `removal_is_a_hard_reset_exactly_when_the_n_bit_was_exchanged`, `remove_peer_with_shutdown_message_sends_peer_deconfigured_without_it` and two `session_retire_tests` asserted subcode 2 and were corrected |
| A configured `shutdown_message` cannot go with subcode 3 (RFC 9003 §2) | Interpretation | Not sent on removal; still sent by the coordinated shutdown. `DECISIONS.md` ADR-024 |

**Update 2026-12-04 — #93 (deadlines, Retry Interval across reconnects).**
RFC 8210 §6 re-read: "Countdown for this timer starts upon failure of the query
and restarts after each subsequent failure until a query succeeds"; the router
"SHOULD NOT retry sooner than indicated"; on a version downgrade it "MAY send
the first Serial Query or Reset Query immediately". The advertised interval was
dropped with the connection that carried it; it now outlives it. Neither RFC
8210 nor RFC 6810 limits how long a response may take, so the connect and
response deadlines are a design choice (`DECISIONS.md` ADR-029), not a
compliance fix. The issue's third point, that Expire was not enforced, was
already fixed by #86.

## RFC 6286 — the BGP Identifier (2026-12-03, issues #99, #367)

**Method:** fetched RFC 6286, RFC 4271 (§4.2, §6.2, §6.8), RFC 6793 §4 and RFC
5065 from rfc-editor.org. RFC 6286 updates RFC 4271 and is not itself updated.

* RFC 6286 §2.1: "The BGP Identifier is a 4-octet, unsigned, non-zero integer
  that should be unique within an AS."
* §2.2: "If the BGP Identifier field of the OPEN message is zero, or if it is
  the same as the BGP Identifier of the local BGP speaker and the message is
  from an internal peer, then the Error Subcode is set to "Bad BGP
  Identifier"." This replaces RFC 4271 §6.2: "Syntactic correctness means that
  the BGP Identifier field represents a valid unicast IP host address."
* §2.3: "If the BGP Identifiers of the peers involved in the connection
  collision are identical, then the connection initiated by the BGP speaker
  with the larger AS number is preserved." "This extension covers cases in
  which the 4-octet AS numbers are involved".
* §3: "In case of BGP Confederation, the whole confederation is considered as
  one AS for the purpose of supporting the AS-wide Unique BGP Identifier."
* RFC 6793 §4.1: a NEW speaker "MUST use the AS number encoded in the
  Capability Value field ... in lieu of the "My Autonomous System" field".

| Finding | Confidence | Resolution |
|---|---|---|
| `validate_open` refused multicast- and broadcast-shaped identifiers, the superseded RFC 4271 §6.2 rule; `test_multicast_bgp_id_rejected` and `test_broadcast_bgp_id_rejected` asserted it | Confirmed gap (failing-first test) | Fixed: only zero is refused on its own. The two tests were replaced by `test_multicast_and_broadcast_shaped_bgp_ids_are_accepted` |
| A confederation Member-AS peer with our identifier was accepted (only `peer_as == local_as` counted as internal) | Confirmed gap (failing-first test) | Fixed: a confederation member counts as internal (§3). `test_confederation_member_with_same_bgp_id_is_rejected` |
| Equal identifiers kept the existing connection in a collision; two real speakers with equal identifiers each closed the other's connection and neither reached Established | Confirmed gap (failing-first two-session tests) | Fixed: `candidate_wins_collision` orders (identifier, AS) pairs; the AS is the four-octet one when both OPENs carry the capability, otherwise `my_as`. Four `equal_identifiers_*` two-session tests (both arrival orders, two- and four-octet ASes) |
| The four-octet AS capability may repeat with different values; neither RFC says which counts | Interpretation (AGENTS.md rule 4) | The tie-break uses the first, the instance validated against the expected peer AS. `collision_as_numbers_use_the_validated_instance_of_a_repeated_capability` |
| Two other internal peers sharing an identifier ("should be unique within an AS") | Found while reading | Not detected: §2.2 only requires comparing with our own identifier |

---

## RFC 5492 — required capabilities (2026-12-04, issue #103)

**Method:** fetched RFC 5492, RFC 4760, RFC 4724, RFC 6793 and RFC 9234 from
rfc-editor.org.

* RFC 5492 §3: a speaker may refuse a peer that "doesn't support" a capability;
  "The message MUST contain the capability or capabilities that cause the speaker
  to send the message."
* RFC 4760 §8: "A speaker that supports multiple <AFI, SAFI> tuples includes
  them as multiple Capabilities in the Capabilities Optional Parameter."
* RFC 9234 §4.2: in strict mode "the connection is rejected using the Role
  Mismatch Notification (code 2, subcode 11)."

| Finding | Confidence | Resolution |
|---|---|---|
| `validate_open` compared capability codes only, so a required IPv6 unicast was met by IPv4 unicast alone | Confirmed gap (failing test over TCP; a GoBGP 4.5.0 peer with IPv4 unicast only reached Established) | Fixed: `RequiredCapability`; policy per capability in `crates/ironbgp-session/RFC.md` |
| A required Role would have been refused with Unsupported Capability, not RFC 9234's Role Mismatch | Found while reading | Fixed with it |
| A required unassigned-value Role (`Capability::Unknown`, code 9) met a required Role by its code | Found while reading | Fixed: only an assigned Role meets it |

---

## RFC 4760 §8 — routes of a family not negotiated (2026-12-05, ADR-057)

**Method:** fetched RFC 4760, RFC 5492, RFC 4724, RFC 4271 and RFC 7606 from
rfc-editor.org; checked RFC 7606, RFC 8538 and RFC 8810 for amendments.

| Finding | Confidence | Resolution |
|---|---|---|
| Inbound UPDATEs were applied whatever the session negotiated: classic IPv4 NLRI on an IPv6-only session, `MP_REACH_NLRI` for IPv6 on an IPv4-only one, and End-of-RIB markers of either family changed RIB, FIB, peers, EOR state and stale routes | Confirmed gap (12 tests in `daemon::unnegotiated_family_tests` fail with the gate removed) | Fixed: discarded per family and counted (ADR-057), mixed UPDATEs keep their negotiated part, no reset |
| No RFC prescribes what a receiver does with a well-formed route of an un-negotiated family; RFC 7606 covers malformed UPDATEs only, and its §5.4 is about NLRI types within an advertised family | Interpretation | Discard, not reset or treat-as-withdraw; malformed handling judged on the UPDATE as received (`WireShape`). Three tests fail if it is judged after the discard |

| A well-formed `MP_REACH_NLRI` of a family whose encoding is not implemented (EVPN 25/70, VPN-IPv4 1/128, labelled unicast 1/4) failed to decode and was treat-as-withdraw: the IPv4 routes beside it were withdrawn, and the MP-only shape reset the session via RFC 7606 §5.2. `MP_UNREACH_NLRI` of AFI 1 / 2 with such a SAFI read its NLRI as plain prefixes. Found by the 2026-12-12 audit (issue #525) | Confirmed gap (the session-crate and daemon regressions fail on `main`) | Fixed 2026-12-12: kept undecoded as its family, discarded and counted by the gate as `other` (ADR-057 item 5); framing and flags still judged for every family; RFC 4760 §7 and RFC 7606 §3(j), §5.3, §7.11 re-read, RFC 7606 is the only RFC updating RFC 4760 |
