# ironbgp-session

BGP session management for the [ironbgp](https://github.com/dbrucknr/ironbgp) ecosystem.

This crate implements the session layer of a BGP router: the TCP transport, the BGP Finite State Machine, and the codec that encodes and decodes every BGP message type. It sits between the network and `ironbgp-rib`, transforming raw TCP bytes into decoded route objects on the way in, and encoded UPDATE messages on the way out.

---

## What is a BGP session?

A BGP session is a persistent TCP connection between two BGP speakers, established on port 179. It is the channel through which two routers exchange their entire view of the routing table — and keep it in sync as prefixes are advertised, withdrawn, and updated over the lifetime of the peering relationship.

Unlike most client-server protocols, BGP is symmetric: both peers attempt to connect to each other simultaneously. The FSM handles this **connection collision** deterministically — the router with the higher BGP identifier (router-id) wins and its outbound TCP connection is kept (RFC 4271 §6.8). Two eBGP routers may share an identifier (RFC 6286 §2.2); then the router with the larger AS number wins (RFC 6286 §2.3).

Sessions are either **iBGP** (internal — both routers are in the same AS) or **eBGP** (external — the routers are in different ASes). The distinction changes several rules about which attributes are preserved, which are stripped, and which routes may be re-advertised. See [iBGP vs eBGP](#ibgp-vs-ebgp) below.

---

## The BGP Finite State Machine

[RFC 4271 §8](https://www.rfc-editor.org/rfc/rfc4271#section-8) defines the BGP FSM. Every BGP session — from initial TCP dial to graceful teardown — is driven by this machine. There are six states:

| State | Meaning |
|---|---|
| **Idle** | No connection is being attempted. The session enters this state on startup and after any error. After an error the `IdleHoldTimer` brings it back to Connect (see [Retry policy](#retry-policy)). Incoming connections are refused. |
| **Connect** | A TCP connection is being dialled. If it succeeds, an OPEN is sent and the state advances to `OpenSent`. If it fails, the state moves to Active. |
| **Active** | The TCP dial failed; the router is actively retrying. When the `ConnectRetryTimer` expires the state returns to Connect for another attempt. |
| **`OpenSent`** | TCP is established and an OPEN message has been sent. The router is waiting for the peer's OPEN. |
| **`OpenConfirm`** | Both OPENs have been received and validated. Waiting for the first KEEPALIVE to confirm the peer also accepted our OPEN. |
| **Established** | The session is fully operational. UPDATE, KEEPALIVE, and ROUTE-REFRESH messages may be exchanged. |

```text
                              Start
                                │
                                ▼
                  ┌─────────── Idle ◄───────────────────────────────┐
                  │                                                 │
              IdleHold                                           any error /
                  │                                             NOTIFICATION
                  ▼
               Connect ──── TCP ok ──────► OpenSent ── OPEN rx ──► OpenConfirm
                  │                            │                        │
               TCP fail                  error/timer               KEEPALIVE rx
                  │                            │                        │
                  ▼                            └──────────────────►     ▼
               Active ─── TCP ok ─────────────────────────────► Established
                  │
            ConnectRetry
                  │
                  └──► Connect
```

An error this speaker detects in **`OpenSent`**, **`OpenConfirm`** or **`Established`** is sent to the peer in a NOTIFICATION before the TCP connection closes, giving it a machine-readable reason for the teardown. That includes a message that does not decode, with one exception: a malformed NOTIFICATION is logged and never answered (RFC 4271 §6.4). Which NOTIFICATION a decode failure draws depends on the state; the table is on `FsmInput::DecodeFailed`.

### Retry policy

RFC 4271 §8.2.2 leaves a failed session in Idle and §8.1.1 leaves restarting it to local policy. Here the session restarts itself: **every teardown the caller did not ask for is retried** after the `IdleHoldTimer` (§8.1.1 `IdleHoldTime`, set by `SessionConfig::idle_hold`; 1 s by default). Nothing above the session needs to send `Start` to recover from one. The `ConnectRetryTimer` (`SessionConfig::connect_retry_time`, default 120 s) only paces dials in Connect and Active, and Idle ignores its expiry (§8.2.2, Event 9).

| Why the session ended | What happens next |
|---|---|
| Rejected OPEN (§6.2), Finite State Machine Error (RFC 6608), message that does not decode (§6) | Retried |
| UPDATE error that resets the session (§6.3, RFC 7606), NOTIFICATION received, connection lost, hold or send-hold timer expiry | Retried |
| `SessionCommand::AutomaticStop` (Established only) | Retried |
| `SessionCommand::Stop` | Stays down until `Start` |
| `SessionCommand::Notification` (maximum-prefix hold-down) or `HardStop` (peer removal) | Stays down until `Start`; cancels a retry already pending |
| We rejected the peer for lacking a required capability | Stays down until `Start`: RFC 5492 §3, "such peering SHOULD NOT be re-established automatically" |
| We rejected the peer for sending no Role although one is required | Retried (RFC 9234 §4.2 strict mode sends Role Mismatch, not Unsupported Capability) |
| Local AS configured as 0 | Not started (RFC 7607 §2) |

A connection lost in `OpenSent` leaves the session waiting in Active rather than Idle, so it also accepts a connection from the peer. A protocol error, including a message that does not decode, goes to Idle.

Restarts are damped (§8.1.1 `DampPeerOscillations`): each one after a session that lasted under `DAMPING_RESET_AFTER` (60 s), or never established, doubles the `IdleHoldTime`, up to `IdleHoldPolicy::max` (60 s by default). A session that stays Established that long brings it back to `IdleHoldPolicy::initial`. Neither interval goes below 1 s (`MIN_IDLE_HOLD_TIME`, `MIN_CONNECT_RETRY_TIME`).

RFC 4486 §4 also bounds retries after the peer refuses the session: "An implementation SHOULD impose an upper bound on the number of consecutive automatic retries." After `IdleHoldPolicy::cease_retry_limit` (10 by default) consecutive restarts that the peer ends with a Cease of subcode Administrative Shutdown, Peer De-configured, Connection Rejected or Out of Resources (judged by the wrapped NOTIFICATION for a Hard Reset), the session stays in Idle until `Start`. An Established session clears the count, and `Start` clears it and the damping.

The first restart after a stable session comes 1 s after the loss, well inside a Graceful Restart peer's Restart Time (RFC 4724 §4.2). A dial that then fails waits `connect_retry_time` in Active, still accepting the peer's connection, before the next one.

---

## BGP messages

All BGP messages share a **19-byte header**:

```text
┌──────────────────────────────────── 16 bytes ───────────────────────────────────────┐
│  Marker (all 0xFF — legacy authentication field, always 0xFF in modern deployments) │
└─────────────────────────────────────────────────────────────────────────────────────┘
┌─── 2 bytes ────┐ ┌─ 1 byte ─┐
│  Total length  │ │   Type   │
└────────────────┘ └──────────┘
```

Total length covers the header and body combined. The minimum valid message is 19 bytes (a KEEPALIVE). The maximum is 4096 bytes. [RFC 8654](https://www.rfc-editor.org/rfc/rfc8654) raises it to 65535 bytes for every message except OPEN and KEEPALIVE, in the direction of a speaker that advertised the Extended Message capability (see [Message size limits](#message-size-limits)).

### OPEN (type 1)

Sent immediately after TCP is established. Both peers send their OPEN before waiting for the other's — the connection is only confirmed once both OPENs have been validated.

```text
┌─ 1 byte ─┐ ┌── 2 bytes ──┐ ┌── 2 bytes ──┐ ┌─── 4 bytes ───┐ ┌─ 1 byte ─┐ ┌── variable ──┐
│ Version  │ │   My AS     │ │  Hold Time  │ │   BGP ID      │ │ Opt. Len │ │  Opt. Params │
│   (= 4)  │ │ (2-byte AS) │ │  (seconds)  │ │ (router-id)   │ │          │ │ (capabilities│
└──────────┘ └─────────────┘ └─────────────┘ └───────────────┘ └──────────┘ └──────────────┘
```

**My AS** is only 2 bytes. If the sender's ASN exceeds 65535, this field is set to `AS_TRANS` (23456) and the real ASN is carried in the 4-byte ASN capability. Both peers must support the 4-byte ASN capability for this to work.

**BGP ID** is a 4-byte value that uniquely identifies the router. By convention it is one of the router's IPv4 addresses, often the loopback. It is used for connection collision detection: when both peers dial each other simultaneously, the session initiated by the router with the *higher* BGP ID is kept.

**Hold time** is the maximum number of seconds that may pass between messages before the session is considered dead. The negotiated value is `min(our_hold_time, peer_hold_time)`. A value of 0 disables the hold timer entirely. See [Hold time and keepalives](#hold-time-and-keepalives).

### UPDATE (type 2)

The workhorse of BGP — carries route advertisements and withdrawals. A single UPDATE may advertise multiple prefixes that share the same path attributes, and simultaneously withdraw multiple prefixes.

```text
┌── 2 bytes ──┐ ┌── variable ──┐ ┌── 2 bytes ──┐ ┌── variable ─────┐  ┌── variable ──┐
│  Withdrawn  │ │   Withdrawn  │ │  Path Attr  │ │  Path Attributes │ │  Announced   │
│  Routes Len │ │    NLRIs     │ │  Length     │ │  (TLV list)      │ │  NLRIs       │
└─────────────┘ └──────────────┘ └─────────────┘ └──────────────────┘ └──────────────┘
```

The **Announced NLRIs** and **Withdrawn NLRIs** fields carry IPv4 unicast prefixes only. All other address families (IPv6, VPN, EVPN) use the `MP_REACH_NLRI` and `MP_UNREACH_NLRI` path attributes instead ([RFC 4760](https://www.rfc-editor.org/rfc/rfc4760)). NLRI on the wire are variable-length encoded: only the bytes needed to represent the prefix are transmitted, not a full 4-byte address.

**Path attributes** are TLV-encoded and carry metadata about the announced routes:

| Attribute | Type Code | Description |
|---|---|---|
| `ORIGIN` | 1 | How the route was introduced into BGP: IGP, EGP, or Incomplete |
| `AS_PATH` | 2 | The sequence of ASes the route has traversed |
| `NEXT_HOP` | 3 | IPv4 next-hop for forwarding (IPv4 unicast only; MP extensions carry IPv6 next-hops) |
| `MULTI_EXIT_DISC` | 4 | MED — hint to neighbouring AS about preferred entry point |
| `LOCAL_PREF` | 5 | iBGP only — inbound traffic engineering lever; higher wins |
| `ATOMIC_AGGREGATE` | 6 | Flag indicating aggregated path information was suppressed |
| `AGGREGATOR` | 7 | The ASN and router-id of the router that performed aggregation |
| `COMMUNITY` | 8 | Standard BGP communities (RFC 1997) |
| `MP_REACH_NLRI` | 14 | Reachable NLRI for non-IPv4-unicast address families (RFC 4760) |
| `MP_UNREACH_NLRI` | 15 | Withdrawn NLRI for non-IPv4-unicast address families (RFC 4760) |
| `EXTENDED_COMMUNITIES` | 16 | Extended communities (RFC 4360) |
| `AS4_PATH` | 17 | 4-byte AS path used during 2-byte/4-byte ASN transition (RFC 6793) |
| `AS4_AGGREGATOR` | 18 | 4-byte AGGREGATOR used during transition (RFC 6793) |
| `LARGE_COMMUNITY` | 32 | Large communities (RFC 8092) |

Each path attribute carries four flag bits in its first byte: **Optional** (well-known vs. optional), **Transitive** (whether an unrecognised attribute is forwarded), **Partial** (set by a router that did not recognise a transitive attribute), and **Extended-length** (whether the length field is 1 or 2 bytes).

### KEEPALIVE (type 4)

A 19-byte header with no body. Sent periodically to prevent the hold timer from expiring when no UPDATEs are pending. Also sent in response to an OPEN as confirmation that the peer's OPEN was accepted, triggering the transition from `OpenConfirm` to Established.

### NOTIFICATION (type 3)

Signals an error and immediately terminates the session. The TCP connection is closed after the NOTIFICATION is sent.

```text
┌─ 1 byte ─┐ ┌─ 1 byte ─┐ ┌─ variable ─┐
│   Error  │ │  Error   │ │    Data    │
│   Code   │ │ Sub-code │ │ (optional) │
└──────────┘ └──────────┘ └────────────┘
```

| Error Code | Meaning |
|---|---|
| 1 | Message Header Error — invalid marker, bad length, or unknown type |
| 2 | OPEN Message Error — unsupported version, bad AS, unacceptable hold time |
| 3 | UPDATE Message Error — malformed attribute, invalid NLRI, etc. |
| 4 | Hold Timer Expired — no message received within the negotiated hold time |
| 5 | Finite State Machine Error — message received in an unexpected state |
| 6 | Cease — operator-initiated teardown ([RFC 4486](https://www.rfc-editor.org/rfc/rfc4486) defines subcodes) |
| 8 | Send Hold Timer Expired — nothing could be sent to the peer for the `SendHoldTime` ([RFC 9687](https://www.rfc-editor.org/rfc/rfc9687)) |

### ROUTE-REFRESH (type 5)

Requests the peer to re-advertise all routes for a given AFI/SAFI without tearing down the session. Requires both peers to have negotiated the Route Refresh capability during OPEN ([RFC 2918](https://www.rfc-editor.org/rfc/rfc2918)). Essential for applying updated import policy without resetting the session.

```text
┌── 2 bytes ──┐ ┌─ 1 byte ─┐ ┌─ 1 byte ─┐
│     AFI     │ │ Reserved │ │   SAFI   │
└─────────────┘ └──────────┘ └──────────┘
```

---

## Capabilities

Capabilities are advertised in the OPEN message as optional parameters. They allow BGP speakers to negotiate support for protocol extensions before exchanging any routes. Most features are used only if both peers include the corresponding capability in their OPEN; Extended Message is directional (below).

| Capability | Code | RFC | Purpose |
|---|---|---|---|
| Multi-Protocol | 1 | [RFC 4760](https://www.rfc-editor.org/rfc/rfc4760) | Support address families beyond IPv4 unicast |
| Route Refresh | 2 | [RFC 2918](https://www.rfc-editor.org/rfc/rfc2918) | On-demand route resynchronisation without session reset |
| 4-byte ASN | 65 | [RFC 6793](https://www.rfc-editor.org/rfc/rfc6793) | Exchange ASNs greater than 65535 |
| Graceful Restart | 64 | [RFC 4724](https://www.rfc-editor.org/rfc/rfc4724) | Maintain forwarding state while the control plane restarts |
| Extended Message | 6 | [RFC 8654](https://www.rfc-editor.org/rfc/rfc8654) | The advertiser can receive messages up to 65535 bytes (not OPEN or KEEPALIVE) |

### Required capabilities

`SessionConfig::required_capabilities` refuses a peer that does not advertise what the session cannot do without. Each `RequiredCapability` holds only what is compared: `MultiProtocol` an `<AFI, SAFI>`, so a required IPv6 unicast is not met by IPv4 unicast; the others the capability's presence, whatever its value. A refusal is Unsupported Capability naming what is missing (RFC 5492 §3), except a missing `Role`, which is Role Mismatch (RFC 9234 strict mode). [RFC.md](RFC.md#rfc-5492--capabilities-advertisement-with-bgp-4) has the full table.

```rust
use ironbgp_session::fsm::RequiredCapability;
use ironbgp_types::AfiSafi;

let required_capabilities = vec![RequiredCapability::MultiProtocol(AfiSafi::IPV6_UNICAST)];
```

### Message size limits

Advertising Extended Message states what a speaker can *receive*, so the two directions of a session have separate limits (`MessageSizeLimit`), fixed when it establishes:

- **Receive:** from the capabilities in the OPEN this side sent on this connection. A set given with `SetReconnectCapabilities` takes effect with a later OPEN, not on a connection whose OPEN has left.
- **Send:** from the peer's OPEN, whether or not this side advertised the capability.

`BgpCodec` and `BgpMessage::encode_within` refuse, with an `EncodeError`, to produce anything the limit or the wire format cannot carry: a message over the limit, a capability value over 255 octets, or OPEN optional parameters over 255 octets in total. The extended OPEN encoding of [RFC 9072](https://www.rfc-editor.org/rfc/rfc9072) is not implemented. The one exception is a NOTIFICATION that is too long: its data is cut to fit, because it must still be sent. `encode` and `encode_with` check nothing.

In the session, an UPDATE that cannot be encoded ends the connection, since dropping it alone would leave the peer's view wrong.

### 4-byte ASN negotiation

The OPEN message's "My AS" field is only 2 bytes, a limitation from the original protocol design. [RFC 6793](https://www.rfc-editor.org/rfc/rfc6793) introduced the 4-byte ASN capability to carry the full ASN in a capability TLV instead.

When both peers support this capability, the real ASN is taken from the capability value and "My AS" is ignored. When a router with a 4-byte ASN peers with a 2-byte-only router (which cannot understand the capability), it substitutes `AS_TRANS` (23456) in the "My AS" field and uses a separate `AS4_PATH` attribute to carry the true AS path through the 2-byte-only segment of the network.

### ASN width on the wire

The same bilateral decision also fixes how every ASN in `AS_PATH` and `AGGREGATOR` is encoded on that session. It is made once, when the session establishes, as an `AsnWidth` (`Two` or `Four`) derived by `AsnWidth::negotiate(local, peer)` — `Four` only if the capability was advertised to *and* received from the peer. The width is then given to both halves of the codec (`BgpCodec::set_asn_width`):

| Direction | `AsnWidth::Four` (both sides advertised the capability) | `AsnWidth::Two` (an OLD peer) |
|---|---|---|
| Receive | 4-octet `AS_PATH`/`AGGREGATOR`; `AS4_PATH`/`AS4_AGGREGATOR` are discarded and reported (RFC 6793 §4.1) | 2-octet `AS_PATH`/`AGGREGATOR`; `AS4_PATH`/`AS4_AGGREGATOR` are merged back into the true path/aggregator (§4.2.3) and removed |
| Send | 4-octet; `AS4_*` are never written | 2-octet with `AS_TRANS` for each non-mappable ASN; `AS4_PATH` / `AS4_AGGREGATOR` are generated when the caller has not attached them (§4.2.2) |

`PathAttribute::AsPath` therefore always holds the true 32-bit path in memory. Segments longer than 255 ASNs are split on encode, and zero-length or overrunning segments are RFC 7606 treat-as-withdraw at either width. `BgpMessage::encode()` is shorthand for `encode_with(AsnWidth::Four)`.

### AS numbers a session refuses

| Received | Action |
|---|---|
| OPEN claiming AS 0 (`my_as` or the capability) | NOTIFICATION Bad Peer AS (RFC 7607) |
| AS 0 in `AS_PATH` | treat-as-withdraw (RFC 7607, RFC 7606 §7.2) |
| AS 0 in `AGGREGATOR`, `AS4_PATH` or `AS4_AGGREGATOR` | attribute discard (RFC 7607, RFC 7606 §7.7, RFC 6793 §6) |
| `AS_SET` or `AS_CONFED_SET` in `AS_PATH` or `AS4_PATH` | treat-as-withdraw (RFC 9774); no setting permits them |

The last two groups surface as `BgpMessage::MalformedUpdate`; for treat-as-withdraw the offending attribute stays in `update.attributes`, so it can be inspected. The session also never starts while its own AS is 0. The **encoder writes what it is given**: a program that originates routes through `SessionHandle::update_sender` must not send AS 0 or set segments itself.

---

## Hold time and keepalives

The hold timer is BGP's session liveness mechanism. During OPEN, each peer proposes a hold time in seconds; the negotiated value is `min(our_hold_time, peer_hold_time)`. A value of zero disables the hold timer entirely.

Once established, the session must receive a KEEPALIVE or UPDATE from the peer within every hold-time window. If none arrives, a NOTIFICATION (Hold Timer Expired, error code 4) is sent and the session drops.

To keep the timer from expiring when there are no routes to advertise, each peer sends a KEEPALIVE every `hold_time / 3` seconds. With the common 90-second hold time this means a keepalive every 30 seconds and a 3-missed-keepalive tolerance before the session drops. Sending an UPDATE restarts that interval too ([RFC 4271 §8.2.2](https://www.rfc-editor.org/rfc/rfc4271#section-8.2.2)).

### Send hold timer

The hold timer only watches what the peer *sends*. A peer that keeps sending KEEPALIVEs but advertises a closed TCP window would stay "up" for ever while receiving nothing. [RFC 9687](https://www.rfc-editor.org/rfc/rfc9687) adds the `SendHoldTimer` for that: if no BGP message can be sent for the `SendHoldTime`, the session is closed (NOTIFICATION error code 8, if it can be written without waiting) and the expiry is logged as an error.

`SessionConfig::send_hold_time` takes a `SendHoldTime`:

| Value | Meaning |
|---|---|
| `SendHoldTime::RECOMMENDED` (default) | the greater of 8 minutes and twice the negotiated hold time (§6) |
| `SendHoldTime::from_secs(n, hold_time)` | `n` seconds; rejected unless `n > hold_time` (§4.4) |
| `SendHoldTime::DISABLED` | no timer |

It never runs when the negotiated hold time is zero. "Sent" means accepted by the transport: for TCP, written to the socket. The kernel's send buffer therefore absorbs messages for a while after a peer stops reading, and the period is counted from the last write the socket accepted. On a session that only exchanges KEEPALIVEs, filling that buffer can take hours.

---

## Timer supervision and backpressure

One task runs each session, and it waits in exactly one place. Writing, emitting events and arming timers never block, so neither a slow peer nor a slow consumer can stop the timers.

| Pressure | What the session does |
|---|---|
| Input continuously ready | Overdue timers and ready input alternate, so at most one input is processed ahead of each overdue timer. |
| Peer not reading | Writes are buffered and flushed in the background. At most one 8 KiB batch of UPDATEs is buffered, plus one unsent KEEPALIVE and one of each distinct ROUTE-REFRESH; after that the 16-entry UPDATE channel (`UPDATE_CHANNEL`) fills, and its sender sees `Full`. Reading and timers carry on. `SendHoldTimer` bounds how long. |
| Consumer not taking events | Once the 64-entry event channel is full the session stops reading, so TCP flow control holds the peer back. KEEPALIVEs and commands carry on. |
| Hold timer expires with input unread | Up to 16 already-received messages are read first; a KEEPALIVE or UPDATE among them restarts the timer. A silent peer still expires. |
| Consumer never resumes | While the peer keeps talking, each hold period admits one more message. At 64 held events the session is reset with Cease / Out of Resources. |
| Stop or protocol error while the peer is not reading | The state changes at once; the connection gets up to 5 s to take the NOTIFICATION, then is reset. |

### Custom transports

`spawn_with` takes any `BgpTransport`, which splits into a `BgpReader` and a `BgpWriter`. Both `recv` and `flush` must be cancel safe, and `queue` must not wait.

`flush` resolves as soon as it has written at least one more message in full, with the number written (`MessagesWritten`), and must not stay pending after finishing one. That is how the session restarts the `SendHoldTimer` for each message sent (RFC 9687 §4.3) while others are still waiting. Part of a message does not count.

### Metrics

| Metric | Meaning |
|---|---|
| `ironbgp_session_event_send_blocked_seconds{peer}` | How long events waited for the consumer; one sample per blocked episode. |
| `ironbgp_session_keepalive_lateness_seconds{peer}` | How far past due the keepalive timer was serviced. |
| `ironbgp_session_send_hold_expired_total{peer}` | Sessions closed by the `SendHoldTimer`. |
| `ironbgp_session_open_refused_total{peer, reason}` | Peer OPENs this side refused with an OPEN Message Error, on the session's connection or a collision candidate's. `reason`: `unsupported_version_number`, `bad_peer_as`, `bad_bgp_identifier`, `unsupported_optional_parameter`, `unacceptable_hold_time`, `unsupported_capability`, `role_mismatch` (RFC 9234 §4.2), `other`. For `role_mismatch`, a WARN line `BGP Role Mismatch` gives the reason (`conflicting`, `missing`, `unassigned`, `pair`) and the values. |
| `ironbgp_session_event_backlog_resets_total{peer}` | Sessions reset because their events were not consumed. |
| `ironbgp_session_close_drain_expired_total{peer}` | Retired sessions whose peer had not ended the connection by the close deadline (or, at a daemon stop, by the held deadline): NOTIFICATION delivery not confirmed; what the peer sends after the close has the connection reset (ADR-058, ADR-075). |

---

## iBGP vs eBGP

The same BGP protocol runs on both internal and external sessions, but two rules apply only to iBGP:

**1. iBGP split horizon.** A route learned from an iBGP peer is not re-advertised to other iBGP peers. This prevents routing loops inside an AS without needing to track the full AS path for internal hops. The consequence is that every BGP-speaking router in an AS must either be in a full mesh or use **Route Reflectors** ([RFC 4456](https://www.rfc-editor.org/rfc/rfc4456)) or **Confederations** ([RFC 5065](https://www.rfc-editor.org/rfc/rfc5065)) to work around the full-mesh scaling problem.

**2. Next-hop preservation.** When a router re-advertises an eBGP-learned route to its iBGP peers, it does not change `NEXT_HOP` to its own address. The original eBGP peer's address is preserved. Every iBGP peer in the AS must have an IGP route to that next-hop address — this is the fundamental reason BGP and an IGP (OSPF, IS-IS) must run together inside a network.

Additional differences by session type:

| Attribute / Rule | iBGP | eBGP |
|---|---|---|
| `LOCAL_PREF` | Carried and honoured | Stripped before sending |
| `MED` | Accepted from peer | Compared only within same neighbouring AS |
| AS path | Not prepended on re-advertisement | Sender's ASN prepended |
| `NEXT_HOP` | Preserved from eBGP source | Set to sender's address |
| Route re-advertisement | Blocked to other iBGP peers | Freely re-advertised |

---

## This crate's role in the stack

`ironbgp-session` sits between the TCP socket and the RIB layer. It owns everything that requires understanding the BGP wire protocol.

```text
                    TCP (port 179)
                         │
         ┌───────────────▼───────────────┐
         │       ironbgp-session         │
         │                               │
         │  ┌─────────────────────────┐  │
         │  │  Message codec          │  │
         │  │  OPEN / UPDATE /        │  │
         │  │  KEEPALIVE / NOTIF /    │  │
         │  │  ROUTE-REFRESH          │  │
         │  └───────────┬─────────────┘  │
         │              │                │
         │  ┌───────────▼─────────────┐  │
         │  │  BGP FSM                │  │
         │  │  Idle →...→ Established │  │
         │  │  Hold timer             │  │
         │  │  Capability negotiation │  │
         │  └───────────┬─────────────┘  │
         └──────────────┼────────────────┘
                        │ decoded Route<A> objects
                        │ + withdrawals
                        ▼
         ┌──────────────────────────────┐
         │       ironbgp-rib            │
         │  AdjRibIn → LocRib →         │
         │  best-path → AdjRibOut       │
         └──────────────┬───────────────┘
                        │ Route<A> from AdjRibOut
                        ▼
         ┌──────────────────────────────┐
         │       ironbgp-session        │
         │  encode UPDATE messages      │
         └──────────────┬───────────────┘
                        │
                    TCP (port 179)
```

The RIB and policy layers never see raw TCP bytes — they only see decoded `Route<A>` objects. The session layer never makes routing decisions — it only parses, validates, and hands off. This separation means import and export policy can be changed and re-applied without resetting sessions.

---

## Types

*Implementation in progress. Types will be documented here as they are built.*

---

## License

MIT
