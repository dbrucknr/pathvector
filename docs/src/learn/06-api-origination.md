# 6. Originating routes through the API

> **You'll need to know:** chapter 5 (how a Loc-RIB change reaches a peer),
> [origination](../glossary.md#origination), [controller](../glossary.md#controller),
> [End-of-RIB](../glossary.md#end-of-rib) and
> [Graceful Restart](../glossary.md#graceful-restart).

**TL;DR**

1. A blocking controller tells ironbgpd which routes to announce with `OriginateRoutes`; success means "accepted and applied here", never "the router has it".
2. `GetExportStatus` says, per peer and prefix, whether the route should be sent and how far it got; its furthest answer, `SENT`, means "handed to the session's queue".
3. After a restart, End-of-RIB is held back until the controller calls `CompleteReplay`, because End-of-RIB tells the router to delete every old route not sent again.

**What you'll be able to do after this**

- Name the calls a blocking controller makes, in order, and the handler each lands in.
- Say precisely what a successful `OriginateRoutes` and a `SENT` status do and do not prove.
- Explain the replay barrier, and why sending End-of-RIB early would lift blocks.
- Run a local daemon that holds its sessions for a replay, and see the hold in its log, CLI and metrics.

## The picture: the sign planner and the sign crew

Keep the road signs from chapter 1. The **controller** is the planner who
decides which signs should be up ("traffic to 198.51.100.7: go via the discard
route"). **ironbgpd** is the sign crew. The **router** is the town that
actually puts signs on its roads.

The planner phones orders to the crew. The crew writes each order in its
ledger (the Loc-RIB), prepares each town's bundle (the Adj-RIB-Out), and loads
it on the truck (the session's queue). The crew can tell you an order is in the
ledger, or that a bundle is on the truck. It **cannot** tell you the town put
the sign up: BGP has no delivery receipt.

After the crew's office burns down and is rebuilt (a restart), the town has
kept yesterday's signs up, as agreed (Graceful Restart). The crew must not
say "that's everything" (End-of-RIB) until the planner has re-read the full
list to them. The town takes "that's everything" literally: any of
yesterday's signs that was not re-sent comes down at once.

```text
  controller                    ironbgpd                           router
  ──────────                    ───────────                           ──────
  OriginateRoutes ──gRPC──▶ validate all, then apply in holds
                            Loc-RIB ─▶ Adj-RIB-Out ─▶ session queue ──▶ UPDATE ──▶ Adj-RIB-In
       ◀── OK (count) ───── "accepted here"           ▲                             │
                                                      │                    import policy,
  GetExportStatus ────────▶ reads the same verdict + queue state           best path, FIB
       ◀── ELIGIBLE / SENT ─ "on the truck", nothing more                         │
                                                                         only the router
                                                                         knows this part
```

## The four calls a blocking controller uses

All four are defined in
[`proto/ironbgp/v1/management.proto`](https://github.com/dbrucknr/ironbgp/blob/main/proto/ironbgp/v1/management.proto)
and handled in
[`crates/ironbgpd/src/grpc.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/grpc.rs).
**[gRPC](../glossary.md#grpc)** is the remote-procedure-call protocol the
management API speaks; the [API reference](../gen/api.md) is generated from the
proto file.

| Call | Service | Handler | What it is for |
|---|---|---|---|
| `OriginateRoutes` | `OriginationService` | `originate_routes_unbounded` | Announce a batch of routes (or replace them) |
| `GetExportStatus` | `OriginationService` | `get_export_status` | Read back, per peer, what it should hold and how far it got |
| `CompleteReplay` | `PeerService` | `complete_replay` | "My whole table is in": start held sessions, let End-of-RIB go |
| `StartPeer` | `PeerService` | `start_peer` | Restart a session the daemon is holding down after repeated failures |

A controller also uses `WithdrawOriginatedRoutes` to take blocks down and
`ListOriginatedRoutes` to read the inventory and the `daemon_instance_id`
(below). The `ironbgp` CLI covers originate, withdraw and list
(`ironbgp route --help`); for `GetExportStatus`, `CompleteReplay` and
`StartPeer` use `grpcurl` as in [the management API](../dev/api.md) or the Rust
`DaemonClient` trait in
[`crates/ironbgp-client/src/client_trait.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgp-client/src/client_trait.rs).

## What a successful `OriginateRoutes` means

Read `originate_routes_unbounded` top to bottom. It does, in order:

1. **Parse and judge every entry, off the async runtime** (`batch::off_the_runtime`).
   Malformed entries, and two entries for the same prefix with different
   routes (`refuse_conflicting_duplicates`), refuse the whole batch with
   `INVALID_ARGUMENT`. Nothing is applied.
2. **Check exact next hops** (`refuse_unmet_in_holds`). An entry with
   `NEXT_HOP_REQUIREMENT_EXACT` that some Established peer would be sent with a
   different next hop refuses the whole batch with `FAILED_PRECONDITION`
   ([ADR-018](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-018--originated-routes-ebgp-next-hop-rewriting-stays-the-default-preservation-is-explicit)).
3. **Write the originated-route store, if it is on** (`journal.persist`). Only
   with `forwarding_state_after_crash`; see "Persistence" below.
4. **Apply in bounded holds of the state lock** (`batch::apply_in_holds`,
   [ADR-064](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-064--a-management-batch-is-applied-in-bounded-holds-in-request-order-and-is-not-atomic)).
   Each hold calls `DaemonState::originate_routes`, which inserts into the
   Loc-RIB and runs the whole of chapter 5 for those prefixes. A hold ends
   after `HOLD_PREFIXES` (4,096) entries or `HOLD_TIME` (2 ms), both in
   [`crates/ironbgpd/src/daemon/outbound_queue.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/outbound_queue.rs),
   so a single urgent block sent meanwhile waits for one hold, not the batch.
   With `forwarding_state_after_crash` on, each hold's entries are also written
   to the originated-route store, and flushed, before that hold applies them
   (`batch::apply_journalled`): the batch holds the store's lock for one hold at
   a time, so the block waits for one hold and its store write
   ([#523](https://github.com/dbrucknr/ironbgp/issues/523)).
5. **Answer with the count and `persistence: EPHEMERAL`**, a few bytes whatever
   the batch size
   ([ADR-061](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-061--a-request-that-changes-state-is-answered-within-the-limit-it-was-sent-under)).

So **a successful answer means every entry was accepted and applied in this
daemon's memory**: the Loc-RIB holds it, and each Established peer's
Adj-RIB-Out has been updated. The proto comment on `OriginateRoute` says it
plainly: "Success acknowledges local acceptance only ... It does not mean any
peer has received or installed it." A session that is down, export policy, an
unresolved next hop, a better competing route or MRAI can each keep a peer
from having it now.

Three sharp edges, all documented in the proto:

- **Not atomic.** Other readers (a listing, `WatchRoutes`, a peer) can see the
  first entries of a batch before the rest.
- **A cancelled or timed-out call may be partly applied**: some first entries,
  in request order, and no others. Read `ListOriginatedRoutes` or send the batch
  again; re-originating an identical route sends nothing (chapter 5).
- **Over 4 MiB encoded is refused** with `OUT_OF_RANGE`, before anything is
  applied.

## What `SENT` means, and what it does not

`GetExportStatus` answers, for one peer and up to 1,024 prefixes
(`MAX_PREFIXES` in
[`crates/ironbgpd/src/daemon/export_status.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/export_status.rs)),
two separate questions:

- **Eligibility:** should this peer hold the selected route now? It is the
  send path's own verdict (`export_verdict_v4`/`_v6` from chapter 5), so the
  reason given (`EXPORT_POLICY`, `NEXT_HOP_REQUIRED`, `NO_SELECTED_ROUTE`, …) is
  the reason the code used.
- **Delivery:** how far has this daemon got? `PENDING` (no session, or
  deferring after our own restart), `QUEUED` (held by MRAI, or waiting in one
  of the outbound stages, with which one), `SENT`, or `NOT_ADVERTISED`.

**`SENT` means the UPDATE was accepted by the session's outgoing queue.** That
is the furthest the daemon can see: a prefix leaves the pending set only then
(`outbound_queue.rs`, state contract). After that the UPDATE may still be in
that 16-message queue, in the kernel's send buffer, or lost if the session
ends. And nothing in BGP tells a speaker that a peer received or installed a
route: RFC 4271 §2 leaves delivery to TCP, which "eliminates the need to
implement explicit ... acknowledgement". The module comment of
`export_status.rs` quotes the clauses;
[ADR-066](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-066--per-peer-export-readback-is-derived-from-the-send-path-and-never-claims-more-than-a-local-handoff)
records the decision never to claim more.

Even a route that *arrived* may do nothing: the receiving router applies its
own import policy. The containerlab tutorial shows exactly this
([Deny the route with policy](../tutorials/containerlab/index.md#deny-the-route-with-policy)):
ironbgpd reports the route advertised, and FRR filters it. **Proof of a
block is at the router**, or in the traffic.

Two details that keep the readback honest:

- Each answer carries an `ExportScope` with the peer's session and
  configuration generations. Pass them back as `expect_session_generation` and
  `expect_config_generation`, and a later call fails with `FAILED_PRECONDITION`
  instead of describing a session that has since reset.
- A request is read in chunks, each under its own short shared lock; if the
  session or configuration changes between chunks, the call fails with
  `ABORTED` rather than mixing two sessions in one answer (`ExportRead::step`).

## The replay barrier: why End-of-RIB comes last

ironbgpd does not save originated routes for re-use: the API answers
`EPHEMERAL` because a restart loses them, and the controller must send its
whole table again. That re-sending is the **[replay](../glossary.md#replay)**.

With `replay_timeout` set in `[daemon]`, a starting daemon **holds every
session** (neither dials nor accepts, RFC 4271 §8.2.2 Idle) until the
controller calls `CompleteReplay` or the timeout passes. The state machine is
the `StartupGate` in
[`crates/ironbgpd/src/daemon/startup_gate.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/startup_gate.rs);
it only moves forward: holding, then (if the timeout comes first) timed out,
then released. `complete_replay` and `expire_replay_timeout` in
[`crates/ironbgpd/src/daemon/replay.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/replay.rs)
apply it.

**Why End-of-RIB must wait.** End-of-RIB is the marker that says "my initial
routing update is complete" (RFC 4724 §2). A Graceful Restart router that kept
our routes, marked stale, across the restart, deletes the ones still stale when
it arrives (RFC 4724 §4.2). For a blocking service, a stale route the
controller has not re-sent *yet* is a block it still wants. Send End-of-RIB
early, and the router lifts it.

So, from
[ADR-062](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-062--end-of-rib-waits-for-completereplay-the-replay-timeout-only-starts-the-sessions):

1. **End-of-RIB is never sent for an originated table the controller has not
   declared complete.** It is withheld on every session, both families, until
   `CompleteReplay`, however long that takes.
2. **The timeout only starts the sessions.** It exists because the router's own
   restart timer is running; sessions that start without End-of-RIB carry what
   has been replayed so far and keep the rest of the router's stale copy,
   **but only if the new process sets the F bit** in its OPEN. By default it
   does not: `fn first_open_forwarding` in
   [`crates/ironbgpd/src/daemon/gr_local.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/gr_local.rs)
   returns `NotPreserved` unless `forwarding_state_after_restart` is on and
   the previous stop was planned, or `forwarding_state_after_crash` is on and
   the originated-route store was read intact. With the F bit clear, RFC 4724
   §4.2 has the router delete every stale route as soon as the session is
   back, End-of-RIB or not, so unreplayed blocks are lifted. See
   [chapter 7](07-restart.md).
3. **A late `CompleteReplay` sends End-of-RIB after everything accepted before
   it.** The `ReplayBarrier` in `outbound_queue.rs` makes the pump wait for
   every prefix whose change was accepted before the call. This is an
   *ordering*, not a timing: a controller may call `CompleteReplay` as soon as
   its last `OriginateRoutes` returns.

`CompleteReplay` takes the `daemon_instance_id` from `ListOriginatedRoutes`,
which is new for every process. The handler refuses an ID that is not this
process's with `FAILED_PRECONDITION`: it means "the daemon restarted while you
were replaying; replay again". Repeating the call is safe; the outcome
(`RELEASED`, `ALREADY_RELEASED`, `TIMED_OUT`, `NOT_ENABLED`) says what it did.

**A controller that never calls it** gets defined, loud behaviour: no End-of-RIB
from that process, routes the router kept linger until the router's own stale
timer (RFC 8538 §4.1), a warning at the timeout,
`ironbgpd_replay_incomplete` = 1, and `replay_incomplete` as a degraded
reason on `/readyz`. Readiness does not wait for the controller, or a
controller that waits for readiness would never replay.

### Where `StartPeer` fits

`StartPeer` is **not** part of the replay. It is RFC 4271 §8.1.2 ManualStart
for one session the daemon is holding *down*: after a maximum-prefix limit, or
after `automatic_retry_limit` consecutive automatic restarts (RFC 4486 §4
stops retrying "until some administrative intervention"). `DaemonState::start_peer`
in
[`crates/ironbgpd/src/daemon/start_peer.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/start_peer.rs)
refuses with `StartupHeld` (gRPC `FAILED_PRECONDITION`) while the startup gate
is holding: only `CompleteReplay` or the timeout start sessions then.

## The whole sequence after a restart

```text
 controller                              ironbgpd (replay_timeout > 0)         router (GR)
 ──────────                              ────────────────────────────────         ───────────
                                         start: sessions HELD, EoR withheld       keeps our old
                                         log: "holding BGP sessions"              routes, stale
                                         (F bit set only with forwarding_state_after_restart
                                          after a planned stop, or _after_crash with an
                                          intact store; otherwise the router drops its
                                          stale copy when the session returns)
 ListOriginatedRoutes ─────────────────▶ empty table, new daemon_instance_id
 OriginateRoutes (batch 1..n) ─────────▶ Loc-RIB filled; each answered "OK"
 CompleteReplay(instance id) ──────────▶ gate released; sessions start
                                         OPEN ──────────────────────────────────▶
                                         table walk: UPDATEs ───────────────────▶ fresh copies
                                         End-of-RIB (after every replayed prefix)▶ deletes what
                                                                                  is still stale
 GetExportStatus(peer, prefixes) ──────▶ ELIGIBLE + SENT  (local handoff only)
 check at the router ───────────────────────────────────────────────────────────▶ the real proof
```

If the timeout fires before `CompleteReplay`, the sessions start in the middle
of this picture, carry each replayed route as it arrives, and End-of-RIB still
waits for `CompleteReplay`. Chapter 7 covers the restart side in depth:
Graceful Restart, the Forwarding State bit and shutdown modes.

### Persistence, briefly

With `forwarding_state_after_crash` on, every accepted origination is written
and flushed to the originated-route store *before* it is applied
([`crates/ironbgpd/src/originated_store.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/originated_store.rs),
[ADR-073](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-073--opt-in-forwarding-state-bit-after-a-crash-on-the-evidence-of-a-durable-originated-route-store)).
That file is **evidence**, not a backup: a start that reads it intact may set
the Forwarding State bit so the router keeps our old routes. The routes in it
are never originated again or sent to anyone. The controller still replays,
and the answer is still `EPHEMERAL`.

## Exercises

### Exercise 1: originate with no peer, and read what the answer says

Use a scratch directory. This runs a real daemon on unprivileged ports, with
one configured peer that does not exist (`192.0.2.2` is a documentation
address).

```sh
mkdir -p /tmp/ironbgp-course && cd /tmp/ironbgp-course
cat > course.toml <<'EOF'
[daemon]
local_as    = 64496
bgp_id      = "192.0.2.1"
bgp_port    = 11179
grpc_port   = 15051
fib_install = false

[[peers]]
address        = "192.0.2.2"
remote_as      = 64497
export_default = "accept"
EOF
ironbgpd check course.toml
RUST_LOG=info ironbgpd course.toml          # leave running; new terminal for the rest
export IRONBGP_ADDRESS=http://127.0.0.1:15051
```

(From a checkout, `ironbgpd` is `target/debug/ironbgpd` after
`cargo build -p ironbgpd -p ironbgp`, and `ironbgp` likewise.)

**Predict** what this prints, especially the line about peers:

```sh
ironbgp route originate 198.51.100.7/32 --next-hop 192.0.2.254 --community 64496:666
```

<details><summary>Answer</summary>

`check` prints `course.toml: ok (1 peer, 0 warnings)`. The originate call
succeeds:

```text
Originated with next hop 192.0.2.254.
  no established peer has the route yet
note: ephemeral, lost when ironbgpd restarts
```

Success with no peer at all: the answer acknowledges local acceptance only.
`ironbgp route best 198.51.100.7/32` shows it in the Loc-RIB with peer
`local`; `ironbgp peer get 192.0.2.2` shows `Advertised: 0 prefix(es)`.

</details>

### Exercise 2: watch a daemon hold its sessions for a replay

Stop the daemon (Ctrl-C). Add two lines to `[daemon]` in `course.toml`:

```toml
metrics_port   = 19091
replay_timeout = 600
```

Start it again. **Predict:** what does the log say at startup, what state is
the peer in, and what do the replay metrics read?

```sh
ironbgp peer list
curl -s http://127.0.0.1:19091/metrics | grep -E '^ironbgpd_(sessions_held|replay_incomplete)'
ironbgp route originate 198.51.100.7/32 --next-hop 192.0.2.254
ironbgp route list-originated
```

<details><summary>Answer</summary>

The log has `holding BGP sessions: none is dialled or accepted until
CompleteReplay or the replay timeout; End-of-RIB waits for CompleteReplay`,
with `timeout_secs=600` and a `daemon_instance_id`, written by `begin_holding`
in `daemon/replay.rs`. The peer is `Idle`: a held session never got its start
event. The metrics read `ironbgpd_sessions_held 1`,
`ironbgpd_replay_incomplete 1`, and `ironbgpd_replay_incomplete_seconds`
counting up. Origination works while held (that is the point: the controller
replays now). `list-originated` ends with `daemon instance: <id>`, the same ID
as in the log, and the one `CompleteReplay` needs. Restart the daemon and the
ID changes.

</details>

### Exercise 3: run the test that pins the barrier

```sh
cargo test -p ironbgpd --bin ironbgpd end_of_rib_follows_complete_replay_not_the_timeout
```

Read the test first, in
[`crates/ironbgpd/src/daemon/replay_end_of_rib_tests.rs`](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/src/daemon/replay_end_of_rib_tests.rs).
**Predict:** after the timeout starts the session and two blocks are sent, how
many End-of-RIB markers has the peer had? How many after `CompleteReplay`?
After a second release?

<details><summary>Answer</summary>

`test result: ok. 1 passed`. Zero End-of-RIB before `CompleteReplay`, though
both blocks went out as they were originated. Two after it (IPv4 and IPv6),
and no withdrawals at any point. Zero more after the second release: once per
session and family.

</details>

### Exercise 4 (lab): advertised is not installed

*Needs the [containerlab tutorial](../tutorials/containerlab/index.md) lab
deployed, with the session Established.* Originate the target **without** the
community the router's import policy requires:

```sh
ironbgp route originate 203.0.113.10/32 --next-hop 198.51.100.2
ironbgp peer list
docker exec clab-ironbgp-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
```

**Predict** the `ADV` column, and FRR's answer. Withdraw it afterwards.

<details><summary>Answer</summary>

`ADV` is `1`: the route is in ironbgpd's outbox for the peer (`ADV`
counts the Adj-RIB-Out, `fn sync_advertised` in `daemon/peer.rs`, so on its
own it does not prove the UPDATE left), and once the session has taken the
UPDATE, `GetExportStatus` would say `ELIGIBLE` and `SENT`. FRR answers `% Network not in table`: its import policy
denied the route (`show bgp neighbors 198.51.100.2` counts it as `Inbound
filtered`). Nothing is blocked. This is the tutorial's
[Deny the route with policy](../tutorials/containerlab/index.md#deny-the-route-with-policy)
step, and the reason the proof of a block lives at the router.

</details>

## You've got it if you can…

- List what has happened when `OriginateRoutes` returns OK, and three reasons
  a peer may still not have the route.
- Say what `SENT` proves, where the UPDATE may still be, and how to get real
  proof.
- Explain to a reviewer why End-of-RIB is withheld until `CompleteReplay` even
  after the replay timeout has started the sessions.

## Go deeper

- [The management API](../dev/api.md): worked CLI and `grpcurl` examples, including `GetExportStatus`.
- [Management API reference](../gen/api.md): every field and status code.
- [A route's lifecycle](../how/route-lifecycle.md) and [the flow model](../how/flow-model.md).
- [Graceful Restart and End-of-RIB](../bgp/graceful-restart.md).
- `crates/ironbgpd/PERSISTENCE.md`: [Reconciling originated routes](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/PERSISTENCE.md#reconciling-originated-routes) (the controller loop) and [Holding sessions until the controller has replayed](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/PERSISTENCE.md#holding-sessions-until-the-controller-has-replayed).
