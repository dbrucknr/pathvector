# Production readiness

This document defines what "production ready" means for `ironbgpd`. It is a
deployment gate, not a second protocol backlog:

- [`RFC_REQUIREMENTS.md`](RFC_REQUIREMENTS.md) tracks protocol coverage.
- [`RFC_AUDIT.md`](RFC_AUDIT.md) records clause-by-clause correctness evidence.
- [`TODO.md`](TODO.md) tracks implementation work and optional features.
- This document asks whether the daemon can be operated safely, recovered
  predictably, and trusted under the intended production load.

The distinction matters. A daemon can implement an RFC correctly and still be
unsafe to expose because its management API is unauthenticated, a background
task can die silently, or a full-table operation can delay KEEPALIVEs for every
peer.

> **⚠️ Known security exposure — read before deploying.** `ironbgpd`'s gRPC
> management API listens on `127.0.0.1` by default, in plaintext and without
> authentication: any local user or process that can connect has full control of
> routing. A non-loopback address needs mutual TLS, with writes limited to listed
> client certificates, or an explicit `allow_insecure = true` that restores
> unauthenticated remote access — do not use it on a reachable network. The
> Prometheus `/metrics` endpoint, when enabled, listens on loopback by default
> (`metrics_address`); it has no authentication, so restrict any wider address
> with a firewall. See
> [Securing the management API](crates/ironbgpd/README.md#securing-the-management-api)
> and [PR-2](#pr-2-secure-the-management-plane) below.

---

## Current assessment

`ironbgpd` is a strong production candidate for controlled deployments and
redundant pilots. It is not yet ready to be the sole BGP speaker on a
high-consequence, full-table internet edge.

The project already has unusually strong foundations:

- systematic RFC audits derived from primary text;
- unit, property, fuzz, real-TCP, adversarial, and Docker end-to-end tests;
- interoperability coverage with GoBGP, BIRD, and FRR;
- IPv4/IPv6, RPKI/ROV, RFC 8212 reject-by-default, BGP Roles/OTC, Graceful
  Restart, route reflection, max-prefix protection, TCP MD5 for IPv4 peers,
  Linux FIB integration, and Prometheus metrics;
- full-table replay and memory benchmarks.

Those establish protocol credibility. The remaining gates are primarily
operational isolation, lifecycle management, security, and evidence from
sustained production-shaped load.

### Deployment profiles

| Profile | Current position | Minimum expectation |
|---|---|---|
| Lab, development, or internal experimentation | Suitable | Normal CI and configuration review |
| Controlled route origination / DDoS blackhole speaker with a redundant fallback | Pilot-ready | Management-plane isolation, max-prefix limits, monitoring, tested rollback |
| Internal BGP with bounded route counts | Candidate | Deployment-specific soak test and failure drill |
| Full-table edge with another proven implementation available for fallback | Not yet pilot-ready by default | All blocking gates below, plus deployment-scale validation |
| Sole critical internet-edge speaker | Not ready | All blocking and required gates, operational history, independent interoperability evidence |

The controlled route origination profile has no stated parameters of its own yet:
[`ROUTE_ORIGINATION_PROFILE.md`](ROUTE_ORIGINATION_PROFILE.md) is the template an operator fills in
(families, enforcement, session, scale, block lifecycle, failure policy, latency targets), with
what this repository already knows about each. Its pass/fail limits come from that profile, not
from this table; readiness work for it is tracked in
[#275](https://github.com/dbrucknr/ironbgp/issues/275). The pilot procedure for it, with
a rollback to the incumbent speaker that has **not yet been rehearsed**, is
[`PILOT_RUNBOOK.md`](PILOT_RUNBOOK.md) ([#288](https://github.com/dbrucknr/ironbgp/issues/288)).

"Suitable" here is not a warranty. Operators must still validate their exact
peer mix, policy, kernel, route scale, and failure model.

---

## Blocking gates

These should be closed, or explicitly mitigated and accepted by an operator,
before a high-consequence deployment.

### PR-1: Bound control-plane stalls under production load

**Status:** Open; underlying architecture and several hot paths are already
tracked in [`TODO.md`](TODO.md). Lock-hold, event-batch, session-send-blocked
and keepalive-lateness histograms landed 2026-11-23, along with the
`ironbgp-loadtest` harness and first single-loader full-table measurements
(see CHANGELOG.md: a full-table peer teardown holds the write lock for
1.1–1.5 s; the same runs found that a `list_peers` call made the daemon clone
the RIB under it, since fixed in GH #106).

The multi-peer initial-convergence run (2026-12-01, `loadtest --scenarios
converge`, 1, 2, 4 and 8 full-table loaders plus the control peer) found the
event-loop drain loop uncapped: with two or more busy peers the channel never
emptied, so one batch held the write lock for the whole load (5.6 s at two
peers, over 30 s at eight) and every management read waited behind it.
Batches now stop coalescing after 10 ms. The holds of up to 1 s that
remained at eight peers were the Loc-RIB's per-(prefix, peer) table doubling
under the lock; with one entry per prefix, no hold in the 1–8 loader runs
exceeds 100 ms. The control peer kept its hold timer in every run. These are
measurements of initial convergence only: the event batch limit is a
coalescing budget, and a single large event still holds the lock for its whole
duration. Two such events measured then have changed since:

- a session's initial dump is walked with holds of at most 4,096 prefixes or
  2 ms (PR #386, ADR-022);
- a peer teardown re-propagates only the prefixes whose best path changed
  (PR #412) and frees the peer's Adj-RIB-Out off the lock (PR #411). In the
  origination profile at 3M routes, a block made during a receiver's teardown
  waited at most 121 ms, against 531–579 ms before #412. The teardown of a peer
  that *sent* a full table (about 2.3 s in the 2026-12-01 `loadtest
  teardown` runs) still withdraws every prefix it won in one hold; it has not
  been re-measured (#107).

ADR-071 (2026-12-08) removed three more. Measured with the loopback harness
`daemon/hold_envelope_tests.rs` (3M routes, interleaved with `main`, two rounds):
no hold grows a table of the table's size (a management batch hold with eight
sessions up took 1.8 s while tables doubled, 2.46 ms after); a session that sent
nothing is torn down without scanning the Loc-RIB (52–56 ms per session, 1.5–1.9
ms after); and an event batch's flush pumps all sessions for one hold's budget.
Every pump hold at 1 and 8 receivers was at most 2.33 ms. Costs: the phases take
5–14 % longer, and the daemon's allocator now purges on background threads (it
did so inline, under the lock, for up to 28.5 ms). Still open in #107: the
teardown of a peer that *sent* N routes, O(N) in one hold.

**Full-table outbound works but is not qualified (issue #281).** Until
2026-12-03 a full-table dump to one peer overflowed the then 256-message
outbound queue and reset the session. This happened on the initial dump to a peer whose export
policy accepts a full table, and when an export policy was changed to accept.
Delivery is now paced (#281 part 2, PR #379): each session has its own queue
(#373), the daemon keeps the prefixes owed to it and builds each UPDATE from
the Adj-RIB-Out when it is sent, and a full queue waits for room instead of
resetting the session. End-of-RIB follows the dump once. Part 3 (PR #386,
ADR-022) replaces the one-pass mark with a walk over the table in prefix
order. The walk is stepped a few UPDATEs ahead of what is sent, and each
hold of the state lock is bounded to 4,096 prefixes or 2 ms. The initial
update, export-policy re-evaluation and ROUTE-REFRESH all walk.

What is shown, with peer-observed checks:

- by tests:
  - initial dumps, export changes, route refresh, and slow and non-reading
    peers (the latter closed only by the RFC 9687 SendHoldTimer);
  - churn during the dump, and reconnect;
  - a model proptest of bounded walk steps with changes ahead of and behind
    the cursor;
  - a 200,000-route dump to a loopback peer in which no hold exceeds the
    bound plus 40 ms, and a block made mid-dump arrives before End-of-RIB.

  Each check has a negative control (a stale snapshot, a one-pass mark, a
  change left to the walk);
- by the capacity harness, A/B against #379 on the same host
  ([results](tools/ironbgp-stress/results/2026-12-03-outbound-walk.md)): 3
  interleaved runs per build at 220k, 1M and 3M, with 4,096-octet messages
  and one BIRD receiver. At 3M:
  - the longest state-lock hold during a dump fell from ≤ 5 s to ≤ 4 ms;
  - a gRPC call made mid-dump waited ≤ 15 ms, against up to 5 s;
  - such a call returned in 3 ms (p50) and ≤ 71 ms (max), against up to
    4.1 s;
  - the change was visible at the receiver after 1.7 s (p50), against 2.9 s;
  - RSS after the dump was 143 MiB lower.
- by the capacity harness on `main` at `3197a95`, after #411 (session queue
  16, `TCP_NOTSENT_LOWAT` 64 KiB, `TCP_NODELAY`) and #429 (Loc-RIB and
  Adj-RIB-Out memory)
  ([results](tools/ironbgp-stress/results/2026-12-04-capacity-ipv4-ipv6.md)):
  IPv4 and IPv6 at 1M and 3M, one BIRD receiver, 3 interleaved runs,
  block latency read from a packet capture. At 3M:
  - steady RSS 1,102 MiB (IPv4) and 1,285 MiB (IPv6), against 1,462 and
    9,502 MiB before #429;
  - originate → End-of-RIB 7.5 s (IPv4) and 7.8 s (IPv6);
  - a block made during a full send reached the wire in 286 ms (IPv4) and
    248 ms (IPv6) at p99, under the provisional 500 ms target; in steady
    state, in under 1 ms (p99, target 100 ms);
  - longest state-lock hold during a dump ≤ 5 ms.

  Not covered: real network delay, the target router (#287), more than one
  receiver, and duration (#236, #286). A steady-state unblock can still take
  up to about 150 ms, cause not identified.
- re-measured on `main` at `c6866d0`, after #504, #505, #507 and #510
  ([results](tools/ironbgp-stress/results/2026-12-11-remeasure.md)): the same
  matrix and method, on 16 threads of a host shared with other work, 3 runs
  per point. At 3M with one receiver:
  - steady RSS 853 MiB (IPv4) and 1,080 MiB (IPv6);
  - originate → End-of-RIB 6.7 s (IPv4) and 7.1 s (IPv6);
  - a block made during a full send reached the wire in 268 ms (IPv4) and
    182 ms (IPv6) at p99; in steady state in under 1 ms (p99). Both targets
    were met in every run, but the median during a full send rose (IPv4 3M
    67 → 83 ms), on a busier host.

  With two receivers, a 3M table reached both in 6.3 s, at 941 MiB, and a
  second receiver cost 85 MiB at 2.9M. Taking routes in from 4 and 8 peers
  costs 23–24 % more CPU than on 2026-12-02 (cause not identified). One
  receiver reset its session during an IPv6 3M dump without a NOTIFICATION
  (1 run of 12, cause not identified).
- by [`lab/xrd`](lab/xrd/README.md#results) (#287), against Cisco XRd vRouter
  in a container, control plane only (no data port), release build. The
  figures are not published; the lab reproduces them for anyone with an XRd
  licence. On the release tested, routes sent during a full-table load were
  installed in the router's FIB only after the whole table, on the table's
  session and on a second session alike: the router serialises its RIB and
  FIB updates behind the table, so a block made during a full send to it
  waits for the whole FIB load. Not covered: hardware FIB programming, other
  releases, and Graceful Restart, which may avoid the resend.

A single change during a large origination load, judged at the peer (#281,
ADR-064, ADR-082; `crates/ironbgpd/tests/urgent_during_batch.rs`, release
build, loopback, one eBGP peer in the test process, 2.9M /32s in
`OriginateRoutes` batches of 100,000 and then withdrawn in batches, 3
interleaved runs):

- a peer that keeps up: a block made during the load reached it in 7–13 ms at
  p99; with the batch applied in one hold (ADR-064 reverted) it was 1.1–3.7 s;
- a peer reading 1 MB/s with a 128 KiB receive buffer: 376–389 ms at p99
  during the load and 445–451 ms during the withdrawal, against 6.6–6.9 s and
  8.4–8.5 s before ADR-082, under the provisional 500 ms target. What remains
  is the session's queue and the sockets, and it grows as the peer slows: the
  target holds for peers that take in about 1 MB/s or more. Not covered: a
  real router (#287), more than one peer.
- All of the above ran without the originated-route store. With
  `forwarding_state_after_crash` on (the pilot's setting) a single change
  waited for every hold of a batch until #523; it now waits for one hold and
  that hold's store write, shown in process by count and against the binary by
  `ironbgpd_single_change_waited_past_one_hold_total`. The figures above have
  not been re-measured with the store on, and the batch now flushes the store
  once per hold rather than once per batch: re-run `urgent_during_batch.rs`
  and the origination capacity benchmark with the store on, on the target
  disk.

Re-evaluation after a kernel routing-table change (#421, ADR-034) re-runs
selection only for the prefixes whose next hop resolves differently, 4,096
prefixes or 2 ms per hold. With ironbgpd in an unprivileged network
namespace at 3M originated routes, 2 interleaved runs per build:

- a kernel change no next hop resolves through, or one that re-resolves the
  next hop without changing a selection: longest hold ≤ 2 ms, against 2.9–4.1
  s; a block made meanwhile returned in ≤ 2 ms (p99), against 2.7–7.7 s;
- a blackhole that makes every route unresolvable, and its removal (1 run per
  build): longest hold 31 ms, against 24.7 s. The re-run is bounded, but the
  propagation of 3M withdrawals or re-advertisements is built in the same
  holds; bounding it stays with #107.

Still open:

- at 3M, a change made mid-dump still waits behind the session's 16-UPDATE
  queue and 64 KiB of unsent socket data: 67 ms (IPv4) and 39 ms (IPv6) at
  p50, 286 and 248 ms at p99, on the wire (2026-12-04). It was 1.7 s (p50)
  at the BIRD CLI before #411. The receiver's own import adds to this;
- rare holds of up to 10–25 ms (one or two per 3M run, against
  p99 ≤ 4 ms), cause not yet identified;
- other whole-table work under the lock is not walked: peer teardown
  propagation (dropping a 3M-route Adj-RIB-Out), GR stale marking and RPKI
  re-evaluation; nor is growing a non-empty Adj-RIB-Out during
  re-evaluation. The #107 survey (`daemon/lock_hold_survey_tests.rs`, 3M
  routes) measured the state of this list on 2026-12-04:
  - fixed:
    - GR Restart Time expiry: 4.25 s → 70–77 ms in-process, 3.2–3.4 s →
      0.06 s in the capacity harness;
    - the RIB copy that a write paid while a route listing or watch held a
      snapshot: 0.5 s → none (ADR-033);
  - in the origination profile, within budget: stale marking 5–15 ms, RPKI
    re-evaluation with nothing received ~0 ms;
  - still over budget:
    - with 3M *received* routes, RPKI re-evaluation takes 9.2 s, GR stale
      marking 6.4 s, the End-of-RIB stale sweep 6.9 s, and expiry 5.4 s;
    - any kernel routing-table change takes 1.7 s (#421);
- no deployment-scale soak has been run.

Teardown, GR recovery, route refresh, RPKI cache replacement and export
re-evaluation have not been rerun at more than one loader.

All peer events currently converge on one daemon event loop and a broad
`DaemonState` write lock. Full-table advertisement, Graceful Restart stale-route
marking, peer teardown propagation, and RPKI-triggered policy re-evaluation can
hold that lock while processing many routes. A slow operation for one peer can
therefore delay state transitions and management reads for every peer.

The session side is fixed (issue #102, 2026-11-25): a busy or stalled daemon
loop no longer delays a session's own timers, writes or commands, and a peer
that stops reading is closed by the RFC 9687 `SendHoldTimer`. This does not
shorten any lock hold. On Linux that includes an idle session: a message counts
as sent only once the peer's TCP has acknowledged it, so a peer whose window is
closed is dropped within 9/8 of the `SendHoldTime` (540 s at the default),
KEEPALIVEs or not (ADR-067, #204). On macOS a written message still counts.

**Exit criteria:**

- Run at least two simultaneous full-table peers plus one control peer while
  continuously measuring event-loop latency and KEEPALIVE scheduling.
- Exercise initial convergence, peer teardown, GR recovery, route refresh,
  RPKI cache replacement, and full export-policy re-evaluation.
- Demonstrate that the control peer does not miss a negotiated hold timer at
  the documented maximum supported scale.
- Establish and publish a supported capacity envelope: peer count, IPv4/IPv6
  route count, update rate, policy complexity, memory, and convergence target.
- If measurements exceed the budget, batch work outside the global write-lock
  interval or introduce finer-grained processing before declaring the envelope
  supported.

### PR-2: Secure the management plane

**Status:** Implemented (issue #232). The exit criteria below are met by:

- `[daemon.management] address`, loopback by default; a non-loopback address
  needs mutual TLS or `allow_insecure = true`, checked before startup does
  anything else;
- mutual TLS with read and write access granted separately by client
  certificate name, anything unlisted denied;
- reflection off unless `reflection = true`;
- negative tests over real sockets (`crates/ironbgpd/src/management/tests.rs`) and
  against a container (`tools/ironbgp-e2e/tests/management_security.rs`);
- the certificate-rotation procedures followed against the daemon binary
  (`crates/ironbgpd/tests/certificate_rotation.rs`);
- firewall, certificate-rotation and upgrade procedures in
  [crates/ironbgpd/README.md](crates/ironbgpd/README.md#securing-the-management-api).

**Accepted limits**, which a deployment must plan around:

- certificates and client lists are read only at startup, so rotating the server
  certificate or CA, or revoking a client, takes a daemon restart;
- no CRL or OCSP checking, and a renewed client certificate does not retire the
  old one, which stays accepted until it expires;
- the daemon does not warn before its certificate expires;
- loopback plaintext trusts every local process;
- no record of permitted mutations by client identity (refusals are logged).

**Exit criteria:**

- Add a configurable management bind address; default to loopback or require an
  explicit opt-in for an all-interface bind.
- Support TLS, preferably mutual TLS for operator/API clients.
- Authorize mutating RPCs separately from read-only inspection.
- Allow reflection to be disabled.
- Add negative e2e tests proving an unauthenticated or unauthorized caller
  cannot mutate routing state.
- Document firewall and certificate-rotation procedures.
- **When any of the above changes the default exposure** (bind address,
  auth requirement, or reflection default), update the security warning in
  [`README.md`](README.md)'s Quick Start and the "Known security exposure"
  callout at the top of this document in the same change — don't let the
  warnings outlive the risk they describe.

### PR-3: Implement coordinated startup and graceful shutdown

**Status:** Implemented in issue #233 (PR pending review); see the exit criteria below
for what is covered and what is not.

SIGINT and SIGTERM stop the daemon in an orderly sequence (`crates/ironbgpd/README.md`,
"Stopping ironbgpd"): management changes are refused, every session gets
Cease / Administrative Shutdown (RFC 4486 §4, with the RFC 9003 reason), outbound and
inbound work not yet done is discarded, kernel routes are withdrawn or retained by
`shutdown_mode`, and the process exits 0 inside `shutdown_deadline` (default 5 s), or 1 if
it could not, or 3 if a `withdraw` stop could not confirm that a peer read its NOTIFICATION
(ADR-075). No session is started until every required listener is bound.

**Exit criteria:**

- [x] Handle SIGINT and SIGTERM explicitly.
- [x] Stop accepting management mutations, send the configured administrative
  shutdown notification to established peers, drain or discard outbound work by
  documented policy, and close sessions within a bounded deadline.
- [x] Withdraw or deliberately retain kernel state according to a documented
  shutdown mode.
- [x] Treat failure of required listeners/services during startup as a startup
  failure rather than silently running partially initialized. (No session is
  started, so nobody is dialled, until the management server, health listener and a
  BGP listener are bound.)
- [x] Add real-process tests for SIGTERM during idle operation, convergence, and an
  active GR window (`crates/ironbgpd/tests/shutdown.rs`). They run on macOS and Linux
  without `CAP_NET_ADMIN`, so that **kernel routes being removed is proved only
  in-process**, against a recording kernel (`daemon/supervision_tests.rs`,
  `fib.rs`'s `finishing` tests).

**Not covered, and tracked:** a daemon that exits because a required task was lost (#343), SIGKILL
and a crash still end abruptly (the journal cleans up at the next start); a Graceful Restart
peer without the "N" bit flushed on any NOTIFICATION, so `retain` did not keep its routes: since
#340 `retain` closes that peer's connection with no NOTIFICATION, and GoBGP is shown to keep the
routes stale (e2e `retain_shutdown_*`; the target router is not); removal of kernel routes
is not yet proved on a real kernel (#342). Unread data at close no longer turns the
NOTIFICATION into a RST (#344, ADR-058): a retired session's connection is drained until the
peer ends it, all at once and within the sessions' budget, and a drain that runs out of time
is reported (`unconfirmed`, `ironbgp_session_close_drain_expired_total`). An IOS-XR lab run
at about 2.9M routes showed a drain expiring at the old bound (half the deadline, 2.5 s): the
router kept our routes as stale after a `withdraw` stop. Since ADR-075 the drains run until
250 ms before `shutdown_deadline`, and a `withdraw` stop with an expired drain exits 3.
**Open gate:** measure how long the target router takes to end its side after a Cease at full
table, and set `shutdown_deadline` (and the unit's `TimeoutStopSec`) above it; until then a
`withdraw` stop may exit 3 and leave the routes stale for the restart time. Against XRd
vRouter 25.2 as the Graceful Restart helper (`lab/xrd-restart`, #283), each mode did what it
intends: `withdraw` had XR remove our routes at the stop, `retain` had it keep them while the
daemon was down. What XR then did on the new session depended on the Forwarding State bit
(PR-7 below). This is one software release of the target router's OS, not the target router.
SIGHUP is not handled.

### PR-4: Add one authoritative startup configuration validation boundary

**Status:** Implemented (issue #234): `ironbgpd check <config>` and every start run
one validator, `Config::validate()` plus the filesystem checks in
`crates/ironbgpd/src/validation/`, before anything is bound, spawned or written; `AddPeer`
runs the same peer rules. One criterion is met differently: a peer named in both the
file and the sidecar stays a warning (the file wins, as documented), not an error;
DECISIONS.md, ADR-015. Not currently tracked as a production gate.

The problem as first recorded: dynamic peer RPCs validated selected inputs, but static
TOML loading did not run an equivalent, comprehensive preflight before sessions and
background tasks started. Map-based construction also makes duplicate peer
addresses particularly dangerous: one entry can overwrite another subsystem's
state while more than one session is spawned.

**Exit criteria:**

- Implement `Config::validate()` and call it before any socket bind, task spawn,
  sidecar mutation, or FIB change.
- Reject duplicate peer addresses across static and persisted dynamic config.
- Reject reserved or unusable local/remote ASNs, invalid BGP identifiers,
  impossible timer combinations, invalid MD5 configurations, and conflicting
  role/peer-type settings.
- Validate ports, table IDs, path permissions, and address-family prerequisites.
- Return all actionable validation errors together where practical.
- Use the same validators for TOML startup and gRPC mutations so the two paths
  cannot drift.
- Add an `ironbgpd check <config>` or equivalent dry-run command suitable for
  CI and pre-deployment checks.

### PR-5: Supervise required background tasks and expose meaningful readiness

**Status:** Detection and reporting implemented 2026-11-30 (issue #235); the
gate stays open. Failures are classified as startup failure, task termination or
backend failure, readiness follows what the configuration requires, and every
long-lived task is watched. The policy is in
[`ARCHITECTURE.md`](ARCHITECTURE.md#supervision-and-health).

A dead peer session task is recovered (issue #223, ADR-032, 2026-12-04): it is
torn down as a lost connection (routes deleted and withdrawn, or retained under
Graceful Restart), and a replacement session is spawned after a backoff of 1 s
doubling to 5 min. It stays degraded (`peer_session_task_dead`) until the
replacement is Established. Evidence is in-process: real session tasks with a
panic injected through a test transport (`daemon/session_task_death_tests.rs`).
No drill has killed a session task in a deployed daemon or against BIRD or
IOS-XR: there is no production hook to inject the failure.

A management handler that panics ends the daemon as a lost required task (issue
#528, ADR-087, 2026-12-12): a panic is caught at the management server, logged at
ERROR with the RPC and the panic message, counted in
`ironbgpd_task_failures_total{task="management_handler"}`, and the process exits
with status 1. Before, a handler's state lock was released mid-change and nothing
noticed. Evidence is in-process, with test-only mutants: a batch that panics after
its first run, a policy change that panics in its own task (also after its caller
has gone), and a child process that exits 1 with the ERROR line. A panic while a
`WatchRoutes` or `WatchPeers` stream is polled is not caught; those streams read
state.

**Also open:**

- Failure injection is in-process or by occupying ports. No drill has been run
  on a deployed daemon, and none against a real netlink failure.
- Health endpoints are off unless `[daemon] health_port` is set; without it the
  container health check only shows that the gRPC port is listening.
- A refused unicast install is retried only when the resolving table changes, and
  a refused null route not at all (PR-10), so either can hold a deployment that
  requires the FIB not ready until then or until the prefix is written again.
  Routes blocked by another source's route, and removals that failed, are retried
  on a timer.
- A BGP listener that cannot be rebound after a TCP MD5 key change retries and
  logs, but is not reported as down.
- Configuration is validated before startup (PR-4, issue #234), but the validator
  covers only what the file and the sidecar say, not the host (kernel support, bind
  privileges). Corrupt durable state is issue #237.
- Exiting because a required task was lost is abrupt: no NOTIFICATION is sent. A stop on
  SIGINT or SIGTERM is coordinated (PR-3).

**Exit criteria:**

- Keep handles for required long-lived tasks and surface unexpected completion.
- Define fatal versus degraded subsystem failure policy. For example, loss of
  the only BGP listener should not look healthy merely because gRPC still works.
- Expose liveness and readiness separately. Readiness should include event-loop
  health and configured required subsystems, not merely an open TCP port.
- Export task restart/failure metrics and a machine-readable degraded reason.
- Test task panic, listener failure, RPKI loss, FIB writer failure, and metrics
  failure independently.
- Recover a dead peer session task (#223; done in process, see above).

### PR-6: Produce sustained-churn and soak evidence

**Status:** Open. A first-stage harness exists
([`ironbgp-loadtest`, `soak`](tools/ironbgp-loadtest/README.md#churn-and-soak-harness-soak),
issue #236): a seeded multi-peer workload judged by what the peers receive.
Its passing runs are not readiness evidence.

| State | Status |
|---|---|
| Harness implemented | yes |
| Smoke and bounded runs | smoke and 5- and 15-minute long runs pass against `main` at `d07b3d1c` with formerly expected failures required. Earlier passes stay invalid for the re-advertisement check and did not check some message lengths or the RSS peak after the cycles. Remaining known failures are reported as expected failures and preserved as fixtures |
| Combined candidate verified, expected failures required | partly: recovery after protocol errors (#164), a persisted import restriction (#237), next-hop resolution apart from `fib_table` (#300, by fixture) and the #281 part 2 outbound contract are required. The stalled-peer checks were revised for #281 part 2 (PR #379), which removed the reset of a peer with a full queue: a stalled peer's session must now be kept, with nothing it is owed lost, until its RFC 9687 `SendHoldTime`, and closed then (new hook `stalled-peer-closed-by-send-hold-timer`); the batch and table-dump hooks require delivery. No soak has been run with the revised checks yet. #281 is open for part 3; TLS and RIB/FIB are not exercised |
| **Release gate:** uninterrupted soak of at least 24 hours, and a longer one, run by hand on a dedicated machine, results retained | **outstanding** |

No CI workflow runs the harness yet (one with a pull-request smoke run and
manual runs, no schedule, is proposed in `tools/ironbgp-loadtest/ci/`).
RIB/FIB divergence (#240) and task and readiness assertions (#235) are not yet
covered.

Short correctness and replay benchmarks do not expose leaks, timer starvation,
counter drift, reconnect storms, allocator fragmentation, or rare races that
appear after hours or days.

**Exit criteria:**

- Run a reproducible multi-peer churn test with announcements, withdrawals,
  session resets, malformed-peer isolation, RPKI changes, and a deliberately
  slow outbound peer.
- Include at least one 24-hour CI/nightly soak and a longer pre-release soak for
  production candidates.
- Assert bounded RSS after convergence/churn cycles, no task loss, no stalled
  healthy peer, no unexpected session reset, and no RIB/FIB divergence.
- Preserve workload, version, hardware, peak resource use, and failure logs as
  release evidence rather than recording only a headline throughput number.

### PR-12: Do not advertise what the host does not forward

**Status:** Open, [#317](https://github.com/dbrucknr/ironbgp/issues/317). Selection decides what is advertised, and the result
of the kernel write is not fed back: a selected route that the kernel does not hold
is still advertised. That happens when `NEXT_HOP` stops resolving at write time, the
kernel refuses the write (a link-local next hop with no interface,
[#62](https://github.com/dbrucknr/ironbgp/issues/62); one behind a nexthop object, [#186](https://github.com/dbrucknr/ironbgp/issues/186)), another source's route holds
the prefix, or the route journal cannot be written.

[RFC 4271 §9.1.3](https://www.rfc-editor.org/rfc/rfc4271.html#section-9.1.3) says
a route "SHALL NOT be installed in the Adj-Rib-Out" unless its destination and
`NEXT_HOP` may be forwarded appropriately by the Routing Table. The cases differ:

| Selected route not in the kernel, and | Reading |
|---|---|
| nothing else forwards the destination, or what does discards it | conflicts with §9.1.3 |
| another source's route at the same prefix forwards it | not overriding it is local policy (§3.2); whether this is forwarding "appropriately" is interpretation |
| only a covering or default route would forward it | arguable; not claimed either way |
| `fib_install = false` | deliberate local policy, which §9.1.3 puts out of scope; not part of this gate |

The open issue records the gap. It does not establish that the behaviour is
acceptable for a deployment. The failure is visible
(`ironbgpd_bgp_fib_routes_uninstalled`, `..._blocked`, the log, and `/readyz`
with `fib_required = true`), but none of these withdraws anything from a peer.

Separately, [#318](https://github.com/dbrucknr/ironbgp/issues/318): an IPv4 `NEXT_HOP` equal to another of the host's own
addresses is installed with the host as its gateway, which
RFC 4271 §5.1.3 prohibits.

**Exit criteria:**

- Decide the behaviour for each case in the table above.
- Withhold or withdraw what the decision says must not be advertised, and
  re-advertise on recovery; or record the deviation with its conditions.
- A test observing at a peer for each decided case.

---

## Required before a broad production recommendation

These may be mitigated in a narrow deployment, but should be resolved before
advertising the daemon as a general replacement for mature routing suites.

### PR-7: Define persistence and restart semantics for operator mutations

**Status:** open. The persistence contract is implemented; restart preservation of
originated routes is not, and is not claimed.
[`crates/ironbgpd/PERSISTENCE.md`](crates/ironbgpd/PERSISTENCE.md) holds the matrix for
every mutating RPC, the stored-policy rules, the controller reconcile loop and the
backup and restore commands.

Dynamic peers and policy changes are saved in a versioned sidecar that is written
atomically and flushed, and that stops the start when it is corrupt or newer than
the daemon. A policy change is saved before the call succeeds. Originated routes
are not saved; `ListOriginatedRoutes` returns them for both families so that a
controller can reconcile them. Optionally (`replay_timeout`, off by default),
BGP sessions are held at startup until the controller calls `CompleteReplay`,
or the timeout starts them; End-of-RIB waits for `CompleteReplay` either way
(ADR-062), so a slow replay is not swept at a Graceful Restart peer that kept
our routes. This
[preserves no forwarding state](crates/ironbgpd/PERSISTENCE.md#holding-sessions-until-the-controller-has-replayed).
Removing a peer the config file names stays ephemeral, by decision.

**Exit criteria:** document a persistence matrix for every mutating RPC; make
durable mutations atomic and versioned; detect corrupt/incompatible state; and
provide an explicit export/backup/restore path. Ephemeral mutations should be
named and reported as such.

**Still open:**

- Graceful Restart: by default, after a restart a peer following RFC 4724 still
  removes originated routes as the session returns. Holding sessions shortens
  the gap to the first update; it does not remove it, and the daemon's downtime
  plus the hold must stay within the peer's Restart Time. Against XRd vRouter
  25.2 (`lab/xrd-restart`, #283), with the Forwarding State bit clear (a crash,
  or `retain` without `forwarding_state_after_restart`) XR purged every stale
  route it had not yet received again shortly after the session came back: at
  the deployment's table size, most of the table, missing until the replay
  reached it again. A small table can arrive whole before that purge and lose
  nothing, so a small-table test does not show the large-table outage. With the
  bit set after a planned restart (ADR-027), XR kept the whole table, removed
  only what the replay no longer held at End-of-RIB, and a replay slower than
  `replay_timeout` changed neither (ADR-062). This is one software release of
  the target router's OS, not the target router. Whether a crash should keep
  the routes was decided on 2026-12-08: opt-in, below.
- **#282, after a crash (ADR-073).** The opt-in `forwarding_state_after_crash`
  claims preserved forwarding after any restart, on the evidence of a durable
  originated-route store read back intact before any session; default off. A
  store a start began without believing its predecessor is believed only once
  every configured peer has had a session with that process (#501).
  Shown at a loopback peer (`tests/forwarding_state_after_crash.rs`) and at
  XRd (`lab/xrd-restart`, `sigkill-retain`). **Gate before the pilot relies
  on it:** confirm the target router's stale timer (RFC 8538 §4.1), which is
  the only bound on a block withdrawn during the outage when `CompleteReplay`
  never comes; run `sigkill-retain` on the target hardware; size the store's
  disk (about twice the originated table) and alert on `originated_store_*`.
  Not shown: a power loss (only process crashes and simulated torn writes
  were tested), and the write-and-flush cost per batch on the target disk.
- Operational boundary for `forwarding_state_after_restart` (ADR-027,
  "Accepted limitation"):
  - **Condition.** A start cannot remove or taint the planned-restart record (a
    read-only filesystem, or a file the daemon neither owns nor can write).
  - **Consequence.** A later start that can remove the record within the
    Restart Time sets F = 1 wrongly, which can cause a temporary forwarding
    blackhole.
  - **Duration.** It is not bounded by the Restart Time. It lasts until our
    updates or End-of-RIB arrive, or until the router's stale timer, which may
    be absent or disabled.
  - **Mitigation.** The runbook's (delete the record before the next start
    when `planned_restart_record_stuck` says "NOT tainted") **needs an operator
    to act**; nothing automatic covers it.
- `AddPeer` and `RemovePeer` answer before the sidecar is written
  ([#182](https://github.com/dbrucknr/ironbgp/issues/182)).
- Rolling back to an earlier release drops stored policy (see PR-8).
- Production-shaped evidence: no restart drill under load, no power-loss test, no
  supported originated table size, and FRR and hardware peers not observed.

### PR-8: Define compatibility, upgrade, and rollback contracts

The project is pre-1.0 and publishes binaries/images, but there is no explicit
compatibility contract for TOML, the dynamic-peer sidecar, protobuf APIs, or
on-host kernel state across upgrades.

**Exit criteria:** define supported upgrade/rollback paths; add compatibility
tests using the previous released config and sidecar formats; state protobuf
field-evolution rules; and publish an operator runbook for rolling upgrade,
failed upgrade, and rollback while peers are active.

[`PILOT_RUNBOOK.md`](PILOT_RUNBOOK.md) covers rolling a route-origination pilot back to
the speaker it replaces, not version compatibility, so it does not meet this criterion.

### PR-9: Harden release artifacts and runtime packaging

The release workflow builds binaries and an OCI image, but production consumers
also need artifact integrity and a least-privilege runtime story.

**Exit criteria:** publish checksums and signed provenance, generate an SBOM,
scan release images/dependencies, document required Linux capabilities, and run
the container as a non-root user where feasible. Pin base images by digest for
reproducible releases and document the minimum writable filesystem paths.

### PR-10: Reconcile observed and actual kernel forwarding state

The existing FIB metric is derived from operations the daemon believes
succeeded. It is not a periodic proof that the kernel still contains the
intended routes. External changes or silent drift can therefore make telemetry
and forwarding reality diverge.

**Exit criteria:** periodically compare intended Loc-RIB/FIB state with the
configured kernel table; expose drift; repair or alert according to explicit
policy; and test external deletion/replacement of installed routes.

### PR-11: Close remaining error-path ambiguity

The protocol audit records some body-decoding errors that are still dropped
without the most precise RFC NOTIFICATION mapping. Capability fallback for
older peers is also incomplete. These are narrower than the operational gates
above but matter for diagnosing and recovering from unusual interoperability
failures.

**Exit criteria:** map every externally reachable decode failure to a tested
session outcome; verify NOTIFICATION code/subcode/data on the wire; and document
which capability negotiation failures are retried versus terminal.

---

## Important but deployment-dependent

The following should remain visible without becoming universal release blockers:

- IPv6 TCP MD5 support;
- ECMP/multipath ([#247](https://github.com/dbrucknr/ironbgp/issues/247));
- dynamic neighbors and peer groups;
- AS-path regular-expression policy;
- BMP: the `ironbgp-bmp` monitoring station is a receiver for IPv4/IPv6
  unicast only. It refuses Route Monitoring that uses ADD-PATH
  ([#330](https://github.com/dbrucknr/ironbgp/issues/330),
  [#331](https://github.com/dbrucknr/ironbgp/issues/331)), so GoBGP's Loc-RIB
  is not shown; it only listens and does not connect out to routers
  ([#332](https://github.com/dbrucknr/ironbgp/issues/332)); its interop
  evidence is one GoBGP capture
  ([#334](https://github.com/dbrucknr/ironbgp/issues/334) for FRR); a view
  that may be stale is marked, not repaired (DECISIONS.md ADR-010). `ironbgpd`
  does not send BMP ([#335](https://github.com/dbrucknr/ironbgp/issues/335));
- full confederation-member operation;
- live interop evidence for legacy two-byte-only peers (RFC 6793 wire handling is
  implemented and tested against hand-derived bytes, but never run against a real OLD speaker);
- route flap dampening;
- commercial router interoperability beyond the current open-source peers.

A deployment needing one of these features must treat it as a local blocking
gate. A deployment that does not use it should not be held hostage to it.

---

## Production-candidate evidence checklist

A release proposed for production should attach or link evidence for all of the
following:

- exact commit, Rust version, build profile, target, and artifact digest;
- clean unit, property, fuzz-smoke, doctest, lint, MSRV, and e2e CI;
- interoperability results for every peer implementation/version in the target
  deployment;
- configuration dry-run output;
- supported capacity envelope and the benchmark/soak workload proving it;
- management-plane exposure and authentication configuration;
- max-prefix, import/export policy, RPKI, and FIB settings;
- startup, shutdown, peer-loss, RPKI-loss, FIB-failure, and rollback drills;
- dashboards/alerts for peer state, update rate, policy rejection, FIB failure,
  event-loop latency, task health, and resource saturation;
- known deviations accepted by the operator, with owner and expiry date.

### Interoperability evidence on record

This is evidence for the "interoperability results" item above. It does not
close a gate. Peer upgrades and a green e2e suite do not establish
sustained-load, failure-recovery, upgrade, rollback, or deployment
qualification. Add newer entries above older ones, and keep older ones with the
versions they were observed with.

**Originated-route NEXT_HOP at receiving FRR 10.7.1 and BIRD 3.4.1, IPv4 and IPv6 (2026-12-03,
acceptance gate of [#280](https://github.com/dbrucknr/ironbgp/issues/280), PR
[#385](https://github.com/dbrucknr/ironbgp/pull/385))**

The receiving-router checks that #280's acceptance comment requires before it closes. #352
implemented the behaviour; this records what two receiving implementations stored.

| Item | Evidence |
|---|---|
| Revision tested | ironbgpd built from `f587ff90ad29f174c1da09c2220f9c585939353b` (`main`; the PR that adds this entry changes no daemon code), debug profile, image `ironbgp-e2e-nh280:latest` = `sha256:8a9735e93d3a912e81db6997136240ed6f91e2d324e545ac54c1eab22e479377`, selected with `IRONBGP_E2E_DAEMON_IMAGE` |
| Receivers | FRR: `ironbgp-frr-test` (`sha256:76f66e79a156…`) from `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`; runtime `FRRouting 10.7.1_git`. BIRD: `ironbgp-bird-test` (`sha256:612e7a2d5888…`), built from the `bird-3.4.1` release tarball; runtime `BIRD version 3.4.1` |
| Host | Linux 7.2.15 x86_64, Docker 29.10.1 |
| Topology | Per test, one Docker bridge with ironbgpd (AS 64512) at host `0x20` and three routers of one implementation: *preserving* (AS 64601, `0x10`), *rewriting* (AS 64602, `0x11`), *late* (AS 64603, `0x12`, peered only by `AddPeer` during the test). `0x30` is assigned to nothing and is the requested third-party next hop. IPv4: a `172.31.X.0/24` subnet (`.16`, `.17`, `.18`, `.32`, `.48`) and IPv4 sessions. IPv6: an `fd00:X::/48` subnet (`::10` … `::30`) and IPv6 sessions; `local_ipv6` is ironbgpd's own address there. All sessions single-hop eBGP, receivers passive; each session carries only its own family. The next hops are the shared subnet's addresses, as RFC 4271 §5.1.3's third-party form needs; the prefixes are RFC 5737 / RFC 3849 documentation prefixes |
| Configuration | ironbgpd: preserving peer `originated_next_hop_v4` (or `_v6`) `= "preserve"`, `export_default = "accept"`; rewriting peer default rewrite, `export_default` `"accept"` or, for the EXACT-success cases, `"reject"` until `SetExportDefault` admits it; late peer `AddPeer` with rewrite and export accepted. FRR: `no bgp ebgp-requires-policy`, `no bgp default ipv4-unicast`, one address family activated, `debug bgp updates in`. BIRD: `import all; export none;`, `debug { routes }`. Code: `tools/ironbgp-e2e/src/receiving_next_hop.rs` |
| How observed | `NEXT_HOP` from the receiver's own BGP table: `vtysh -c "show bgp ipv4\|ipv6 unicast <prefix> json"` (`paths[].nexthops[]`) and `birdc show route <prefix> protocol ironbgpd all` (`bgp_next_hop`). "Never received" from the receiver's debug log of every received prefix, checked to contain the routes that did arrive |
| Command | `IRONBGP_E2E_DAEMON_IMAGE=ironbgp-e2e-nh280:latest NEXTEST_RETRIES=0 cargo nextest run -p ironbgp-e2e --test originated_next_hop_receivers --no-fail-fast`: 12/12 passed in each of 3 runs, no retries; the 6 IPv6 tests also 5 more times, 6/6 each |

| Checklist item | Expected (source) | Observed, FRR and BIRD, IPv4 and IPv6 | Result |
|---|---|---|---|
| Default eBGP rewrite | Rewriting router holds ironbgpd's session address, `local_ipv6` for IPv6, not the requested one (checklist; RFC 4271 §5.1.3 default "SHOULD use the IP address of the interface that the speaker uses to establish the BGP connection"; RFC 4760 §3) | `0x20` (e.g. `172.31.72.32`, `fd00:9ed3::20`) | Pass, all four |
| Configured preservation | Preserving router holds the requested next hop (checklist; a configured deviation from the §5.1.3 default, ADR-018) | `0x30` (e.g. `172.31.72.48`, `fd00:9ed3::30`) | Pass, all four |
| EXACT refusal | `FAILED_PRECONDITION`; no router holds or ever received the route; `ListOriginatedRoutes` omits it (checklist) | `FAILED_PRECONDITION` naming the rewriting peer and the address it would get; not listed; absent from both routers' tables and logs while routes originated after it arrived | Pass, all four |
| EXACT preservation | Succeeds; the preserving router holds exactly the requested next hop (checklist) | Succeeds; `0x30`; listed with `next_hop_required` | Pass, all four |
| Peer-own-address protection | Never sent with the receiver's own address (RFC 4271 §5.1.3 "SHALL NOT"), with `preserve` or EXACT | `preserve`: the owner holds `0x20`, not `0x10`. EXACT: refused (`FAILED_PRECONDITION`), not listed, never received | Pass, all four |
| Suppression after a later incompatible export or session | After EXACT succeeds, a peer admitted by `SetExportDefault` and a peer added by `AddPeer` later never receive it, while they do receive routes originated before and after the change; the preserving router keeps it (checklist) | Both receive the other routes with `0x20`; neither table nor log ever has the EXACT prefix; preserving router still holds `0x30` | Pass, all four |
| Forwarding and discard at the receiver | Required only if these results back a blackhole-enforcement claim | **Not run.** No such claim is made from these results | Not run |

Qualifications:

- **Negative controls.** Three temporary daemon changes, each built as its own image and never
  committed, made the tests fail on all four receiver/family combinations. Forcing the rewrite
  (`keeps_next_hop` always false, the behaviour before #352) failed all 12: preserving routers
  held `0x20` instead of `0x30`, and EXACT requests toward a preserving peer were refused.
  Removing the required-next-hop check from export failed all 12: EXACT requests that must be
  refused were accepted, and an admitted rewriting peer received the EXACT route with `0x20`.
  Removing the peer's-own-address replacement failed the 8 tests that use it: EXACT naming the
  peer's address was accepted, and the route sent with the owner's own address never appeared
  in the owner's table, FRR's or BIRD's; the 4 suppression tests, which do not use it, passed. The
  later-session branch of the suppression test shares its checks with the export-change branch
  but was not reached separately under a control: the export-change branch fails first.
- **IPv6 link-local.** Every IPv6 next hop received was the global address alone (FRR lists no
  link-local next hop; BIRD shows one address). RFC 2545 §3 says "the link-local address shall be
  included in the Next Hop field if and only if the BGP speaker shares a common subnet with the
  entity identified by the global IPv6 address ... and the peer", which holds here. The checklist
  does not ask for it and the tests do not assert it: tracked in
  [#384](https://github.com/dbrucknr/ironbgp/issues/384).
- Without a harness wait, 5 of 8 IPv6 runs had one FRR session that did not establish: FRR resets
  an IPv6 session that arrives before its interface has a link-local address, and ironbgpd redials only after
  ConnectRetry (120 s). The harness now waits for the routers' link-local addresses; the counts
  above are with that wait.
- Not covered: iBGP peers, `next_hop_self`, multihop sessions, IPv4 routes over IPv6 transport
  ([#309](https://github.com/dbrucknr/ironbgp/issues/309)), other receiver versions, and
  per-peer readback ([#359](https://github.com/dbrucknr/ironbgp/issues/359)).

**e2e peers GoBGP 4.12.0, BIRD 3.4.1, FRR 10.7.1 (2026-12-02, PR
[#328](https://github.com/dbrucknr/ironbgp/pull/328))**

| Item | Evidence |
|---|---|
| Reviewed revision | `71e5fc690a5a871784382d6b6c800da3485bf419` (the PR head when reviewed) |
| Peers and inputs | GoBGP 4.12.0: release tarball `gobgp_4.12.0_linux_${TARGETARCH}` on `alpine:3.19@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1`, not checksum-verified. BIRD 3.4.1: built from `bird-3.4.1.tar.gz` from `bird.nic.cz`, not checksum-verified. FRR 10.7.1: `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`. Runtime versions: `gobgpd version 4.12.0`, `BIRD version 3.4.1`, `FRRouting 10.7.1_git (e7ec2a3a979c)` |
| Command | `cargo nextest run -p ironbgp-e2e --test-threads 8` (`just e2e`), with nextest's 2 e2e retries (`.config/nextest.toml`) |
| CI | [Run 46960182718](https://github.com/dbrucknr/ironbgp/actions/runs/46960182718) for `71e5fc6`, `ubuntu-26.04` x86_64, Docker 29.4.2: 168/168 passed, 1 flaky (see the subnet qualification below) |
| Local | Linux x86_64, run twice by the author: 167/168 before the BIRD 3 next-hop parser fix, then 168/168 with 1 test passing on retry. linux/arm64: images built and runtime versions checked by the reviewer; the full suite was not run there |
| CI evidence versus manual capture | CI shows that the suite's assertions hold against these images. It records no packets. These came from separate by-hand captures, which CI does not repeat: FRR 10.7.1 sends **no** NOTIFICATION on `docker stop`, only a TCP FIN (N bit exchanged, restart time 10 s); and FRR 10.7.1's OPEN shows GR flags `0xc0` (R, N) with IPv4 unicast F=0. The ironbgpd log line "session terminated uncleanly" is also written for a notification-triggered GR window, so it does not tell the two apart; the capture does. (Since #360 the line reads "session terminated — entering GR helper mode" with a `reason` field.) |
| RFC 8538 §4 (was a gap) | The non-Hard-Reset NOTIFICATION path now runs through the real binary against a scripted wire peer: `crates/ironbgpd/tests/gr_notification.rs` (#360). A Graceful Cease with "N" both ways is counted `reason="notification"`, the route is kept, and it is removed no earlier than the peer's Restart Time after the NOTIFICATION; without the peer's "N", and on a Hard Reset, it is removed at once; a TCP termination is counted `unclean`. Still no container peer sends such a NOTIFICATION, so there is no interoperability evidence for this clause |
| Qualification: subnet clash | In both runs of the final code, one test failed its first attempt at `docker network create --subnet` and passed on retry: `bird_peer_state_fields_correct` (`172.31.211.0/24`) in CI, and an FRR GR reconnect test (`172.31.191.0/24`) locally. Per-test subnets can collide across concurrent test processes, and retries hide it. Treat a pass that needed a retry as qualified until [#361](https://github.com/dbrucknr/ironbgp/issues/361) is fixed |

Earlier by-hand observations keep their original peer versions until repeated:
the Forwarding State bit table in [`crates/ironbgpd/RFC.md`](crates/ironbgpd/RFC.md)
(GoBGP 4.6.0, FRR 8.4.4, BIRD 2.0.12, observed 2026-11-28),
[`crates/ironbgpd/PERSISTENCE.md`](crates/ironbgpd/PERSISTENCE.md), and
[`crates/ironbgpd/tests/fib_table_next_hop/`](crates/ironbgpd/tests/fib_table_next_hop/README.md).

No single percentage or test count makes the daemon production ready. Readiness
is the combination of protocol evidence, a bounded supported envelope, secure
operation, recoverability, and deployment history.

---

## Maintaining this document

- Keep this file focused on release/deployment gates. Put implementation detail
  and optional feature design in [`TODO.md`](TODO.md) or `plans/`.
- A gate is closed only when both implementation and production-shaped evidence
  exist.
- If a gate is mitigated rather than fixed, record the exact supported deployment
  boundary here.
- Reassess this document before every minor release until the project reaches a
  stable production support policy.
