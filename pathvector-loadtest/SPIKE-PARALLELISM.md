# Spike: where pathvectord's multi-peer convergence time goes

Spike, not for merge. Measured 2026-12-05 on `main` at `d70855ca`, with the
head-to-head harness ([HEADTOHEAD.md](HEADTOHEAD.md)), pathvectord only. The
question: why does pathvectord use about 1.3 cores when 8 peers load full
tables, and would moving per-peer work out of the central event loop make it
converge faster?

## Answer

- **The single event loop bounds convergence.** At 8 peers it is busy for the
  whole run: 24.0 s of loop CPU in a 23.4 s run. The loop is a single task
  that tokio moves across about 6 worker threads, so no one OS thread looks
  saturated. Lock contention plays no part: only the harness's 100 ms
  `GetBestRoute` poll reads the lock.
- **Per-peer work is about 11 % of the loop at 8 peers**: building routes
  from attributes, the Adj-RIB-In insert and import policy. That is below the
  30 % bar the spike set for building option 1, so **option 1 was not
  prototyped**. Amdahl's law caps option 1 at 1.11× on 8 cores and 1.12× on
  32: 23.3 s would become about 21 s at best.
- **The shared part dominates and grows with the number of peers.** Loc-RIB
  insert with best-path selection takes 68 % of the loop and outbound
  propagation 15 %. Best-path cost per route rises with the number of
  candidates. It costs 0.21 µs per route at 1 peer and 1.32 µs at 8, which is
  why 8 peers take 20× as long as 1 peer, not 8×.
- **Kernel next-hop lookups take 22 % of the loop at 8 peers.** Best-path
  selection asks the kernel-table oracle twice per candidate on every insert.
  Each ask takes a `std::sync::RwLock` read and scans every tracked kernel
  route slot, hashing with SipHash. Results are not cached per next hop,
  though the oracle already has a generation number that would make a cache
  safe to invalidate.
- **Recommendation: don't pursue option 1.** First make the single-threaded
  path cheaper (next-hop memoisation, cached best-path keys, outbound fast
  path). These keep the 1-peer case fast. Then shard the Loc-RIB by prefix to
  use every core (design below). Amdahl's law with the measured shares gives
  sharding 5.5× on 8 cores and 10.7× on 32. A Loc-RIB-only microbenchmark
  measured 5.9× at 8 threads and 11.4× at 24.

## Baseline

`headtohead --daemons pathvectord --runs 3`, release build (jemalloc), CPU at
governor `performance`, EPP `performance`; every run started cool (within
5 °C of idle). Load average before the run was under 1.2, apart from the 1-minute
figure just after a build had finished.

| Peers | Converge, median (range) | CPU | Peak RSS | HEADTOHEAD.md (a42b6ba) |
|---|---|---|---|---|
| 1 | 1.13 s (1.04–1.14) | 1.2 s | 389 MiB | 1.15 s, 1.2 s |
| 4 | 8.14 s (1 run, profiling build) | 11.9 s | 1,167 MiB | 8.09 s, 11.5 s |
| 8 | 23.32 s (22.88–23.45) | 31.0 s | 2,264 MiB | 22.1 s, 29.4 s |

The baseline reproduces. Eight peers is about 5 % slower than the published
figure, a build that is 3 days and many merges newer. It was not
investigated further.

## Where the CPU goes

**Method.** A release build with line tables and frame pointers
(`--profile profiling`, `-C force-frame-pointers=yes`), run through the same
harness, with `perf record -F 499 -g --call-graph fp -p <pid>` attached for
the daemon's whole life. 16,379 samples at 8 peers, 6,481 at 4 and 718 at 1.
DWARF unwinding was tried first and lost almost every stack, so it was
dropped. Each sample is put in the event loop if its stack holds
`on_session_events`, `drain_and_flush` or `run_event_loop`. Stage shares are
inclusive: a sample counts for a stage when the stack holds that stage's
function. Per-thread CPU is from `/proc/<pid>/task/*/stat`, sampled every
second. The 8-peer profile run converged in 23.36 s with 32.1 s of CPU, the
same as unprofiled runs.

**Per thread (8 peers).** The process used 1.28–1.48 cores in every second
of the run. CPU was spread over 6 tokio workers, 4.8–6.5 s each, and no
worker ran above 0.6 cores in any second. The loop is one task that migrates
between workers, so per-thread CPU cannot show the serial bottleneck. The
profile can.

**Per context, as a share of all samples (8 peers)**

| Context | Share |
|---|---|
| Event loop (`on_session_events`) | 73.1 % |
| Session tasks (read, decode, FSM) | 8.0 % |
| Forwarding tasks (`forward_events`, channel send) | 2.0 % |
| Worker park and idle | 10.0 % |
| Other (runtime, timers, gRPC) | 6.9 % |

Loop samples ÷ 499 Hz give the loop's CPU time: 24.0 s against 23.4 s of
wall time at 8 peers, and 8.25 s against 8.14 s at 4. The loop is busy for
the whole run. Session decoding runs in parallel already and is small.

**Inside the loop, inclusive share of loop samples**

| Stage | 1 peer | 4 peers | 8 peers | Movable to peer tasks? |
|---|---|---|---|---|
| Route build from attributes, Adj-RIB-In insert, import policy (`process_update` minus `LocRib::insert`) | 21.5 % | 15.1 % | **11.4 %** | yes (option 1) |
| — of which import policy evaluation | | | 1.3 % | yes |
| Loc-RIB insert, total (`LocRib::insert`) | 56.1 % | 62.0 % | **67.7 %** | no, shared |
| — best-path selection (`recompute_best`) | 19.4 % | 37.4 % | 47.5 % | no |
| — kernel next-hop oracle lookups (`KernelOracle`, `RouteMirror::resolve`) | 10.4 % | 16.5 % | 21.8 % | no; cacheable |
| — next-hop dependency tracking (`ResolutionWatch::link`) | 16.6 % | 10.4 % | 8.7 % | no |
| Outbound propagation (`propagate_to_all_peers`: export, Adj-RIB-Out, `sync_advertised`) | 10.8 % | 14.3 % | **14.5 %** | no, shared |
| Rest of `on_route_update` and the batch: counters, metrics, `PeerEvent` broadcast | about 11 % | about 8 % | **6.4 %** | partly |

The allocator (jemalloc leaf frames) and the std SipHash on `IpAddr`-keyed
maps cut across these stages. They are 9.2 % and 5.0 % of the loop at
8 peers. Lock timing and tracing are under 2 %. Taking the lock does not show
in the profile.

**Per route**, from the loop's CPU time and the shares above:

| Peers | Loop µs per route | Best path | Next-hop oracle | Movable to peer tasks | Outbound |
|---|---|---|---|---|---|
| 1 | 1.10 | 0.21 | 0.11 | 0.24 | 0.12 |
| 4 | 1.90 | 0.71 | 0.31 | 0.29 | 0.27 |
| 8 | 2.78 | 1.32 | 0.61 | 0.32 | 0.40 |

The per-peer work costs a near-constant 0.24–0.32 µs per route. Best path
costs about 0.28 µs per candidate compared, and an insert compares about
(k + 1) / 2 candidates on average with k peers. Outbound costs grow with the
number of established peers. Best path and outbound make convergence
super-linear in the number of peers.

## Amdahl's law for option 1 and for sharding

The loop's critical path at 8 peers is split into p, the part a design can
parallelise, and 1 − p, the part that stays serial.

| Design | p | 8 cores | 32 cores | Limit |
|---|---|---|---|---|
| Option 1: Adj-RIB-In and policy in peer tasks | 0.114 | 1.11× | 1.12× | 1.13× |
| Shard the Loc-RIB, best path and outbound by prefix, with per-peer work in shards or peer tasks | 0.936 | 5.5× | 10.7× | 15.6× |

The sharding row leaves the 6.4 % of the loop that is per-UPDATE bookkeeping
serial, and adds no cost for coordination. It is an upper bound.

### Microbenchmark: Loc-RIB insert and best path, sharded by prefix

`cargo run --release -p pathvector-rib --example shard_scaling`
([`pathvector-rib/examples/shard_scaling.rs`](../pathvector-rib/examples/shard_scaling.rs)).
This is a microbenchmark, not the daemon. It uses a synthetic table: 8 peers
× 1.1 M /24s, each peer with about 98 % of the prefixes, its own neighboring
AS, an AS_PATH of 2–7 hops, MED on about half its routes, and its own next
hop. Peers are interleaved in chunks of 500 prefixes, as concurrent sessions
arrive. The routes are built and partitioned by prefix hash before the clock
starts. The clock covers only `LocRib::insert`, with one `LocRib` and one
thread per shard. The oracle is `AlwaysReachable`, so kernel lookups are
excluded. The machine has 8 P-cores with 2 threads each and 16 E-cores.

| Shards (threads) | 8 peers, 8.62 M routes | Speedup | 1 peer, 1.08 M routes | Speedup |
|---|---|---|---|---|
| 1 | 4.53 s | 1.00× | 0.33 s | 1.00× |
| 2 | 2.38 s | 1.90× | 0.19 s | 1.72× |
| 4 | 1.23 s | 3.70× | 0.12 s | 2.83× |
| 8 | 0.76 s | 5.94× | 0.07 s | 4.96× |
| 16 | 0.57 s | 8.00× | | |
| 24 | 0.40 s | 11.36× | | |

Medians of 3. The ranges were within 3 % at every size except the 8-peer
single shard (4.50–4.66 s). Above 8 threads the shards run on SMT siblings
and E-cores, and smaller per-shard tables fit the caches better, so the curve
is not a clean core count. A single peer also gains: sharding splits work by
prefix, not by peer. The synthetic single-shard time, 4.5 s, is well below
the daemon's 16 s of `LocRib::insert` at 8 peers. The daemon also pays for
kernel lookups, many distinct real next hops and a larger working set.

## What to do instead of option 1

### 1. Cheaper single-threaded path

These come first: they also speed up the 1-peer pilot. The savings are
estimates from profile shares, not measurements.

1. **Cache next-hop resolution per next hop and oracle generation.** This is
   22 % of the loop at 8 peers and 10 % at 1. `select_best_among` calls
   `is_resolvable_for` and `igp_metric` for every candidate on every insert.
   The real table has far fewer distinct next hops than routes, and
   `NextHopOracle::generation` plus `ResolutionWatch`'s tokens already say
   when a cached answer is stale. `is_resolvable_for` depends on the
   destination prefix, so cache the route the lookup selects and keep the
   check against the prefix itself per call.
2. **Store best-path keys with each candidate.** Store the AS_PATH length,
   the neighboring AS and the IGP metric with the candidate, so a comparison
   stops recomputing them: `path_length` and `neighboring_as` alone are 6 %
   of the loop. Also remove the two `Vec` allocations per selection. Keep
   the full RFC 4271 §9.1.2.2 grouping by neighboring AS: MED makes the
   order non-transitive, so "compare the new route with the winner only" is
   not a correct shortcut.
3. **Outbound fast path.** Outbound is 14.5 % of the loop with nothing
   exported: every best-path change runs `propagate_prefix` and
   `sync_advertised` for each established peer. Skip a peer whose export
   cannot accept anything and whose Adj-RIB-Out is empty.
4. **Hashing.** Per-UPDATE maps keyed by `IpAddr` use std SipHash (5 %). The
   RIB maps already use `ahash`.

If these deliver about what the profile suggests, the single-threaded loop
gets about 1.5× faster at 8 peers, and everything after this multiplies on
top.

### 2. Shard by prefix (design, no code)

**Shape.** There are N shard tasks. N defaults to the number of available
cores and can be configured; N = 1 is today's behaviour, with no router in
the path. Each shard owns a disjoint slice of the prefix space, chosen by a
hash of the canonical NLRI: its slice of every peer's Adj-RIB-In, the
Loc-RIB, the best table, the `ResolutionWatch`, MRAI state and Adj-RIB-Out
entries. A coordinator task keeps everything that is not per prefix: the
peer table, sessions, policies, GR, selection deferral, max-prefix and
timers. Per-peer work moves out of the loop with the prefix work (option 1
becomes part of sharding rather than a step before it). The peer's
forwarding task decodes attributes once into a shared `Arc` and splits each
UPDATE's NLRIs by shard. Each shard receives one message per UPDATE carrying
its NLRIs and the shared attributes. Peers' messages enter each shard's FIFO
in the order the router sends them.

**Ordering.** A prefix always maps to the same shard, and each peer's router
writes into the shard queues in its arrival order. So each (peer, prefix)
pair keeps its order, and a withdraw cannot overtake the announce before it.
Is that enough?

- *RFC 4271 UPDATE semantics:* yes. Withdrawal and implicit withdrawal
  (§9) act per prefix, and §9.1.2's decision process is per destination.
  Nothing in the RFC orders different prefixes of one peer against each
  other.
- *End-of-RIB and the GR stale sweep (RFC 4724 §4.2):* the EOR is a per-peer
  barrier, not a prefix. The router sends it to every shard after that
  peer's earlier UPDATEs. Each shard is FIFO, so it sees the EOR after its
  own part of everything the peer sent before it, and sweeps its slice of
  the stale set. The coordinator records "EOR received" when every shard has
  acknowledged it. The deferral wait set (§4.1) is evaluated there.
- *Peer down:* `Terminated` goes to every shard queue, behind that peer's
  last UPDATE. Each shard withdraws its slice once and acknowledges.
  `Retired` and `RemovePeer` complete only after every acknowledgement, which
  keeps "withdrawn exactly once". A peer's next session cannot start feeding
  shards before then (today's unqueued-stops rule, extended to shards).
- *Route refresh, inbound soft reconfiguration and policy reload:* the
  coordinator sends "re-import peer P with policy generation g" to every
  shard. Each re-imports its Adj-RIB-In slice. Routes that arrive later are
  judged with the newest generation the shard has seen, which is what the
  daemon does today.
- *Answering a peer's ROUTE-REFRESH and the initial dump:* this walk is per
  shard. Each shard walks its slice of the best table. The peer's pump merges
  the shards' walks, or simply sends them in turn; the RFC asks for no order.
- *GR deferral release:* a coordinator decision, broadcast to the shards,
  which then run their part of the gate-open dump.
- *Max prefix (RFC 4486):* the count is per peer across shards. Shards keep
  a per-peer atomic count of their Adj-RIB-In slice. The coordinator checks
  the sum, or each shard checks after its insert. The Cease could then fire
  a few UPDATEs late, which RFC 4486 allows. A test has to pin the rule
  down.

**Outbound.** An UPDATE wants many prefixes with one attribute set, and
those prefixes span shards. Each shard emits per-peer decisions for its own
prefixes, with attributes as shared `Arc`s, and appends them to a per-peer,
per-shard buffer. The peer's pump drains all of a peer's buffers and packs by
attribute identity. Identity does not depend on shards, so packing loses
little. Per (peer, prefix) order holds because one shard produces all of a
prefix's decisions. MRAI is per (peer, destination) and is already
shard-local.

**FIB.** Shards send best-path and null-route changes into the existing FIB
manager channel. All of a prefix's changes come from one shard, so they stay
in order. The netlink batching does not change. The kernel-table oracle is
shared read-only. It needs either the per-next-hop cache above (one per
shard) or a lock-free snapshot, because a `RwLock` read per lookup from 32
threads would contend.

**gRPC.** `GetBestRoute` hashes to one shard. `ListRoutes` and the initial
snapshot of `WatchRoutes` merge the shards' sorted walks, taking
2,048 entries per chunk as today (ADR-033). Listings are already not
atomic. `WatchRoutes` events from different shards interleave, but events for
one prefix stay in order. Peer counters are summed across shards.

**Locks.** `Arc<RwLock<DaemonState>>` splits into the coordinator's state,
behind its own lock or owned by its task, and one RIB lock per shard (or a
shard actor answering read messages). Today's bounded holds (10 ms
coalescing, 4,096-prefix walks) become per shard. A management read waits
only for the shard it touches. `pathvectord_state_lock_*` gains a shard
label.

**Memory.** Routes are not duplicated: an `Arc` lives in exactly one shard.
The overhead is per-shard map headers and load-factor slack, per-shard copies
of the next-hop dependency map (keyed by next hop, which is small), and the
queues. That should be a few MB against 2.26 GB at 8 peers. Hash tables
resize independently per shard, which avoids today's large single-table
resize pauses.

**One peer.** The extra cost is one hash per NLRI, splitting each UPDATE into
up to N messages, and a cross-thread handoff per message. Handoffs are per
UPDATE (hundreds of NLRIs), not per route, so they amortise. The
microbenchmark gets 1.7× from 2 shards with a single peer, so the pilot
should get faster, not slower. A regression test must still show it at
N = 1 and N = default.

**Riskiest parts and how to test them.**

1. *Cross-shard barriers:* EOR, peer down, GR stale sweep, selection
   deferral, policy reload, quiesce and shutdown (ADR-017 hand-over). Test
   them with a deterministic harness that runs the shards on a
   single-threaded scheduler and tries seeded interleavings. Check
   exactly-once withdrawal and acknowledgement counting.
2. *Equivalence:* compare N = 1 against N = k on the same event sequence.
   Use a proptest of random event streams (announce, withdraw, EOR,
   terminate and re-establish, policy reload, GR restart, ROUTE-REFRESH)
   applied to N = 1 and N = k. Compare per prefix the final Loc-RIB best
   routes and candidates, each Adj-RIB-In and Adj-RIB-Out, the set of FIB
   operations, and what each peer has been told. Compare the final state
   per peer and prefix, not UPDATE packing, because packing legitimately
   differs.
3. *Max prefix across shards:* pin the rule (exact or "within one UPDATE")
   with tests derived from RFC 4486 §4.
4. *Outbound packing and pacing:* the existing outbound order, pacing and
   MRAI suites must pass for N > 1. Add a test that one UPDATE's prefixes
   spread over shards still pack into few UPDATEs.
5. *Management consistency:* `ListRoutes` and `WatchRoutes` across shards,
   using the existing listing tests with N > 1.

## Known gaps in this spike

- Option 1 was not built (the gate was not met), so no before/after daemon
  numbers exist. The 4-peer row is one run of the profiling build.
- The stage shares are inclusive frame matches on frame-pointer stacks. Some
  of the standard library has no frame pointers, and a little of the loop
  (under 3 %) went unclassified.
- The microbenchmark uses synthetic routes and the `AlwaysReachable` oracle.
  It shows how the Loc-RIB step scales, not the daemon's convergence time.
- Only the harness's workload was measured: import everything, export
  nothing, loopback transport. Real export policy makes outbound a larger
  share, and sharding covers it.
