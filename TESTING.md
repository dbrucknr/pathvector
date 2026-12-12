# Testing in ironbgp

This document describes the testing philosophy, patterns, and tooling used across the
ironbgp workspace. It covers all seven test layers — unit, doc, property-based, fuzz,
snapshot, end-to-end, and dependency-inversion — and is intended as a reference for
contributors.

---

## What test should I write?

```
New pure function with a correctness invariant that should hold
for all inputs?                                 → proptest (ironbgp-types, ironbgp-policy, ironbgp-rib)

New codec encode/decode path (BGP messages)?    → fuzz target in tools/ironbgp-fuzz/
                                                  + unit test in ironbgp-session

New CLI command output format?                  → snapshot test (ratatui TestBackend + insta)

New gRPC handler or end-to-end behaviour?       → ironbgp-e2e test (Docker + GoBGP)

New DaemonClient method or CLI command?         → unit test via MockDaemonClient in crates/ironbgp/src/client_trait.rs
                                                  (no network, no daemon — just inject mock)

New Linux kernel integration?                   → unit test the validation layer cross-platform,
                                                  Linux syscall test in ironbgp-sys under
                                                  #[cfg(target_os = "linux")]

Everything else?                                → unit test in a #[cfg(test)] mod tests block
                                                  in the same file as the code being tested
```

---

## Quick Start:
1. `just e2e-images`
2. `just ci`
3. `just lint-linux`

## Philosophy

We strive for transparency and aim for perfection in terms of system reliability.

BGP is a protocol where bugs have real consequences. A routing loop, a missed community
strip, or an incorrect best-path decision can cause traffic to be misdirected or dropped
at internet scale. Testing in ironbgp reflects that seriousness:

- **Tests are not an afterthought.** Every public function has at least one unit test.
  Every module maintains close to 100% line coverage.
- **Coverage is measured, not assumed.** We use `llvm-cov` to identify uncovered lines
  after every implementation session and close gaps before moving on. The workspace
  currently targets ≥ 80% line coverage across all crates.
- **Example code is compiled.** All `# Examples` blocks in documentation are compiled
  and executed as part of `cargo test`. A documentation example that drifts from the
  actual API is caught immediately.
- **Invariants are proven, not sampled.** For correctness-critical behaviour we use
  property-based testing to verify that invariants hold across thousands of randomly
  generated inputs — not just the cases we thought to write by hand.
- **The trust boundary is fuzz-tested.** Arbitrary byte input from a remote peer is
  fed through the codec decode path to ensure no panics or memory errors are possible
  regardless of what an adversarial peer sends.
- **UIs are snapshot-tested.** The TUI dashboard render functions are verified against
  stored golden snapshots. Any change to screen layout or text is caught immediately,
  and intentional changes are reviewed and accepted before they become the new baseline.
- **Protocol behaviour is validated against real peers.** The Docker-based e2e suite
  runs `ironbgpd` and GoBGP as containers on an isolated bridge network and asserts
  on the full session and route lifecycle.
- **I/O is inverted out of business logic.** The `DaemonClient` trait separates gRPC
  I/O from command dispatch. Every CLI subcommand is unit-tested using `MockDaemonClient`
  without any network connection, giving fast, deterministic, hermetic tests for the
  entire command surface.

---

## Test layers

| Layer | What it covers | Command |
|---|---|---|
| Unit tests | Individual functions, edge cases, RFC-cited behaviour | `cargo test` |
| Doc tests | All `# Examples` blocks compiled and executed | `cargo test` |
| Property tests | Invariants over thousands of random inputs | `cargo test prop_` |
| Fuzz targets | Arbitrary bytes into the codec — no panics ever | `just fuzz-smoke` |
| Model checking (Kani) | Prefix arithmetic, IPv4 NLRI, AS number width and attribute headers, proved for every input in bounds; see [Kani proofs](#kani-proofs) | `just kani` |
| Snapshot tests | TUI render output locked to golden `.snap` files | `cargo test` |
| End-to-end tests | Full session + route lifecycle against real GoBGP | `just e2e` |
| Lab (containerlab) | Block and unblock judged at a receiving router (FRR, cEOS) and by traffic, with negative controls; see [`lab/README.md`](lab/README.md) | `just lab`, `just lab-controls` |
| Dependency inversion | CLI commands tested via `MockDaemonClient`, no network | `cargo test` |

`cargo test` examples below work as shown for a single crate or a single test
name. For the full workspace (what `just test`/`just ci`/CI itself run), use
`cargo nextest run` instead — it's dramatically faster and is the project's
standard runner; see CONTRIBUTING.md's "Why cargo-nextest" section for setup
and rationale. Doctests aren't part of that speedup (nextest doesn't run
them) and still run via a separate `cargo test --doc` step.

---

## Unit tests

Every source file contains a `#[cfg(test)] mod tests { ... }` block co-located with the
code it tests. Tests are named `test_{type}_{behaviour}`, e.g. `test_asn_is_private`,
`test_aspath_prepend_to_set_creates_new_segment`.

```sh
cargo test -p ironbgp-types
cargo test -p ironbgp-policy
cargo test                        # all crates in the workspace
```

### Ports in tests that start the daemon

Never pick a free port by binding port 0 and dropping the listener, then hand
the number to the daemon: another test or process can take it in between (about
1 run in 50 of the `replay_gate` and `restart` suites did on macOS). The
daemon binds its management port at startup and exits when it cannot, and
treats a BGP or metrics port it cannot bind as a degradation, so the failure
looks like anything but a collision. In order of preference:

1. Hand over a socket that is already bound, or have the code under test bind
   port 0 itself and ask it where it listens (`bind_bgp_listener(.., 0)`, then
   `local_addr()`).
2. For the real binary, `Site::start` in `crates/ironbgpd/tests/common/mod.rs`
   chooses the management port itself, and with `choose_bgp_port`,
   `choose_metrics_port` or `choose_health_port` those too (`start_unattended`
   for a daemon the test does not call). When the daemon's log says it could not
   bind one, it starts the daemon again on others. Read the ports back from
   the `Daemon` (`grpc_port`, `bgp_port`, `metrics_port`, `health_port`), not the `Site`.
3. For the daemon in a test process (`supervision_tests.rs`), `start_free` and
   `start_free_with` do the same from the health report.

Tests that need a port to be taken (`taken_port()`) hold the listener for the
length of the test. A port that is only to refuse connections is a
`ClosedPort`. A released free port can be bound by another socket that then
answers (#253), so on Linux `ClosedPort` holds the port bound without
listening: Linux refuses a connection to it, and no other socket can bind it.
Elsewhere it is a free port and is not reserved. macOS drops, rather than
refuses, a connection to a port that is bound and not listening (seen
2026-12-02), so holding the socket there would not make it refuse.
`harness.rs::a_closed_port_stays_closed` checks what each platform
guarantees.
`crates/ironbgpd/tests/port_retry.rs` and
`a_port_taken_before_the_daemon_binds_it_is_replaced` prove the retries by
offering ports that are held.

A retry has to be the start the test asked for. The daemon acts on files
before it binds its management port, so a failed attempt can change what the
next one finds. `Site::start` puts back the planned-restart record
(`RecordBeforeStart`, #455) and the originated-route store
(`StoreBeforeStart`) as they were before the attempt. A new file of that kind needs the same.

---

## Doc tests

All `# Examples` blocks in `///` doc comments and in `README.md` files are compiled and
run as doc tests. The `#![doc = include_str!("../README.md")]` pattern in each crate's
`lib.rs` pulls the README into the crate documentation and subjects its code blocks to
the same compilation check.

Where a doc example requires a concrete route type that is not publicly exported (e.g.
in `ironbgp-policy`), the example is marked `ignore` with a comment explaining why.

---

## Property-based tests

For behaviour that should hold across all possible inputs we use
[`proptest`](https://crates.io/crates/proptest). Property tests live in a dedicated
`src/prop_tests.rs` module within each crate, included via `#[cfg(test)] mod prop_tests;`
in `lib.rs`. Proptest generates 256 random cases per invariant by default, shrinking
failing cases to the smallest reproducing input automatically.

### `ironbgp-types`

| Invariant | Why it matters |
|---|---|
| `u32 → Asn → u32` roundtrip is lossless | Wire encoding depends on exact value preservation |
| `Asn::is_four_byte()` iff value > 65535 | Controls AS_TRANS substitution in the session layer |
| `Asn::is_private()` matches exactly the two IANA ranges | Strip-on-export must not touch public ASNs |
| `AsPath::from_sequence(asns).path_length() == asns.len()` | Path length drives best-path selection |
| `prepend(asn)` always increases `path_length` by exactly 1 | Every re-advertisement must lengthen the path by 1 |
| After `prepend(asn)`, `contains(asn)` is true | Loop detection reads back what prepend wrote |
| `prepend` on a non-empty path preserves `origin_as` | Originating AS must never change during propagation |
| `Community::from_parts(h, l).high() == h` and `.low() == l` | Bit-packing for `high:low` format must be exact |
| `Community::new(v).as_u32() == v` | Raw value preservation |
| `Community::is_well_known()` iff `high() == 0xFFFF` | Well-known community detection cannot miss or over-match |
| `LargeCommunity::from_bytes(lc.to_bytes()) == lc` | 12-byte wire roundtrip must be lossless |
| Large community fields are independent | No field bleeds into another during construction |
| `Nlri::prefix_len()` matches the construction mask | Prefix length must survive storage |
| Masked network address is contained within its own prefix | Fundamental CIDR containment property |
| A prefix always overlaps itself | Self-overlap is an axiom of prefix containment |
| `is_default_route()` iff `prefix_len == 0` | Default route identification used in policy and RIB |
| `is_host_route()` iff `prefix_len == 32` (IPv4) | Host route identification used in blackhole and loopback handling |
| `Origin::from_u8(origin.as_u8()) == Some(origin)` | Wire byte roundtrip must recover the original value |
| `Origin::from_u8(v)` is `None` for v > 2 | Parser must reject invalid origin bytes |
| `LocalPref` ordering matches underlying `u32` | Best-path selection (higher wins) must sort correctly |
| `Med` ordering matches underlying `u32` | Best-path selection (lower wins) must sort correctly |

### `ironbgp-session`

| Invariant | Why it matters |
|---|---|
| Encode → decode roundtrip for all five message types | A lossy roundtrip silently corrupts wire messages |
| `prop_decode_never_panics` over arbitrary byte inputs | Codec must not panic regardless of peer input |
| Out-of-range length fields produce errors, not panics | Malformed framing must be rejected cleanly |

### `ironbgp-policy`

| Invariant | Why it matters |
|---|---|
| Empty policy always applies the default action | The fallthrough path must never be silently wrong |
| Catch-all Accept term always accepts | `AnyCondition` must genuinely match everything |
| Catch-all Reject term always rejects | Reject is terminal with no escape |
| All-Next terms reach the default action | Fallthrough chain must terminate correctly |
| `PrependAsPath(N)` increases path length by exactly N | Loop prevention depends on accurate path length |
| `RemoveCommunity` never increases community count | A remove operation must not add communities |
| `AddCommunity` increases community count by exactly 1 | Add must be idempotent to count |
| `SetLocalPref(V)` sets local_pref to exactly V | Attribute modification must be exact |
| Community added then matched by `CommunityCondition` | Add + match must be consistent |
| Community added then removed is no longer matched | Round-trip correctness for community manipulation |
| `SetCommunities(V)` replaces the full list with exactly V | Replace must be total, not additive |
| `AnyCondition` always matches; `Not(AnyCondition)` never does | Logical combinators must be correct |
| `ActionSequence` with Accept terminates with Accept | Compound actions must respect terminal decisions |
| `prop_policy_evaluation_is_deterministic` | Same input always produces the same decision |
| `prop_first_match_wins_accept_blocks_later_reject` | A matched Accept never passes to a later Reject term |
| `prop_prefix_match_condition_v4_is_any_of_its_entries` / `_v6_` | The condition is the union of its entries, in any order |

### `ironbgp-rib`

| Invariant | Why it matters |
|---|---|
| `select_best` winner is always a key in the input candidate map | A phantom-peer winner would corrupt withdrawal tracking |
| Non-empty candidate set always returns `Some` | Spurious `None` silently drops a valid prefix from Loc-RIB |
| `select_best` is deterministic on the same input | Flapping best-path would oscillate FIB installs for a stable set |
| Winner holds highest LOCAL_PREF when all values are distinct | LOCAL_PREF is the primary inbound policy lever |
| `LocRib::is_empty()` and `len() == 0` always agree | Divergence makes capacity checks unreliable |
| `best_routes().count() == len()` after any inserts | Mismatch means a stale best or a prefix with no installed route |
| A single insert always makes `best()` `Some` for that prefix | Missing best after insert would silently black-hole traffic |
| `best_peer()` is always present in `candidates()` for that prefix | Stale best-peer pointer forwards traffic toward a withdrawn next-hop |
| After `withdraw_peer`, exclusively-owned prefixes have no best | Stale best after teardown keeps traffic flowing toward a down peer |
| `best_win_count(peer)` equals a full scan of `best_routes()` after any insert / withdraw / peer-down / reachability sequence (`prop_loc_rib_win_counts_equal_full_recount`) | `list_peers` reports it without scanning; a drifted counter would silently misreport every peer's accepted-prefix count (issue #106) |
| `AdjRibIn::insert` → `get` roundtrips exactly | Lossy insert corrupts the pre-policy store for soft reconfig |
| Second `AdjRibIn::insert` returns the displaced route | Losing the old route prevents detection of attribute changes |
| `AdjRibIn::withdraw` → `get` returns `None` | Stale entry would be re-installed by soft reconfig |
| `AdjRibOut::insert` → `get` roundtrips exactly | Lossy insert sends a different UPDATE than export policy produced |
| `AdjRibOut::withdraw` → `get` returns `None` | Stale entry suppresses the WITHDRAW the peer must receive |

### `ironbgp-sys`

`ironbgp-sys` is the sole crate in the workspace permitted to write `unsafe` code. The
TCP MD5 unsafe lives in one place — `set_md5sig_v4` in `src/tcp/linux.rs` — making it easy
to audit. The property tests cover the `TcpMd5Key` validation boundary, which is
cross-platform (they pass on macOS and Linux alike).

| Invariant | Why it matters |
|---|---|
| Every byte string of 1–80 bytes is a `TcpMd5Key`, byte for byte | RFC 2385 §2.0 leaves the key's form open; Linux stores it as binary |
| Every byte string over 80 bytes is rejected with `TooLong { len }` | `TCP_MD5SIG_MAXKEYLEN`; the kernel would return `EINVAL` |

#### Kernel FIB route identity and negative routes (issues #56, #57)

The FIB snapshot mirrors kernel routes under their full Linux identity, not just
their prefix, and uses negative routes (blackhole, unreachable, prohibit, throw) for
reachability. The domain tests in `crates/ironbgp-sys/src/fib/route/tests.rs` run on every
platform and compare the mirror against a model of the kernel's slot lists written
directly from `fib_table_insert` / `fib_table_delete` and `fib6_add_rt2node` / `fib6_del`,
and against a reference lookup written from the kernel's lookup rule:

| Invariant | Why it matters |
|---|---|
| After any sequence of adds (front/back), replaces and deletes of tracked *and* untracked (BGP, blackhole) routes, every slot holds the kernel model's routes in the kernel model's order | A backup route must not overwrite the primary, a delete must remove only the named route, and a replace must displace the route the kernel displaced, even when that is an untracked BGP alias |
| The tracked routes and every lookup equal the model's: the reference picks the exact route (longest prefix, lowest priority, lowest table, then for IPv6 the highest router preference, then kernel order) from the model's slot lists, and the outcome (`Forward` / `Reject` / `Throw` / `NoRoute`) follows from that route's `rtm_type` alone | Wrong IGP metrics and spurious (un)reachability; a negative route beneath a covering route must not fall through to it (`fib_table_lookup` returns the selected alias's `fib_props` error) |
| Each mutation reports a change exactly when the tracked routes changed | BGP churn must not wake the decision process; IGP changes must |
| Lookups do not depend on load (dump) order | Dump and incremental state must agree |
| `Ipv4Prefix`/`Ipv6Prefix` accept exactly the canonical prefixes | Same rule as the kernel's `fib_valid_key_len` |

The netlink adapter's tests (`linux.rs`, Linux only) cover decoding (route type and
`RTA_PREF` included), the tracking rule (negative routes tracked; BGP and `local`-type
routes not), `NLM_F_REPLACE` / `NLM_F_APPEND` handling and IPv6 ECMP sibling messages. Live-kernel tests in
`crates/ironbgp-sys/tests/kernel_fib_netns.rs` add and delete real routes with metrics 10
and 100 in both orders, for both families, incrementally and through the initial dump.
They also cover a static and a BGP route in one IPv6 ECMP set, an all-static ECMP set
learned from the initial dump (which reports a set only once), an all-BGP ECMP set
that must give no IGP path both live and after a dump, a check that the kernel dumps a
BGP-first mixed set with the same bytes as an all-BGP set (the reason for the inference
policy), a BGP alias prepended ahead of a static alias and then replaced, and the
re-read after a delete: a BGP-first static+BGP set learned from the dump regains its
static path once the BGP route is deleted, and a static-first set stops counting its BGP
route once the static route is deleted (both fail without the re-read). Both wait for the
re-read's result rather than for a marker route, whose notification can be applied
while the re-read is still running. The adapter's unit tests cover when a delete
triggers a re-read (only when the set's new head has an inferred protocol), how slots
are grouped into dumps, the dump request against the kernel's strict-check rules, and
applying the answer. The supervisor's fake-kernel tests cover the re-read in the event
loop: the change it signals when the delete alone changed nothing tracked, one read per
table and device for deletes already received, a stalled or failed read that keeps the
inference without blocking later notifications for longer than the dump timeout, and an
overrun met while reading ahead that leaves the set to the resynchronization. The
domain tests cover `RouteMirror::inferred_set_head` and `RouteMirror::redescribe`. For #57 they compare the oracle's
verdict with the kernel's own lookup (`RTM_GETROUTE` for one destination, as
`ip route get` sends) for each negative type beneath a covering route, its deletion,
`ip route replace <type>` over a unicast route, an initial dump with mixed metrics and a
unicast route inside a throw prefix, IPv6 router preference between negative and
unicast routes of one metric, and negative routes over link-local space; the expected
errors are `EINVAL`, `EHOSTUNREACH`, `EACCES` and `ENETUNREACH`. For #59 a burst of
notifications lost to `ENOBUFS` must be recovered by a resync. The tests run in
parallel in one namespace, so each uses its own prefixes and interfaces (prefixed
`ironbgptest`) and none adds a real default route.

#### Kernel FIB recovery after netlink loss (issue #59)

The supervisor that keeps the snapshot in step with the kernel is platform-independent
and talks to the kernel through a port (`RouteSource` / `RouteFeed`), so
`crates/ironbgp-sys/src/fib/supervisor/tests.rs` drives it on every platform with a scripted
fake kernel under paused tokio time (every backoff is exact). The fake reproduces how
each fault surfaces according to netlink(7), `net/netlink/af_netlink.c` and
`netlink-proto` 0.12: a full buffer starts a congestion episode with one `Overrun` and
then drops every notification until the reader empties the queue; a terminated
connection ends the feed; a dump can fail, stop without `NLMSG_DONE`, carry
`NLM_F_DUMP_INTR`, race a change, or skip an unchanged route the way `fib6_dump_table`
does after a tree change.

| Invariant | Why it matters |
|---|---|
| Whenever the status is `Ready`, the snapshot equals the kernel's table (proptest over any history of changes and faults, checked at every quiescent point) | `Ready` is what callers trust; it must never be claimed after a loss |
| Once faults stop, the status returns to `Ready` and the snapshot equals a fresh dump | Recovery is automatic and complete |
| An overrun, a closed connection, a failed / cut-short / interrupted / racing dump each produce the matching `DegradedCause` | Degradation is observable, with the reason |
| A cut-short dump or an attempt hit by an overrun is never installed; lookups during a resync see the previous snapshot | No partial or empty snapshot is ever visible |
| A channel that never runs dry cannot delay a finished dump, the dump deadline, or other tasks on the thread (the dump and the deadline are polled before each notification, the deadline is also checked against the clock, and the supervisor yields cooperatively) | tokio's `biased` select starves later branches, and the notification channel is outside tokio's cooperative budget |
| An overrun while a dump is pending abandons it and replaces the socket (no dump is retried on it: the fake answers `EBUSY` like `__netlink_dump_start`); a dump that never answers hits its deadline | A dump `netlink_dump` stopped with `-ENOBUFS` would otherwise block recovery forever |
| Notifications for the other family during a dump are not inconsistencies, and later ones are applied to the fresh snapshot | Exactly the changes a dump cannot show are replayed |
| Retry delays are `initial · 2ⁿ` capped at the maximum; a burst of overruns costs one resync; a quiet period resets the sequence | Bounded recovery without redumping on every transient |
| Only the first failed connect is returned to the caller | Later failures are retried, not fatal |

The detection and replay rules were checked by mutation (same-family inconsistency,
`NLM_F_DUMP_INTR`, which notifications are replayed, overruns while following, overruns
during a dump, reconnecting after abandoning a dump, the dump deadline, polling order and
cooperative yielding under a busy channel, the drain cap): removing
any one makes at least one of these tests fail. The Linux adapter tests (`linux.rs`)
cover the dump reader (complete only with `NLMSG_DONE`; `NLM_F_DUMP_INTR` on any reply; errors in `NLMSG_ERROR` and
`NLMSG_DONE`) and message classification (overrun, new/delete with header flags, other
families ignored). The live test `notifications_lost_to_enobufs_are_recovered_by_a_resync`
in `kernel_fib_netns.rs` blocks its single-threaded runtime while another thread adds
1000 routes, so the kernel really drops notifications; the snapshot must count the loss,
resync, and then equal a fresh dump. The same scenario fails against the code before the
fix.

For #266 they check that `FibWriter`'s installs and withdrawals do not depend on whether a
unicast or a null route is there, that a withdrawal leaves a static route alone, and that the
startup cleanup removes a null route left by a previous run. For #299 they check that what
`resolve_v4` / `resolve_v6` report can be installed as it stands: through an attached
subnet, a gateway, an `onlink` gateway and an IPv6 gateway, and that the kernel refuses
`NEXT_HOP` itself where it is not on a link. They also check that static and other speakers'
routes survive every write, that the writer's own route changes in place, and that exactly the
recorded routes are removed (#61). `fib::owned::tests` checks the same rules on every platform
over a model of the three kernel operations, including a stop after every operation and a
ledger that fails at random. The kernel tests also stop the writer between the record and the
kernel. `ironbgpd`'s `fib::journal` tests cover unwritable storage, failed writes, a removed
or damaged file; `tests/startup_failure.rs` (Linux) that the daemon does not start, or dial,
without a usable journal. For #300 the kernel tests check that the BGP routes listed at
startup are those of the table installed into.

`crates/ironbgpd/src/fib/kernel_tests.rs` runs the asynchronous writer itself (`FibManager` over
`FibWriter`) and reads the table with `ip route`: every pair of operations from every starting
state, written one at a time and coalesced, for both families; and that a route is installed
behind a gateway and follows it when it moves, goes and returns (#299). **CI does not run these**; they
need `iproute2` and `--test-threads=1` in a disposable namespace:

```bash
cargo test -p ironbgpd fib::kernel_tests --no-run   # prints the binary path
sudo unshare --net -- sh -c 'ip link set lo up; <binary> fib::kernel_tests --ignored --test-threads=1'
```

The platform-independent `fib::tests::coalescing` property test runs the same writer task over a
model of the `FibWrite` contract, with its turns falling at random between operations.

They are `#[ignore]`d because they need `CAP_NET_ADMIN` in a throwaway network
namespace; CI runs them with `sudo unshare --net`. Locally on Linux:

```bash
cargo test -p ironbgp-sys --test kernel_fib_netns --no-run   # prints the binary path
sudo unshare --net -- <binary> --ignored
```

or from macOS via Docker:

```bash
docker run --rm --network none --cap-add NET_ADMIN \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD":/src -w /src rust:1.88 \
  cargo test -p ironbgp-sys --test kernel_fib_netns -- --ignored
```

### Next-hop resolution: `fib_table` and `next_hop_table`

[`crates/ironbgpd/tests/fib_table_next_hop/`](crates/ironbgpd/tests/fib_table_next_hop/README.md)
runs the real daemon between BIRD peers in separate network namespaces and records what
is selected, advertised and installed for each setting of the two tables (issues #186
and #300), and checks the installed gateway (#299) and that a kill and restart touches only
the daemon's own routes, that a journal made unwritable freezes the kernel table and fails
`/readyz` until it is repaired, and that an unusable one stops startup. It needs Docker and is
not part of CI:

```bash
crates/ironbgpd/tests/fib_table_next_hop/run.sh
```

Its baseline records expected behaviour, including open gaps; read its README before
updating a row.

`ironbgpd`'s kernel tests and this lab are the end-to-end evidence for the writer and
are run by hand.

### Tests with the real daemon: a second loopback address

The tests in `crates/ironbgpd/tests/` that exchange originated routes put the peer at
`127.0.0.2`, because a peer is never sent its own address as next hop (RFC 4271
§5.1.3) and a peer at `127.0.0.1` would share the daemon's. Linux has the
address already. On macOS add it first, and again after each restart of the
machine; without it those tests fail with this command in the message:

```bash
sudo ifconfig lo0 alias 127.0.0.2 up
```

The peer there dials the daemon (`RoutePeer` in `tests/common/mod.rs`): macOS
gives a dialled loopback address to both ends of the connection, so only a
connection the peer dials has two addresses.

The GoBGP tests are ignored by default and need `gobgpd` and `gobgp`:

```bash
cargo test -p ironbgpd --test gr_restart_gobgp -- --ignored
```

---

## Fuzz testing

Property tests prove invariants hold for all *valid* inputs generated by a strategy.
Fuzz testing proves that *arbitrary* byte sequences — including ones no sane
implementation would produce — never cause a panic or memory error. These are
complementary: property tests are RFC conformance evidence; fuzz targets are the
panic-safety story for the external attack surface.

Every byte received from a peer over TCP passes through `BgpCodec::decode` →
`BgpMessage::decode`, so most targets exercise that path. Where a property can be
derived from an RFC or the design record, a target checks it with an oracle of
its own, written from the clause rather than from the code: a target that only
proves "no panic" would pass a decoder that accepts the wrong thing.

### Targets

| Target | What it covers |
|---|---|
| `session_framing` | Feeds raw `&[u8]` into `BgpCodec::decode`. If the framing layer accepts a frame, the round-trip encode → decode is also exercised. |
| `session_message` | Patches the 2-byte length field to match input length, then calls `BgpMessage::decode` directly. Drives body-parsing for all five message types regardless of framing. |
| `update_rfc7606` | An UPDATE body, decoded at both ASN widths and from internal, external and confederation neighbors. An oracle that frames the raw bytes itself judges each result against RFC 7606 §3(b), (c), (g), (h), (i), (j), §4, §5.2, §5.3 and §7 (and RFC 8092, RFC 9234 §5, RFC 4271 §6.3): which inputs must fail to decode, the least approach each malformed attribute requires, which attributes must not be kept, and when recovery must reset the session. A clean UPDATE must hold the prefixes the raw fields carry and, for each attribute whose value the oracle can state, that value as sent; it must encode to attribute flags RFC 4271 §4.3 allows and decode again to the same UPDATE. |
| `open_negotiation` | An OPEN, received in OpenSent by a session whose configuration the first byte picks, then a KEEPALIVE. The decoded OPEN must hold the fixed fields and the capabilities (codes in order; values of the length their RFCs give) that the raw bytes carry, and must round-trip; the session must refuse Hold Time 1 or 2 (RFC 4271 §6.2), a zero or (internal) own BGP Identifier (RFC 6286 §2.2), AS 0 (RFC 7607 §2), the wrong peer AS, and differing Role capabilities or, with a local Role, a peer Role that does not correspond (RFC 9234 §4.2), with an OPEN Message Error; and an OPEN that breaks none of these must establish with the negotiated Hold Time, the peer AS of RFC 6793 §4.1 and the right ASN width. |
| `originated_store` | Any bytes at the originated-route store's path, opened by the daemon's own `OriginatedStore::open` (ADR-073, #501). An oracle reads the documented format; the start must agree with it: a torn last record cut off, any other damage set aside byte for byte and a new unconfirmed file begun, never a damaged file half believed; the belief byte kept; a mark appended; and the next start reading what this one left. A flag byte makes the harness rewrite record checksums, so mutation reaches past them. |
| `fib_journal` | Any bytes at the kernel route journal's path, opened by the daemon's own `FibJournal::open` (issue #61). A refused journal is left byte for byte; an accepted one returns what a model of its `+`/`~`/`-` lines holds, is rewritten to hold exactly that, and reopens the same. |
| `prefix_text` | CIDR text as every gRPC prefix field reads it (`Nlri<A>: FromStr`). Accepted text must be an address the standard library reads and a length the family allows, and the prefix must hold that address and length, with a network address computed from them by integer arithmetic; such text with a plain decimal length must be accepted; and what is accepted must print as text read back as the same prefix. |
| `client_convert` | Decodes the bytes as every daemon response `ironbgp-client` converts and runs each conversion (`ironbgp_client::fuzzing`). A faulty or compromised daemon is untrusted input to the client. Beyond not panicking, an accepted value must be declared in the `.proto` schema and map to the variant of the same name, an extended community must be 8 octets (RFC 4360 §2) and arrive unchanged, and an address must be the one `str::parse` reads from the wire string. |

`rtr_pdu` (RTR PDUs, `ironbgp-rpki`) and `bmp_stream` (a BMP byte stream,
framed and applied as the station does, `ironbgp-bmp`) cover the other two
decoders that read bytes from another system.

`originated_store` and `fib_journal` compile daemon modules by `#[path]`, since
`ironbgpd` is a binary crate and cannot be a dependency; the fuzz crate's
`build.rs` generates the management protobuf types those modules use, as the
daemon's does, so it needs `protoc`.

Targets live in `tools/ironbgp-fuzz/fuzz_targets/`. The seed corpus committed in
`tools/ironbgp-fuzz/corpus/session_framing/` and `tools/ironbgp-fuzz/corpus/session_message/`
pre-populates one valid example of each message type so the fuzzer starts from
real message boundaries rather than discovering the `0xFF × 16` marker pattern
from scratch. `corpus/originated_store/` and `corpus/fib_journal/` hold valid
stores and journals for the same reason: a record checksum or a route line is
hard to find by mutation alone.

### Nightly requirement and the macOS PATH issue

`cargo fuzz` uses `-Zsanitizer=address`, which requires a nightly compiler. On macOS
with Rust installed via Homebrew, `cargo` is a standalone stable binary that ignores
`rust-toolchain.toml`. Two env-var tricks that look like they should work but don't:

- `CARGO=<nightly-path> cargo fuzz ...` — Homebrew's `cargo` overwrites `CARGO` before
  spawning subcommands.
- `~/.rustup/toolchains/.../bin/cargo fuzz ...` — `cargo-fuzz` hardcodes
  `Command::new("cargo")` and never reads the `CARGO` env var.

**The only lever that works is `PATH`**: if the nightly bin directory appears before
Homebrew's, the hardcoded `"cargo"` lookup resolves to nightly. The `Justfile` handles
this automatically using `rustup which --toolchain nightly cargo`.

### Running fuzz targets

Install `just` once: `cargo install just`. Then from the workspace root:

| Recipe | What it does |
|---|---|
| `just fuzz-build` | Compile all targets — fast compile check, no fuzzing |
| `just fuzz-smoke` | 60 s smoke run of every target — what CI runs |
| `just fuzz-framing` | Extended run of `session_framing` — runs until Ctrl-C |
| `just fuzz-message` | Extended run of `session_message` — runs until Ctrl-C |
| `just fuzz-rtr-pdu` | Extended run of `rtr_pdu` — runs until Ctrl-C |

The fuzzer saves new interesting inputs to `tools/ironbgp-fuzz/corpus/<target>/`.
Apart from the seed files, the corpus is not committed (see `.gitignore`); CI
caches it between runs of the fuzz job instead.

**Reproducing a crash:** inputs are saved to
`tools/ironbgp-fuzz/artifacts/<target>/crash-<hash>`, and CI uploads that directory
as the `fuzz-crashes` artifact. The `fuzz-*` recipes cannot take the file (they
`mkdir -p` their argument), so run `cargo fuzz` with nightly first on `PATH`:

```sh
PATH="$(rustup which --toolchain nightly cargo | xargs dirname):$PATH" \
  cargo fuzz run --fuzz-dir tools/ironbgp-fuzz session_framing \
  tools/ironbgp-fuzz/artifacts/session_framing/crash-<hash>
```

### Editor support (Zed)

The fuzz crate declares its own `[workspace]` (required by `cargo fuzz`) so rust-analyzer
does not index it by default. To have rust-analyzer index it, add
`"rust-analyzer.linkedProjects": ["tools/ironbgp-fuzz/Cargo.toml"]` (with the workspace's
own `Cargo.toml`) to your editor's settings.

---

## Kani proofs

Fuzzing and proptest try many inputs; a [Kani](https://model-checking.github.io/kani/)
proof covers every input within its bounds. Kani is used where the input space
is small enough to close and a single wrong case matters: an off-by-one at one
prefix length, or at one value length. The harnesses are behind `#[cfg(kani)]`
and run with `just kani` (about 2 minutes) and in CI's Kani job
(DECISIONS.md ADR-086).

| Harness | Proves, for every input in bounds | Bounds |
|---|---|---|
| `nlri_v4_length_masking_and_containment` (`ironbgp-types`) | `Nlri::new` accepts a length exactly when it is ≤ 32; `masked` clears exactly the bits past it, and is idempotent; `contains` agrees with the netmask on every address; default and host routes | every `u32` address, length byte and probe address |
| `nlri_v6_length_masking_and_containment` | The same with 128 | every `u128` address, length byte and probe address |
| `nlri_v4_overlap` | `overlaps` holds exactly when two prefixes agree on the shorter one's bits, and is symmetric | every pair of IPv4 prefixes |
| `ipv4_nlri_decodes_and_encodes_as_rfc4271_4_3` (`ironbgp-session`) | The decoder never panics, accepts exactly a length ≤ 32 with its `ceil(len/8)` octets present, consumes exactly those, clears the trailing bits; encoding gives back the same octets | every buffer of up to 6 octets |
| `as_numbers_take_the_session_width_and_as_trans_rfc6793` | A one-AS `AS_SEQUENCE` encodes at the session's width and decodes to the AS, or to `AS_TRANS` when it is not mappable on a two-octet session | every `u32` AS, both widths |
| `attribute_header_flags_and_length_rfc4271_4_3` | The flags sent keep Optional and Transitive, set Partial only for optional transitive, set Extended Length exactly when the value is over 255 octets, clear the unused bits; the length field matches and reads back | every flags octet and type code; value lengths 0, 1, 255, 256 |

The expected values are written in each harness from the RFC text or from a
plain integer netmask, never by calling the code under test. Each harness also
has `kani::cover!` checks that its interesting cases (host bits set, a
non-mappable AS, Extended Length set without being received) are reachable.

Each proof was checked against a mutant that it fails on. Four of these
mutants pass every test in the crate they are in, so these proofs are not just
repeating checks that already existed:

| Mutant | Caught by | Crate's own tests |
|---|---|---|
| `Nlri::masked` returns `self` | both `masking_and_containment` proofs | — |
| `Nlri::contains` wrong only for `/1` prefixes and for the network address itself | `nlri_v4_length_masking_and_containment` | pass (`ironbgp-types`, `-session`, `-rib`) |
| `overlaps` checks one direction only | `nlri_v4_overlap` | — |
| NLRI decode keeps the trailing bits (IPv4 and IPv6) | `ipv4_nlri_decodes...` | pass (`ironbgp-session`) |
| IPv4 NLRI length check `> 33` instead of `> 32` | `ipv4_nlri_decodes...` (slice index panic) | — |
| two-octet AS truncated instead of `AS_TRANS` | `as_numbers_take...` | — |
| Extended Length used only above 256 octets | `attribute_header...` | pass (`ironbgp-session`) |
| unused flag bits copied through | `attribute_header...` | one test fails |

A "—" means that mutant was not run against the crate's tests.

## Snapshot tests

The TUI dashboard (`crates/ironbgp/src/dashboard.rs`) renders peers and routes into a
ratatui widget tree. Snapshot testing locks the exact text output of each render
function to a golden file. If a commit accidentally changes column widths, truncates
values, or drops a row, the test fails immediately — before the change ships.

### How it works

[`insta`](https://crates.io/crates/insta) stores golden files in
`crates/ironbgp/src/snapshots/`. Each test renders a private widget function into a
`ratatui::backend::TestBackend` (an in-memory, headless terminal buffer), converts
the buffer to a string via `TestBackend`'s `Display` impl, and asserts it matches
the stored snapshot:

```rust
let output = render_to_string(80, 6, |f| {
    let area = f.area();
    render_peers(f, &state, area);
});
insta::assert_snapshot!(output);
```

The snapshot files are plain text and look exactly like the terminal output:

```
"┌ Peers ───────────────────────────────────────────────────────────────────────┐"
"│ADDRESS          REMOTE-AS  TYPE  STATE        UPTIME    RCV   ACC   ADV      │"
"│10.0.0.1         65001      eBGP  Established  01:01:01  5     4     3        │"
"│                                                                              │"
"│                                                                              │"
"└──────────────────────────────────────────────────────────────────────────────┘"
```

### The elapsed-time problem

The status bar renders `last_refresh.elapsed()` — a value that changes every
second. To make snapshots deterministic, the elapsed calculation is extracted into
a pure helper:

```rust
pub(crate) fn build_status_bar_line(
    addr: &str,
    elapsed_secs: u64,
    error: Option<&str>,
) -> Line<'static> { ... }
```

The live render path calls this with the real elapsed seconds; tests call it with
a fixed value such as `0` or `65`. The status bar branches (normal vs. error) are
covered by targeted `assert!` tests on the span content and style, not snapshots.

### Reviewing snapshot changes

When you intentionally change the dashboard layout:

1. Run `cargo test -p ironbgp` — failing tests produce `.snap.new` files alongside
   the existing `.snap` files in `crates/ironbgp/src/snapshots/`.
2. Inspect the diff to confirm the change is intentional.
3. Accept: `cargo insta review` (interactive) or rename `.snap.new` → `.snap` manually.
4. Commit both the code change and the updated `.snap` files together.

Never accept a snapshot change you haven't read. The diff is the contract.

### Snapshot coverage

| Test | What it locks |
|---|---|
| `snapshot_render_peers_empty` | Peers pane with no peers (header + empty body) |
| `snapshot_render_peers_established` | Peers pane with one eBGP established peer |
| `snapshot_render_peers_idle` | Peers pane with one iBGP idle peer (yellow state colour) |
| `snapshot_render_routes_empty` | Routes pane with no routes (header + empty body) |
| `snapshot_render_routes_with_route` | Routes pane with one route (all columns populated) |

---

## Dependency inversion

The `DaemonClient` trait in `ironbgp-client` is the seam between I/O and logic.
Any code that calls the daemon accepts `impl DaemonClient` instead of the concrete
`IronbgpClient`, which lets tests inject a `MockDaemonClient` without any network
or process dependency.

### Pattern

```rust
// Production
async fn run() -> Result<(), CliError> {
    let args = Cli::parse();
    run_with(args, |addr| IronbgpClient::connect(addr).map_err(CliError::from)).await
}

// Testable core
async fn run_with<C: DaemonClient, F: FnOnce(&str) -> Result<C, CliError>>(
    args: Cli,
    connect: F,
) -> Result<(), CliError> { ... }

// Test
async fn run_cmd(args: &[&str], mock: MockDaemonClient) -> Result<(), CliError> {
    let cli = Cli::parse_from(args);
    run_with(cli, |_addr| Ok(mock)).await
}
```

### MockDaemonClient

`MockDaemonClient` lives in `crates/ironbgp/src/client_trait.rs` under `#[cfg(test)]`.
It stores canned responses for every `DaemonClient` method and records calls for
later inspection:

```rust
let mut mock = MockDaemonClient::new();
mock.peers = vec![...];                    // canned list_peers response
mock.force_error = Some(ClientError::...); // force all methods to fail
// after run:
assert_eq!(mock.import_calls, [("10.0.0.1".to_owned(), true)]);
```

The `DashboardState::refresh` method follows the same pattern — it accepts
`&mut impl DaemonClient`, so the same mock works for dashboard tests too.

### CLI test coverage

Every subcommand is covered by at least one happy-path and one error-path test,
giving deterministic, sub-millisecond feedback for the full command surface without
spinning up a daemon:

| Area | Tests |
|---|---|
| `peer list` | empty, with peers, propagates error |
| `peer get` | found, not found, invalid IP |
| `route list` | empty, with routes, peer filter, invalid peer filter |
| `route best` | found, not found |
| `route candidates` | empty, with results |
| `policy set-import` | accept, reject |
| `policy set-export` | accept, reject |

---

## End-to-end tests

Unit tests and property tests verify *internal consistency* — roundtrips, invariants,
and RFC-cited edge cases. They cannot catch interoperability bugs: if both sides of a
`tests/transport.rs` session share the same codec bug, they will silently agree.

The `ironbgp-e2e` crate closes this gap by running `ironbgpd` and GoBGP as Docker
containers on an isolated bridge network, then asserting on the full session and route
lifecycle through the `IronbgpClient` management API.

### Why Docker for both daemons

GoBGP only ships Linux binaries — there are no macOS prebuilts. Running both services in
containers means the suite works identically on macOS and Linux without any native
dependency installation. More importantly, BGP (port 179) stays container-to-container
on the Docker bridge network. The macOS Docker Desktop TCP proxy only intercepts
host→container connections; container-to-container traffic goes through the Linux kernel
bridge directly, which is what allows the handshake to complete on macOS.

### Architecture

```
  ┌──────────────────────────────────────────────────────────────┐
  │  Test process (host)                                          │
  │                                                               │
  │  ironbgp-e2e crate                                            │
  │    │                                                          │
  │    ├── IronbgpClient ────── gRPC (HTTP/2) ──────────────┐    │
  │    │     localhost:<dynamic host port>                   │    │
  │    │                                                     │    │
  │    └── testcontainers-rs ── docker exec (gobgp CLI) ─┐  │    │
  │                                                       │  │    │
  └───────────────────────────────────────────────────────┼──┼────┘
                                                          │  │
  ┌── Docker bridge network (per-test) ──────────────────▼──▼────┐
  │                                                               │
  │  gobgpd container              ironbgpd container             │
  │  image: ironbgp-gobgpd-test image: ironbgp-e2e             │
  │                                                               │
  │    ◄────── BGP session (port 179, container-to-container) ──► │
  │                                                               │
  └───────────────────────────────────────────────────────────────┘
```

Each `Harness::new()` creates a fresh `docker network create` with a unique name, removed
on `Drop`, giving complete isolation between tests. The harness calls `docker inspect`
to obtain the `gobgpd` container's bridge IP (required because `PeerConfig.address` is
`Ipv4Addr`, not a hostname), then writes a per-test `ironbgpd.toml` bind-mounted into
the `ironbgpd` container. Routes are injected via `docker exec <id> gobgp global rib add`.

### Docker images

| Image | Built from | Purpose |
|---|---|---|
| `ironbgp-gobgpd-test` | `tools/ironbgp-e2e/Dockerfile` | GoBGP 4.12.0 on Alpine; includes `gobgp` CLI |
| `ironbgp-bird-test` | `tools/ironbgp-e2e/Dockerfile.bird` | BIRD 3.4.1, built from the release tarball; includes `birdc` |
| `ironbgp-frr-test` | `tools/ironbgp-e2e/Dockerfile.frr` | FRR 10.7.1, FRR's official image with `bgpd` enabled; includes `vtysh` |
| `ironbgp-e2e` | `tools/ironbgp-e2e/Dockerfile.ironbgpd` | Multi-stage Rust build; debian:bookworm-slim runtime |

The mock peers (`ironbgp-mock-*-test`) are built from stages of
`Dockerfile.ironbgpd`. Every image is tagged `latest` unless
`IRONBGP_E2E_IMAGE_TAG` names another tag. The Justfile's image recipes and the
harness both read it, so `IRONBGP_E2E_IMAGE_TAG=lane-x just e2e-images` builds
the images that a test run with `IRONBGP_E2E_IMAGE_TAG=lane-x` starts. Use a tag
of your own whenever another checkout may run e2e on the same Docker host: the
`latest` tags are shared, and a rebuild from another branch makes your run test
that branch's binary (TESTING_LESSONS.md, entry 20). Each image also has a
variable of its own (`IRONBGP_E2E_DAEMON_IMAGE`, `IRONBGP_E2E_MOCK_BGP_ATTR_PEER_IMAGE`,
… listed in `tools/ironbgp-e2e/src/images.rs`). Each test logs the image ID it
resolved for every image (`ironbgp-e2e: image <name:tag> is sha256:…`), and
`just e2e-image-ids` prints them, so a report can name the builds it ran. See
[docs/src/commands/e2e.md](docs/src/commands/e2e.md#against-images-of-your-own).

All are Linux/arm64 on Apple Silicon and Linux/amd64 on x86 CI runners. The GoBGP
version is pinned in the `Justfile` (`gobgp-version := "4.12.0"`) and in
`.github/workflows/ci.yml`. The BIRD and FRR versions are the `BIRD_VERSION` and
`FRR_VERSION` build arguments in their Dockerfiles; override one to run the suite
against another release.

> **After changing ironbgpd source code, always rebuild the image before running
> e2e tests.** The image embeds the compiled binary; `just e2e` does this automatically.
> Running tests against a stale image is the most common source of confusing failures —
> a `serde(default)` field added to config will be silently ignored by an old binary.

### Running the suite

**Prerequisite: Docker must be running.**

```sh
# Build both images, then run all e2e tests serially.
just e2e
```

To run a single test:

```sh
just e2e-images
cargo test -p ironbgp-e2e -- --test-threads=1 announced_route_appears_in_rib
```

To start the compose environment for manual inspection:

```sh
just e2e-up    # start gobgpd + ironbgpd in the background
just e2e-logs  # stream logs
just e2e-down  # stop and clean up
```

### Scenario coverage

#### Session (`session.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `session_reaches_established` | RFC 4271 §8 | OPEN + KEEPALIVE exchange succeeds end-to-end |
| `peer_state_fields_correct_after_established` | RFC 4271 §8 | AS numbers, peer type, hold-time populated correctly |
| `list_peers_includes_gobgp_peer` | RFC 4271 §8 | Management API reflects live session state |
| `wait_for_established_respects_deadline` | — | Test harness deadline fires correctly |
| `wait_for_route_respects_deadline` | — | Route polling helper respects deadline |
| `wait_for_route_withdrawn_respects_deadline` | — | Withdrawal polling helper respects deadline |

#### Routes (`routes.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `announced_route_appears_in_rib` | RFC 4271 §9.2 | IPv4 UPDATE received and installed in Loc-RIB with correct attributes |
| `withdrawn_route_removed_from_rib` | RFC 4271 §9.3 | IPv4 WITHDRAW removes route from Loc-RIB |
| `multiple_routes_all_installed` | RFC 4271 §9.2 | Multiple prefixes handled correctly; `list_routes` returns all |
| `partial_withdrawal_leaves_others_intact` | RFC 4271 §9.3 | Withdraw of one prefix does not disturb others |
| `list_candidates_returns_peer_route` | RFC 4271 §9.1 | Candidate map populated; `list_candidates` API works |
| `unknown_prefix_returns_none` | RFC 4271 §9.1 | `get_best_route` returns `None` for absent prefix |
| `announced_v6_route_appears_in_rib` | RFC 4760 | IPv6 MP_REACH_NLRI UPDATE installed in `loc_rib_v6` |
| `withdrawn_v6_route_removed_from_rib` | RFC 4760 | IPv6 MP_UNREACH_NLRI removes route from `loc_rib_v6` |

#### Policy (`policy.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `no_import_policy_rejects_ebgp_prefix` | RFC 8212 §4 | eBGP default-reject: no import policy → route blocked |
| `explicit_import_accept_installs_ebgp_prefix` | RFC 8212 | Positive control: explicit accept → route installed |
| `no_export_policy_suppresses_advertisement_to_peer` | RFC 8212 §4 | eBGP default-reject: no export policy → route not forwarded |
| `explicit_export_accept_propagates_to_sink` | RFC 8212 | Positive control: explicit accept → route forwarded to sink |
| `soft_reconfig_import_accept_installs_route` | — | Runtime `SetImportDefault(Accept)` installs routes without session teardown |
| `soft_reconfig_export_accept_propagates_to_sink` | — | Runtime `SetExportDefault(Accept)` propagates routes to sink without session teardown |
| `import_default_v6_reject_blocks_ipv6_allows_ipv4` | — | `import_default_v6 = "reject"` blocks IPv6 while `import_default = "accept"` admits IPv4 from the same peer |

#### Authentication (`auth.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `md5_matching_key_session_establishes` | RFC 2385 §2.0 | Matching `md5_password` on both sides → BGP session reaches Established; **CI-only** |
| `md5_key_mismatch_session_never_establishes` | RFC 2385 §2.0 | Mismatched keys → session cannot establish; **CI-only** |
| `md5_inbound_matching_key_session_establishes` | RFC 2385 §2.0, RFC 5925 §8 | GoBGP dials ironbgpd's listener with the shared key while ironbgpd's own dial goes nowhere → Established, so the inbound path works with MD5 (issue #66); **CI-only** |
| `md5_inbound_unsigned_peer_never_establishes` | RFC 2385 §2.0, RFC 5925 §8 | GoBGP dials without a key → the listener's kernel drops the SYN and the session never establishes. Before #66 this established unauthenticated; **CI-only** |
| `md5_inbound_wrong_key_never_establishes` | RFC 2385 §2.0 | GoBGP dials with the wrong key → never establishes; **CI-only** |

> **CI-only gate on all MD5 tests.** TCP MD5SIG is enforced by the Linux kernel. Docker
> Desktop on macOS runs a `LinuxKit` kernel built with `# CONFIG_TCP_MD5SIG is not set`,
> where `setsockopt(TCP_MD5SIG)` fails with `ENOPROTOOPT`. Since issue #58, ironbgpd
> reports that as "cannot enforce" and, with the default `tcp_md5_enforcement =
> "required"`, refuses to connect — so the positive test cannot establish there, and the
> negative one would pass for the wrong reason. Both are gated on the `CI` environment
> variable, which GitHub Actions sets on native Linux runners where TCP MD5 is compiled in.
> Kernel-level enforcement itself is also proven without Docker by
> `crates/ironbgp-sys/tests/tcp_md5_loopback.rs` (below).

#### Outbound propagation (`outbound.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `announced_route_propagates_to_sink` | RFC 4271 §9.2 | Route accepted from source → re-advertised to sink peer |
| `multiple_routes_all_propagate_to_sink` | RFC 4271 §9.2 | Multiple prefixes each forwarded |
| `withdrawn_route_removed_from_sink` | RFC 4271 §9.3 | Withdrawal from source → WITHDRAW sent to sink |
| `source_route_visible_in_ironbgpd_rib` | RFC 4271 §9.2 | Intermediate Loc-RIB correctly populated in two-peer topology |
| `originated_v6_route_propagates_to_gobgp` | RFC 4760 | IPv6 origination → MP_REACH_NLRI forwarded to GoBGP |

#### Origination (`origination.rs`)

| Test | RFC | What it proves |
|---|---|---|
| `originated_route_appears_in_rib` | RFC 4271 §9.2 | Originated route injected via gRPC appears in Loc-RIB |
| `originated_route_propagates_to_gobgp` | RFC 4271 §9.2 | Originated route forwarded to established eBGP peer |
| `withdrawn_originated_route_removed_from_rib` | RFC 4271 §9.3 | Withdrawal removes originated route from Loc-RIB |
| `withdrawn_originated_route_removed_from_gobgp` | RFC 4271 §9.3 | Withdrawal sends WITHDRAW to peer; GoBGP removes it |
| `batch_originate_all_propagate` | RFC 4271 §9.2 | Batch origination: all prefixes forwarded in one or more UPDATEs |
| `list_originated_routes_tracks_state` | — | `list_originated_routes` gRPC reflects current originated set |
| `re_originate_same_prefix_replaces_route` | RFC 4271 §9.2 | Re-originating a prefix updates attributes and re-advertises |
| `originated_route_has_correct_attributes` | RFC 4271 §5 | ORIGIN, NEXT_HOP, AS_PATH, LOCAL_PREF set correctly |
| `withdraw_then_reoriginate_reappears_in_gobgp` | RFC 4271 §9.2 | Withdraw → re-originate sends a fresh UPDATE (not suppressed) |
| `withdraw_nonexistent_is_noop` | — | Withdrawing an unknown prefix does not panic or corrupt state |
| `batch_withdraw_removes_specified_prefixes` | RFC 4271 §9.3 | Batch withdrawal removes exactly the specified set |
| `originated_route_with_blackhole_community_propagates` | RFC 7999 | BLACKHOLE-tagged route forwarded to peers that accept it |
| `originated_and_peer_routes_coexist` | RFC 4271 §9.2 | Local originated routes and peer-received routes coexist correctly |

#### Originated next hop at receiving routers (`originated_next_hop_receivers.rs`)

The acceptance checks of #280, each run against FRR and BIRD, IPv4 and IPv6 (12 tests). One
ironbgpd and three routers of one kind share a subnet; one router preserves originated next
hops, one rewrites, one becomes a peer only later (`ironbgp_e2e::receiving_next_hop`). Each
check reads the `NEXT_HOP` from the router's own BGP table, and asks the router's log whether a
withheld prefix was ever received. Results are recorded in `PRODUCTION_READINESS.md`. Set
`IRONBGP_E2E_DAEMON_IMAGE` to run them against another ironbgpd image.

| Test | Rule | What it proves |
|---|---|---|
| `*_rewrite_preserve_and_refusal` | RFC 4271 §5.1.3, RFC 4760 §3, RFC 2545 §3 | An exact request a rewriting peer would get with another next hop fails with `FAILED_PRECONDITION`, is not listed and reaches no router. A default request reaches the rewriting router with ironbgpd's session address (`local_ipv6` for IPv6) and the preserving router with the requested address. A request naming the preserving router's own address reaches it with ironbgpd's address |
| `*_exact_preservation_and_own_address` | RFC 4271 §5.1.3 (`SHALL NOT`) | An exact request naming the only admitted peer's own address is refused and reaches nothing; an exact request for another address succeeds and the preserving router holds exactly it |
| `*_exact_withheld_after_later_export_and_session` | ADR-018; RFC 4271 §5.1.3 | After an exact route is accepted, an export change and a later session that would send it with ironbgpd's address never deliver it, while routes originated before and after the changes do. The preserving router keeps the exact next hop |

#### Next-hop eligibility and blocked routes (`next_hop_eligibility.rs`, `fib.rs`)

Both run the daemon with `CAP_NET_ADMIN` and add routes inside its container.

| Test | Rule | What it proves |
|---|---|---|
| `an_originated_route_that_would_resolve_itself_is_not_advertised` | RFC 4271 §9.1.2, §9.1.2.1 | Originating it succeeds and it stays listed, but it is not selected and the peer is not sent it, while routes with the same next hop are. IPv4 only: an IPv6 request's next hop is not used |
| `an_originated_route_installed_beside_the_resolving_table_is_advertised` | RFC 4271 §3.2, §9.1.2 (applying them to two Linux tables is an interpretation) | With `fib_table` apart from `next_hop_table`, the same origination is selected, advertised and listed |
| `kernel_route_changes_withdraw_and_resend_the_routes_whose_next_hop_they_touch` | RFC 4271 §9.1.2, §9.1.2.1; ADR-034 | A route added and removed elsewhere leaves the originated route at the peer; a more specific blackhole over its next hop, and the removal of the route resolving it, withdraw it; undoing either sends it again. Run against an image whose next-hop token never changes, it fails (negative control, #421) |
| `a_blocked_route_fails_readyz_until_the_other_route_is_gone` | `crates/ironbgpd/README.md`, "Routes the daemon did not add"; RFC 4271 §3.2 | A learned route held off by another source's route makes `/readyz` 503 (`kernel_fib_routes_not_applied`) and leaves that route alone; once it is removed the BGP route installs and `/readyz` recovers in the same process |

#### Replay hold with kernel installs (`replay_fib.rs`)

`replay_timeout` with `fib_table = 100` and `next_hop_table = 254`, `CAP_NET_ADMIN`, and two iBGP
GoBGP peers: one the daemon has to dial and one that dials it.

| Test | Rule | What it proves |
|---|---|---|
| `held_replay_follows_the_kernel_and_a_learned_route_uses_the_current_next_hop` | RFC 4271 §8.2.2, §9.1.2, §9.1.2.1; `crates/ironbgpd/README.md`, "Kernel routing tables" | While held, neither peer receives a BGP message. Next-hop changes made during the hold decide what is sent: at End-of-RIB each peer holds exactly the replayed routes that resolve then. A route learned afterwards is installed into table 100 alone, by the gateway and interface that resolve its next hop then, not those at startup. Asserts nothing about originated routes in the kernel (#280) |

### Protocol validation notes

These are lessons from the initial GoBGP interoperability validation (2026-05-31) that
are worth recording even though the Docker suite now handles automated testing.

| Symptom | Cause | Fix applied |
|---|---|---|
| NOTIFICATION Code 2 Subcode 3 (Bad BGP Identifier) | `bgp_id` in `127.0.0.0/8` — GoBGP rejects loopback BGP IDs | Use a non-loopback address, e.g. `10.0.0.2` |
| Session drops on first UPDATE | `FourByteAsn` capability omitted — GoBGP sends 2-byte AS_PATH, decoder reads 4 bytes per ASN | Added `Capability::FourByteAsn(local_as)` to `SessionConfig::capabilities` |
| Repeated self-connection NOTIFICATIONs | GoBGP dials its own listener without `passive-mode` | Set `passive-mode = true` in GoBGP neighbor transport config |

---

## TCP MD5 authentication safety (`ironbgp-sys`)

RFC 2385 (TCP MD5) is a security feature. We hold it to a higher standard than ordinary
protocol code: the same bug that accepts a wrong key — or reports a key as installed when
it is not — would silently let a spoofed session through. This section documents every
layer of assurance applied to `install_tcp_md5_key` / `remove_tcp_md5_key` and to the
session's enforcement policy.

### Isolation

All `unsafe` code in the workspace lives in `ironbgp-sys` and nowhere else. Every
other crate, including `ironbgpd`, inherits `unsafe_code = "forbid"` from the
workspace `Cargo.toml`. For TCP MD5 the unsafe surface is one ~60-line function,
`set_md5sig_v4` in `crates/ironbgp-sys/src/tcp/linux.rs`. It takes the socket as a
`BorrowedFd`, so an invalid descriptor cannot be passed in.

The kernel struct (`tcp_md5sig`) is defined locally as `#[repr(C)] struct TcpMd5Sig`
rather than using `libc::tcp_md5sig`, because `libc::tcp_md5sig` is not exposed on all
Linux target architectures in all `libc` versions. Its middle bytes encode
`tcpm_keylen` correctly on little-endian targets only; issue #60 tracks mirroring the
UAPI exactly.

### Layers

| Layer | What it checks | Test |
|---|---|---|
| Key type | Empty key rejected — Linux reads zero `tcpm_keylen` as delete (`tcp_v4_parse_md5_keys` → `tcp_md5_do_del`) | `empty_key_is_rejected`, `test_md5_password_empty_is_rejected`, `boundaries_are_0_1_80_and_81_bytes`, `peer_add_rejects_empty_md5_password` |
| Key type | Over 80 bytes rejected (`TCP_MD5SIG_MAXKEYLEN`) | `key_longer_than_80_bytes_is_rejected`, `prop_over_80_bytes_is_rejected`, `test_md5_password_over_80_bytes_is_rejected`, `test_add_peer_rejects_md5_password_over_80_bytes` |
| Key type | 1–80 arbitrary bytes accepted; `Debug` redacts the key | `prop_any_1_to_80_bytes_is_a_key`, `debug_output_redacts_the_key` |
| Password type | 0, 1, 80 and 81 bytes; multi-byte characters count as bytes; every valid password converts to the same key bytes | `boundaries_are_0_1_80_and_81_bytes`, `multi_byte_characters_count_as_their_utf8_bytes`, `prop_every_md5_password_is_a_key` |
| Password secrecy | No `Debug` form depends on the password: the type, `AddPeerParams`, and `AddPeerRequest` on both sides (issue #118) | `prop_debug_never_depends_on_the_password`, `prop_debug_output_does_not_depend_on_the_key`, `prop_add_peer_request_sends_but_never_prints_the_password`, `prop_add_peer_request_debug_never_depends_on_the_password` |
| Password secrecy | No error quotes the password: constructor, serde (TOML and JSON), CLI, gRPC | `error_messages_never_contain_the_rejected_value`, `errors_never_quote_the_input`, `invalid_passwords_are_rejected_without_being_echoed`, `peer_add_over_long_md5_password_is_not_echoed`, `test_add_peer_rejects_md5_password_over_80_bytes` |
| Password round trip | The server receives it byte for byte; TOML and JSON round trips keep it | `the_server_receives_the_password_unchanged`, `prop_round_trips_through_toml_and_json`, `parameters_round_trip_with_the_password_in_clear_text` |
| Adapter | `ENOPROTOOPT`/`EOPNOTSUPP` → `Unsupported(Kernel)`, other errnos → `Os` | `enoprotoopt_and_eopnotsupp_mean_unsupported`, `other_errnos_are_os_errors` |
| Adapter | Non-Linux → `Unsupported(Platform)`; IPv6 → `Unsupported(Ipv6Peer)` | `non_linux_reports_platform_unsupported`, `ipv6_peer_reports_unsupported` |
| Live kernel (any Linux) | Install/remove either succeed or both report `Unsupported(Kernel)` | `unsupported_kernel_is_never_reported_as_enforced` |
| Live kernel (CI) | Matching keys connect and exchange data | `matching_keys_connect_and_exchange_data` |
| Live kernel (CI) | Unsigned / wrong-key / unexpectedly signed SYNs dropped without reply | `unsigned_client_cannot_reach_keyed_listener`, `wrong_key_cannot_connect`, `signed_client_cannot_reach_unkeyed_listener` |
| Live kernel (CI) | Re-install replaces the key; removal stops enforcement; second removal → `NotFound` | `reinstalling_replaces_the_key`, `removing_the_key_stops_enforcement` |
| Session policy | `Required` (default) + unenforceable → error, no SYN sent | `required_key_that_cannot_be_enforced_is_an_error`, `required_but_unenforceable_never_connects` |
| Session policy | `BestEffort` → `Unenforced(reason)` + warning; never hides `Os` errors | `best_effort_reports_unenforced_with_reason`, `best_effort_connects_when_unenforceable`, `best_effort_does_not_hide_os_errors` |
| Session policy | A spawned session whose required key is unenforceable logs peer and reason | `required_md5_failure_is_logged_by_running_session` |
| Config / sidecar | Parse errors never print a password (syntax error, over-length, bare value) | `test_config_errors_do_not_reveal_md5_password`, `an_unparseable_sidecar_error_does_not_reveal_passwords`, `a_refused_entry_does_not_reveal_its_password` |
| Config / sidecar | A corrupt, newer, empty or partly invalid sidecar is refused, stops the start and is never overwritten | `damaged_text_is_refused`, `damaged_policy_entries_are_refused`, `a_newer_version_is_refused_as_newer`, `one_invalid_entry_refuses_the_sidecar`, `an_unusable_sidecar_is_never_overwritten`, `a_damaged_or_newer_sidecar_stops_the_start` |
| Config / sidecar | The unversioned format loads and is migrated by the next write; earlier readers still find the peers; a new peer field forces a version decision | `the_unversioned_format_is_read`, `the_next_write_migrates_an_unversioned_sidecar`, `a_reader_that_predates_versions_still_finds_the_peers`, `a_new_peer_field_needs_a_new_format_version` |
| Config / sidecar | Writes flush the file, rename, then flush the directory; a failed or interrupted write leaves what was saved; one writer at a time | `replace_flushes_the_contents_then_renames_then_flushes_the_directory`, `a_failure_before_the_rename_leaves_the_old_file_and_no_tmp`, `an_interrupted_write_keeps_the_previous_peers`, `a_failed_write_leaves_what_was_saved`, `there_is_one_writer_at_a_time` |
| Config / sidecar | `ironbgpd sidecar check` / `export` / `restore` | `persistence::cli::tests`, `an_exported_backup_restores_the_dynamic_peers` |
| Stored policy | Saved before acknowledged; reject wins when the definition changed, per family; failed writes change nothing; cleared and removed with a dynamic peer; kept for a config-file peer | `persistence::policy::tests`, `daemon::policy_store::tests`, `an_acknowledged_restriction_survives_a_restart`, `a_restriction_that_cannot_be_saved_fails_the_call`, `a_config_file_restriction_added_later_wins_over_a_stored_permission` |
| Restart (real binary) | Each row of the matrix in `crates/ironbgpd/PERSISTENCE.md`: peers, policy, originated routes and instance ID, max-prefix latch | `crates/ironbgpd/tests/restart.rs` |
| Reconcile (real binary) | The level-triggered loop, judged by what a peer receives: replacement, withdrawal, missed changes, a lost response, a restart mid-pass, an inventory over 4 MiB | `crates/ironbgpd/tests/reconcile.rs` |
| Inventory | Both families, as originated, paged; a restart between pages restarts the listing | `the_inventory_returns_originated_routes_faithfully_in_pages`, `crates/ironbgp-client/tests/originated_pages.rs` |
| Restart at a GR peer (needs `gobgpd`; ignored by default, not run in CI) | Retention while down, removal on return, partial and full replay, Restart Time expiry | `crates/ironbgpd/tests/gr_restart_gobgp.rs` |
| Daemon wiring | Key and policy reach static and dynamic sessions | `build_daemon_md5_password_reaches_session_config`, `build_daemon_best_effort_md5_reaches_session_config`, `add_peer_wires_md5_key_and_enforcement_into_session_config` |
| Listener (fake port) | Keys installed before `listen()`; per address family; add / rotate / remove on the live socket; same key again is a no-op | `key_configured_before_bind_is_installed_before_listen`, `listener_installs_only_its_own_family`, `rotation_installs_the_new_key_and_replaces_the_socket`, `removing_an_installed_key_takes_it_off_the_socket`, `setting_the_same_key_again_is_a_no_op` |
| Listener (fake port) | Connection queued before a key change is closed, not handed over; a key installed while listening makes the listener replace its socket, with every key installed before the new `listen()`; the per-family unsettled counter matches a scan through every transition | `connection_queued_before_a_new_key_is_rejected`, `key_change_replaces_the_socket_with_keys_installed_before_listen`, `unsettled_count_follows_every_transition` |
| Listener / daemon (fake port) | A connection screened before its peer's key was set is never used: buffered ones are re-checked when handed over, and the daemon re-checks after the session lookup | `buffered_connection_is_dropped_when_its_peer_gains_a_key`, `buffered_connection_is_dropped_when_its_peers_key_is_refused`, `accepted_connection_stops_being_current_when_its_peer_gains_a_key`, `connection_accepted_before_add_peer_is_not_routed_to_the_new_session` |
| Listener (fake port) | Required + unenforceable, or any OS error → peer's connections closed; best-effort → admitted with a warning | `required_key_that_cannot_be_enforced_rejects_the_peer`, `set_peer_reports_a_required_key_it_cannot_enforce`, `os_error_rejects_even_a_best_effort_peer`, `best_effort_key_that_cannot_be_enforced_admits_unauthenticated` |
| Listener live kernel (CI) | Static, added, rotated and removed keys enforced on inbound connections; pre-key connection closed | `static_key_admits_only_the_matching_key`, `dynamically_added_key_is_enforced`, `rotated_key_replaces_the_old_one`, `removed_key_is_no_longer_enforced`, `connection_completed_before_a_dynamic_key_is_rejected` |
| Listener live (host without MD5) | Required key → handshake completes but the connection is closed, never handed over | `required_key_on_a_host_without_md5_rejects_the_peer` |
| Daemon listener wiring | `AddPeer` installs the key before inbound is routed; `RemovePeer` removes it; unenforceable key keeps inbound away from the session; static and dynamic peers live | `add_peer_installs_listener_key_before_routing_inbound`, `remove_peer_removes_the_listener_key`, `add_peer_with_unenforceable_required_key_refuses_inbound`, `static_peer_inbound_requires_the_key`, `dynamic_peer_inbound_requires_the_key_until_removed` |
| E2E interop (CI) | Matching keys → Established against GoBGP; mismatch never establishes | `md5_matching_key_session_establishes`, `md5_key_mismatch_session_never_establishes` |
| E2E interop, inbound only (CI) | GoBGP dialing ironbgpd's listener: matching key establishes; unsigned or wrong key never does | `md5_inbound_matching_key_session_establishes`, `md5_inbound_unsigned_peer_never_establishes`, `md5_inbound_wrong_key_never_establishes` |

The live-kernel tests are in `crates/ironbgp-sys/tests/tcp_md5_loopback.rs`,
`crates/ironbgp-session/tests/listener_md5_loopback.rs` and ironbgpd's
`daemon::listener_md5_tests`, and run over loopback with no privileges. On a kernel without `CONFIG_TCP_MD5SIG` they check the
`Unsupported` report and skip; when `CI` is set they fail instead, so CI cannot pass
without proving enforcement.

### Platform behaviour

| Platform | `install_tcp_md5_key` | Enforcement | Session and listener (default `required`) |
|---|---|---|---|
| Linux with `CONFIG_TCP_MD5SIG` | `Ok(())` (no capability needed) | Kernel signs and verifies every segment | Connects; the listener's kernel drops the peer's unsigned and wrong-key SYNs |
| Linux without it (Docker Desktop `LinuxKit`) | `Err(Unsupported(Kernel { errno: ENOPROTOOPT }))` | None | Refuses to connect and closes the peer's inbound connections; `best-effort` connects and accepts unauthenticated with a warning |
| macOS / other | `Err(Unsupported(Platform))` | None | Same as above |
| IPv6 peer (any OS) | `Err(Unsupported(Ipv6Peer))` | None | Same as above |

---

## Coverage measurement

We use `cargo-llvm-cov` to measure line and branch coverage.

```sh
# Install once
cargo install cargo-llvm-cov

# Run with line coverage report
cargo llvm-cov --workspace

# Identify uncovered lines in a specific crate
cargo llvm-cov -p ironbgp-policy --show-missing-lines
```

**Current coverage (approximate, measured on M2 Max):**

| Crate | Lines |
|---|---|
| `ironbgp-types` | ≈ 95% |
| `ironbgp-session` | ≈ 90% |
| `ironbgp-policy` | ≈ 95% |
| `ironbgp-rib` | ≈ 90% |
| `ironbgp-sys` | ≈ 85% |
| `ironbgp-client` | ≈ 75% |
| `ironbgp` (CLI) | ≈ 80% |

**Deliberately uncovered:**
- `crates/ironbgpd/src/main.rs` — binary entry point; cannot call `main` in unit tests.
- `crates/ironbgp/src/main.rs::main` — same reason; the `run_with` core is covered.
- `dashboard::run_dashboard` — requires a real crossterm terminal; covered indirectly
  by `DashboardState::refresh` and snapshot tests of the render functions.
- Doc examples marked `ignore` — require a concrete route type not available in doc-test scope.
- `apply_linux` on non-Linux — the Linux kernel path is `#[cfg(target_os = "linux")]`;
  macOS coverage runs exclude it by definition.

---

## Correctness approaches by concern

### Type safety

- **Newtypes** prevent mixing conceptually distinct `u32` values. `Asn`, `LocalPref`,
  `Med`, and `Community` are all newtypes — you cannot pass a `Med` where an `Asn` is
  expected.
- **Sealed traits** (`IpAddress` in `ipnetx`, `EvaluateTerm` in `ironbgp-policy`)
  prevent external code from implementing internal interfaces.
- **`unsafe_code = "forbid"`** is enforced at the workspace level. The single exception
  is `ironbgp-sys`, which overrides to `"allow"` and is the designated home for all
  unsafe code in the workspace. No other crate may write `unsafe`.

### BGP protocol correctness

| Behaviour | RFC | Test |
|---|---|---|
| AS path prepend inserts at front of first Sequence segment | RFC 4271 §5.1.2 | `test_aspath_prepend_to_sequence` |
| Prepend creates new Sequence when first segment is a Set | RFC 4271 §5.1.2 | `test_aspath_prepend_to_set_creates_new_segment` |
| Prepend creates new Sequence when first segment has 255 ASNs | RFC 4271 §5.1.2 | `test_aspath_prepend_overflow_creates_new_segment` |
| `AS_SET` counts as 1 in path length | RFC 4271 §9.1.2.2 | `test_aspath_path_length_set_counts_as_one` |
| Confederation segments count as 0 in path length | RFC 5065 | `test_aspath_path_length_confed_counts_as_zero` |
| `NO_EXPORT` is `0xFFFFFF01` | RFC 1997 | `test_community_well_known_no_export` |
| `BLACKHOLE` community value `0xFFFF029A` | RFC 7999 | `test_community_blackhole` |
| Extended community transitivity bit | RFC 4360 | `test_extended_community_non_transitive` |
| Route Target type/subtype byte layout | RFC 4360 | `test_extended_community_route_target_as2` |
| `LOCAL_PREF` absent on eBGP routes matches no condition | RFC 4271 §5.1.5 | `test_local_pref_condition_absent` |
| `MED` absent matches no condition | RFC 4271 §5.1.4 | `test_med_condition_absent` |
| Policy first-match-wins semantics | — | `test_first_match_wins` |
| Non-matching term does not modify route | — | `test_non_matching_term_does_not_modify_route` |

### Edge cases targeted by hand

- `PrefixListCondition` specificity: a less-specific route does NOT match a list
  containing only a more-specific entry (`10.0.0.0/8` does not match a list with
  `10.1.0.0/24`).
- `PrefixMatchCondition` does not merge adjacent entries: two `/25` entries never match
  their `/24`, and one entry's length window never applies to another entry's prefix.
- `CompareOp::Equal` and `CompareOp::NotEqual` inside `LocalPrefCondition` and
  `MedCondition` — not just `GreaterOrEqual` and `LessThan`.
- `LocalPref(0)` and `Med(u32::MAX)` as boundary values.
- Combined modifying actions (`SetLocalPref + AddCommunity + Accept`) verified to apply
  all modifications before accepting.
- Multiple `Next`-returning terms verified to accumulate modifications across term
  boundaries.

---

## Running the full test suite

```sh
# All tests, all crates (fast, no Docker required)
cargo test

# Property tests only
cargo test prop_

# Fuzz smoke run (requires nightly)
just fuzz-smoke

# End-to-end tests (requires Docker)
just e2e

# Everything CI runs, in the same order
just ci
```

---

## Adding tests for new code

When adding a new type or function:

1. Write at least one unit test in the `#[cfg(test)] mod tests` block of the same file.
2. Write a `# Examples` block in the doc comment — it will be compiled automatically.
3. If the function has edge cases (optional attributes, empty collections, boundary
   values), add explicit tests for each.
4. If the function has a correctness invariant that should hold for all inputs, add a
   proptest.
5. If the function is on the external attack surface (decode path, gRPC handler), add a
   fuzz target or extend an existing one.
6. If the function renders a TUI widget or formats visible output, add a snapshot test
   using `ratatui::backend::TestBackend` and `insta::assert_snapshot!`. Commit the
   generated `.snap` file alongside the code.
7. If the function makes network or I/O calls, extract an `impl Trait` seam so tests
   can inject a mock. Follow the `DaemonClient` / `MockDaemonClient` pattern.
8. Run coverage and close any remaining gaps before committing.
