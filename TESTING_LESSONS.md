# Testing lessons

Each entry here is a mistake this project actually made, and that its tests
didn't catch at first. Every entry has three parts:

- **The rule:** what to do.
- **What happened:** the real case, with links.
- **Check:** what to look for when writing or reviewing a test.

[ENGINEERING_PRINCIPLES.md](ENGINEERING_PRINCIPLES.md) states the general
principles; this file is the record of where they were broken and how it was
noticed. [RFC_AUDIT.md](RFC_AUDIT.md) does the same for RFC compliance.

Read this before writing or reviewing a test that involves time, concurrency,
a peer, a port, or a negative control. Add an entry when a fix teaches
something a reviewer would otherwise have to learn again. Keep each entry
short, and link the PR that holds the details.

---

## 1. A failure seen once is evidence, not noise

**The rule.** Don't re-run CI to get past a failure nobody has explained.
Reproduce it under load (`just stress-tests '<filter>' <count> load`), or by
injecting the suspected delay, until the cause is known. Then fix the daemon
or the test, whichever was wrong.

**What happened.** In two days, five failures each appeared once in hundreds
or thousands of runs. Every one had a real cause:

| Failure | Cause | Fix |
|---|---|---|
| A route resent, about 1 run in 1,100 | **Daemon bug:** the Adj-RIB-Out "unchanged" check compared `received_at`, so a route arriving in a later second was sent again (RFC 4271 §9.2) | #440 |
| A session "Closed" with no NOTIFICATION, under load | **Daemon bug:** a close with unread input made Linux send a RST, which discarded the NOTIFICATION | #446 |
| The same test, once the first bug was fixed | **Daemon bug:** the hold timer expired with the peer's KEEPALIVE already in the socket, on a CPU-starved host | #446 |
| A management write waited 43 ms against a 42 ms bound | **Test bug:** the hold check had never worked (entry 2) | #444 |
| "expected an OPEN from the daemon" | **Harness bug:** the test's "closed" port was taken by another socket (entry 6) | #447 |

**Check.** When a test fails once, does the PR or issue explain *why*? "It
passed on a re-run" isn't an explanation.

## 2. Every assertion needs a control that makes it fail

**The rule.** For each assertion that decides a verdict, run a deliberately
broken variant (a mutant, a fault, an impossible bound) and show the test
fails *on that assertion*. Name the control in the PR. A check that has
never failed hasn't been shown to work.

**What happened.** Five checks looked right and couldn't fail:

- **A metric read after it was drained.** The pacing test read a histogram
  twice. `metrics-util`'s `snapshot()` drains histograms, so the longest hold
  always read 0. A 46 ms hold over a 42 ms bound passed. (#444)
- **A lower bound guaranteed by the test's own sleep.** The stuck-peer test
  must reject a session closed *too early*, before its SendHoldTime has run.
  But it slept for SendHoldTime + 2 s and then asserted that the elapsed time
  was at least SendHoldTime, which the sleep alone guaranteed, whenever the
  session actually closed. A watcher now records when the close happened, and
  the test asserts on that. (#445)
- **A dropped session that looked like a withdrawal.** In the containerlab
  lab, a speaker that dropped the session instead of withdrawing passed every
  absence and traffic check, because losing the session also removes the
  route. `router.session_continuous` and the `drop-session` control now catch
  it. (#442)
- **A control counted as caught when its assertion never ran.** The lab's
  control sweep treated a *missing* assertion (the deploy failed) the same as
  a *failed* one. A broken setup made every control look caught. (#442,
  `judge_case`)
- **A cancellation test that couldn't see the order of events.** With the
  wait that set up the timing removed, the policy-cancel test still passed 50
  of 50 runs. A precondition assertion at the abort now fails without it. (#445)

**Check.** For each assertion, ask: "What would make this fail, and has
anyone seen it fail?" Distinguish *failed* from *missing* or *not run*.

## 3. Choose equality for the property under test

**The rule.** Derived `PartialEq` on a whole struct also compares
bookkeeping fields, such as receipt times, peer identifiers and staleness
flags. Decide which fields the property you are checking depends on:

- **"Would a peer see a change?"** Compare what is advertised (in the daemon,
  `Route::advertises_same`).
- **Internal RIB or best-path behaviour.** Keep whole-struct equality: those
  fields matter there. `received_at` and the peer identifier break ties in
  `crates/ironbgp-rib/src/best_path.rs`, so wire equality could hide a wrong
  winner. Instead, make fields that vary between runs deterministic (for
  example, pin `received_at`).

**What happened.** `Route`'s derived `PartialEq` includes `received_at`. In
the daemon's Adj-RIB-Out "unchanged" check, the property was "would the peer
see a change", so whole-struct equality was wrong, and the daemon resent
unchanged routes (#440; fixed with `Route::advertises_same`). In
`ironbgp-rib`'s `canonical_prefix` test, whole-route comparison was right,
but the routes it built took `received_at` from the clock, so the test failed
whenever it crossed a second boundary. #445 pins `received_at` and keeps the
whole-route comparison.

**Check.** `==` or `assert_eq!` on a whole `Route` or a similar struct:
which property is being tested, and do the fields that vary between runs
either matter to it or have fixed values?

## 4. A test peer must behave like a real peer

**The rule.** A test peer sends KEEPALIVEs and reads what it's sent, unless
the test is *about* a peer that doesn't. Otherwise, under load, the daemon
correctly drops it, and the test blames the daemon.

**What happened.** Two outbound-pacing tests used peers that never sent a
KEEPALIVE. On a loaded runner, the dump outlasted the hold time, and the
daemon correctly closed the session with Hold Timer Expired. (#444, #445)

**Check.** Does the peer in this test have a KEEPALIVE loop, and does it
drain its socket? If not, is that the point of the test?

## 5. Measure the quantity you mean

**The rule.** Wall-clock time under load includes time the scheduler keeps
your threads off the CPU. For a claim about how much *work* happens while a
lock is held, measure CPU time, or count events (for example, "a writer waits
through at most one hold"), instead of setting a real-time tolerance.

**What happened.** The pacing test bounded a management write's wait in wall
time, and a busy runner broke the bound. The fix records each hold's thread
CPU time, plus time blocked, from schedstat on Linux, with
`lock_timing::trace`. It asserts the CPU-time bound and the
"at most one hold" count. Blocked time is printed, not asserted: one hold did
2.5 ms of work but was blocked for 179 ms, probably waiting on a lock held by
a thread that had been preempted. (#444)

**Check.** Does a timing assertion state what it measures (wall, CPU or
count)? Could a slow machine, rather than slow code, fail it?

## 6. Hold a resource for as long as the test relies on it

**The rule.** A port, file or address the test depends on must stay
reserved for the whole test. Releasing it and using the number later invites
another socket, in this process or another, to take it.

**What happened.** `replay_gate`'s "closed" port came from `free_port()`,
which releases the port at once. Another daemon's gRPC, metrics or health
port could bind it. ironbgpd then dialled it, read an HTTP reply as a BGP
header, and correctly went to Idle, so the test's inbound connection was
refused. `ClosedPort` now holds the port on Linux. macOS drops, rather than
refuses, connections to a held port, so it falls back to a released port
there. (#447; see [TESTING.md, "Ports in tests that start the
daemon"](TESTING.md#ports-in-tests-that-start-the-daemon))

**Check.** `free_port()`, or "bind port 0, read the number, drop the
socket": is the number used after the socket is gone?

## 7. Wait on an observation, never on a sleep or a yield count

**The rule.** To order a step after an event, wait for a signal that the
event happened, such as a barrier command, a recorded transition, or a
socket event. A sleep or N × `yield_now` proves nothing about the order, and
fails or passes by luck under load.

**What happened.** Seven 300 ms sleeps in the MD5 listener tests, a 50 ms
sleep in `remove_peer_clears_incoming_senders`, and a 100 ms wait before an
`abort()` were replaced with waits on observations: the `CompleteReplay`
barrier, key installs, the daemon closing the connection, and a queued
writer seen through `try_read`. Each has a control (#445). The #197 ordering
tests still use twenty `yield_now` calls and a 100 ms sleep, and are being
replaced.

**Check.** `sleep` or `yield_now` in a test: what event is it waiting for,
and can the test wait for that event directly?

## 8. Get an independent review of the premise, not just the code

**The rule.** When a design trade-off rests on a claim about the system
("this would make shutdown take 5 s per peer"), have someone check the
claim against the code before accepting the trade-off. Give the reviewer the
code, not your conclusion.

**What happened.** A retirement design accepted a possible lost Cease to
avoid "5 s per stubborn peer at shutdown". An independent review showed that
shutdown already closes every session concurrently under one shared
deadline, and that a lost Cease or Hard Reset can leave the router holding
stale blocking routes. The design was changed (#344). Codex review also
found the lab's session-loss and missing-control gaps (entry 2) after both
the author and the coordinator had missed them.

**Check.** Does the PR's justification depend on a claim nobody has checked
against the code?

## 9. Don't measure through the channel you are perturbing

**The rule.** If a test's ground truth (what was sent, and when) has to cross
the path the test is breaking, the fault corrupts the ground truth along with
the result. Take ground truth from the sender's own record, over a path the
test does not touch.

**What happened.** The lab's probe exporter (#458) judges whether a block took
effect from probe datagrams that the block is meant to drop. It inferred when
a lost probe had been sent from the neighbouring probes that did arrive. Each
inference failed at an edge. A block RPC that fell between a probe and its
paired control left a loss that never happened. A tick lost whole at the start
of a window hid a leak after it: the exporter saw no loss, so it reported none.
The first fix carried the last few send times inside each datagram, which is
still the path the block drops: a long enough run of whole losses erases that
history too. The redesign (#458) follows the rule above. The sender logs every
datagram it sends, and the sink every one it receives. Both logs reach the
exporter through a bind-mounted directory, not over the probed path. On a run
that dropped 57–62 consecutive ticks whole in every block cycle, the live
results equalled the offline report on the same logs exactly. The old
inferring exporter, replayed on the same sink log, reported a block latency of
114–126 ms in 10 of 10 cycles. That was the end of the drop, not the block.

**Check.** Does any input to the verdict travel through the thing the test is
breaking? When that input goes missing, does the verdict notice, or does it
quietly infer a value?

## 10. Keep one implementation of an oracle

**The rule.** An oracle's judgement (what counts as lost, which observations
fall inside a window) lives in one place. Reuse it, or feed it, rather than
writing it again. If a second implementation must exist, a differential test
has to keep the two equal for as long as both exist, and it must compare every
output the second one reports.

**What happened.** `tools/ironbgp-lab`'s `probe::block_window` already
defined the block verdict. The live exporter in #458 reimplemented it in
Python. Review found five inference bugs, and every one was in the
reimplementation: late receipts after the unblock were never counted; a probe
straddling the block RPC counted as a loss; a tick lost whole at a window's
edge hid a leak; a reordered control counted as lost; and a block latency went
unresolved although the window had found its first loss. A differential test
that judges thousands of seeded random streams with both implementations
found hundreds of mismatches in earlier versions. It compared window counts,
not latencies, so it passed the fifth bug. The redesign removed the second
implementation. The live exporter is now Rust in `tools/ironbgp-lab`, built
on `probe.rs`'s own join and window logic. The Python exporter and its
differential test were deleted, and replay tests check the live results
against the offline report.

**Check.** Is this verdict already computed somewhere else? Can this code call
that, or feed it, instead? If not, what keeps the two equal, and does it check
every output?

## 11. A value chosen because the tests pass is a smell

**The rule.** When a size is picked because the tests pass at it, the design
depends on that size. State the property the size is meant to give, then
design so the property holds at any value, or derive the bound that makes it
hold. See "A size may affect performance, never correctness" in
[ENGINEERING_PRINCIPLES.md](ENGINEERING_PRINCIPLES.md#let-work-flow-through-bounded-stages).

**What happened.** The in-band send history of entry 9 needed a depth K. With
K = 1, the differential test (entry 10) still miscounted 245 replays, 9 of
them hiding a leak. With K = 4 it found no mismatch, and 4 was used. Nothing
said why 4 was enough. A window that loses more than four ticks in a row
before a leak could still hide it; the seeded streams just did not generate
one. The property was "every probe sent inside a block window is judged". That
needs the sender's complete record of what it sent, not the last K entries.
The redesign reads that record (entry 9), and K is gone.

**Check.** For each constant a change introduces or alters: what invariant does
it protect, and does the invariant hold at any value? Is there a test that
drives past it? Do the correctness tests still pass with the value set to 1?

## 12. A test that passes the bound must judge what happens past it

**The rule.** A test that drives past a bound has to assert what the protocol
requires there, not what the code happens to do. A test that reaches the bound
and records the result locks the defect in.

**What happened.** `replay_gate.rs` had a test for a replay slower than
`replay_timeout`. It let the timeout pass, then asserted that the peer got
exactly the partial table followed by End-of-RIB (`initial_update()`), the very
sequence that makes a Graceful Restart peer sweep every block not yet replayed
(RFC 4724 §4.2). The test passed for weeks and documented the defect as the
contract, until a bounds audit read the RFC clause against it (issue #282,
ADR-062).

**Check.** For a test that crosses a timeout or a size: what does the peer do
with what it receives there, by the RFC? Would that outcome be acceptable to
the operator? If the expected value came from running the code, derive it
again from the spec.

## 13. A latency bound in a test measures the scheduler, not the design

**The rule.** Don't let wall-clock latency decide whether an ordering or
fairness test passes. Record the order of the events the property is about,
and assert on that. When a wall-clock bound does fail, find out where the time
went before changing the test: the delay may be real, but in a different stage
from the one under test.

**What happened.** PR #469 bounded how long a single origination waits behind
a large batch. Its test asserted a wall-clock bound, passed locally at about
40 ms, and failed in CI at 580 ms. The lock was fair. The change was waiting
for a CPU, because the batch handler parsed and duplicate-checked 4 MiB on an
async worker without yielding. The fix moved that work to the blocking pool
(ADR-064). The test now records sequence numbers when a writer is queued,
granted and released, and asserts how many batch holds a single change waits
through. The original version also took its "queued" timestamp before the
writer had joined the queue, a second timing assumption.

**Check.**
- Does the assertion depend on the speed of the machine? If so, what ordering
  or count does it stand in for, and can the test record that instead?
- Is the precondition, such as "the writer is queued", observed, or only
  assumed from the order of two lines?
- On a timing failure, rerun it under CPU contention (pinned CPUs and busy
  loops) and account for where the time went.

## 14. Performance evidence names its build

**The rule.** Every performance figure states the build profile, the machine
and the load it was measured under. Debug-build figures are not daemon
behaviour.

**What happened.** The observe lab's documented build used the Dockerfile's
default debug profile. PR #465's flow diagram reported pump lock holds of
p99 6.5 to 14.9 ms against a 2 ms budget. Release builds measured p99 2.06 to
2.09 ms, longest 2.42 ms (PR #470). The lab now builds release, and
`scripts/check-docs.py` fails if its documented build omits the profile.

**Check.** Where did the binary come from? Is the profile written next to the
number? Would the conclusion survive the release build?

## 15. A fix to an ordering invariant needs a model of every path

**The rule.** When a fix makes "X never happens before Y" hold, list every
structure through which the work Y depends on can travel. Enforce the
invariant in one place, and test it with a randomized model that is
independent of the implementation. Run the model against the previous version
of the fix, not only against the original bug.

**What happened.** PR #467 made End-of-RIB wait for the controller's replay.
The first barrier tracked queued changes only. Codex found that changes
absorbed into a table walk bypassed it, and so did walks requested before the
barrier. While fixing that, the model found that the first barrier had added a
livelock: the pump chose walk work that the barrier would not let it send, and
sent nothing (7 of 8 runs). Both are fixed in one function, the ADR lists the
structures it covers, and the property test fails against both earlier
versions.

**Check.**
- Can the work the invariant protects be queued, merged or deferred somewhere
  the check doesn't look?
- Does the scheduler's choice of what to do next agree with what the
  invariant allows it to send?
- Does the model fail against the previous attempt?

## 16. A negative control's margin must come from the defect, not from a cost beside it

**The rule.** When a negative control fails a check by a margin of time or
size, name what produces that margin. If it is something other than the
defect the control injects, the control can stop failing when that other
thing is fixed, and nothing will tell you the check has gone blind.

**What happened.** `grpc_batch_tests` allowed a batch hold 40 ms past its
budget, because a hold could grow a hash table of the table's size. Its
negative control applied a quarter-size batch in one hold and relied on that
hold passing 42 ms. ADR-071 made table growth a segment at a time; the
one-hold batch fell to some 11 ms and the control passed the defect it was
meant to catch. The tolerance was set by the cost that #107 removed, and the
control's margin was mostly that same cost. The tolerance is now 10 ms and
the control uses the largest batch, so the margin comes from applying the whole
batch in one hold.

**Check.**
- What makes the control's measurement exceed the bound: the injected defect
  alone, or a cost that would be there without it?
- Would the control still fail if that other cost went to zero?
- When a change removes a cost, search the tolerances that were set to allow
  for it.

## 17. When a wait has two deadlines, test that the configured one decides

**The rule.** When an effective bound is the smaller of two (a configured deadline and a
constant, a caller's budget and a callee's timeout), write a test in which the configured
value is the larger one, and check that raising it lengthens the wait. Otherwise the knob
the operator turns may change nothing.

**What happened.** A stop waited for each peer to end its side until half of
`shutdown_deadline`, and each close drain also expired 5 s after its close
(`CLOSE_FLUSH_TIMEOUT`). Every test used a deadline whose half was under 5 s, so no test
noticed that a `shutdown_deadline` above 10 s did not lengthen the drain at all. An IOS-XR
lab run lost a Cease to a reset at the 2.5 s default. ADR-075 holds every drain to the
stop's own deadline, and `the_held_deadline_outlasts_the_close_deadline` has a peer end its
side after the 5 s close deadline but inside a 10 s stop.

**Check.** For a wait bounded by a configured value: is something else (a constant, a
second timer, a caller's timeout) also bounding it? Is there a test where the configured
value is the larger?

## 18. A harness retry must leave no trace the test can see

**The rule.** When a harness repeats a step that failed for its own reasons (a
port taken by another process), put back everything the failed attempt
changed before repeating it. Otherwise the retry is a different test, and it
fails only when a collision happens, which is under load.

**What happened.** A daemon start that finds its management port taken has
already read its state files. #455 found that such an attempt used up the
planned-restart record. The same was true of the originated-route store
(ADR-073): a failed first start began a new store, and the retry read it
intact and set the Forwarding State bit that the test expected clear. Every
test in `forwarding_state_after_crash.rs` that begins with a first start
could fail this way. It failed 2 of 60 runs beside another test process, and
never when run alone. `StoreBeforeStart` now puts the store back, and two
tests force the collision by offering a held port (#500).

**Check.** What does the step the harness retries read or change on disk
before it fails? Does a test force the retry (`Site::offer_first` with a held
port) and check that the outcome is the one without it?

## 19. Test a bound with every lock that stands in front of it

**The rule.** A latency bound on a lock ("waits for one hold") holds only if
nothing the caller takes *before* that lock is held longer. Run the bound's
test in each configuration that adds such a step, and count the waits at the
step the caller queues on first.

**What happened.** ADR-064 bounded a single change behind a batch to one hold
of the state lock, and its test ran with `store: None`. ADR-073 later put the
originated-route store's journal in front of the state lock, and a batch held
it for all of its holds. With the store on (the pilot's configuration) a single
change waited for the whole batch, 386 ms against 3 ms, and the state lock's
own trace showed no wait at all, because the change queued on the journal
first. The audit of 2026-12-12 found it (#523). The test now also runs with
the store, and counts the batch holds between the change's place in the
journal's queue and its grant.

**Check.** What does the caller take before the lock the test traces? Is the
test run with each setting that adds one?

## 20. A shared image tag can run another branch's binary

**The rule.** A test run names the build it tests, and records which build
ran. On a Docker host that several checkouts share, give each run's images a
tag of its own (`IRONBGP_E2E_IMAGE_TAG`), and keep the image IDs the harness
logs with the result.

**What happened.** Parallel agents each ran `just e2e-images` and the suite in
their own worktree, all against `ironbgp-e2e:latest` and the shared
`ironbgp-mock-*-test:latest` images. A rebuild in one worktree replaced the
images another run was about to start, so that run tested the other branch's
daemon or mock peer. `IRONBGP_E2E_DAEMON_IMAGE` already moved the daemon, but
the mock images were started as `GenericImage::new(NAME, "latest")`, which no
variable could change. Every image now resolves through
`tools/ironbgp-e2e/src/images.rs`, which the Justfile shares a tag variable
with; a unit test fails if a harness names a tag of its own, or if the Justfile
builds an image under another tag.

**Check.** Does the result say which image IDs ran? Could another checkout
have rebuilt any image the test starts, mock peers included, between the build
and the run?
