## 2026-12-05 (pathvectord tests: the "closed" peer port in `a_held_peer_that_dials_in_is_refused` stays closed — #253)

The test failed once in the `coverage` job with "expected an OPEN from the
daemon". Its peer's port came from `free_port()`, which releases the port
as soon as it is chosen. Any socket could then bind it, for example another
test daemon's HTTP endpoint or the daemon's own listener. When something
answered there, the daemon's dial after the release succeeded. It read a
non-BGP reply, failed the header check, and went to Idle (RFC 4271 §8.2.2,
OpenSent, Event 21). In Idle, "BGP FSM refuses all incoming BGP
connections", so it also refused the test's connection. The daemon behaved
correctly. The test's premise, a refused dial, did not hold. Putting a
listener on the port reproduces the CI panic every time
(`common/mod.rs:849`, after 1.56 s).

The test now uses a new harness helper, `ClosedPort`. It keeps the port
bound for the whole test on both wildcard addresses, without `SO_REUSEADDR`
and without listening, so dials to the port are refused and no other socket
can bind it. `harness.rs::a_closed_port_stays_closed` checks both
properties. With the helper changed to release the port, that check fails.
With the daemon changed to refuse inbound connections in Active, the replay
test still fails with the original panic.
