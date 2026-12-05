## 2026-12-05 (pathvector-lab, lab/: containerlab harness and one block-and-unblock cycle — #276, #277)

A new `pathvector-lab` crate and `lab/` topologies judge `pathvectord` from
outside, by what a receiving router holds and by whether packets arrive.
`lab/frr-block` puts `pathvectord` on one eBGP session (IPv4 and IPv6 unicast)
to an FRR 10.7.1 router, with a probe source and a sink on either side of the
router and two sidecars in its network namespace: a timestamped kernel route
monitor and packet captures of the speaker and destination links.
`lab/ceos-block` is the same lab with Arista cEOS as the router.

The runner (`just lab`, `just lab-controls`) gives each run a unique lab name,
waits for the router to report the session Established, originates and
withdraws the target host routes through the gRPC API, and asserts from the
router's BGP table and kernel FIB and from a 50 packet/s sequence-numbered
probe stream that the target is blocked and then restored, that control
addresses are never touched, and that the kernel and traffic changes come
within the profile's provisional 5 s of the RPC (judged from the kernel's and
the probes' own timestamps). The router recognises a block by the lab
community `64496:666` and sets a discard next hop (#279 is still open).

The verdict fails closed: every assertion is declared before the run, and a
missing result, a timeout, unparsable output, a dead helper, an empty capture,
or a failed collection or teardown fails the run. The lab is destroyed on every
path, including Ctrl-C. Evidence (commit, image IDs, versions, configurations,
logs, the raw router output each assertion used, probe logs, captures) goes to
a run directory outside the repository. `lab-controls` shows that each oracle
can fail: an import policy that denies the route, a table-map that keeps it out
of the FIB, a non-discard next hop, a session that never establishes, a block
without its community, and killed helpers or a skipped assertion each fail on
the named assertion. Not in CI yet; see `lab/README.md`.
