## 2026-12-05 (docs, lab/: a hands-on containerlab tutorial)

The handbook has a containerlab tutorial for newcomers and practitioners
(`docs/src/tutorials/containerlab/`). It deploys `lab/frr-block`, follows the
session up from FRR and from the `pathvector` client, originates and withdraws
a route and checks it in FRR's BGP table and kernel FIB, blocks and unblocks
traffic, and then breaks things on purpose: an import policy that filters the
route, session resets with and without a NOTIFICATION, Graceful Restart
keeping a stale route across a lost connection (and where it does not), and a
session that never establishes. It ends with the same lab on cEOS, cleanup,
and troubleshooting. Every command was run against the lab and the output is
real. The topology and configuration excerpts are `{{#include}}`d from `lab/`
rather than copied, and `scripts/check-docs.py` now fails if an included file
or anchor is missing.

`lab/common/speaker/pathvectord-gr.toml` is the speaker with
`graceful_restart_time = 120`, selected with `PV_LAB_SPEAKER_CONF`; the
harness still uses `pathvectord.toml`. `.gitignore` ignores the directory
containerlab creates when a lab is deployed by hand without
`CLAB_LABDIR_BASE`.
