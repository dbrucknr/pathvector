# Lab

containerlab topologies that judge `pathvectord` from outside: by what a
receiving router holds and by whether packets arrive (#276, #277). The
testcontainers suite in `pathvector-e2e` is unchanged; this adds routed
topologies with traffic.

Nothing here proves anything about hardware forwarding, scale, or a
deployment's router. A container lab makes later results reproducible and
shows that the harness can fail.

To watch a run live (daemon, host and router on one Grafana timeline, with
the router's telemetry pushed over gNMI), use [`observe/`](observe/README.md).

## Topologies: `frr-block` and `ceos-block`

The two are the same lab with a different receiving router: FRR 10.7.1
(`frr-block`) or Arista cEOS (`ceos-block`, tried with 4.32.0F). Node names,
addresses, probes and sidecars are identical.

```text
                runner (host) --gRPC--> speaker: pathvectord, AS 64496
                                          | eth1 198.51.100.2/24, 2001:db8:100::2/64
                                          |   one eBGP session, IPv4 + IPv6 unicast
                                          | eth1 198.51.100.1/24, 2001:db8:100::1/64
 source --eth1--------------eth2-- router: FRR or cEOS, AS 64497 --eth3-----------eth1-- sink
 192.0.2.130/25         192.0.2.129/25                        203.0.113.1/24       203.0.113.10, .11 /24
 2001:db8:300::2/64     2001:db8:300::1/64                    2001:db8:200::1/64   2001:db8:200::10, ::11 /64

 sidecars in the router's network namespace:
   fibmon   `ip -ts monitor route`: every kernel route change, timestamped
   capture  tcpdump of eth1 (speaker link) and eth3 (destination link)
```

`203.0.113.10` and `2001:db8:200::10` are the targets; `.11` and `::11` are
controls that are never blocked. Addresses and AS numbers follow the lab
table in [`ROUTE_ORIGINATION_PROFILE.md`](../ROUTE_ORIGINATION_PROFILE.md#lab-addressing);
the source link (`192.0.2.128/25`, `2001:db8:300::/64`) is the lab's own
choice. Deployment values never go in this directory.

Files:

| Path | What |
|---|---|
| `frr-block/topology.clab.yml`, `ceos-block/topology.clab.yml` | the topologies; every value can be overridden from the environment |
| `frr-block/router/frr.conf`, `ceos-block/router/ceos.cfg` | the receiving router |
| `*/router/controls/` | the router configurations of the negative controls |
| `common/speaker/` | `pathvectord.toml`, `pathvectord-gr.toml` (the same with Graceful Restart; `PV_LAB_SPEAKER_CONF` selects it), and the entrypoint that addresses `eth1` first |
| `common/hosts/probe.py` | sequence-numbered UDP probe sender and sink (also a TCP listener) |
| `common/hosts/capture.sh` | the capture sidecar |

cEOS is not redistributable. Import your own image (`docker import
cEOS-lab-<version>.tar.xz ceos:<version>`) and pass its tag with
`--router-image`; the run records the image ID. The runner refuses to run
cEOS without `--router-image`, and stops before deploying if that image, or
the pathvectord image, is not available locally. The `ceos:4.32.0F` default
in the topology is only the tag the import command above gives that version,
for deploying by hand.

Every other image is pinned by digest, and the digests are multi-platform
indexes: FRR (`linux/amd64`, `arm64`, `ppc64le`, `s390x`) and
`nicolaka/netshoot` (`linux/amd64`, `arm64`). containerlab pulls them on
the first deploy.
`tools/pathvector-lab/tests/portable.rs` (part of `cargo test`) fails if a file
under `lab/` or `tools/pathvector-lab/` names a host path, or if a topology
deploys an image that is neither pinned by digest nor supplied by the user.

### How the router turns a route into a block

Recognition by community, as [#277] specifies and ADR-018 prefers: the
router's import route-map matches the lab block community `64496:666`, sets
the next hop to a discard address (`192.0.2.1`, `2001:db8:ffff::1`), and a
static route sends that address to a blackhole ([RFC 5635] §3.2). zebra
resolves the BGP route through it and installs a kernel `blackhole` route
for the target (checked: `show ip route` reports the resolving next hop as
`blackhole`, and the kernel holds `blackhole 203.0.113.10 proto bgp`).
Everything else from the speaker is rejected. FRR needs
`disable-connected-check` on the session, because the discard address is not
on the link to the speaker.

cEOS is configured the same way (`ip route 192.0.2.1/32 Null0` and a
route-map that sets the next hop); it needs no connected check override.
cEOS-lab forwards through the Linux kernel of its container, so the same
kernel oracle and route monitor apply: it installs
`blackhole 203.0.113.10 proto gated scope nowhere`.

This is the lab's choice, not a deployment decision: how a deployment's
router recognises a block (next hop, community, or both, and which
community) is still open in [#279]. The well-known BLACKHOLE community of
[RFC 7999] is deliberately not used.

## Running it

Requirements: Linux, Docker, containerlab run as root or as a member of the
`clab_admins` group, and Rust. Tested with containerlab 0.83.0, Docker
29.10.1 and Linux 7.2 (x86-64); older versions may work but are untested.
Each run records the versions it ran with in `run.json`. macOS needs a Linux
VM; not tried.

From a fresh clone nothing else is needed: `just lab` builds the pathvectord
image, containerlab pulls the pinned images, and evidence goes to the
system's temporary directory unless `--out` or `PV_LAB_OUT` says otherwise.
The runner finds the topology from the repository root, so it can be started
from any directory in the checkout.

```sh
just lab            # build a uniquely tagged pathvectord image, one run
just lab-controls   # the same image: a passing run, then every control
just lab --router ceos --router-image ceos:4.32.0F --cycles 10
```

Or by hand, after building an image:

```sh
docker build --target pathvectord -f tools/pathvector-e2e/Dockerfile.pathvectord \
    -t pathvector-lab:$(git rev-parse --short HEAD)-$(date +%s) .
cargo run -p pathvector-lab -- run --speaker-image <that tag> [--cycles 10]
cargo run -p pathvector-lab -- run --speaker-image <that tag> --control no-discard
cargo run -p pathvector-lab -- controls --speaker-image <that tag>
```

Every run gets a unique lab name (`pvl-<time>-<pid>`), so runs do not
collide, and writes its evidence to `$PV_LAB_OUT/<name>` (default
`$TMPDIR/pathvector-lab/<name>`); a directory inside the repository is
refused. The exit status is 0 only for a pass.

The handbook's [containerlab tutorial](https://dbrucknr.github.io/pathvector/tutorials/containerlab/index.html)
walks through this lab by hand, command by command.

Deploy, test and cleanup are one command because teardown must not depend on
the operator remembering it. To deploy by hand for debugging:

```sh
cd lab/frr-block
PV_LAB_NAME=dbg PV_LAB_SPEAKER_IMAGE=<tag> CLAB_LABDIR_BASE=/tmp containerlab deploy -t topology.clab.yml
# ...
PV_LAB_NAME=dbg CLAB_LABDIR_BASE=/tmp containerlab destroy -t topology.clab.yml --cleanup
```

### CI

Not in CI yet. containerlab needs root (or a setuid binary and a group) and
creates veth pairs and network namespaces; GitHub-hosted runners do allow
`sudo`, so a job is possible, but it has not been tried and a flaky lab job
would cost more than it gives until the runs are known to be stable. [#276]
stays open for that; the record format is to be agreed with [#291].

## What a run asserts, and from where

The scenario declares every assertion before it starts. A run passes only if
each declared assertion produced at least one result and every result passed
(`tools/pathvector-lab/src/verdict.rs`). A missing observation, a timeout, output
that does not parse, a helper that dies, an empty capture, or a failed
collection or teardown is a failure with a reason, never a pass.

Oracles are the receiving router and the traffic. `pathvectord`'s API is only
the driver; its own RIB and logs count for nothing.

| Assertion | Read from |
|---|---|
| `harness.deploy` | `containerlab deploy` |
| `session.established` | the router: `show bgp summary json`, Established in IPv4 and IPv6 unicast (readiness; no sleeps) |
| `api.reachable` | the API answers and nothing is originated yet |
| `harness.probes_started` | the sink and sender logged their first lines |
| `baseline.router_clean` | the router: no BGP route and no kernel route for any target or control |
| `baseline.traffic`, `baseline.tcp` | the probes: every probe arrives for 2 s; TCP connects to all four addresses |
| `api.originate`, `api.withdraw` | the RPC returned OK within 15 s (the driver, not an oracle); a stalled daemon fails the call, and the run still collects evidence and tears down |
| `router.bgp.block_present` | the router: `show bgp <afi> unicast <prefix> json` holds the prefix, best and valid, AS_PATH exactly `64496` (RFC 4271 §5.1.2), community `64496:666`, learned from the speaker |
| `router.fib.discard_present` | the router's kernel: `ip -j route show exact <prefix>` is one `blackhole` route |
| `router.control_untouched` | the router: no BGP or kernel route for the control address |
| `deadline.fib_block`, `deadline.fib_unblock` | the `fibmon` log: the kernel event's own timestamp minus the RPC send time, within `block_latency` / `unblock_latency` (provisionally 5 s) |
| `traffic.target_blocked` | the probes: target probes stop within `block_latency` of the RPC, and none arrives after the first loss until the withdrawal |
| `router.bgp.block_absent`, `router.fib.discard_absent` | the router after the withdrawal |
| `router.session_continuous` | the router (`show bgp neighbors <peer> json`, `show ip bgp neighbors <peer> \| json`), read before the block and after the route is gone: still Established, the same established count, the same TCP ports, an uptime that did not go back. Losing the session also removes the route, so without this a speaker that closed the session instead of withdrawing would pass every absence check |
| `traffic.target_restored` | the probes: the first target probe after the withdrawal arrives within `unblock_latency`, and none after it is lost |
| `traffic.control_unaffected` | the probes: no control probe lost, in either family, for the whole run |
| `final.tcp` | TCP connects to all four addresses again |
| `harness.probe_stream` | both logs parse, every destination was sent probes, no send errors, both helpers logged a clean stop |
| `harness.helpers` | the sender and sink exited 0 when stopped, not before |
| `harness.nodes_running` | every container is still running, exit code 0, no restarts |
| `harness.captures` | both packet captures hold packets |
| `harness.fib_monitor` | the route log parses and is not empty |
| `harness.collection`, `harness.teardown` | every evidence file was written, `results.json` included (a run whose record cannot be written fails even after the verdict); `containerlab destroy` succeeded and no container of the lab remains |

Deadlines are judged from recorded event times (the kernel's netlink event,
the probe's send and receive times), not from when the runner looked. All
containers share the host clock.

## Negative controls

`pathvector-lab controls` runs a passing baseline, then each of these. Each
must fail, and on the named assertion: failing for some other reason would not
show that the oracle for that defect works. The named assertion must have run
and failed; a result that is missing (because the deploy or an earlier step
broke) does not count, and fails the sweep with the reason. The one exception
is `skip-assertion`, whose run must show its target missing and nothing else
(`judge_case` in `tools/pathvector-lab/src/scenario.rs`).

| Control | Defect | Must fail on |
|---|---|---|
| `deny-import` | the router's import policy denies everything | `router.bgp.block_present` |
| `no-fib-install` | a `table-map` keeps BGP routes out of the FIB | `traffic.target_blocked` |
| `no-discard` | the block is installed toward the sink, not the discard address | `traffic.target_blocked` |
| `no-session` | the router expects another AS, so the session never establishes | `session.established` |
| `no-community` | the block is originated without the block community | `router.bgp.block_present` |
| `drop-session` | at each unblock the speaker's BGP connection is killed (`ss -K`) just before the withdrawal, so the route goes with the session | `router.session_continuous` |
| `kill-sender`, `kill-sink` (faults) | a probe helper is killed after the first block | `harness.helpers` |
| `kill-capture`, `kill-fibmon` (faults) | a sidecar is killed after the first block | `harness.nodes_running` |
| `skip-assertion` (fault) | one declared assertion is never recorded | `traffic.control_unaffected` (missing) |

Only a control declared not applicable to a router may be skipped, and it is
listed as `NOT APPLICABLE`: cEOS has no counterpart of FRR's `table-map`
filter, so `no-fib-install` is FRR only. Any other control whose router
configuration is missing is listed as `MISSING` and fails the sweep. The
topology is found from the repository root, so the sweep gives the same answer
from any directory in the checkout.

## Evidence

Each run directory holds `run.json` (commit and dirty flag, host `uname`,
`uptime` and CPU count, containerlab and Docker versions, the speaker image
tag and ID, parameters, environment), `images.json` (every node's image
reference and ID), `results.json` (schema `pathvector-lab.run/0`: every
assertion result with its time and evidence, failures, per-cycle RPC times
and latencies), `topology/` (the files deployed), `observations/` (the raw
router output each assertion was decided from), `logs/` (every container),
`router/` (running config, BGP and route tables, version), `probes/` (sender
and sink logs), `captures/` and the containerlab deploy and destroy output.

The record schema is provisional until [#291].

## Adding a router

The lab's types (`Family`, `Prefix`, `BgpRoute`, `KernelRoute`) are its own
on purpose, not `pathvector-types`' or `pathvector-client`'s: the router's
view is parsed and represented independently of pathvector's code, so a bug in
its prefix, `AS_PATH` or community handling cannot sit on both sides of a
comparison, and the daemon is reached only through `pathvector-client`, as a
controller reaches it.

The scenario only sees the `Receiver` trait (`tools/pathvector-lab/src/router.rs`):
session state per family, the BGP route for a prefix, kernel routes for a
prefix, version and diagnostics. `frr.rs` and `ceos.rs` are the two adapters.
A new router is a topology directory with the same node names and addresses,
its configuration and controls, plus an adapter implementing the trait; the
scenario, probes, verdict and evidence do not change. BIRD and GoBGP (#290)
and vendor images such as XRd (#287) fit the same way. A router whose
forwarding is not the Linux kernel of its container (XRd's data plane may
not be) needs its own `kernel_routes` and its own timestamped route log in
place of the `fibmon` sidecar; the traffic oracle stays the same.

[#276]: https://github.com/dbrucknr/pathvector/issues/276
[#277]: https://github.com/dbrucknr/pathvector/issues/277
[#279]: https://github.com/dbrucknr/pathvector/issues/279
[#291]: https://github.com/dbrucknr/pathvector/issues/291
[RFC 5635]: https://www.rfc-editor.org/rfc/rfc5635.html
[RFC 7999]: https://www.rfc-editor.org/rfc/rfc7999.html
