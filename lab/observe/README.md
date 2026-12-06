# Observe lab: daemon, host and router on one timeline

The [`ceos-block`](../README.md) lab (pathvectord, an Arista cEOS router, a
probe source and sink) with an observability stack beside it, so that while a
scenario runs you can watch pathvectord, the host and the router on one live
timeline in Grafana, and keep the data afterwards. Nothing in pathvectord
changes: it is observed through its Prometheus endpoint, `/proc`, `ss`, the
probe stream and the router's gNMI telemetry.

```text
                         pull, 1 s                          push (gNMI)
 speaker  pathvectord /metrics :9179  ────┐       ┌──── gnmic ◄──── router (cEOS) gNMI :6030
          procmon   (speaker netns) :9101 ┤       │ remote write       ON_CHANGE: BGP state, prefix counts
 router   routermon (router netns) :50001 ┼──► prometheus ◄─┘        SAMPLE 1 s: EOS agents' CPU, memory
 host     probe-exporter :9102  ──────────┘   127.0.0.1:9090
            ▲ tails run/sent.log, run/recv.log  │
            │ (bind mount of source and sink)  grafana  127.0.0.1:3000 (anonymous, read-only)

 burst.py (on the host) ── pathvector client ──► speaker gRPC :51200   (block / unblock)
                        └─ POST /mark ─────────► probe exporter        (when each RPC was asked for)
```

Lab values only: RFC 5398 AS numbers, RFC 5737 / RFC 3849 addresses,
198.18.0.0/15 (RFC 2544) for bulk routes, and the lab block community
`64496:666`. The router is configured as in `ceos-block` (recognition by
community, discard next hop) plus a gNMI server.

## Collection model

| Source | How | Rate | Why |
|---|---|---|---|
| pathvectord's own metrics (`pathvectord_*`) | Prometheus scrape | 1 s | aggregates (gauges, counters, histograms) need no timestamps of their own; no daemon change |
| pathvectord process, threads, BGP socket; host CPU/load/memory | `hosts/procmon.py` sidecar in the speaker's netns, scraped | 1 s | see [Why a sidecar](#why-a-sidecar-and-not-node-exporter) |
| EOS agents (Bgp-main, IpRib, FibServices, KernelFib, Sysdb) at 1 s; router's BGP socket | the same script in the router's netns (`routermon`), scraped | 1 s | EOS refreshes its own process telemetry only every 30 s |
| block and unblock latency | `pathvector-lab probe-exporter` on the host, from the sender's and sink's logs, scraped | 1 s | judged as a run's report judges them, on the same clock and timeline |
| router BGP state and prefix counts | gNMI ON_CHANGE, gnmic → Prometheus remote write | as it changes | push, with the router's own timestamp |
| router agents' CPU and memory | gNMI SAMPLE 1 s, gnmic → remote write | 1 s (values refresh every 30 s) | these leaves do not support on-change usefully |

gnmic writes into Prometheus with **remote write** (Prometheus runs with
`--web.enable-remote-write-receiver`) rather than exposing a page for
Prometheus to scrape. A scraped page only shows the latest value at each
scrape, stamped with the scrape time: a session that goes down and up within
one interval would not appear at all, and every change would be late by up to
a scrape. Remote write keeps each update as its own sample with the time the
router stamped on it. The cost is that a value that has not changed has no
recent sample, so the dashboard reads gNMI series with
`last_over_time(...[12h])`, and Prometheus accepts samples up to a day old
(`out_of_order_time_window`), for the initial sync of a state that changed
long ago.

### gNMI paths: on-change or sampled, and how it was checked

All under `/network-instances/network-instance[name=default]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor`
unless shown otherwise.

| Path | Mode | Seen in the smoke test |
|---|---|---|
| `state/session-state` | ON_CHANGE | updates only at transitions: `neighbor shutdown` at t, IDLE stamped t+0.18 s; `no neighbor shutdown`, ACTIVE then ESTABLISHED 2 s later; nothing while the session was steady |
| `state/established-transitions` | ON_CHANGE | 1 → 2 with the re-establishment, no other updates |
| `afi-safis/afi-safi[afi-safi-name=IPV4_UNICAST\|IPV6_UNICAST]/state/prefixes` (`received`, `received-pre-policy`, `installed`, `sent`) | ON_CHANGE | 0 → 3000 on load, 3000 → 0 at the shutdown, 0 → 3000 after it, 3000 → 0 on unload; no updates in between. **EOS refreshes these counters about every 2 s**: a single route that stayed 6 s showed as 0 → 1 → 0, each about 2 s after its RPC, but 50 block/unblock cycles of 0.5 s each produced no update at all |
| `/system/processes/process/state/{name,cpu-usage-user,cpu-usage-system,cpu-utilization,memory-usage}` | SAMPLE 1 s | gnmic receives one sample a second, but EOS changes the values (and their timestamps) only every 30 s; gnmic re-stamps them with the receive time (`event-override-ts`) so Prometheus keeps them |

How to check it yourself: `docker logs -f clab-pv-observe-gnmic` prints every
on-change update as it arrives (the process samples are not printed). With
the lab idle it prints nothing; shut the neighbor on the router and the
session-state and prefix updates appear:

```sh
docker exec clab-pv-observe-router Cli -p 15 -c $'configure\nrouter bgp 64497\nneighbor 198.51.100.2 shutdown\nend'
docker exec clab-pv-observe-router Cli -p 15 -c $'configure\nrouter bgp 64497\nno neighbor 198.51.100.2 shutdown\nend'
```

Things learnt about cEOS 4.32.0F's telemetry on the way:

- `/system/cpus` and `/system/memory` describe the **host**, because cEOS-lab
  shares the host's kernel. They are not subscribed.
- `cpu-usage-user` / `cpu-usage-system` are in clock ticks (1/100 s), not the
  nanoseconds OpenConfig specifies (checked against `/proc` of the same
  agents); the dashboard divides by 100.
- A process's `args` leaf carries the container's environment, which names
  host paths; only the leaves above are subscribed.
- EOS's default control-plane ACL drops TCP in the router's namespace except
  listed ports; `routermon` listens on 50001, inside the permitted
  50000-50100 range, so the router's configuration needs no ACL change.

### Why a sidecar, and not node-exporter

The process/host exporter is `hosts/procmon.py`, run in the lab's existing
`netshoot` image, in the network namespace of the node it watches, with the
host's `/proc` bound read-only. node-exporter reports host totals but nothing
per process or per thread, and process-exporter reports processes and threads
but nothing about a socket's queues; both would still need the host's `/proc`
to see a process in another container. One small script gives per-thread CPU,
RSS and the BGP socket's queues (`ss -tmi`: Send-Q, notsent, Recv-Q, skmem,
RTT, cwnd, retransmissions) for any named process, and it picks the process
in its own network namespace, so two labs on one host do not mix. It reads
everything at scrape time and keeps nothing.

### The probe latencies

The source sends a target and a control probe to each family every tick
(`probe.py send`, unchanged, from `../common/hosts`). Both the sender and the
sink log every datagram: the sender each one it sent (dst, seq, send time),
the sink each one it received. Both logs go to `run/` (a bind mount into the
source and the sink), and `pathvector-lab probe-exporter` reads them there on
the host. So the sender's timeline reaches the exporter out of band, never
through the path being blocked, and nothing about it is inferred from the
probes that arrive. `burst.py` marks the time of each block and unblock RPC
(`POST /mark`).

The exporter is `tools/pathvector-lab`'s own judgement, made live
(`src/live.rs`). It joins the logs with `probe::Join`, the code `probe::parse`
uses for a run's report, and reports exactly what `block_window` and
`unblock_window` return for each window:

- **block**: send time of the first target probe of `[block, unblock)`, in
  send order, never received, minus the block RPC time (`effective_within`,
  an upper bound on when the block took effect). Every probe of the window
  delivered after it counts in `pv_lab_probe_delivered_after_block`.
- **unblock**: receive time of the first target probe of `[unblock, next
  block)`, in send order, that was received, minus the RPC time
  (`restored_within`).

Resolution is one probe tick: 2 ms at the default 500 probes/s
(`PV_OBS_PROBE_RATE`). Both include the `pathvector` client's own start (a
process per RPC; `burst.py` prints it as `rpc_p50`). Control probes lost are
counted once the control's path has delivered one (must stay 0).

When a result is final is a property of the logs, not a tuned value
(`--settle`, default 5 s):

- A probe's fate is final once the sink's log has reached its send time plus
  `--settle`. A receipt later than that is not applied, and is counted in
  `pv_lab_probe_late_receipts_total`.
- Live results equal what `pathvector-lab probe-judge` says for the same
  logs, at any point. Each rule above is one function that both call. The
  windows are judged by the report's code (`probe::block_window` and
  `unblock_window`). On a copy of logs still being written, probe-judge
  counts what is not final yet (`not_final`, `pending`), never as lost.
- A block's result is final once its unblock is marked and every probe of its
  window is final. An unblock's is final once its first delivered probe and
  every probe before it are final. If the next block is not marked yet, that
  probe must also be `--settle` behind the sink's log.
- A mark must be posted within `--settle` of its `t`. A later one is refused
  (HTTP 409) and counted in `pv_lab_probe_late_marks_total`.
- Nothing is guessed. If a log stops growing, results wait:
  `pv_lab_probe_pending` counts the marks not judged yet, and
  `pv_lab_probe_log_lag_seconds` shows how far behind each log is. A sink
  receipt waits until the sender's log reaches its time
  (`pv_lab_probe_held_receipts`). A held record that is rejected when its turn
  comes is skipped and counted (`pv_lab_probe_log_errors_total`); the
  receipts behind it are applied, as probe-judge applies them (one function,
  `live::drain_held`, for both).
- What the exporter holds does not grow with a window's length. Each open
  window folds its probes once, in send order, as they become final, and
  keeps only what `block_window` and `unblock_window` need of them: the first
  loss, the deliveries after it, the first delivery. Probes every window has
  folded are forgotten once `max(4 × --settle, 60 s)` behind the sink's log.
  What stays is about that long of probes plus those not final yet, however
  long a block stays open or an unblock goes without restoring. Each poll
  looks only at the probes newly final.

- A mark is accepted only once it is written and synced to `run/marks.log`.
  If the write fails, the mark is refused (HTTP 500), not applied, and
  counted in `pv_lab_probe_mark_persist_failures_total`.
- A mark is accepted only for the run `sent.log` holds at that moment,
  checked against the file before and after the write. Before the sender's
  first line, or after a redeploy the exporter has not read yet, the answer is
  HTTP 503, and the mark should be posted again.
- A run is identified by its content: its id is a hash of the first line of
  `sent.log`, the sender's start line, which carries its start time. Each line
  of `marks.log` carries the run id, and only the current run's marks count.
  When a log's first line changes or the log shrinks, the run is new and is
  judged from the start. Neither depends on when the exporter looked, or on
  whether it was running at redeploy.
- Errors are not defaulted away. A run is judged only once its marks are
  replayed. If `marks.log` exists but cannot be read, holds a line that is not
  a mark, or holds a mark that cannot be replayed (a destination no longer a
  target), the run is not judged. `pv_lab_probe_ready` is 0, and
  `pv_lab_probe_marks_read_failures_total` counts the failures. `/cycles` and
  `/mark` answer HTTP 503 with the reason, which is also written to stderr.
  The read is retried every poll, so fixing the file recovers without a
  restart. A log that cannot be read is retried every poll with nothing of it
  consumed (`pv_lab_probe_log_read_failures_total{log}`); results wait.
  Malformed log lines (`pv_lab_probe_log_errors_total`) and failed HTTP
  connections (`pv_lab_probe_http_errors_total`) are counted. All of these
  are on the dashboard and must stay 0.

Restarting the exporter re-reads both logs and the current run's marks, and
judges the run again from the start. `marks.log` keeps earlier runs' marks,
and they are never judged against a later run. Tests in
`tools/pathvector-lab/tests/exporter_process.rs` run the exporter as a
process across a redeploy, on a `marks.log` it cannot read, replay or write,
on a `sent.log` it cannot read, and on malformed requests.

Replay tests in `tools/pathvector-lab/tests/live_replay.rs` feed probe logs
through the live judgement. Each requires the result to equal the report's for
the same logs. The streams include the shapes that broke the earlier,
inferring exporter:

- a late receipt inside a window;
- a late receipt from before a window;
- a tick straddling the block RPC;
- a tick lost whole at a window's leading edge;
- a lost control's block latency;
- reordered controls;
- a 40-tick streak with every probe lost.

They also cover a lagging sender log, a late mark, a receipt later than
`--settle`, an unblock whose window a late block mark ends, a rejected record
among held receipts, an hour-long block and a ten-minute unblock that never
restores (bounded state and per-poll work, judged as probe-judge judges them
after most of their probes are forgotten), and 300 seeded random streams. They run in `cargo test` (CI's Test job):

```sh
cargo test -p pathvector-lab --test live_replay
```

## Running it

Requirements: those of the [containerlab tutorial](../../docs/src/tutorials/containerlab/index.md),
a cEOS-lab image you imported yourself (`docker import cEOS-lab-4.32.0F.tar.xz
ceos:4.32.0F`), the `pathvector` client on `PATH` (or `PV_OBS_CLI`), and
Python 3 on the host. All other images are pinned by digest and pulled on the
first deploy: Prometheus 3.8.0, Grafana 12.3.0, gnmic 0.42.1, netshoot, and
grpcurl 1.9.3 for `burst.py load`.

```sh
docker build --target pathvectord -f tools/pathvector-e2e/Dockerfile.pathvectord -t pathvector-lab:observe .
cargo build --release -p pathvector-lab
cd lab/observe
mkdir -p run                          # the probe logs; create it as yourself
export PV_LAB_SPEAKER_IMAGE=pathvector-lab:observe CLAB_LABDIR_BASE=/tmp
containerlab deploy -t topology.clab.yml
../../target/release/pathvector-lab probe-exporter --dir run \
    --listen 127.0.0.1:9102 --listen 172.20.20.1:9102 \
    --pair 203.0.113.10=203.0.113.11 --pair 2001:db8:200::10=2001:db8:200::11 &
```

The exporter runs on the host. Prometheus scrapes it at the management
network's gateway, `172.20.20.1` (containerlab's default network), and
`burst.py` reaches it on loopback. Neither address is reachable from outside
the host. Once both are bound it prints one line,
`{"listening": [...], "pid": ...}`, and `GET /healthz` answers with its PID.
Its tests use these with `--listen 127.0.0.1:0`, so no test picks a port.

Open <http://127.0.0.1:3000> (the dashboard is the home page; anonymous
viewers are read-only, the admin login is the image's lab default). Prometheus
is on <http://127.0.0.1:9090>. Both are published on loopback only; the
containerlab management network is reachable from the host only.

Drive it:

```sh
./burst.py load --count 3000          # 3000 /32s from 198.18.0.0/15, one RPC
./burst.py cycles --n 50 --pretty     # 50 block/unblock cycles of 203.0.113.10
./burst.py cycles --n 20 --dst 2001:db8:200::10
./burst.py unload --count 3000
```

`cycles` never waits without bound. A mark the exporter keeps answering 503
(e.g. `marks.log` cannot be replayed) stops the run after `--mark-deadline`
(default 3 × `--settle`, which should match the exporter's). Any failure
(an RPC, a refused mark, the exporter unreachable, Ctrl-C) prints the reason,
withdraws the target's route so the lab is not left blocked (or says that
it could not), and exits 1. `tools/pathvector-lab/tests/burst_script.rs`
runs it against an exporter that refuses every mark.

### Keeping the data

Before destroying the lab:

```sh
./export.sh /path/to/run-dir          # TSDB snapshot, gnmic and speaker logs, probe logs
containerlab destroy -t topology.clab.yml --cleanup
kill %1                               # the probe exporter
```

`pathvector-lab probe-judge --dir /path/to/run-dir/probe` judges the exported
probe logs and marks offline, by the exporter's rules. Give it the exporter's
`--settle` if that was not the default (5 s).

`export.sh` takes a Prometheus TSDB snapshot (admin API) and copies it out
with `docker cp`; its header shows how to serve it again with any Prometheus,
or dump every sample as OpenMetrics text with `promtool tsdb dump-openmetrics`.
The snapshot keeps the gNMI samples with the router's timestamps.

## The dashboard

`grafana/dashboards/pathvector-lab.json`, provisioned read-only with the
Prometheus datasource (`grafana/provisioning/`). Every panel has a
description in Grafana; in short:

| Panel | Shows | Source |
|---|---|---|
| Block and unblock latency, p50/p99 over 30 s | the latency histograms; dots are each cycle's latest value | probe exporter |
| Cycles and failures in the time range | blocks marked, marks judged unresolved, control probes lost, target probes delivered after a block (probe.rs `block_window`), late receipts, late marks, marks pending, the sink log's lag, exporter not ready, marks.log read failures, log read failures, marks not kept, bad log lines, HTTP errors (all but the first must be 0, or near it) | probe exporter |
| Outbound pending prefixes and oldest pending | `pathvectord_bgp_outbound_pending_prefixes`, `..._oldest_pending_seconds` | pathvectord |
| UPDATEs per second | rate of `pathvectord_bgp_updates_{sent,received}_total` | pathvectord |
| State lock wait / hold, p99 by call site | `pathvectord_state_lock_{wait,hold}_seconds` | pathvectord |
| pathvectord CPU and RSS | user/system CPU (cores), resident set | procmon |
| pathvectord CPU by thread name | per-thread CPU, summed by name | procmon |
| Routes: originated, advertised | `pathvectord_bgp_originated_routes`, `..._adj_rib_out_prefixes` | pathvectord |
| BGP socket queues (both ends) | Send-Q, notsent, Recv-Q of the session's socket at the speaker and at the router | procmon, routermon |
| Session up | pathvectord's `session_up` and the router's session-state == Established | pathvectord, gNMI |
| Router: prefixes from the speaker | received, pre-policy, installed per family | gNMI on-change |
| Router: BGP FSM state | session-state as FSM number, established-transitions | gNMI on-change |
| Router agents: CPU / memory (gNMI) | EOS agents' CPU (cores) and memory, 30 s refresh | gNMI sample |
| Router agents: CPU at 1 s | the same agents from `/proc` | routermon |
| Host: CPU busy and load | the host all containers share; a busy host distorts every latency | procmon |
| Collection health | `up`, scrape duration, remote-write samples in | Prometheus |

## Does observing distort the measurement?

First evidence, 2026-12-06, cEOS 4.32.0F, x86-64 host with 32 CPUs shared
with other work (1-minute load given per run). Each run: `load --count 3000`,
`cycles --n 40 --hold 0.3 --gap 0.3`, `unload`, about 27.5 s. "scrape" is the
lab as it is; "none" is the same with the Prometheus container stopped, so
nothing scrapes pathvectord or the sidecars. pathvectord's CPU is the change
in utime + stime of its process over the run (10 ms ticks); latencies are
from the probe exporter's per-cycle results (the Python exporter this lab
had then, which inferred the timeline from the probes that arrived; these
cycles had no loss at a window's edge, which is where it was wrong). Runs
alternated.

| Run | Mode | Load 1m | pathvectord CPU | CPU % of a core | block p50 | block p99 | unblock p99 |
|---|---|---|---|---|---|---|---|
| 0 | scrape | 1.09 | 0.30 s | 1.09 | 8.70 ms | 10.04 ms | 11.02 ms |
| 1 | none | 6.50 | 0.29 s | 1.03 | 9.18 ms | 21.51 ms | 19.51 ms |
| 2 | scrape | 7.04 | 0.31 s | 1.12 | 8.66 ms | 10.49 ms | 10.06 ms |
| 3 | none | 4.13 | 0.27 s | 0.98 | 8.79 ms | 10.93 ms | 10.43 ms |
| 4 | scrape | 2.60 | 0.32 s | 1.16 | 8.99 ms | 10.13 ms | 10.53 ms |
| 5 | none | 1.42 | 0.26 s | 0.95 | 8.58 ms | 10.79 ms | 10.46 ms |

Scraping at 1 s costs pathvectord about 0.04 s of CPU per 27.5 s run (1.12 %
against 0.99 % of a core on average): about 1.5 ms of CPU per scrape, near the
10 ms tick resolution of three runs, so a bound rather than a precise figure.
Block latency shows no effect: p50 8.7-9.0 ms either way, p99 10.0-10.5 ms
scraped against 10.8-10.9 ms unscraped, apart from run 1 (21.5 ms), which ran
while the host's load was 6.5. Host load moves p99 more than scraping does;
the host panel is there to show it. 40 cycles a run is a small sample for a
p99: it is the largest of the 40.

## Known gaps

- pathvectord's gRPC event streams (`WatchPeers`, `WatchRoutes`) are not on
  the timeline yet; they would add per-event daemon timestamps.
- The router-side prefix counters refresh about every 2 s on cEOS, so they
  show sustained changes, not sub-second blocks; the probe and the
  `fibmon`-style kernel route log of `ceos-block` are the fine-grained
  router-side signals.
- Only cEOS: there is no FRR variant (FRR has no gNMI server; its telemetry
  would be a different collector).
- `pathvectord_bgp_adj_rib_out_prefixes` stayed 0 while 3000 originated
  routes were advertised to the router (the router counted 3000 received):
  the gauge appears to be refreshed only on paths that originating over gRPC
  does not take. Recorded here; the daemon is unchanged by this lab.
- The lab name is fixed (`pv-observe`), because the Prometheus and gnmic
  configurations address the nodes by container name.
