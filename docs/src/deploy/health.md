# Health and monitoring

> **You'll need to know:** what a [session](../glossary.md#session) and the
> [FIB](../glossary.md#fib) are, and the [configuration](configuration.md) settings
> `health_port` and `metrics_port`.

`ironbgpd` answers two HTTP questions: "is the process alive?" (`/livez`)
and "is it doing its job?" (`/readyz`), each with a list of reasons when the
answer is no. It also publishes Prometheus metrics for sessions, routes and
the kernel. Point your supervisor at the first, your load balancer or
orchestrator at the second, and your alerting at the third.

The authoritative lists are
[ARCHITECTURE.md, Supervision and health](https://github.com/dbrucknr/ironbgp/blob/main/ARCHITECTURE.md#supervision-and-health)
(every reason code) and
[crates/ironbgpd/README.md, Metrics reference](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/README.md#metrics-reference).

## Liveness and readiness

Enable with `health_port` (the container image expects `9180`); the listener
binds `health_address`, loopback by default, and is unauthenticated.

```sh
curl -s http://127.0.0.1:9180/livez
curl -s http://127.0.0.1:9180/readyz
```

| State | Meaning | `/livez` | `/readyz` |
|---|---|---|---|
| Live | nothing fatal has happened | 200 | — |
| Ready | live, startup complete, the event loop has made progress in the last 10 s, every requirement met | 200 | 200, `"status":"ok"` |
| Degraded | ready, with something optional impaired | 200 | 200, `"status":"degraded"` and the reasons |
| Not ready | a requirement is unmet, or the daemon is stopping | 200 | 503, `"status":"not_ready"` and the reasons |
| Failed | a required task was lost; the process exits with status 1 | — | — |

Both endpoints return the same JSON, keeping unmet requirements
(`not_ready`) apart from optional impairments (`degraded`). `reason` values
are stable; `detail` is for people.

**Ready does not mean any peer is Established**, nor that the controller has
replayed its originated routes. Watch sessions with metrics (below), and
replay with the `replay_timeout` hold
([PERSISTENCE.md](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/PERSISTENCE.md#holding-sessions-until-the-controller-has-replayed)).

**Nothing restarts the daemon but you.** A lost required task ends the process
with status 1, abruptly (no NOTIFICATION; installed kernel routes stay until
the next start removes them). Run it under systemd with
`Restart=on-failure`, or a container restart policy.

### Reason codes you are most likely to see

| Code | Kind | What it means | Where to look |
|---|---|---|---|
| `starting` | not ready | startup has not finished, or the event loop has not yet run | expected for a moment at every start |
| `shutting_down` | not ready | SIGTERM/SIGINT received | expected during a stop |
| `event_loop_unresponsive` | not ready | the event loop made no progress for 10 s (busy or stuck); the daemon stays live so that sessions are not dropped | lock-hold metrics below |
| `kernel_fib_journal_unwritable` | not ready (with `fib_install`) | kernel route changes cannot be recorded, so none are made: **the kernel is frozen** | [Troubleshooting](troubleshooting.md#fib-errors) |
| `kernel_fib_routes_not_applied` | not ready with `fib_required`, else degraded | some prefixes' latest kernel write failed, or another route blocks them | [Troubleshooting](troubleshooting.md#fib-errors) |
| `kernel_fib_tracking_unavailable` | not ready with `fib_required`, else degraded | the kernel route snapshot is resynchronising or not loaded | |
| `kernel_fib_unavailable` | degraded | `fib_required = false` and the route writer could not be opened | |
| `rpki_data_unavailable` | not ready when RPKI rejects invalid routes | no usable validation data | |
| `rpki_cache_disconnected` | degraded | the RTR cache is unreachable; data is kept while still usable | |
| `rpki_client_stopped`, `rpki_reevaluation_stopped` | degraded (the process exits instead when RPKI rejects invalid routes) | the RTR client, or the task that re-evaluates imported routes after an RPKI change, has ended | |
| `bgp_listener_ipv4_down` / `bgp_listener_ipv6_down` | degraded | one of the two BGP listeners is gone | |
| `peer_session_task_dead` | degraded | a peer's session task died and is being replaced after a backoff (ADR-032) | |
| `metrics_exporter_down` | degraded | `/metrics` is gone | |
| `planned_restart_record_unwritable`, `_stuck`, `_not_a_file`, `_not_durable` | degraded | the planned-restart record of ADR-027 could not be used, so this start cleared the Forwarding State bit | [Troubleshooting](troubleshooting.md#degraded-start-after-a-planned-restart) |
| `replay_incomplete` | degraded | the replay timeout started the sessions and the controller has not called `CompleteReplay` since: [End-of-RIB](../glossary.md#end-of-rib) is withheld (ADR-062) | [Restart and persistence](../how/restart.md) |
| `originated_store_corrupt`, `originated_store_unusable`, `originated_store_failed` | degraded | with `forwarding_state_after_crash`, the originated-route store was damaged, could not be read or removed, or a write to it failed; this start (or, for `_failed`, the next) clears the Forwarding State bit (ADR-073) | [Restart and persistence](../how/restart.md) |

A management call whose handler panics ends the process too (exit 1,
`management_handler_panicked`): what it was changing may be half-changed. The
ERROR line names the RPC and the panic, and
`ironbgpd_task_failures_total{task="management_handler"}` counts it (ADR-087).

Startup failures (exit 1, never ready) are coded
`management_server_bind_failed`, `health_listener_bind_failed`,
`no_bgp_listener`, `fib_writer_unavailable` and `fib_journal_unusable`.

## Metrics

Enable with `metrics_port` (conventionally `9179`). It binds
`metrics_address`, loopback by default, has no authentication, and its series
name every peer: firewall any wider address
([Where `/metrics` listens](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/README.md#where-metrics-listens)).

```sh
curl -s http://127.0.0.1:9179/metrics | grep '^ironbgpd_'
```

The ones to graph first:

| Metric | Labels | Read it as |
|---|---|---|
| `ironbgpd_health_ready` | — | 1 while `/readyz` would answer 200 |
| `ironbgpd_health_unmet_requirement` | `reason` | 1 while that requirement is unmet |
| `ironbgpd_health_degraded` | `reason` | 1 while that optional impairment holds |
| `ironbgpd_bgp_session_up` | `peer` | 1 while Established |
| `ironbgpd_bgp_sessions_terminated_total` | `peer`, `reason` | why sessions ended: `unclean`, `notification` (the peer sent one), `notification_sent`, `operator_stop`, `send_hold_timer_expired` |
| `ironbgpd_bgp_adj_rib_in_prefixes` / `_adj_rib_out_prefixes` | `peer` | routes received from / sent to each peer |
| `ironbgpd_bgp_loc_rib_prefixes`, `ironbgpd_bgp_originated_routes` | `afi` | best routes; routes this daemon originates |
| `ironbgpd_bgp_outbound_pending_prefixes`, `ironbgpd_bgp_outbound_oldest_pending_seconds` | `peer`, `afi` | routes owed to a peer and not yet queued, and how long the oldest has waited |
| `ironbgpd_watch_routes_pending_prefixes` | — | prefixes changed and not yet sent to `WatchRoutes` clients: how far behind slow watchers are |
| `ironbgpd_watch_lagged_total` | `stream` | `WatchPeers` streams ended with `DATA_LOSS` for falling behind |
| `ironbgpd_bgp_initial_export_seconds` | `peer`, `afi` | Established to [End-of-RIB](../glossary.md#end-of-rib) sent: how long a full send took |
| `ironbgpd_bgp_fib_routes_installed`, `_uninstalled`, `_blocked` | `afi` | kernel state; uninstalled routes are still advertised |
| `ironbgpd_bgp_fib_journal_failing` | — | 1 while the journal cannot be written |
| `ironbgpd_bgp_fib_write_failures_total` | `afi`, `op` | kernel writes that failed |
| `ironbgpd_sessions_held`, `ironbgpd_replay_timeouts_total` | — | the replay hold is on; the hold ended by timeout instead of `CompleteReplay` |
| `ironbgpd_replay_incomplete`, `ironbgpd_replay_incomplete_seconds` | — | 1 until the controller calls `CompleteReplay`, and for how long: [End-of-RIB](../glossary.md#end-of-rib) is withheld meanwhile, also after the timeout has started the sessions |
| `ironbgpd_sidecar_write_failures_total` | — | API changes in effect but not saved |
| `ironbgpd_bgp_ipv6_next_hop_missing` | `peer` | 1 while a session that negotiated IPv6 unicast has no IPv6 next hop of ours to be sent (no global session address and no `local_ipv6`, ADR-076): IPv6 routes that need one are not sent to it |
| `ironbgpd_rpki_answer_records`, `ironbgpd_rpki_answer_records_limit` | — | the most records one RTR answer has carried since start, and the most it may (`max_answer_records`); past it an answer is refused |
| `ironbgpd_task_failures_total` | `task` | long-lived tasks lost |
| `ironbgpd_state_lock_hold_seconds`, `ironbgpd_state_lock_wait_seconds` | `kind` | histograms of how long the routing state was held and waited for |
| `ironbgpd_originated_store_journal_wait_seconds` | `kind` | with `forwarding_state_after_crash`, how long a single `OriginateRoute` (`grpc_originate`) or `WithdrawOriginatedRoute` (`grpc_withdraw`) waited for the originated-route store's lock: at most one hold of a batch and its store write (#523) |
| `ironbgpd_single_change_waited_past_one_hold_total` | `kind` | single changes that waited for that lock through more than one hold of a batch, which the design rules out; each is also logged at WARN. No series until one does |

Not every series exists from the start:

- A configured peer has `ironbgpd_bgp_session_up`, `_adj_rib_in_prefixes`
  and `_adj_rib_out_prefixes` at zero from the moment it is configured. Its
  other series (terminations, UPDATE counts, outbound backlog,
  `ironbgpd_bgp_ipv6_next_hop_missing`, …) appear with the first event that
  sets them. Per-peer series are zeroed, not removed, when a peer is removed.
- `ironbgpd_sessions_held`, `ironbgpd_replay_incomplete` and
  `ironbgpd_replay_incomplete_seconds` exist only when `replay_timeout` is
  set; without it there is no hold and no series. An alert on them is silent,
  not firing, on a daemon without the hold.
- `ironbgpd_health_degraded` and `ironbgpd_health_unmet_requirement` have a
  series for every condition from the start.

### Alerts to start from

```promql
# Not ready (page)
ironbgpd_health_ready == 0

# Which requirement, and which impairment
ironbgpd_health_unmet_requirement == 1
ironbgpd_health_degraded == 1

# A session is down
ironbgpd_bgp_session_up == 0

# Sessions flapping
increase(ironbgpd_bgp_sessions_terminated_total[15m]) > 3

# The kernel is frozen: changes cannot be recorded (treat as a forwarding fault)
ironbgpd_bgp_fib_journal_failing == 1

# Kernel writes failing
rate(ironbgpd_bgp_fib_write_failures_total[5m]) > 0

# A peer is owed routes that have waited too long
ironbgpd_bgp_outbound_oldest_pending_seconds > 5

# Sessions started without the controller's replay
increase(ironbgpd_replay_timeouts_total[1h]) > 0

# End-of-RIB still withheld long after the sessions started: the controller
# has not called CompleteReplay (peers keep stale routes until it does)
ironbgpd_replay_incomplete == 1 and ironbgpd_sessions_held == 0

# API changes not saved: a restart would undo them
increase(ironbgpd_sidecar_write_failures_total[1h]) > 0

# The RTR cache's answers have come within a quarter of max_answer_records:
# raise it before one is refused (ADR-077)
ironbgpd_rpki_answer_records / ironbgpd_rpki_answer_records_limit >= 0.75
```

The thresholds are starting points, not tested recommendations. Also alert on
the process exiting (from your supervisor), since a required task's loss ends
it. More queries:
[Useful PromQL queries](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/README.md#useful-promql-queries).

## Logs

The daemon writes its log to standard output, one line per event. With
`RUST_LOG` unset or empty it logs **WARN and above, the session lines**
(each session established or ended, each NOTIFICATION sent or received, at
INFO or WARN) **and a summary of what the API changed in the originated
routes** (at most one INFO line every 10 s): the lines that ask you to act or check something (an
unconfirmed NOTIFICATION delivery at a `withdraw` stop, a peer with no IPv6
next hop, an RTR answer near `max_answer_records`, a configuration warning),
every error, and what your sessions are doing. Until issue #489 the default
was ERROR only, and those warnings were lost unless `RUST_LOG` was set.

`RUST_LOG` replaces the default when it names at least one directive:
`RUST_LOG=info` adds startup, stop and Graceful Restart lines, and
`RUST_LOG=info,ironbgpd=debug` more. A per-crate filter such as
`ironbgpd=info` logs only that crate, at that level and above.

No INFO line is written per route, per received UPDATE or per management
call (issue #258), so `RUST_LOG=info` is safe at any table size. DEBUG is not:
it writes a line per UPDATE, per origination call and per route originated or
withdrawn. Under systemd the log reaches syslog through the journal, each line
with its level as its priority. A run of failed kernel
installs (for example without `CAP_NET_ADMIN`) is logged at WARN once per
route. Levels, field names and filter recipes: [Logging](logging.md). The
decisions are
[ADR-078](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-078--with-rust_log-unset-the-daemon-logs-warn-and-above)
and
[ADR-079](https://github.com/dbrucknr/ironbgp/blob/main/DECISIONS.md#adr-079--logging-conventions-session-lines-on-by-default-nothing-per-route-or-per-message-above-debug).

## Stopping

SIGTERM and SIGINT are the same request; a second one ends the daemon at once
with status 1. Within `shutdown_deadline` (default 5 s, at most 300) the
daemon: answers `/readyz` with 503 (`shutting_down`), refuses API changes,
stops reading events, closes every session (normally with a Cease
NOTIFICATION), then handles its kernel routes per `shutdown_mode`:

| `shutdown_mode` | Kernel routes | A [Graceful Restart](../glossary.md#graceful-restart) peer |
|---|---|---|
| `withdraw` (default) | every route the daemon installed is removed | is told to flush our routes |
| `retain` | pending changes applied, routes left in place until the next start removes them | keeps our routes as stale until we return or its timers expire |

Each closed connection is then read until the peer ends its side, which it does
once it has read the NOTIFICATION, until 250 ms before `shutdown_deadline`. A
peer that has not by then may not have read it, and a Graceful Restart peer that
sees the connection reset instead keeps our routes as stale until its restart
timer ends. The daemon logs `close drain expired, NOTIFICATION delivery not
confirmed` and counts `ironbgp_session_close_drain_expired_total`. A router
busy with a large table can take seconds to read a Cease: give it a
`shutdown_deadline` that covers it, and keep the service manager's stop timeout
(systemd `TimeoutStopSec`, a container runtime's stop timeout) above that.

| Exit status | Meaning |
|---|---|
| 0 | Every step finished in time, and every peer ended its side (or the mode is `retain`) |
| 1 | Something was not done: a NOTIFICATION not written, a session still closing, a kernel route not removed or a kernel change not applied, or time ran out. Also a second SIGTERM or SIGINT |
| 3 | A `withdraw` stop that did everything else, but a peer had not ended its side by the deadline: it may still hold our routes as stale. Proposed (ADR-075), pending the owner's veto |

The full sequence, the
NOTIFICATION each kind of peer gets, and what a stop does not cover (SIGKILL,
a crash, a lost task):
[Stopping ironbgpd](https://github.com/dbrucknr/ironbgp/blob/main/crates/ironbgpd/README.md#stopping-ironbgpd).
Planned restarts and upgrades:
[PILOT_RUNBOOK.md, Planned restart and upgrade](https://github.com/dbrucknr/ironbgp/blob/main/PILOT_RUNBOOK.md#5-planned-restart-and-upgrade).
