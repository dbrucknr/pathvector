# ironbgpd

The BGP daemon. It manages one TCP session per configured peer, maintains a three-table
RIB (Adj-RIB-In, Loc-RIB, Adj-RIB-Out), evaluates import/export policy, and exposes
a gRPC management API for inspecting and controlling operational state.

---

## What does a BGP daemon do?

A BGP daemon is the process that runs the Border Gateway Protocol on a router or server.
It speaks BGP to neighbouring routers (called *peers*), exchanges route advertisements,
and decides which routes to install in the local routing table.

`ironbgpd` does three things continuously:

1. **Session management** — opens and maintains TCP connections to each configured peer.
   If a connection drops it retries automatically.

2. **RIB management** — when a peer advertises a prefix, it is stored in Adj-RIB-In
   (raw, pre-policy), replacing that peer's older advertisement. If import policy accepts
   it, it becomes the peer's candidate in Loc-RIB (the decision table); if policy rejects
   it, the peer's older candidate is withdrawn, because the new advertisement implicitly
   withdraws the old one (RFC 4271 §9). The same holds for an announcement dropped before
   policy: an AS_PATH loop or our own address as NEXT_HOP leaves the peer with no candidate
   (the ineligible route is kept in Adj-RIB-In), and AS 0 (RFC 7607), an `AS_SET` or
   `AS_CONFED_SET` (RFC 9774) or a syntactically invalid NEXT_HOP is treated as a
   withdrawal (RFC 7606), removing the older route outright. Neither AS 0 nor a set is
   ever advertised, and there is no setting that permits sets.
   Best-path selection then picks a winner, which
   goes to Adj-RIB-Out for each peer that export policy allows it to reach.

3. **gRPC API** — a management interface (not BGP) where you inspect peers, query
   routes, and change policy at runtime.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| Rust ≥ 1.88 | Install via [rustup](https://rustup.rs) |
| `protoc` ≥ 3 | Required at build time for gRPC code generation |

```bash
# macOS
brew install protobuf

# Debian / Ubuntu
sudo apt-get install -y protobuf-compiler
```

---

## Building and running

```bash
# Debug build (fast compile)
cargo build -p ironbgpd

# Release build (use this for production)
cargo build -p ironbgpd --release

# Run with logging
RUST_LOG=info ./target/release/ironbgpd config.toml

# Or run without installing
RUST_LOG=info cargo run -p ironbgpd -- config.toml
```

Log levels: `error`, `warn`, `info`, `debug`, `trace`. With `RUST_LOG` unset or
empty the daemon logs `warn` and above, and the session lines on the target
`ironbgpd::session` at `info`: each session established or ended, and each
NOTIFICATION sent or received, with its code and subcode by name (ADR-078, ADR-079),
and a summary of the API's changes to the originated routes on `ironbgpd::route`, at
most every 10 s (ADR-080). A
`RUST_LOG` that names a directive replaces that default. `info` adds startup, stop and
other lifecycle events; no `info` line is written per route, per UPDATE or per
management call. `debug` adds a line per received UPDATE, per origination call and per
route originated or withdrawn (`ironbgpd::route=debug` alone turns on the last), and
per-attribute parsing detail. Under systemd each line carries its level to the journal
and syslog as its priority. Levels, field names and recipes:
[Logging](../../docs/src/deploy/logging.md).

When a peer ends a session with a shutdown message (RFC 9003), also inside a Hard Reset,
it is logged at `info` as `the peer sent a shutdown communication`, with the peer and
the message. The text is the peer's and is written escaped. A malformed one is a `warn`
with the bytes in hexadecimal.

On startup you should see:

```
INFO ironbgpd: gRPC management API listening addr=127.0.0.1:50051 mutual_tls=false reflection=false
INFO ironbgpd: session established peer=10.0.0.1 remote_as=65001 hold_time=90 peer_type=External rib_prefixes=0
```

---

## Configuration

ironbgpd takes a TOML file as its only argument. The whole file, and the peers
saved beside it, are checked before anything is bound, started or written; see
[Checking a configuration](#checking-a-configuration).

### Minimal example

```toml
[daemon]
local_as = 65002
bgp_id   = "10.0.0.2"

[[peers]]
address   = "10.0.0.1"
remote_as = 65001
```

### `[daemon]` fields

| Field | Type | Default | Description |
|---|---|---|---|
| `local_as` | `u32` | **required** | This router's AS number |
| `bgp_id` | `IPv4` | **required** | Router-ID in dotted-decimal. Only `0.0.0.0` is refused: RFC 6286 §2.1 makes the BGP Identifier a non-zero 32-bit value, no longer necessarily a host address. Some implementations nonetheless refuse a loopback identifier from a peer (GoBGP did in interoperability testing), so use a non-loopback value when peering with them |
| `local_ipv6` | IPv6 address | — | This router's IPv6 address for sessions that have none of their own: a session over IPv4, or one whose local address is link-local. Where the daemon sends its own address as an IPv6 next hop (every IPv6 route to an eBGP peer, `next_hop_self`, a route originated with next hop `""` / `::`), a session over IPv6 is sent its own local address and every other session `local_ipv6` (RFC 4271 §5.1.3, RFC 4760 §3, ADR-076). **Without it a session over IPv4 that negotiates IPv6 unicast is sent no IPv6 route that needs our address** (one already sent is withdrawn): the daemon logs a WARN when the session comes up and sets `ironbgpd_bgp_ipv6_next_hop_missing{peer}` to 1. IPv6 routes are still received, and iBGP peers are sent them with the next hop unchanged |
| `cluster_id` | `u32` | `bgp_id` as a 32-bit number | Route Reflector CLUSTER_ID (RFC 4456), used only when some peer has `is_rr_client = true`. Prepended to `CLUSTER_LIST` on reflected routes; a route from an iBGP peer whose `CLUSTER_LIST` already contains it is treated as withdrawn (RFC 4456 §8). **Reflectors of different clusters in one AS need distinct values**: a reflector drops routes that passed through another cluster with the same ID. Redundant reflectors of one cluster share it |
| `hold_time` | `u16` | `90` | Proposed hold timer in seconds. Negotiated down to the peer's value if lower. `0` or at least `3` (RFC 4271 §4.2); `1` and `2` are refused |
| `grpc_port` | `u16` | `50051` | TCP port for the gRPC management API |
| `management` | table | loopback, plaintext | Where the management API listens and who may use it. See [Securing the management API](#securing-the-management-api) |
| `metrics_port` | `u16` | — | TCP port for the Prometheus `/metrics` scrape endpoint. Omit to disable. Conventional value: `9179`. Where it listens is `metrics_address` |
| `metrics_address` | IP address | `127.0.0.1` | Address the `/metrics` endpoint binds. It has no authentication or TLS, and its series name every peer, so a non-loopback address (a wildcard included) is logged as a warning and needs a firewall. Has no effect without `metrics_port`. See [Where `/metrics` listens](#where-metrics-listens) |
| `fib_required` | `bool` | `false` | Set to `true` when forwarding depends on the kernel routes the daemon installs: startup then fails without a route writer (always, outside Linux), and the daemon is not ready while kernel integration is failing. See [Health and supervision](#health-and-supervision) |
| `health_port` | `u16` | — | TCP port for the HTTP `/livez` and `/readyz` endpoints. Omit to disable. The container image expects `9180`. A port that cannot be bound fails startup. See [Health and supervision](#health-and-supervision) |
| `health_address` | IP address | `127.0.0.1` | Address the health endpoints bind. They are unauthenticated |
| `graceful_restart_time` | `u16` | `0` | Seconds peers should hold our routes after an unclean session loss (RFC 4724 §3). `0` lists no address family, so peers withdraw our routes immediately. See [Graceful Restart](#graceful-restart-rfc-4724) |
| `replay_timeout` | `u16` | `0` | Hold every BGP session at startup until a controller calls `CompleteReplay`, or this many seconds pass. Either way End-of-RIB waits for `CompleteReplay` (ADR-062): the timeout starts the sessions, it does not complete the table. `0` starts sessions at once and waits for no replay. See [Holding sessions until a replay](PERSISTENCE.md#holding-sessions-until-the-controller-has-replayed) |
| `forwarding_state_after_restart` | `bool` | `false` | Set the Forwarding State bit for IPv4 and IPv6 unicast in the first OPEN after a **planned** restart (a SIGTERM/SIGINT stop with `shutdown_mode = "retain"`), so a Graceful Restart peer keeps our routes until End-of-RIB instead of removing them at reconnection. Refused unless `graceful_restart_time > 0`, `replay_timeout` is above 0 and below the advertised Restart Time, `fib_install = false` and `shutdown_mode = "retain"`. Writes `planned_restart_record` at such a stop. See [ADR-027](../../DECISIONS.md) and [PERSISTENCE.md](PERSISTENCE.md#setting-the-f-bit-after-a-planned-restart-opt-in) |
| `forwarding_state_after_crash` | `bool` | `false` | Set the Forwarding State bit for IPv4 and IPv6 unicast in the first OPEN after **any** restart, a crash included, when the start read the originated-route store intact before any session. Every origination is then written to the store, and flushed, before it is applied, and every withdrawal after; the stored routes are never re-originated or advertised (the controller replays as always), and `CompleteReplay` drops the previous process's part. A missing, damaged or unreadable store, or one a failed write invalidated, gives F = 0 and an error (`originated_store_*` on `/readyz`). Same conditions as `forwarding_state_after_restart`. See [ADR-073](../../DECISIONS.md) and [PERSISTENCE.md](PERSISTENCE.md#setting-the-f-bit-after-a-crash-opt-in) |
| `originated_route_store` | path | `<config>.originated` | Where `forwarding_state_after_crash` keeps the store. Its directory must be writable by the daemon's user, with room for about twice the originated table. With the setting off, each start removes a store at this path |
| `planned_restart_record` | path | `<config>.planned-restart` | Where `forwarding_state_after_restart` records a planned restart. Its directory must be writable by the daemon's user; with the config in a root-owned directory, point this at a state directory. Unwritable while the setting is on: a startup warning and `planned_restart_record_unwritable` (degraded) on `/readyz`, and every restart clears the F bit. A record that exists and cannot be removed does not stop the daemon: that start clears the F bit and reports `planned_restart_record_stuck` (degraded), and taints the record so that a later start does not reuse it ("NOT tainted" in the reason if that fails: delete the record, see ADR-027). A symlink or other non-file at the path is never followed or changed: each start reports `planned_restart_record_not_a_file`, clears F, and `check` warns. Neither the path nor its temporary file may be the config file, sidecar or FIB journal, whatever the setting. |
| `fib_table` | `u32` | `254` | Linux routing table BGP routes are installed into. See [Kernel routing tables](#kernel-routing-tables) |
| `next_hop_table` | `u32` | `254` or `0`, as `fib_table` | Routing table `NEXT_HOP` is resolved against. **Required** when `fib_table` is neither `254` nor `0` |
| `fib_metric` | `u32` | `20` | Metric of installed BGP routes |
| `fib_install` | `bool` | `true` | Whether routes are installed into the kernel (Linux). `false` needs no journal, and cannot be combined with `fib_required = true` |
| `fib_journal` | path | `<config file>.fib-journal` | Record of the kernel routes this daemon added. Must be writable and used by one daemon only. See [Routes the daemon did not add](#routes-the-daemon-did-not-add) |
| `restarting` | `bool` | `false` | Set to `true` when restarting ironbgpd to set the RFC 4724 Restart State (R) bit, so peers do not wait for our End-of-RIB before advertising to us. It does not affect the Forwarding State bit. Remove after restart. Ignored when `graceful_restart_time = 0` |
| `shutdown_deadline` | `u16` | `5` | Seconds, 1 to 300, that stopping on SIGINT or SIGTERM may take in all. Sessions get half of it to write their NOTIFICATIONs; peers then get until 250 ms before the end to read them and end their side, while the kernel routes are handled. Raise it for a peer that is slow to read a Cease (a router busy with a large table), and keep the service manager's stop timeout above it. The default is below the ten seconds a container runtime waits. See [Stopping ironbgpd](#stopping-ironbgpd) |
| `shutdown_mode` | `"withdraw"` \| `"retain"` | `"withdraw"` | What happens to the routes the daemon installed in the kernel when it stops: removed, or left. Also what a Graceful Restart peer is told, and so whether it keeps our routes. See [Stopping ironbgpd](#stopping-ironbgpd) |
| `shutdown_message` | string | — | The reason sent to every peer without a `shutdown_message` of its own, at most 128 bytes, no control characters (RFC 9003 §2, §6). Omitted: none is sent |
| `tcp_md5_enforcement` | `"required"` \| `"best-effort"` | `"required"` | What to do when a peer has `md5_password` but this host cannot enforce TCP MD5 (kernel without `CONFIG_TCP_MD5SIG`, non-Linux, IPv6 peer). `"required"` refuses to connect and closes the peer's inbound connections; `"best-effort"` connects and accepts **unauthenticated** and logs a warning. See [TCP MD5 authentication](#tcp-md5-authentication-rfc-2385) |

### `[[peers]]` fields

| Field | Type | Default | Description |
|---|---|---|---|
| `address` | IP address | **required** | Peer's IPv4 or IPv6 address. Its family is the session's transport; which address families are exchanged is negotiated separately (RFC 4760) |
| `remote_as` | `u32` | **required** | Expected remote AS number |
| `port` | `u16` | `179` | TCP port to connect to |
| `import_default` | `"accept"` \| `"reject"` | eBGP: `"reject"`, iBGP: `"accept"` | What to do with routes that don't match any import policy term. eBGP defaults to reject per RFC 8212 |
| `export_default` | `"accept"` \| `"reject"` | eBGP: `"reject"`, iBGP: `"accept"` | What to do with routes that don't match any export policy term |
| `shutdown_message` | `string` | the `[daemon]` one | The reason this peer is sent when the daemon stops (RFC 9003). Not sent when the peer is removed: `RemovePeer` sends Cease / Peer De-configured, which RFC 9003 §2 gives no message (ADR-024). At most 128 bytes, no control characters (RFC 9003 §3, §6), the same rules as `[daemon]`: a value that breaks them is refused when the file is read |
| `is_rr_client` | `bool` | `false` | Make this iBGP peer a Route Reflector client (RFC 4456): its routes are reflected to all other iBGP peers, and other iBGP peers' routes to it, with `ORIGINATOR_ID` and `CLUSTER_LIST` set. Refused on an eBGP peer. See `cluster_id` |
| `stale_route_time` | `u16` | `180` | RFC 8538 stale timer: the longest, in seconds, that a route kept by Graceful Restart may stay stale. `0` disables it. Dynamic peers use the default. See [The stale timer](#the-stale-timer-rfc-8538-41) |
| `idle_hold_time` | `u16` | `1` | Seconds the session waits before it starts again by itself after it ends or fails to establish (RFC 4271 §8.1.1 `IdleHoldTime`). Each restart after a session that lasted under a minute, or never established, doubles the wait up to `max_idle_hold_time` (`DampPeerOscillations`). A dial that then fails waits `connect_retry_time` (default 120 s) for the next one, unless the peer connects first. With `graceful_restart_time` set it must be under it (RFC 4724 §4.2). See [Automatic restarts](#automatic-restarts) |
| `max_idle_hold_time` | `u16` | `60` | The longest the damped wait grows to, in seconds. At least `idle_hold_time` |
| `automatic_retry_limit` | `u16` | `10` | RFC 4486 §4's bound on consecutive automatic restarts: after the peer refuses the session that many times in a row with a Cease (Administrative Shutdown, Peer De-configured, Connection Rejected or Out of Resources), or exceeds its prefix limit after that many `max_prefixes_restart` restarts, the session stays down until `StartPeer`. `0`: no bound. See [Automatic restarts](#automatic-restarts) |
| `originated_next_hop_v4` | `"rewrite"` \| `"preserve"` | `"rewrite"` | The NEXT_HOP of an IPv4 route this daemon originates (`OriginateRoute`) toward this peer. `rewrite`: an eBGP peer is sent the session's local address (RFC 4271 §5.1.3), an iBGP peer the next hop given. `preserve`: the next hop given, to this peer whatever its type. See [What a peer is sent](#services) |
| `originated_next_hop_v6` | `"rewrite"` \| `"preserve"` | `"rewrite"` | The same for an IPv6 route; `rewrite` toward an eBGP peer sends the session's own IPv6 address, or `[daemon] local_ipv6` on a session over IPv4 (ADR-076) |
| `md5_password` | `string` | — | TCP MD5SIG authentication password (RFC 2385), 1–80 bytes; an empty or longer value is a config error. Both sides must use the same password. Linux only; see note below |
| `ebgp_multihop` | `1`–`255` | eBGP: `1`; iBGP: the OS default | eBGP multihop: the IP TTL (IPv6 hop limit) the session sends with, for a peer that many router hops away. **An eBGP peer more than one hop away needs it.** Refused on an iBGP peer and together with `ttl_security_hops`. Nothing is checked on receipt. See [Session TTL](#session-ttl-ebgp-multihop-and-gtsm) |
| `ttl_security_hops` | `1`–`254` | off | RFC 5082 GTSM: send at TTL 255 and drop, in the kernel, what arrives from the peer below `256 − ttl_security_hops` (`1`: only 255, a directly connected peer). The peer must be configured for it too. Linux only; elsewhere the configuration is refused. See [Session TTL](#session-ttl-ebgp-multihop-and-gtsm) |
| `blackhole_authorized_prefixes` | list of IPv4/IPv6 prefixes | — (**denied**) | RFC 7999 BLACKHOLE: setting this **is** the agreement to honor the BLACKHOLE community (65535:666) on this session, and the list is the scope the peer may blackhole (a `/32` or `/128` inside an authorized `/24` or `/48` is covered). Omitted: BLACKHOLE-tagged announcements are ignored — no null route, no Loc-RIB entry, nothing exported. See [BLACKHOLE](#blackhole-routes-rfc-7999) |

### Checking a configuration

```bash
ironbgpd check config.toml
```

reads what a start would read and decides what a start would decide, and does nothing
else: it binds no port, starts no task, writes no file, and leaves the sidecar's
permissions as they are. It is meant for CI and for the step before a deployment.

- Exit status `0`: the configuration may be started. Warnings, if any, are on stderr
  and counted on the `ok` line on stdout.
- Exit status `1`: it may not. The errors are on stderr, one line each. Once the file
  has been decoded, every error found is listed, not just the first; a decoding error
  is reported alone (see below).

Starting the daemon runs the same check first, as the same code, and exits `1` with the
same message before any socket is bound, task started, kernel route touched or file
written. The peers saved in the sidecar are part of what is checked: the daemon runs the
file's peers and the sidecar's together, so that is what has to hold, and an error on a
saved peer says which file holds it. A peer added over gRPC (`AddPeer`) goes through the
same peer rules, so it cannot be added if the file would be refused for it.

Syntax, type, and credential-construction errors stop decoding at the first error: a file
that is not TOML, a value that is not of its field's type (`local_as = "x"`, `bgp_id =
"10.0.0"`), a key that its table does not define, or an `md5_password` that is empty or
longer than 80 bytes. Every table refuses an unknown key, so a misspelt setting is an
error rather than a setting left at its default: `max_prefix = 10` under `[[peers]]` gives

```text
failed to parse config ironbgpd.toml: unknown field `max_prefix` in [[peers]], expected one of `address`, … (line 11)
```

and the error names the key, its table and its line. The table, inline tables and dotted
keys included, is found by parsing the file and printed from the fixed list of tables
ironbgpd defines; nothing from a value is ever printed. Once decoding
succeeds, the check collects the remaining configuration errors together: a value of the
right type that breaks a rule (`local_as = 0`, `bgp_id = "0.0.0.0"`) is reported with
every other problem. Invalid MD5 passwords are rejected during decoding, so that a
password is never held in an unchecked form (ADR-015), and diagnostics never print the
password.

The journal and the sidecar are written by creating a new file beside them and renaming it
over the old one, so what must be writable is their directory, not the files themselves: a
read-only journal in a writable directory is fine.

Errors stop the start. Warnings do not; they say what the daemon will do other than the
file seems to say.

| Subject | Refused (error) | Accepted with a warning |
|---|---|---|
| AS numbers | `local_as`, `confederation_id` and `remote_as` of `0` (RFC 7607 §2) or `23456`, `AS_TRANS` (RFC 6793 §3) | `local_as` of `65535` or `4294967295`, the "Last ASNs" (RFC 7300 §5: "MAY" warn, "SHOULD NOT" treat as an error); `confederation_id` equal to `local_as` |
| BGP Identifier | `0.0.0.0` (RFC 6286 §2.1) | |
| Timers | `hold_time` of `1` or `2`, daemon or peer (RFC 4271 §4.2); `connect_retry_time`, `idle_hold_time` or `max_idle_hold_time` of `0`, which the session would raise to 1 s; `max_idle_hold_time` below `idle_hold_time`; `idle_hold_time` not under `graceful_restart_time` (RFC 4724 §4.2) | `graceful_restart_time` over `4095`, which is clamped (RFC 4724 §3); `restarting = true` without a restart time; `replay_timeout` not shorter than the advertised (clamped) Restart Time |
| Peers | the same `address` twice; an address no peer can have (`0.0.0.0`, `::`, multicast, broadcast); `port = 0` | `max_prefixes_*` of `0`; `max_prefixes_restart` without a limit |
| TCP MD5 | `md5_password` toward an IPv6 peer with `tcp_md5_enforcement = "required"` (RFC 5925 §8: the session could never connect) | the same under `"best-effort"`: it connects unauthenticated |
| Session TTL | `ebgp_multihop` outside 1–255, or on an iBGP peer; `ttl_security_hops` outside 1–254, or on a build other than Linux; the two together (RFC 5082 §3: GTSM sends at 255) | |
| Role and peer type | `role` on an iBGP peer (RFC 9234 §4); `is_rr_client` on an eBGP peer (RFC 4456 §4); `confederation_member` without a `confederation_id`, or toward the same AS (RFC 5065 §4); a peer that is not a member whose `remote_as` is the `confederation_id` | |
| Ports | two listeners on one port where their addresses overlap (`bgp_port` takes every address; `metrics_port` is on `0.0.0.0`); a `[daemon.rpki]` port of `0` | a listener port of `0`, which the OS picks and no peer or probe can know |
| Graceful Restart | `forwarding_state_after_restart = true` without `graceful_restart_time > 0`, without `replay_timeout > 0`, with `replay_timeout` not below the advertised Restart Time, with `fib_install = true`, or without `shutdown_mode = "retain"`: one error each (RFC 4724 §§3, 4.1, 4.2; ADR-027). The same for `forwarding_state_after_crash` (ADR-073) | |
| Kernel tables | `fib_table` with no `next_hop_table` where one is required; `fib_required` with `fib_install = false` | `fib_table = 255`, the Linux `local` table |
| Files | the management TLS files missing, unreadable or inconsistent; with `fib_install = true`, a `fib_journal` that cannot be read or replaced (its directory not writable, or an unwritable `<fib_journal>.new` left by an interrupted write), or that is the config file or sidecar; a sidecar that is damaged or is not a file | a sidecar that could not be replaced (its directory not writable, or a non-file at its `.tmp` path), so changes over gRPC could not be saved |

A peer that the file and the sidecar both name is **not** an error, and is reported as a
warning: the file wins, as [`PERSISTENCE.md`](PERSISTENCE.md) describes, so it is one
peer and one session. (DECISIONS.md, ADR-015, says why.)

What `check` cannot know: whether the kernel supports TCP MD5 or route writes, whether a
port below 1024 may be bound by the user the daemon runs as, and whether a directory is
writable beyond its permission bits (ACLs, read-only mounts). Those are reported by the
daemon when it first uses them, as before. A BGP Identifier's uniqueness within the AS
(RFC 6286 §2.2) depends on what a peer sends and is checked when the session opens.

### Kernel routing tables

Two settings, on Linux only:

- `fib_table` is where BGP routes are **installed**.
- `next_hop_table` is what `NEXT_HOP` is **resolved** against (RFC 4271 §3.2, §5.1.3). It
  decides whether a route can be selected, its IGP metric, and the gateway and interface
  the installed route gets.

| `fib_table` | `next_hop_table` unset | Set |
|---|---|---|
| `254` (default) | `254` | as set |
| `0` | `0` (all tables compared as one) | as set |
| anything else | **the daemon does not start** | as set |

To keep BGP routes in a table of their own and reach next hops through the host's usual
routes:

```toml
[daemon]
fib_table      = 100
next_hop_table = 254
```

The daemon adds no `ip rule`; add the rule that makes the kernel consult table 100.

What resolves a next hop, in `next_hop_table`:

- Connected, static and IGP routes do; policy routing rules are not followed, and only
  that one table is looked at ([#186](https://github.com/dbrucknr/ironbgp/issues/186)).
- A route installed by BGP, this daemon's or another speaker's, never does.
- A `blackhole`, `unreachable`, `prohibit` or `throw` route makes what it covers
  unresolvable, even beneath a covering unicast route.
- **A default route does** (RFC 4271 §9.1.2.1: unresolvable is when "no route" matches).
  With one in the table, nearly every next hop resolves, and the check rejects little.
  Where that is not wanted, resolve against a table without one.
- A route that would resolve its own next hop is not selected, including one that would
  be preferred to the route resolving it (same prefix and table). That applies only where
  routes are installed into the resolving table (`fib_table` is `next_hop_table`, or that
  is `0`): installed elsewhere, a route cannot affect resolution and is selected.

A route whose `NEXT_HOP` does not resolve is not selected, installed or advertised. One
that resolves but cannot be installed stays advertised (open, [#317](https://github.com/dbrucknr/ironbgp/issues/317)) and is
counted in `ironbgpd_bgp_fib_routes_uninstalled`.

#### Upgrading a configuration with its own `fib_table`

Earlier versions resolved next hops against `fib_table` itself. A configuration with
`fib_table` other than `254` or `0` now stops at startup, before touching anything:

```text
invalid config /etc/ironbgpd.toml: [daemon] fib_table = 100 also needs next_hop_table, the table next hops are resolved against (until now it was fib_table itself). Add one of: next_hop_table = 254 to resolve them with the main table and keep installing into table 100; next_hop_table = 100 to keep resolving them with table 100 alone; next_hop_table = 0 to compare all tables.
```

1. Before upgrading, find configurations that set `fib_table`.
2. Add `next_hop_table`. `100` (the same value) keeps selection as it was. `254` selects
   and advertises routes that were held back because table 100 had no route to their next
   hop, and withdraws any whose next hop only table 100 can reach. Review export policy
   first.
3. Then upgrade and restart. Older versions ignore `next_hop_table`, so it is safe to add
   beforehand.

### Routes the daemon did not add

On Linux the daemon never replaces or deletes a kernel route it did not add: a static, IGP or
connected route, or another BGP speaker's, survives even with the same prefix, table and
`fib_metric` as a BGP route, through announcements, updates, withdrawals and restarts.
RFC 4271 §3.2 leaves that choice to local policy.

A BGP route that another route stands in the way of:

- is **not installed**, and is logged;
- stays selected and **advertised**, since the destination is still forwarded, by the other
  route. If that route discards traffic (`blackhole`, `unreachable`), peers are drawing
  traffic that is dropped. Whether it should stay advertised is open ([#317](https://github.com/dbrucknr/ironbgp/issues/317));
- counts in `ironbgpd_bgp_fib_routes_blocked` (and `..._uninstalled`);
- is installed once the other route has gone, within 30 seconds, without a restart.

A blocked route is a route not applied to the kernel for
[readiness](#health-and-supervision) (`kernel_fib_routes_not_applied`): with
`fib_required = true`, one blocked prefix makes `/readyz` fail until it installs.

The same applies to RFC 7999 null routes.

**What is this daemon's** is recorded in `fib_journal`, not inferred from `proto bgp`, which
other speakers use too. At startup exactly the recorded routes are removed.

A route of its own that the daemon **cannot delete** stays recorded as its own and is tried
again, within 30 seconds at most, whether or not its prefix is announced again. When
replacing a route fails at removing the old one, both are removed. Until then a withdrawal
that failed counts as not applied for readiness.

#### The route journal

**No kernel route is changed unless the change is on record first.** Each change is written
and synced to `fib_journal` before the kernel is asked, one sync for a batch of changes. The
record only has to outlive the process (the routes do not survive a reboot), so a tmpfs such
as a directory under `/run` is enough and makes the sync free.

**At startup**, with routes to be installed (Linux, `fib_install = true`, the default), the
daemon exits with status 1 before dialling any peer if the journal cannot be read and
rewritten, or the file at that path is not a journal (it is left as it is) or is damaged:

```text
cannot use the kernel route journal /etc/ironbgpd.toml.fib-journal: Read-only file system (os error 30). No route is installed that cannot be recorded. Make its directory writable, set [daemon] fib_journal to a writable path (a tmpfs is enough), or set [daemon] fib_install = false to run without installing routes
```

`fib_install = false` runs the control plane alone: next hops are still resolved against the
kernel table, nothing is written to it and no journal is needed.

**While running**, a failed write or sync, or the file being removed or replaced:

| | |
|---|---|
| Kernel | **left exactly as it is**: nothing is added, changed **or withdrawn**. Routes withdrawn by BGP meanwhile keep forwarding |
| BGP | sessions, selection and advertisement carry on |
| Readiness | `/readyz` is 503 with `kernel_fib_journal_unwritable` and the error, whatever `fib_required` is |
| Signals | an error in the log; `ironbgpd_bgp_fib_journal_failing` is 1 |
| Wanted state | kept, the latest for each prefix |

**Recovery** needs no restart: repair the storage. The daemon tries to write a whole new
journal after 1 s, doubling to every 30 s; when that works it applies what waited, resolves
every route again, and `/readyz` recovers. An idle daemon checks its journal every 5 s.
Restarting while the storage is still broken fails as above; the kernel keeps its routes,
and the next successful start removes those on record.

Because the kernel is frozen, treat `kernel_fib_journal_unwritable` as a forwarding fault
and move traffic away if it persists.

**Upgrading from a version without the journal:** its routes are not recorded, so they are
left in place and block this version from installing those prefixes. Before starting the new
version, stop the old one and remove them. If nothing else on the host adds `proto bgp`
routes to that table:

```bash
sudo ip route flush table main proto bgp
sudo ip -6 route flush table main proto bgp
```

Replace `main` with `fib_table`. Where other speakers share the table, delete only
ironbgpd's routes. A reboot also clears them. The daemon warns at startup if the table
holds `proto bgp` routes it has no record of.

**Upgrading where the configuration file's directory is read-only** (a mounted ConfigMap or
`:ro` volume): the daemon now stops at startup. Set `fib_journal` to a writable path first,
or `fib_install = false` if it should not install routes.

Limits when another program changes the same prefix at the same instant are listed in the
`ironbgp-sys` README.

### BLACKHOLE routes (RFC 7999)

ironbgpd honors the well-known BLACKHOLE community (`65535:666`) only on a session whose
operator agreed to it, and only for prefixes the peer is authorized to blackhole — RFC 7999
§3.3: "MUST only accept and honor [...] announcements carrying the BLACKHOLE community" when
"the announced prefix is covered by an equal or shorter prefix that the neighboring network is
authorized to advertise" *and* "the receiving party agreed to honor the BLACKHOLE community on
the particular BGP session". Both conditions are one setting:

```toml
[[peers]]
address                       = "198.51.100.1"
remote_as                     = 64496
# eBGP default import is "reject" (RFC 8212); an agreed blackhole is honored regardless.
blackhole_authorized_prefixes = ["192.0.2.0/24", "2001:db8:100::/40"]
```

- **Default: denied.** Without the setting a BLACKHOLE-tagged announcement is refused (RFC 7999
  §4): no kernel null route, never in the Loc-RIB, never exported. It is kept in the Adj-RIB-In
  like any ineligible route, and is *not* imported as ordinary unicast.
- **Authorized:** the prefix is covered by a listed prefix (equal or shorter). A kernel
  `RTN_BLACKHOLE` route is programmed (IPv4 and IPv6; host `/32` and `/128` included). The route
  never enters the Loc-RIB, so it cannot be selected, exported or reflected as unicast.
- **Origin validation does not block it.** RFC 7999 §3.3: "An operator MUST ensure that origin
  validation techniques (such as the one described in [RFC6811]) do not inadvertently block
  legitimate announcements carrying the BLACKHOLE community." An authorized request is judged
  by the agreement *instead of* the session's import policy, so RPKI-Invalid (a host route is
  longer than any ROA `maxLength`) and `import_default = "reject"` do not apply to it. An RFC 9234
  route leak (OTC from a Customer) is still ineligible.
- **One null route per prefix.** If two peers request the same prefix, the route stays until the
  last one withdraws (or its session ends, or the agreement is revoked). While a prefix is
  blackholed, a unicast best-path change for it is not programmed over the null route; the
  Loc-RIB's best route is programmed again when the blackhole goes.
- **Graceful Restart:** a restarting peer's blackholes are retained like its other routes (RFC
  4724 §4.2), re-judged by the same rules, and removed at End-of-RIB if not refreshed or when the
  Restart Time expires.
- Must be a non-empty list of canonical prefixes (no host bits); an empty list or `192.0.2.5/24`
  is a config error. Peers added over gRPC have no BLACKHOLE agreement.

### Full example

```toml
[daemon]
local_as              = 65002
bgp_id                = "10.0.0.2"
hold_time             = 90
grpc_port             = 50051
metrics_port          = 9179  # Prometheus scrape endpoint; omit to disable
graceful_restart_time = 120   # hold our routes for 120 s on restart

# eBGP peer — RFC 8212 reject-by-default; explicitly opt in
[[peers]]
address        = "10.0.0.1"
remote_as      = 65001
port           = 179
import_default = "accept"
export_default = "accept"

# iBGP peer — same AS, accept-by-default
[[peers]]
address   = "10.0.0.3"
remote_as = 65002
```

> **Note on `bgp_id`:** use a real interface address, not `127.0.0.1`. Run
> `ifconfig | grep "inet "` to find one. The BGP identifier must survive RFC 6286
> duplicate-detection checks that real peers perform.

> **Note on port 179:** BGP's standard port is privileged (< 1024). During
> development, configure both sides to use an unprivileged port (e.g. `1179`).
> ironbgpd dials outbound and does not need root for the BGP port itself.

---

## Health and supervision

```toml
[daemon]
local_as     = 65001
bgp_id       = "10.0.0.1"
health_port  = 9180
fib_required = false   # true on a forwarding router
```

```bash
curl -s http://127.0.0.1:9180/readyz
```

- **Startup fails** (exit status 1) if the configuration does not parse, the
  [saved state](PERSISTENCE.md#the-sidecar) beside it cannot be used, the management
  or health port cannot be bound, no BGP listener can be bound, the FIB is required
  and cannot be written, or routes are to be installed and the
  [route journal](#the-route-journal) cannot be used. Binding the default BGP port `179` needs
  `CAP_NET_BIND_SERVICE` on Linux.
- `/livez` answers 200 until the daemon loses something it cannot run without, at which
  point it exits with status 1. A management call whose handler panics counts as such a
  loss (`management_handler_panicked`, ADR-087): what it was changing may be half-changed.
- `/readyz` answers 200 once startup is complete, while the event loop is making
  progress and every requirement is met. It does not wait for peers to be Established,
  or for originated routes to have been replayed, also while `replay_timeout` holds
  the sessions.
- A daemon that is ready but impaired in something optional still answers 200, with
  `"status":"degraded"` and the reasons in the body.

What the configuration requires:

| Setting | Effect on readiness |
|---|---|
| `fib_required = true` | Kernel integration must work. Otherwise its failures are reported as degraded |
| `fib_install = true` (default, Linux) | Not ready while the [route journal](#the-route-journal) cannot be written, whatever `fib_required` is |
| `[daemon.rpki] reject_invalid = true` (default when RPKI is configured) | Not ready until validation data is loaded, and again if it expires or is flushed. A disconnect with data still usable is degraded |
| `[daemon.rpki] reject_invalid = false` | RPKI failures are reported as degraded |

The failure policy and every reason code are in
[`ARCHITECTURE.md`](../../ARCHITECTURE.md#supervision-and-health). The daemon restarts
nothing: run it under systemd (`Restart=on-failure`), a container restart policy or the
like.

**Container image.** Its `HEALTHCHECK` asks `/readyz` on port `9180`
(`IRONBGP_HEALTH_PORT`), so set `health_port = 9180`. It asks at the address the
health listener is bound to, so `health_address` may be any address of the container; a
wildcard (`0.0.0.0`, `::`) is asked over loopback. With no health listener on that port,
the check only asks whether something listens on gRPC port `51200`, on any
`[daemon.management]` address, which shows only that the port is open.

---

## Stopping ironbgpd

SIGTERM and SIGINT are the same request. The daemon does this, in this order, inside
`shutdown_deadline`:

1. **Health.** `/readyz` answers 503 (`shutting_down`); `/livez` still answers 200.
2. **The management API refuses changes.** Every RPC that changes anything answers
   `UNAVAILABLE` ("ironbgpd is shutting down"); reads, and the metrics and health
   listeners, are served until the process exits. A change that was already being
   applied finishes.
3. **No more events.** The daemon stops reading what peers send and what its timers say.
   This is the **outbound and inbound policy: discard, not drain.** Updates not yet
   sent to a peer, and updates received but not yet applied, are dropped. Nothing is
   sent to a peer after the NOTIFICATION, so waiting for the queue would only keep it
   forwarding to a router that is going away; whatever the peer needs it learns again
   when this daemon, or another speaker, comes back.
4. **Every session is closed at once**, with a NOTIFICATION or (one case, below) without, and
   the daemon waits until each session has written what it owed to the connection and closed
   it, or given up: a peer that does not take it within 5 seconds, or the sessions' half of
   `shutdown_deadline` if that is shorter, has its connection reset. Written means handed to
   the operating system before the close (RFC 4271 §3 assumes TCP then delivers it), not that
   the peer has read it. Each connection is then read, and what arrives discarded, until the
   peer ends its side, which it does once it has read the NOTIFICATION; see
   [Did the peer read it?](#did-the-peer-read-the-notification) below:

   | `shutdown_mode` | Graceful Restart peer **with** "N" | Graceful Restart peer **without** "N" | Peer without Graceful Restart |
   |---|---|---|---|
   | `withdraw` (default) | Cease / Hard Reset (6/9) carrying 6/2: the peer flushes | Cease / Administrative Shutdown (6/2): the peer flushes | Cease 6/2: the peer flushes |
   | `retain` | Cease 6/2: the peer keeps our routes as stale | **No NOTIFICATION**, the connection is closed: the peer keeps our routes as stale | Cease 6/2: the peer flushes |

   "Graceful Restart peer" means that on the last established session the peer's OPEN carried
   the Graceful Restart capability and ours listed the address families, which it does when
   `graceful_restart_time` is not 0 (with 0, every column is the last one). ironbgpd sets
   "N" whenever it lists the families, so "with N" means the peer set it too. The session
   decides from the OPENs it exchanged, and logs `closing without a NOTIFICATION` when it
   takes the middle column.

   The reason (RFC 9003) follows `shutdown_message` of the peer, then of `[daemon]`, and is
   left out if neither is set. RFC 4486 §4: a Cease with subcode 2 is what to send "when the
   BGP speaker administratively shuts down its peering"; RFC 8538 §3.1: where "N" is
   exchanged, "a Hard Reset message is used to indicate to the peer that the session is to
   be fully terminated", and a NOTIFICATION that is not one leaves the peer to keep what it
   learned as stale (§4). A Graceful Restart peer without "N" flushes on **any**
   NOTIFICATION (RFC 4724 §4: "the normal BGP procedures MUST be followed when the TCP
   session terminates due to the sending or receiving of a BGP NOTIFICATION message"), and
   keeps the routes when the connection simply ends (§4.2: on detecting "termination of the
   TCP session" it "MUST retain the routes received from the peer"). So `retain` sends it no
   NOTIFICATION, and no shutdown message reaches it: that is the one place the daemon does
   not do what RFC 4486 §4 says it SHOULD (ADR-026). The peer keeps the routes until the
   session returns, until the `graceful_restart_time` this run advertised has passed, or
   until its own stale timer fires, whichever comes first.
5. **The kernel routes** (Linux), after the sessions:

   | `shutdown_mode` | Kernel routes |
   |---|---|
   | `withdraw` | Every route the daemon installed, including null routes, is removed, and the [journal](#the-route-journal) is emptied. Changes that had not yet been applied are dropped |
   | `retain` | Changes still waiting are applied (and writes that had failed are tried once more), and the routes stay. A prefix that still is not as last chosen — its write failed, or the journal cannot be written so nothing could be, which leaves the journal as it was — makes the exit status `1`. The next start [removes them](#restarting-ironbgpd) as it removes any it finds in the journal, so they forward only while the daemon is down, and are not a Graceful Restart: the Forwarding State bit is still clear |

   `withdraw` is the default because a router that has stopped exchanging routes, and
   whose peers have just been told so, should not go on attracting traffic with routes it can
   no longer withdraw. Choose `retain` where the stop is a restart, and a gap in forwarding
   costs more than a stale route for the seconds that the daemon is away.
6. The process exits.

**Did the peer read the NOTIFICATION?** Only the peer ending its side of the connection
says so. Until then the daemon keeps reading the connection, for every peer at once and
beside the kernel step, until 250 ms before `shutdown_deadline` (ADR-075). A connection
closed while the peer can still send is reset by the first thing the peer sends next (RFC
9293 §3.6.1, SHLD-3), and a reset makes the peer's TCP discard what it had not read: a
Graceful Restart peer that loses the Cease that way keeps our routes as stale until its
restart timer ends (RFC 4724 §4.2), instead of removing them. A peer that has not ended its
side by then is logged at `WARN` (`close drain expired, NOTIFICATION delivery not confirmed`)
and counted (`ironbgp_session_close_drain_expired_total{peer}`). A router busy with a
large table can take seconds to read a Cease: give it a `shutdown_deadline` that covers it.

**Exit status.**

| Status | Meaning |
|---|---|
| `0` | Each step finished within the deadline, and every peer ended its side (or the mode is `retain`). Also a stop that came before any session started (no peer was dialled) |
| `1` | A session had not finished closing or could not write its NOTIFICATION, a kernel route could not be removed (`withdraw`) or a kernel change could not be applied (`retain`), or time ran out. The log (`ERROR`) says which and how many; what a peer was not told it learns from the connection closing. Also a **second** SIGTERM or SIGINT while the daemon is stopping, which ends it at once |
| `3` | A `withdraw` stop that did everything else, but where a peer had not ended its side of the connection by the deadline, so it may not have read its NOTIFICATION (ADR-075). The `ERROR` line says `NOTIFICATION delivery not confirmed`; check that peer for our routes kept as stale, and consider a longer `shutdown_deadline`. Status `1` takes precedence. Proposed, pending the owner's veto: until then, treat `3` as a warning about the peers, not about the daemon |

Under systemd, set `TimeoutStopSec` above `shutdown_deadline` (the default 90 s is above the
default 5 s; a raised deadline may need more), or the daemon is killed mid-stop. A container
runtime's stop timeout (10 s by default for Docker) likewise. systemd treats `3` as a failure;
list it in `SuccessExitStatus=` if that is not wanted. systemd does not restart a unit it
stopped itself, so `Restart=on-failure` does not restart a `systemctl stop` that ends in `3`.

**A stop during startup** does not start any session: the signal is acted on after every
required listener is bound and before the first session is started. Nothing is dialled
by a daemon that is told to stop, or that fails to start.

**In a Graceful Restart window,** whether a peer's routes are being held as stale or the daemon is
holding its sessions for a replay (`replay_timeout`), a stop does not wait for either timer:
stale routes are not kept for a session that no longer exists, and a held session has nothing to
close.

**What this does not cover.** A daemon that exits because a task it cannot run without is lost
(see [Health and supervision](#health-and-supervision)) stops at once, without a NOTIFICATION,
and leaves its kernel routes for the next start ([#343](https://github.com/dbrucknr/ironbgp/issues/343)). So do SIGKILL and a crash. SIGHUP is not handled.

What a peer keeps across a `retain` stop is kept only until the new process's session comes up:
its first OPEN has the Forwarding State bit clear, so a peer following RFC 4724 §4.2 removes the
stale routes then, before the replay arrives
([#282](https://github.com/dbrucknr/ironbgp/issues/282)); see
[`PERSISTENCE.md`](PERSISTENCE.md#graceful-restart-does-not-preserve-originated-routes).

---

## Observability

ironbgpd exposes a Prometheus-compatible `/metrics` endpoint for monitoring session
state and RIB sizes. Enable it by adding `metrics_port` to your `[daemon]` config:

```toml
[daemon]
local_as     = 65001
bgp_id       = "10.0.0.1"
metrics_port = 9179
```

On startup you will see:

```
INFO ironbgpd: Prometheus metrics listening on http://127.0.0.1:9179/metrics
```

The endpoint listens on loopback unless `metrics_address` says otherwise: a Prometheus server
on another host needs `metrics_address` set (see [Where `/metrics` listens](#where-metrics-listens)).

### Metrics reference

| Metric | Type | Labels | Description |
|---|---|---|---|
| `ironbgpd_bgp_session_up` | Gauge | `peer` | `1` while the session is Established; `0` otherwise |
| `ironbgpd_bgp_session_established_timestamp_seconds` | Gauge | `peer` | Unix timestamp of the most recent session establishment |
| `ironbgpd_bgp_adj_rib_in_prefixes` | Gauge | `peer` | Routes received from this peer (Adj-RIB-In size, pre-policy) |
| `ironbgpd_bgp_adj_rib_out_prefixes` | Gauge | `peer` | Routes currently advertised to this peer (Adj-RIB-Out size) |
| `ironbgpd_bgp_loc_rib_prefixes` | Gauge | `afi` | Best-path routes in Loc-RIB (`afi=ipv4` or `afi=ipv6`) |
| `ironbgpd_bgp_sessions_established_total` | Counter | `peer` | Number of times this peer reached Established |
| `ironbgpd_bgp_sessions_terminated_total` | Counter | `peer`, `reason` | Session terminations by cause: `unclean` (the TCP session ended with no NOTIFICATION either way), `notification` (the peer sent one), `notification_sent` (this speaker sent one and the session will retry: Hold Timer expiry, a detected error, an automatic reset), `operator_stop`, `send_hold_timer_expired` (RFC 9687: nothing could be sent to the peer) |
| `ironbgpd_bgp_updates_received_total` | Counter | `peer` | BGP UPDATE messages received from this peer |
| `ironbgpd_bgp_updates_sent_total` | Counter | `peer` | BGP UPDATE messages sent to this peer |
| `ironbgpd_bgp_originated_routes` | Gauge | `afi` | Routes this daemon self-originates (bypasses import policy; `afi=ipv4` or `afi=ipv6`) |
| `ironbgpd_bgp_fib_routes_installed` | Gauge | `afi` | Routes currently installed in the kernel FIB, per successful install/withdraw outcome |
| `ironbgpd_bgp_fib_routes_uninstalled` | Gauge | `afi` | Selected unicast routes the kernel does not hold: `NEXT_HOP` did not resolve, or the install was refused. They are still advertised ([#317](https://github.com/dbrucknr/ironbgp/issues/317), open); each is logged and retried when the resolving table changes |
| `ironbgpd_bgp_fib_journal_failing` | Gauge | | 1 while no kernel route is changed because the change cannot be recorded |
| `ironbgpd_bgp_fib_routes_blocked` | Gauge | `afi` | Of the uninstalled, routes another source's route stands in the way of. Retried until it has gone |
| `ironbgpd_bgp_fib_write_failures_total` | Counter | `afi`, `op` | Kernel FIB write failures, by operation (`install`, `blackhole`, `withdraw`, `withdraw_blackhole`) |
| `ironbgpd_bgp_import_policy_rejected_total` | Counter | `peer` | Routes rejected by import policy (`Decision::Reject`/`Next`); excludes RFC 7999 BLACKHOLE routes and transport-level drops |
| `ironbgpd_bgp_unnegotiated_family_discarded_total` | Counter | `peer`, `family`, `kind` | Parts of received UPDATEs discarded because the session did not negotiate their address family (ADR-057): one per NLRI or Withdrawn Routes field, `MP_REACH_NLRI`, `MP_UNREACH_NLRI` or End-of-RIB. `family`: `ipv4_unicast`, `ipv6_unicast`, `ipv4_multicast`, `ipv6_multicast`, `other`; `kind`: `announcement`, `withdrawal`, `end_of_rib`. No series until the first discard |
| `ironbgpd_bgp_gr_stale_routes_removed_total` | Counter | `peer`, `family`, `reason` | Graceful Restart stale routes deleted because the peer did not refresh them: `end_of_rib` (still stale at the family's End-of-RIB, RFC 4724 §4.2) or `stale_timer` (RFC 8538 §4.1). `family`: `ipv4_unicast`, `ipv6_unicast`. No series until the first removal |
| `ironbgpd_sessions_held` | Gauge | — | `1` while BGP sessions are held for a controller's replay (`replay_timeout`). No series when that is off |
| `ironbgpd_replay_timeouts_total` | Counter | — | Held sessions were started because no `CompleteReplay` came in time. Their End-of-RIB still waits for it |
| `ironbgpd_replay_incomplete` | Gauge | — | `1` from the start until the controller calls `CompleteReplay`: End-of-RIB is withheld while it is `1`, also after the timeout has started the sessions (ADR-062). No series when `replay_timeout` is off |
| `ironbgpd_replay_incomplete_seconds` | Gauge | — | How long the daemon has waited for `CompleteReplay`, from the start of the hold; `0` once it came. Refreshed each heartbeat |
| `ironbgpd_rpki_answer_records` | Gauge | — | The most records one answer from the RTR cache has staged since the daemon started: each completed answer, and an unfinished one when it reached three quarters of `max_answer_records` or was refused (the bound + 1). Never falls; refreshed each heartbeat. No series without `[daemon.rpki]` (ADR-077) |
| `ironbgpd_rpki_answer_records_limit` | Gauge | — | `[daemon.rpki] max_answer_records`: past it an answer is refused |
| `ironbgpd_sidecar_write_failures_total` | Counter | — | `AddPeer` / `RemovePeer` changes that are in effect but could not be saved, so a restart undoes them. See [PERSISTENCE.md](PERSISTENCE.md) |
| `ironbgpd_health_ready` | Gauge | — | `1` while `/readyz` would answer 200 |
| `ironbgpd_health_degraded` | Gauge | `reason` | `1` while that optional impairment holds |
| `ironbgpd_health_unmet_requirement` | Gauge | `reason` | `1` while that requirement is unmet, so the daemon is not ready |
| `ironbgpd_task_failures_total` | Counter | `task` | Long-lived tasks lost, including failures to bind. A required task's loss ends the process, so alert on the exit status as well |
| `ironbgpd_task_restarts_total` | Counter | `task` | Lost tasks replaced. Only a peer's session task is replaced, after a backoff (`task="peer_session"`, ADR-032); nothing else is restarted |

### Quick check

```bash
curl -s http://localhost:9179/metrics | grep ironbgpd
```

Sample output with one peer established and 4 routes received:

```
# HELP ironbgpd_bgp_session_up 1 while the session is Established
# TYPE ironbgpd_bgp_session_up gauge
ironbgpd_bgp_session_up{peer="10.0.0.1"} 1

# TYPE ironbgpd_bgp_session_established_timestamp_seconds gauge
ironbgpd_bgp_session_established_timestamp_seconds{peer="10.0.0.1"} 1751234567.123

# TYPE ironbgpd_bgp_adj_rib_in_prefixes gauge
ironbgpd_bgp_adj_rib_in_prefixes{peer="10.0.0.1"} 4

# TYPE ironbgpd_bgp_adj_rib_out_prefixes gauge
ironbgpd_bgp_adj_rib_out_prefixes{peer="10.0.0.1"} 2

# TYPE ironbgpd_bgp_loc_rib_prefixes gauge
ironbgpd_bgp_loc_rib_prefixes{afi="ipv4"} 4
ironbgpd_bgp_loc_rib_prefixes{afi="ipv6"} 0

# TYPE ironbgpd_bgp_sessions_established_total counter
ironbgpd_bgp_sessions_established_total{peer="10.0.0.1"} 1

# TYPE ironbgpd_bgp_sessions_terminated_total counter
ironbgpd_bgp_sessions_terminated_total{peer="10.0.0.1",reason="unclean"} 0

# TYPE ironbgpd_bgp_updates_received_total counter
ironbgpd_bgp_updates_received_total{peer="10.0.0.1"} 4

# TYPE ironbgpd_bgp_updates_sent_total counter
ironbgpd_bgp_updates_sent_total{peer="10.0.0.1"} 1

# TYPE ironbgpd_bgp_originated_routes gauge
ironbgpd_bgp_originated_routes{afi="ipv4"} 0
ironbgpd_bgp_originated_routes{afi="ipv6"} 0

# TYPE ironbgpd_bgp_fib_routes_installed gauge
ironbgpd_bgp_fib_routes_installed{afi="ipv4"} 4
ironbgpd_bgp_fib_routes_installed{afi="ipv6"} 0

# TYPE ironbgpd_bgp_fib_write_failures_total counter
ironbgpd_bgp_fib_write_failures_total{afi="ipv4",op="install"} 0

# TYPE ironbgpd_bgp_import_policy_rejected_total counter
ironbgpd_bgp_import_policy_rejected_total{peer="10.0.0.1"} 0
```

### Prometheus scrape config

```yaml
# prometheus.yml
scrape_configs:
  - job_name: ironbgpd
    static_configs:
      - targets: ["localhost:9179"]
```

### Useful PromQL queries

```promql
# Is the daemon impaired, and how?
ironbgpd_health_degraded == 1

# Why is it not ready?
ironbgpd_health_unmet_requirement == 1

# Is any BGP session down?
ironbgpd_bgp_session_up == 0

# How long has each session been up? (seconds)
time() - ironbgpd_bgp_session_established_timestamp_seconds

# Session flap rate over the last hour
rate(ironbgpd_bgp_sessions_terminated_total[1h])

# Routes accepted vs. advertised per peer
ironbgpd_bgp_adj_rib_in_prefixes
ironbgpd_bgp_adj_rib_out_prefixes

# Total routes in Loc-RIB
sum(ironbgpd_bgp_loc_rib_prefixes)

# Kernel FIB diverging from Loc-RIB (installed routes should track loc_rib size)
ironbgpd_bgp_fib_routes_installed - on(afi) ironbgpd_bgp_loc_rib_prefixes

# FIB write failure rate, by operation
rate(ironbgpd_bgp_fib_write_failures_total[5m])

# Is import policy rejecting more than expected for a peer?
rate(ironbgpd_bgp_import_policy_rejected_total[5m])
```

### Where `/metrics` listens

`/metrics` is plain HTTP with no authentication, and its series are labelled by peer
address, so whoever can reach the port can read the addresses of your peers and how each
session is doing. Like `health_address` and `[daemon.management] address`, it therefore
binds loopback by default.

| Setting | Result |
|---|---|
| `metrics_port` only | `127.0.0.1:<metrics_port>`: a scraper on the same host (an agent, a sidecar) |
| `metrics_port` and `metrics_address = "192.0.2.10"` | that address only |
| `metrics_port` and `metrics_address = "0.0.0.0"` | every IPv4 address of the host |
| `metrics_port` and `metrics_address = "::"` | every IPv6 address of the host; whether IPv4 connections are accepted too (as IPv4-mapped addresses) depends on the platform's socket defaults, so do not rely on it |
| `metrics_address` only | nothing is served: `metrics_port` is what enables the endpoint |

`metrics_address` takes one IP address, not a name. Any address that is not loopback, a
wildcard included, makes the daemon log a warning at startup naming where `/metrics` is
served. Prefer the address of the interface Prometheus reaches (a management network) to a
wildcard, and restrict the port to the Prometheus server with a firewall; the daemon does
not authenticate scrapers:

```bash
# Allow only the Prometheus server to scrape
ufw allow from <prometheus-ip> to any port 9179
```

**Upgrading.** Before `metrics_address` existed the endpoint always listened on `0.0.0.0`.
A deployment that is scraped from another host (or through a published container port)
must now set `metrics_address`, or its scrapes are refused: Prometheus shows the target as
down.

**Containers.** A published port (`docker run --publish`, a Kubernetes Service) reaches the
container's own address, not its loopback, so a container that is scraped from outside
needs `metrics_address = "0.0.0.0"` (or the container's address), with the publish or
network policy doing the restricting. Publish it on a host address you mean to scrape from,
e.g. `--publish 127.0.0.1:9179:9179` for a collector on the host.

### Cardinality note for dynamic peers

Metric series are labeled by peer IP and are **zeroed, not removed**, when a peer is
deconfigured via the `RemovePeer` gRPC call. For a static peer set — the common case for
transit or blackhole upstreams — this has no practical effect. If you add and remove peers
frequently at runtime via the dynamic-peer API, the Prometheus registry will accumulate one
stale zeroed series per removed peer for the lifetime of the process. This is tracked as a
follow-up in `TODO.md`; it is not expected to matter for typical deployments.

---

## RPKI Route Origin Validation

ironbgpd can connect to an external RPKI validator over the RTR protocol (RFC 8210,
falling back to RFC 6810) and maintain a live ROA validity cache. Enable it by adding a
`[daemon.rpki]` table:

```toml
[daemon.rpki]
host = "127.0.0.1"
port = 3323
```

`port` defaults to `3323` — [Routinator](https://github.com/NLnetLabs/routinator)'s
default `--rtr` listen port. (Routinator's HTTP status/metrics API defaults to a
different port, `8323` — easy to mix up; double-check whichever validator you're
pointing at.)

**By default, `[daemon.rpki]` filters routes, not just monitors them.** Any route whose
RFC 6811 validity is `Invalid` — a covering ROA exists but names a different origin AS,
or the announcement is more specific than the ROA's max length allows — is rejected on
import, for every configured peer, IPv4 and IPv6. `Valid` and `NotFound` routes are
unaffected. This matches RFC 7115 / BIRD / FRR default convention. Set
`reject_invalid = false` to run RPKI in monitoring-only mode instead (cache still
queryable via `ironbgp rpki status`/`validate`, but nothing is filtered):

```toml
[daemon.rpki]
host = "127.0.0.1"
port = 3323
reject_invalid = false  # monitoring only — default is true
```

`max_answer_records` (default `2000000`) bounds how many records one answer from the
cache may carry before its End of Data. An answer past it is refused: the session is
dropped, nothing of it is used, and the data from the last completed sync stays until it
expires (ADR-077). Raise it if the cache's table outgrows it. An answer that reaches three
quarters of it logs a WARN once, and `ironbgpd_rpki_answer_records` against
`ironbgpd_rpki_answer_records_limit` shows how close the cache has come; alert at 0.75.

Connection failures are logged and retried in the background; they never prevent the
daemon from starting or block BGP session processing. Routes accepted before the RTR
client's first successful sync are evaluated against an empty cache (every prefix reads
as `NotFound`, which is accepted) — this is intentional fail-open behavior, matching the
rest of this integration's philosophy, not a gap. RTR sync against a local validator is
typically seconds; a session reset naturally re-evaluates routes once the cache is
populated.

```bash
ironbgp rpki status
# RPKI:       enabled
# Connected:  yes
# RTR version: 1
# Serial:     0
# ROA count:  969408
# Last sync:  1782995122

ironbgp rpki validate 1.0.0.0/24 13335
# 1.0.0.0/24 origin AS13335: VALID
```

The example above was captured against a real `nlnetlabs/routinator` container with a
live, fully-synced RPKI table (~970k VRPs from all five RIRs) — not synthetic test data.

New to RPKI, or want the full step-by-step walkthrough (including a plain-English
explanation of what problem this solves)? See "Local RPKI interop with Routinator" below.

---

## gRPC management API

The API starts alongside the BGP event loop. It can add and remove peers,
change policy and originate or withdraw routes, so by default it listens on
`127.0.0.1` only.

### Securing the management API

| Listener | Authentication | Who may change state |
|---|---|---|
| Loopback (default) | none | every local user and process that can connect |
| Any address, `[daemon.management.tls]` | mutual TLS | certificates listed in `write_clients` |
| Non-loopback, `allow_insecure = true` | none | **anyone who can reach the port** |
| Non-loopback, neither | — | the daemon refuses to start |

Loopback plaintext trusts the host: on a machine with untrusted local users or
workloads that share its network namespace, configure mutual TLS on loopback
too.

```toml
[daemon]
grpc_port = 50051

[daemon.management]
address        = "192.0.2.10"   # default "127.0.0.1"
reflection     = false          # default
allow_insecure = false          # default

[daemon.management.tls]
certificate   = "tls/server.pem"      # server certificate, then any intermediates
private_key   = "tls/server.key"
client_ca     = "tls/client-ca.pem"   # CA bundle that client certificates chain to
read_clients  = ["dns:monitor.example"]
write_clients = ["uri:spiffe://example/controller", "dns:operator.example"]
```

Relative paths are taken from the configuration file's directory. Everything is
read and checked once, before the daemon touches the kernel or opens a socket;
a mistake stops startup with a message. Unknown keys in these two tables are
errors.

**Client identity.** A client is identified by a Subject Alternative Name of its
certificate: `dns:<name>` (case-insensitive) or `uri:<uri>` (exact). The Common
Name is ignored, and there are no wildcards or patterns. A name is listed once:
`write_clients` may also read; `read_clients` may only read. A certificate that
chains to `client_ca` but carries no listed name is denied every call, reads
included. If a certificate carries several names, it gets the most any of them
grants. Use a CA dedicated to the management API: whoever can issue a
certificate from it can issue any listed name.

**Read and write.** Writes are `AddPeer`, `RemovePeer`, `SoftReset`, `StartPeer`,
`CompleteReplay`, `SetImportDefault`, `SetExportDefault`, `ClearStoredPolicy`,
`OriginateRoute`, `OriginateRoutes`, `WithdrawOriginatedRoute` and
`WithdrawOriginatedRoutes`.
Every other RPC, streams included, is a read. Reads are not harmless: they show peers and the
routing table.

A refused call returns `PERMISSION_DENIED` and is logged at `warn` with the
method and the certificate's names. A client with no certificate or one from
another CA fails during the TLS handshake instead; the daemon logs that only at
debug level (`RUST_LOG=info,tonic=debug`).

#### Creating certificates

Any PKI that can issue a server certificate (`serverAuth`) naming the address
clients dial, and client certificates (`clientAuth`) with a DNS or URI name,
will do. With OpenSSL:

```bash
# The management CA. Keep ca.key off the router.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj "/CN=ironbgp management CA" -keyout ca.key -out ca.pem

# issue <file name> <serverAuth|clientAuth> <subjectAltName>
issue() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
  printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$2" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 90 -extfile "$1.ext" -out "$1.pem"
}
issue server   serverAuth IP:192.0.2.10,DNS:router1.example
issue operator clientAuth DNS:operator.example
```

Make private keys readable by their owner only (`chmod 600`).

#### Connecting

```bash
ironbgp --address https://192.0.2.10:50051 \
  --tls-ca ca.pem --tls-cert operator.pem --tls-key operator.key peer list
```

The same settings can come from `IRONBGP_ADDRESS`, `IRONBGP_TLS_CA`,
`IRONBGP_TLS_CERT` and `IRONBGP_TLS_KEY`. Rust clients use
`IronbgpClient::connect_tls`.

#### Rotating certificates

**The daemon reads certificates, keys, the CA bundle and the client lists only
at startup.** Renewing a client certificate under the same name and CA needs no
daemon change. Every other change takes a restart.

| Change | Daemon restart? | Procedure |
|---|---|---|
| Renew a client certificate (same name, same CA) | No | Install the new certificate and key on the client. The old certificate stays accepted until it expires |
| Retire a client certificate before it expires (lost key) | Yes | Issue the replacement under a **new** name, list it, remove the old name, restart |
| Renew the server certificate | Yes | Replace `certificate` and `private_key`, check them, restart. Until then the old one is still served |
| Add or remove a client name | Yes | Edit the lists, restart |
| Replace the CA | Three times | See below |

To replace the CA without locking anyone out:

1. Give every client a `--tls-ca` bundle holding the old and new CA.
2. Put both in the daemon's `client_ca` bundle and restart.
3. Reissue client certificates from the new CA, and the server certificate
   too; restart with the new server certificate.
4. Once no client uses an old certificate, remove the old CA from `client_ca`
   and restart. Old certificates are refused from here on. Then drop the old CA
   from the clients' bundles.

These procedures are tested against the daemon binary in
[`tests/certificate_rotation.rs`](tests/certificate_rotation.rs).

There is no dry-run command yet, and a bad file keeps the daemon from starting,
so check new files **before** stopping it:

```bash
openssl verify -CAfile ca.pem -purpose sslserver server.pem
diff <(openssl x509 -in server.pem -noout -pubkey) <(openssl pkey -in server.key -pubout)
```

**Revocation.** CRLs and OCSP are not supported; removing the name (or the CA)
is how a certificate is refused. A certificate that carries other listed names
stays accepted for those.

The daemon does not check its own certificate's expiry and does not warn about
it, so monitor expiry separately. A connection already open is not re-checked
when a client certificate expires.

##### What a restart interrupts

Plan a rotation like any other restart of the daemon. A stop on SIGTERM is
[coordinated](#stopping-ironbgpd), but a restart still interrupts:

- **Every BGP session drops** (with a Cease NOTIFICATION, when it is stopped on SIGTERM) and has to
  re-establish.
- **Peers.** With `graceful_restart_time = 0` they withdraw our routes at once.
  Otherwise they may keep them while we are down, then remove them when the
  session re-establishes and learn them again (see
  [Restarting ironbgpd](#restarting-ironbgpd)).
- **Routes learned from peers** are forgotten and learned again.
- **Kernel routes** (Linux) are removed on SIGTERM by default (`shutdown_mode = "withdraw"`),
  or stay while the daemon is down with `"retain"`; startup removes any that stayed and they
  return as routes are learned again.
- **Originated routes are lost;** a controller must originate them again.
  Peers added with `AddPeer` and `SetImportDefault` / `SetExportDefault`
  changes return from `dynamic_peers.toml` (see
  [PERSISTENCE.md](PERSISTENCE.md)); a configured peer removed with
  `RemovePeer` comes back.
- **Management clients:** open streams end and calls fail until the daemon is
  listening again.

#### Firewall

Mutual TLS is not a reason to leave the port open to every host. Allow
`grpc_port` from management hosts only; with nftables:

```bash
nft add table inet ironbgp
nft add chain inet ironbgp input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet ironbgp input iif lo accept
nft add rule inet ironbgp input tcp dport 50051 ip saddr 192.0.2.0/28 accept
nft add rule inet ironbgp input tcp dport 50051 drop
```

or with ufw (whose default incoming policy already denies other sources):

```bash
ufw allow from 192.0.2.0/28 to any port 50051 proto tcp
```

BGP (`bgp_port`, default 179) should likewise accept only your peers, and the
unauthenticated [metrics endpoint](#security-note) only your Prometheus server.

**Containers.** The loopback default is loopback *inside the container*, so a
published port reaches nothing. Set `address = "0.0.0.0"` with mutual TLS. For
a throwaway lab, `allow_insecure = true` with the port published on the host's
loopback only (`127.0.0.1:50051:50051`) keeps it off the network, though other
containers on the same network can still reach it. Docker's published ports
bypass ufw rules.

#### Upgrading from an earlier version

The management API used to listen on `0.0.0.0` with reflection on. Now:

- It listens on `127.0.0.1`. Remote clients and published container ports stop
  working until you set `[daemon.management] address` and add mutual TLS, or
  `allow_insecure = true` to keep the old unauthenticated exposure.
- Reflection is off. Tools that relied on it need `reflection = true` or the
  `.proto` file.
- Clients on the same host need no change.

### Services

| Service | Methods |
|---|---|
| `ironbgp.v1.PeerService` | `ListPeers`, `GetPeer`, `WatchPeers` (stream), `AddPeer`, `RemovePeer`, `SoftReset`, `StartPeer`, `CompleteReplay` |
| `ironbgp.v1.RibService` | `GetBestRoute`, `ListRoutes`, `ListCandidates`, `WatchRoutes` (stream) |
| `ironbgp.v1.PolicyService` | `SetImportDefault`, `SetExportDefault`, `ListStoredPolicies`, `ClearStoredPolicy` |
| `ironbgp.v1.OriginationService` | `OriginateRoute`, `OriginateRoutes`, `WithdrawOriginatedRoute`, `WithdrawOriginatedRoutes`, `ListOriginatedRoutes`, `GetExportStatus` |
| `ironbgp.v1.RpkiService` | `GetRpkiStatus`, `ValidateRoa` |
| `ironbgp.v1.DaemonService` | `GetFeatures` (read-only: which request behaviours this daemon implements, so a client need not send a field an older daemon would silently ignore) |

There is no separate watch service: the two streams belong to `PeerService` and
`RibService` (see [`proto/ironbgp/v1/management.proto`](../../proto/ironbgp/v1/management.proto)).

**Message size.** Every RPC takes a request of at most 4 MiB encoded. A larger
one is refused with `OUT_OF_RANGE` before the method runs, so nothing is
applied, and is counted in `ironbgpd_grpc_requests_too_large_total{method}`:
split the batch. The daemon returns `OUT_OF_RANGE` for nothing else. An RPC
that changes state answers in a few bytes whatever the size of the request
(`OriginateRoute` lists one next hop per peer), so an accepted request is
always answered within a client's default 4 MiB limit (ADR-061). Listings can
be larger: use a page size.

Address bits beyond the prefix length are ignored in every request (RFC 4271
§4.3): originating `10.1.2.3/8` originates `10.0.0.0/8`, any spelling withdraws
or looks it up, and responses always name the canonical prefix. Two
`OriginateRoutes` entries that name one prefix this way must describe the same
route: if they differ, the batch is refused with `INVALID_ARGUMENT` and nothing
is originated.

**What a peer is sent as the next hop of an originated route.** The `next_hop`
given to `OriginateRoute` is what this speaker holds the route with. What a peer
receives depends on the peer and on one per-peer, per-family setting, so **a
successful call does not by itself mean a peer was sent `next_hop`**
(ADR-018 in [DECISIONS.md](../../DECISIONS.md);
[#280](https://github.com/dbrucknr/ironbgp/issues/280)). What each peer is
to hold, and how far the daemon has got with it, is read back per peer with
`GetExportStatus` (ADR-066, [#359](https://github.com/dbrucknr/ironbgp/issues/359);
see [Per-peer export readback](#per-peer-export-readback)).

| Peer | `originated_next_hop_v4/_v6 = "rewrite"` (default) | `"preserve"` |
|---|---|---|
| eBGP | The session's local address in the route's family; where the session has none in that family, the router ID (IPv4) or `[daemon] local_ipv6` (IPv6), whatever was asked for (ADR-076). RFC 4271 §5.1.3's conventional behaviour. | The `next_hop` it was given |
| iBGP, confederation | The `next_hop` it was given, unless `next_hop_self` applies | The same, and `next_hop_self` does not apply to an originated route |

- The rewrite is the default and is not changed by anything else. `preserve` is
  the setting for an external peer that should be sent a third-party address
  (a next-hop-only black hole, an anycast service address). It is a configured
  deviation, **not something RFC 4271 authorises on its own**: §5.1.3 allows a
  third-party next hop toward an eBGP peer only if that peer "shares a common
  subnet with this address", and ironbgpd does not know the peers' subnets, so
  it does not check ([#351](https://github.com/dbrucknr/ironbgp/issues/351)).
  Setting it is the operator saying so. Preserving the next
  hop of a route *learned* from an eBGP peer is separate and not covered by this
  setting.
- Set it in the config file (below), with `AddPeer`
  (`originated_next_hop_v4` / `_v6`) or `ironbgp peer add
  --originated-next-hop-v4 preserve`. `GetPeer` and `peer show` report it. A
  dynamic peer's setting is saved with it. There is no runtime change: edit the
  config and restart, or remove the dynamic peer and add it again.
- **Asking for exactly this next hop.** `OriginateRoute` takes a
  `next_hop_requirement`: `NEXT_HOP_REQUIREMENT_EXPORT_POLICY` (default; the
  route goes where export policy sends it, with whatever next hop that peer
  gets) or `NEXT_HOP_REQUIREMENT_EXACT` (`ironbgp route originate
  --exact-next-hop`). An exact request that any **established** peer export
  policy lets receive the route would not be sent exactly `next_hop` is refused
  with `FAILED_PRECONDITION` naming the peers, before anything is committed;
  `OriginateRoutes` refuses the whole batch. A peer whose session comes up later,
  or whose export policy changes later, is never sent this originated route
  with a different next hop: the route is withheld from it, with a warning in
  the log. The requirement constrains exports of this locally originated route
  only. It does not constrain a competing learned route for the same prefix, and
  it does not require this route to win best-path selection: where a learned
  route is selected, peers are sent that route, with its own next hop.
  A request that cannot be honoured under any setting (a peer's own address, an
  IPv6 `::` that is no address) is refused too.
- **What success means.** A successful `OriginateRoute` or `OriginateRoutes`
  acknowledges **local acceptance only**: the daemon holds the route, subject to
  best-path selection and export policy. It does not mean any peer has received
  or installed it: a session that is down, export policy, an unresolved next
  hop, a better competing path or MRAI can each keep a peer from having it now.
  For an exact request it also means no established peer export policy admits
  is, or later will be, sent this originated route with another next hop (a
  learned route selected instead is not constrained). Whether a receiving router
  accepts the route (or discards traffic for it) has to be checked there.
- **What was advertised.** `OriginateRoute` returns `advertised_next_hops`: a
  per-prefix observation of the Adj-RIB-Out as the call returns, the next hop of
  each peer's entry for the prefix. `OriginateRoutes` returns the count only
  (ADR-061: a per-prefix, per-peer list grew with the batch and could pass the
  client's message limit after the batch was applied,
  [#461](https://github.com/dbrucknr/ironbgp/issues/461));
  `ListOriginatedRoutes` and `ironbgp route list-originated` show it as it is
  now, and whether the route is exact. It is diagnostic state, not a delivery
  receipt: the entry is for whichever path is selected toward that peer, which
  can be a better learned route rather than this one; it can be the previous
  advertisement while a newer one is held back by MRAI (RFC 4271 §9.2.1.1) or
  still queued. A peer that is not listed has no entry: its session is not
  established, export policy rejects the route, the next hop does not resolve,
  an exact route is withheld from it, or nothing has been advertised to it yet.
  These are told apart, and queued from sent, by `GetExportStatus`
  ([below](#per-peer-export-readback)).
- <a id="per-peer-export-readback"></a>**Per-peer export readback.**
  `GetExportStatus(peer_address, prefixes)` answers, for 1 to 1,024 prefixes of
  either family, two separate things per prefix: *eligibility*, whether the peer
  is to hold the selected route now and, if not, why (export policy, an exact
  next hop that cannot be met, no selected route, the peer's own address, the
  family not negotiated, ...); and *delivery*: `PENDING` (no session, or
  selection deferred), `QUEUED` (where it waits: MRAI, the coalescing buffer,
  the outbound queue or a table walk, and whether it will be announced or
  withdrawn), `SENT`, or `NOT_ADVERTISED`. `SENT` means handed to the session's
  outgoing queue: BGP acknowledges no UPDATE (RFC 4271 §§2, 3.2, 9.2.1.1), so
  receipt and installation are checked at the receiving router. Each answer
  carries its scope (daemon instance, the peer's configuration and session
  generations, each family's End-of-RIB status); pass the generations back as
  `expect_config_generation` / `expect_session_generation` to get
  `FAILED_PRECONDITION` instead of an answer about another session. Every status
  is computed from the structures that decide what is sent (ADR-066), reading
  at most 256 prefixes or 2 ms per hold of the state lock; `ABORTED` means the
  session or configuration changed between holds.
- **Black holes.** Prefer to signal them with the RFC 7999 BLACKHOLE community
  (`65535:666`; see [BLACKHOLE](#blackhole-routes-rfc-7999)) than with a next hop
  that is a discard route on the receiver. Signalling by next hop stays
  supported, which is what `preserve` and an exact request are for.

**Next hop of an originated IPv6 route.** `""` or `::` means this speaker: a
session over IPv6 is sent its own local address, and any other session
`[daemon] local_ipv6` (RFC 4271 §5.1.3, RFC 2545 §3, ADR-076). A session with
neither is not sent the route, because `::` is not a valid next hop. Any
other value must be an IPv6 address that is not link-local on its own (RFC 2545
§3), loopback, multicast or IPv4-mapped, and must resolve for the route to be
advertised. iBGP and confederation peers are sent it unless `next_hop_self`
applies; an eBGP peer is sent it under `preserve`, and our own address (as
above) otherwise. An eBGP peer set to `preserve` needs no `local_ipv6`. Originated IPv6 routes are not
installed in the kernel, and one that becomes best removes the route the daemon
had installed for that prefix.

**A peer's own address as next hop.** An originated route of either family is
never sent to a peer with that peer's address as next hop (RFC 4271 §5.1.3).
That peer is sent the daemon's own address instead: the session's local address
for IPv4 (the router ID on an IPv6 session), and for IPv6 the session's local
address on an IPv6 session, else `[daemon] local_ipv6`. With neither the route is
not sent to it. Nor is it sent when the daemon's own
address is the peer's too, as when both ends of a session are `127.0.0.1`: toward
an external peer on the default setting that means no originated IPv4 route
reaches it. This holds under `preserve` too: a route whose next hop is the
peer's own address is not sent to it. Other peers are
unaffected. Only the address the session is with is recognised, so a peer's address in the other
family or on another interface is sent as given. Routes learned from peers are
not covered by this rule.

Full schema: [`proto/ironbgp/v1/management.proto`](../../proto/ironbgp/v1/management.proto)

**Restarts:** dynamic peers and policy changes are saved; originated routes are not. Every
mutating response says which in its `persistence` field. A policy change is saved before the call
succeeds and overrides the config file; see
[stored policy changes](PERSISTENCE.md#stored-policy-changes) for what happens when the file
changes later. [PERSISTENCE.md](PERSISTENCE.md) also has the full matrix, how a controller
[reconciles its originated routes](PERSISTENCE.md#reconciling-originated-routes), and backup and
restore.

The `ironbgp` CLI wraps all services with a human-friendly interface. `grpcurl` works
for ad-hoc queries or scripting:

```bash
brew install grpcurl  # macOS
# or: go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest
```

Reflection is off by default, so give `grpcurl` the schema. From the repository
root:

```bash
ironbgp_grpc() { grpcurl -plaintext -import-path proto -proto ironbgp/v1/management.proto "$@"; }
ironbgp_grpc 127.0.0.1:50051 list
ironbgp_grpc 127.0.0.1:50051 describe ironbgp.v1.PeerService
```

For a daemon with mutual TLS, replace `-plaintext` with
`-cacert ca.pem -cert operator.pem -key operator.key` and use its address. With
`reflection = true` the `-import-path` and `-proto` flags can be dropped.

### Examples

```bash
# List all configured peers
ironbgp_grpc 127.0.0.1:50051 ironbgp.v1.PeerService/ListPeers

# Get a single peer
ironbgp_grpc -d '{"address": "10.0.0.1"}' \
  127.0.0.1:50051 ironbgp.v1.PeerService/GetPeer

# Get the best route for a prefix
ironbgp_grpc -d '{"prefix": "192.168.100.0/24"}' \
  127.0.0.1:50051 ironbgp.v1.RibService/GetBestRoute

# List all best routes in Loc-RIB
ironbgp_grpc 127.0.0.1:50051 ironbgp.v1.RibService/ListRoutes

# List best routes from a specific peer
ironbgp_grpc -d '{"peer_address": "10.0.0.1"}' \
  127.0.0.1:50051 ironbgp.v1.RibService/ListRoutes

# All candidates for a prefix (every peer, not just the best)
ironbgp_grpc -d '{"prefix": "192.168.100.0/24"}' \
  127.0.0.1:50051 ironbgp.v1.RibService/ListCandidates

# Change import policy at runtime (no session teardown)
ironbgp_grpc -d '{"peer_address": "10.0.0.1", "action": "POLICY_ACTION_ACCEPT"}' \
  127.0.0.1:50051 ironbgp.v1.PolicyService/SetImportDefault

# Originate a route from ironbgpd
ironbgp_grpc -d '{"prefix": "203.0.113.0/24", "next_hop": "10.0.0.2"}' \
  127.0.0.1:50051 ironbgp.v1.OriginationService/OriginateRoute

# Add a peer at runtime (no daemon restart)
ironbgp_grpc -d '{
  "address": "10.0.0.3",
  "remote_as": 65003,
  "port": 179,
  "import_default": "POLICY_ACTION_ACCEPT",
  "export_default": "POLICY_ACTION_ACCEPT"
}' 127.0.0.1:50051 ironbgp.v1.PeerService/AddPeer

# Remove a peer at runtime — withdraws all its routes from the Loc-RIB
ironbgp_grpc -d '{"address": "10.0.0.3"}' \
  127.0.0.1:50051 ironbgp.v1.PeerService/RemovePeer
```

#### Dynamic peer management

`AddPeer` and `RemovePeer` allow full peer lifecycle management without restarting the
daemon. Other sessions are never interrupted.

`AddPeer` fields:

| Field | Required | Description |
|---|---|---|
| `address` | ✓ | IPv4 or IPv6 address of the new peer |
| `remote_as` | ✓ | Remote AS number. AS 0 and AS 23456 (AS_TRANS) are rejected. AS 0 is also refused in the config file (`local_as`, `confederation_id`, `remote_as`). |
| `port` | — | TCP port; defaults to 179 |
| `import_default` | — | `POLICY_ACTION_ACCEPT` or `POLICY_ACTION_REJECT`; defaults to RFC 8212 (reject for eBGP, accept for iBGP) |
| `export_default` | — | Same semantics as `import_default` |
| `originated_next_hop_v4`, `originated_next_hop_v6` | — | `ORIGINATED_NEXT_HOP_MODE_REWRITE` (also when unspecified) or `ORIGINATED_NEXT_HOP_MODE_PRESERVE`; see [what a peer is sent](#services). `GetPeer` returns them |
| `md5_password` | — | RFC 2385 TCP MD5 authentication key, 1–80 bytes (longer → `INVALID_ARGUMENT`). Empty or omitted means no MD5, because proto3 cannot tell an empty string from an unset one; `ironbgp-client` takes an `Md5Password`, which cannot be empty, and the CLI rejects `--md5-password ""` |

`AddPeer` is idempotent — calling it for an already-configured peer is a no-op.
`RemovePeer` returns `NOT_FOUND` if the address is not a configured peer.
`AddPeer` returns `FAILED_PRECONDITION` if a `RemovePeer` for the same address is still
in progress; poll `ListPeers` until the peer disappears before retrying.

**Persistence:** peers added via `AddPeer` are saved to `dynamic_peers.toml`, next to the
config file, and loaded again at startup; `RemovePeer` takes them out of it. A peer that is
also in the config file uses the config file's entry, so removing such a peer lasts only until
the next restart. The response is sent before the file is written
([#182](https://github.com/dbrucknr/ironbgp/issues/182)). See
[PERSISTENCE.md](PERSISTENCE.md#the-sidecar) for the format and when startup
refuses the file. The file holds any `md5_password` in clear text; see the sidecar notes under
[TCP MD5 authentication](#tcp-md5-authentication-rfc-2385).

**Side effects of `RemovePeer`:** the daemon clears the peer's Adj-RIB-In, re-runs
best-path selection for every affected prefix, updates the kernel FIB (`RTPROT_BGP`
routes replaced or deleted immediately — live traffic is affected), and sends BGP
WITHDRAW or best-path-change UPDATEs to every other established peer. This all happens
synchronously in the event loop before `RemovePeer` returns, so removing a peer with
a large route table (e.g. a full-table eBGP session) will cause a brief stall in BGP
event processing. See [`crates/ironbgp-client/README.md`](../ironbgp-client/README.md)
for the full breakdown.

### PeerState fields

| Field | Description |
|---|---|
| `address` | Configured peer IP |
| `remote_as` | Remote AS number |
| `local_as` | Local AS number |
| `session_state` | `SESSION_STATE_IDLE` or `SESSION_STATE_ESTABLISHED` |
| `peer_type` | `PEER_TYPE_EXTERNAL` (eBGP) or `PEER_TYPE_INTERNAL` (iBGP); `UNSPECIFIED` when idle |
| `hold_time` | Negotiated hold timer in seconds; `0` when idle |
| `uptime_seconds` | Seconds since last Established; `0` when idle |
| `prefixes_received` | Routes in Adj-RIB-In (all received, pre-policy) |
| `prefixes_accepted` | Routes (IPv4 + IPv6) whose best-path winner is this peer. Maintained incrementally by the Loc-RIB, so `ListPeers` / `GetPeer` / `WatchPeers` cost O(peers) regardless of table size |
| `prefixes_advertised` | Routes currently being sent to this peer (Adj-RIB-Out size) |

### Route fields

| Field | Description |
|---|---|
| `prefix` | CIDR notation, e.g. `"10.0.0.0/8"` |
| `peer_address` | IP of the peer that sent this route |
| `peer_type` | iBGP or eBGP |
| `next_hop` | Forwarding next-hop; empty if absent |
| `as_path` | List of AS_PATH segments; each has `type` and `asns` |
| `origin` | `ORIGIN_IGP`, `ORIGIN_EGP`, or `ORIGIN_INCOMPLETE` |
| `local_pref` | LOCAL_PREF; absent on eBGP routes |
| `med` | MULTI_EXIT_DISC; absent if the peer did not send it |
| `communities` | Standard communities (RFC 1997) as `uint32` values |
| `large_communities` | RFC 8092 large communities: `{global_admin, local_data1, local_data2}` |
| `extended_communities` | RFC 4360 extended communities; each 8 bytes |
| `atomic_aggregate` | `true` if ATOMIC_AGGREGATE attribute is present |
| `aggregator` | Aggregating router `{asn, address}`; absent if not set |

---

## Local interop with GoBGP

The fastest way to get a real BGP session running on a developer machine — no hardware,
no cloud, just two processes on localhost.

**Port layout:**

| Process | Binds | Notes |
|---|---|---|
| `gobgpd` | gRPC `:50051` | At `127.0.0.2`; dials ironbgpd at `127.0.0.1:1180`, no BGP listener |
| `ironbgpd` | BGP `:1180`, gRPC `:50052` | At `127.0.0.1`; accepts GoBGP's connection |

**The two need different addresses.** A peer is never sent its own address as the
next hop of an originated route (RFC 4271 §5.1.3), and toward an external peer
that next hop is ironbgpd's end of the session. With both on `127.0.0.1`,
originated IPv4 routes are not sent. GoBGP does the dialling because macOS gives a
dialled loopback address to both ends of a connection.

Ports above 1024 are unprivileged. Linux needs no setup. macOS has only
`127.0.0.1`, so add the second address (again after each restart of the machine):

```bash
sudo ifconfig lo0 alias 127.0.0.2 up
```

**Install GoBGP** (requires Go):

```bash
go install github.com/osrg/gobgp/v4/cmd/gobgpd@v4.12.0
go install github.com/osrg/gobgp/v4/cmd/gobgp@v4.12.0
```

**`gobgp.toml`** — GoBGP as AS 65001, dialling ironbgpd:

```toml
[global.config]
as        = 65001
router-id = "1.0.0.1"
port      = -1            # no BGP listener

[[neighbors]]
[neighbors.config]
    neighbor-address = "127.0.0.1"
    peer-as          = 65002
[neighbors.transport.config]
    local-address = "127.0.0.2"
    remote-port   = 1180
[neighbors.timers.config]
    connect-retry              = 5
    idle-hold-time-after-reset = 5
```

**`config.toml`** — ironbgpd as AS 65002:

```toml
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
bgp_port  = 1180
grpc_port = 50052

[[peers]]
address        = "127.0.0.2"
port           = 1179   # nothing listens; GoBGP dials in
remote_as      = 65001
import_default = "accept"
export_default = "accept"
```

**Run — 4 terminals:**

```bash
# Terminal 1
gobgpd -f gobgp.toml

# Terminal 2
cargo run -p ironbgpd -- config.toml

# Terminal 3 — live TUI dashboard
cargo run -p ironbgp -- --address http://127.0.0.1:50052 dashboard

# Terminal 4 — CLI commands
IRONBGP="cargo run -p ironbgp -- --address http://127.0.0.1:50052"
$IRONBGP peer list
$IRONBGP route list

# Inject a route from GoBGP into ironbgpd
gobgp global rib add 10.0.0.0/8 nexthop 10.0.0.1 origin igp
$IRONBGP route best 10.0.0.0/8

# Originate a route from ironbgpd to GoBGP
$IRONBGP route originate 192.0.2.0/24 --next-hop 10.0.0.2
gobgp global rib

# Withdraw it
$IRONBGP route withdraw 192.0.2.0/24
```

Justfile shortcuts (add to your `Justfile`):

```just
gobgp-up:
    gobgpd -f gobgp.toml

dev:
    cargo run -p ironbgpd -- config.toml

dashboard:
    cargo run -p ironbgp -- --address http://127.0.0.1:50052 dashboard

ironbgp *args:
    cargo run -p ironbgp -- --address http://127.0.0.1:50052 {{args}}
```

> **Start order does not matter.** ironbgpd's own dials to `127.0.0.2:1179`
> are refused, and it accepts GoBGP's connection, which GoBGP retries every few
> seconds.

---

## Local RPKI interop with Routinator

A step-by-step walkthrough to see RPKI Route Origin Validation working end-to-end on a
developer machine, against a real, live RPKI dataset — not synthetic test data. If
you're new to RPKI or BGP security, start with the "In plain English" section below
before touching any commands.

### In plain English: what is this, and why would I want it?

BGP — the protocol ironbgpd speaks, and the one that decides how traffic finds its
way across the internet — runs almost entirely on trust. When a network announces "I
originate 192.0.2.0/24," other networks mostly just believe it. There's no built-in
mechanism in BGP itself to check whether that announcement is legitimate.

That's exploitable. If someone else announces a prefix they don't own — by mistake or
on purpose — some of the internet's traffic for that prefix can get misdirected to
them instead of the real owner. This is a **BGP hijack**, and it happens in the real
world regularly, sometimes by accident (a router config typo that "leaks" globally)
and sometimes deliberately (traffic interception, denial of service).

**RPKI (Resource Public Key Infrastructure)** lets a prefix's legitimate owner publish
a cryptographically signed statement — a **ROA (Route Origin Authorization)** — of the
form "AS 65001 is authorized to originate 192.0.2.0/24." **Route Origin Validation**
checks incoming BGP routes against the full set of published ROAs and labels each one
`Valid`, `Invalid` (a ROA exists but contradicts this announcement — likely a hijack),
or `NotFound` (no ROA published — common, since RPKI adoption isn't universal, and
treated as "unverifiable" rather than "bad").

Actually validating ROAs requires downloading and cryptographically verifying
certificate chains from RPKI repositories — a big, security-sensitive job of its own.
ironbgpd doesn't do this itself. Instead it delegates to a separate program called
an **RPKI validator**, and talks to it over a lightweight protocol called **RTR**
(RPKI-to-Router Protocol). This walkthrough uses
[Routinator](https://github.com/NLnetLabs/routinator), NLnet Labs' open-source
validator, running in Docker.

ironbgpd maintains a live, queryable cache of RPKI validity, and — by default —
automatically rejects routes it finds `Invalid` (see `reject_invalid` above). This
walkthrough shows both sides: inspecting the cache directly, and confirming a
misoriginated route actually gets rejected.

### 1. Start Routinator

```bash
docker run -d --name routinator -p 3323:3323 -p 8323:8323 nlnetlabs/routinator:latest
```

Two ports matter here, and it's easy to mix them up:

| Port | Protocol | Used for |
|---|---|---|
| `3323` | RTR (RFC 8210) | What ironbgpd actually connects to |
| `8323` | HTTP | Routinator's own status page and metrics — useful for watching progress below, but ironbgpd never talks to it |

### 2. Wait for the first sync to complete

On a fresh container, Routinator needs to download and cryptographically verify
certificate chains from all five Regional Internet Registries (ARIN, RIPE, APNIC,
LACNIC, AFRINIC) before it can answer any RTR queries. This commonly takes a few
minutes. Poll its status page until it reports real numbers instead of "ongoing":

```bash
curl -s http://localhost:8323/status
```

```text
Initial validation ongoing. Please wait.
```

...eventually becomes...

```text
version: routinator/0.15.2
serial: 0
valid-roas: 377985
valid-roas-per-tal: afrinic=11791 apnic=48108 arin=223467 lacnic=34017 ripe=60602
vrps: 978014
```

### 3. Configure and start ironbgpd

**`rpki-config.toml`:**

```toml
[daemon]
local_as  = 65099
bgp_id    = "10.99.0.1"
bgp_port  = 1179
grpc_port = 51199

[daemon.rpki]
host = "127.0.0.1"
port = 3323
```

No BGP peers are configured here on purpose — this walkthrough is specifically about
the RPKI cache, not a full BGP session. (Combine this `[daemon.rpki]` block with a real
`[[peers]]` section, like the ones in the [GoBGP](#local-interop-with-gobgp) or
[BIRD](#manual-peering-with-bird) walkthroughs above, to see ROV context alongside real
routes.)

```bash
RUST_LOG=info cargo run -p ironbgpd -- rpki-config.toml
```

You should see:

```text
INFO ironbgpd::daemon: RPKI RTR client started host=127.0.0.1 port=3323
INFO ironbgpd::grpc: gRPC management API listening addr=0.0.0.0:51199
```

### 4. Check the cache with the CLI

```bash
cargo run -p ironbgp -- --address http://127.0.0.1:51199 rpki status
```

```text
RPKI:       enabled
Connected:  yes
RTR version: 1
Serial:     0
ROA count:  969408
Last sync:  1782995122
```

`Connected: yes` and a non-zero `ROA count` mean ironbgpd successfully spoke RTR to
Routinator and has a live copy of (nearly) the whole internet's published ROA set —
almost a million entries, refreshed automatically in the background for as long as the
daemon runs.

### 5. Validate a real, well-known prefix

`1.0.0.0/24`, originated by `AS13335` (Cloudflare — this range backs their `1.1.1.1`
public DNS resolver), has a real, stable ROA you can check against at any time:

```bash
IRONBGP="cargo run -p ironbgp -- --address http://127.0.0.1:51199"

# The real origin AS — should print VALID.
$IRONBGP rpki validate 1.0.0.0/24 13335

# The same prefix, a made-up wrong AS — should print INVALID. A ROA does
# cover this prefix, but it doesn't authorize AS 99999 to originate it.
$IRONBGP rpki validate 1.0.0.0/24 99999

# RFC 5737 TEST-NET-1 — reserved for documentation, deliberately never
# allocated or covered by any ROA — should print NOTFOUND.
$IRONBGP rpki validate 192.0.2.0/24 65001
```

```text
1.0.0.0/24 origin AS13335: VALID
1.0.0.0/24 origin AS99999: INVALID
192.0.2.0/24 origin AS65001: NOTFOUND
```

Every example on this page was captured against a real Routinator container with a
live, fully-synced RPKI table — not mocked or synthetic data.

### 6. Clean up

```bash
docker stop routinator && docker rm routinator
```

---

## Manual peering with BIRD

BIRD is stricter than GoBGP — useful for validating RFC compliance.

```bash
brew install bird    # macOS
sudo apt install bird2  # Debian/Ubuntu
```

**`bird.conf`:**

```
router id 1.0.0.1;
log stderr all;
protocol device {}

protocol static announce {
    ipv4;
    route 192.168.100.0/24 blackhole;
}

protocol bgp ironbgp {
    local as 65001;
    neighbor 127.0.0.1 as 65002;
    passive;
    ipv4 {
        import all;
        export where source ~ [ RTS_STATIC ];
    };
}
```

```bash
sudo bird -c bird.conf -f
# Then in another terminal:
sudo birdc show protocols
sudo birdc show route protocol ironbgp
```

---

## TCP MD5 authentication (RFC 2385)

TCP MD5 adds an HMAC-MD5 signature to every TCP segment. Both sides must use the same
password. A mismatch silently drops the TCP handshake before BGP can start.

```toml
[[peers]]
address      = "127.0.0.1"
remote_as    = 65001
md5_password = "shared-bgp-secret"
```

GoBGP:

```toml
[[neighbors]]
[neighbors.config]
    neighbor-address = "127.0.0.1"
    peer-as          = 65002
    auth-password    = "shared-bgp-secret"
```

**Enforcement.** ironbgpd only connects to a peer with `md5_password` once the kernel
has accepted the key, because a configured key must protect every segment (RFC 5925 §8:
"it must be added to all outgoing segments and validated on all incoming segments").
When the host cannot enforce the key, the session does not connect and each attempt logs
`refusing to connect to <peer>: TCP MD5 is required but cannot be enforced: <reason>`.

For development hosts that cannot enforce TCP MD5 you can opt out explicitly:

```toml
[daemon]
tcp_md5_enforcement = "best-effort"   # development only
```

With `"best-effort"`, ironbgpd logs a warning at startup for every peer with
`md5_password`, and on every connection attempt that goes ahead unauthenticated
(`TCP MD5 key configured but NOT enforced (...)`). Real `setsockopt` failures
(for example `ENOBUFS`) still fail the connection.

**Platform notes:**
- **Linux (native):** enforced by the kernel (no capability is needed to set the key).
  A key mismatch causes the TCP SYN to be silently dropped — the session will never
  establish.
- **Linux in Docker Desktop (macOS):** Docker Desktop's `LinuxKit` kernel is built
  without `CONFIG_TCP_MD5SIG`, so `setsockopt(TCP_MD5SIG)` returns `ENOPROTOOPT`.
  The session does not connect unless `tcp_md5_enforcement = "best-effort"`.
- **macOS native:** no TCP MD5 support in ironbgpd; same as above.
- **IPv6 peers:** not yet implemented; same as above.

**Dynamic-peer sidecar:** an entry in `dynamic_peers.toml` with an invalid
`md5_password` (empty or over 80 bytes, which older versions accepted) stops ironbgpd at
startup, as does any other [damaged sidecar](PERSISTENCE.md#the-sidecar). The
error names the entry and the file is left for you to fix. Config and sidecar errors never
quote the file, so passwords never reach the logs.

**Sidecar file permissions:** `dynamic_peers.toml` and the config file hold passwords
**in clear text**. On Unix, ironbgpd keeps the sidecar readable and writable by its owner only:

- **Writes** (`AddPeer`, `RemovePeer`) create a new file with mode `0600`, whatever the
  umask, and rename it over the old one. A `dynamic_peers.tmp` left by an interrupted write
  is deleted first, never reused. If the new file cannot be created with that mode, the
  failure is logged and the old sidecar stays.
- **Your own mode or ownership is not kept** across a write. The new file belongs to the
  user the daemon runs as, so a `chmod 640`, a `chown` or an ACL set on the file to let
  another account read it is undone by the next `AddPeer` or `RemovePeer`.
- **Startup** removes group and other access from an existing sidecar (older versions
  created it with the umask, typically `0644`) and logs a warning with the old and new
  mode. Content, ownership and the owner's own bits are left alone. If the mode cannot be
  changed (for example the daemon does not own the file), that is logged and the peers
  still load. If untrusted users could have read the file, change the passwords in it.

Only mode bits are managed: ACLs are not inspected, and on other platforms the file gets
the platform's default permissions. Anyone who can write to the directory can replace the
file. ironbgpd never changes the **config file's** mode, so restrict that one yourself.

`Debug` output of a password, and of the gRPC `AddPeerRequest`, is redacted.

**Inbound connections.** Each peer's key is also installed on the BGP listening socket
for its address family, so a connection the peer initiates is protected too. A key on the
socket used to dial the peer does not protect the listener; the two are configured
separately.

- **Static peers:** the keys go on the listening socket before it starts listening, so no
  handshake can complete without them.
- **`AddPeer`:** the key goes on the running listener before inbound connections from
  the peer are routed to its session. Connections from that address that completed (or
  were completing) their handshake before the key was installed carry no key, so the
  listener then replaces its socket: it closes the peer's queued connections, shuts the
  old socket down, and binds a new one at the same address with every key installed
  before it listens. During that (well under a millisecond) new handshakes get no answer
  and are retried; connections from other peers already queued are kept. A connection
  accepted from the peer just before `AddPeer` is closed instead of being routed to the
  new session.
- **`RemovePeer`:** the peer stops being routed, then its key is removed from the
  listener.
- **Rotation:** `RemovePeer`, wait for the removal to finish, then `AddPeer` with the new
  key. An established session keeps the key it was accepted with until it ends (Linux
  copies the listener's key into each accepted connection).

On Linux the kernel drops an unsigned or wrongly signed SYN from a keyed peer address
without replying, so the peer's connection attempt times out (RFC 2385 §2.0, §4.1). When
the key cannot be installed on the listener (the cases above, or a `setsockopt` error such
as `ENOMEM` when `net.core.optmem_max` is exhausted by many keys), ironbgpd logs
`refusing inbound connections from <peer>: ...` at error level and closes every inbound
connection from that peer without reading it. With `tcp_md5_enforcement = "best-effort"`
an unenforceable key admits the peer's inbound connections unauthenticated, with a
warning on each.

---

## Session TTL: eBGP multihop and GTSM

Each session sends with an IP TTL (IPv6 hop limit) chosen per peer
([ADR-065](../../DECISIONS.md#adr-065--a-sessions-ttl-is-per-peer-ebgp-defaults-to-one-hop-gtsm-is-opt-in)):

| Peer | Configured | Sends with | Accepts |
|---|---|---|---|
| eBGP or confederation member | nothing | TTL 1 | any |
| eBGP or confederation member | `ebgp_multihop = n` | TTL `n` | any |
| any | `ttl_security_hops = h` | TTL 255 | TTL `256 − h` and above; the kernel drops the rest |
| iBGP | nothing | the OS default (Linux `net.ipv4.ip_default_ttl`, usually 64) | any |

**The eBGP default changed** (#338). Before, every session used the OS default, so an
eBGP peer several hops away connected without any setting. Now it needs
`ebgp_multihop` set to at least its distance in router hops; without it the TTL runs
out on the way and the session never connects (the dial times out, and the peer's
connection never gets our OPEN). A directly connected peer, including one across a
bridge or a container network, is one hop and needs nothing. RFC 4271 itself sets no
TTL; §5.1.3 only distinguishes a peer "one IP hop away" from "multihop EBGP".

```toml
[[peers]]
address       = "198.51.100.1"
remote_as     = 64496
ebgp_multihop = 2        # the router is two hops away

[[peers]]
address           = "203.0.113.1"
remote_as         = 64497
ttl_security_hops = 1    # RFC 5082 GTSM, directly connected
```

`ttl_security_hops` is RFC 5082's Generalized TTL Security Mechanism: a packet sent at
TTL 255 arrives with 255 only from a directly connected host, so the kernel can drop
spoofed segments from farther away before BGP sees them (RFC 5082 §5.1). It must be
configured on both ends, and RFC 5082 §3 has it off by default. Values above 1 are the
non-normative multi-hop form of RFC 5082 Appendix A, which RFC 7454 §5.2 calls "not as
effective because anyone inside the TTL diameter could spoof the TTL". GTSM and
`ebgp_multihop` are alternatives: GTSM always sends at 255.

Where it applies:

- **Outbound:** the TTL and minimum go on the socket before `connect()`, so the SYN
  carries the TTL and the SYN-ACK is already checked.
- **Inbound:** the BGP listening socket sends at TTL 255 for every peer, because the
  SYN-ACK leaves from it before it is known which peer connected, and a GTSM peer drops
  a SYN-ACK below 255. The session sets its own TTL and minimum on the accepted
  connection before reading or writing anything on it, replacing the 255 it inherited
  from the listener (an iBGP session goes back to the OS default).
- **Not checked:** on an inbound connection, the handshake and any segment that
  arrives before the session takes the connection. Linux has one minimum per listening
  socket, shared by every peer, so a per-peer check can start only after `accept()`. A
  spoofer would need the SYN-ACK's sequence number, so this matters only to an attacker
  who can see the path. RFC 5082 §3 makes dropping such packets a MAY.
- **Platforms:** the minimum needs Linux (`IP_MINTTL`, `IPV6_MINHOPCOUNT`). On other
  builds a configuration with `ttl_security_hops` is refused. A connection whose TTL or
  minimum cannot be set is not used: the dial fails, or the accepted connection is
  closed, with an error in the log.
- **`AddPeer`** peers get the defaults: TTL 1 for eBGP, no GTSM. A multihop or GTSM
  peer must be in the config file.

---

## Known issues and limitations

| Feature | Status |
|---|---|
| RFC 7606 revised error handling | Implemented: a malformed path attribute is handled by "treat-as-withdraw" or "attribute discard", and an incorrect `MP_REACH_NLRI` / `MP_UNREACH_NLRI` by a session reset. Open gap: a malformed LOCAL_PREF, ORIGINATOR_ID or CLUSTER_LIST is not yet handled according to whether the peer is internal or external (§7.5, §7.9, §7.10). See [`crates/ironbgp-session/RFC.md`](../ironbgp-session/RFC.md#rfc-7606--revised-error-handling-for-bgp-update-messages) |
| BGP port binding | Binding port 179 requires root or `CAP_NET_BIND_SERVICE`; use port 1179 in development |

---

## Automatic restarts

When a session ends without being stopped on purpose (the peer closes it, sends a NOTIFICATION,
the hold timer expires, an OPEN is rejected), the session waits in Idle for `idle_hold_time`
(1 s by default) and then dials the peer again (RFC 4271 §8.1.1 `IdleHoldTime`). It refuses the
peer's own connections while it waits (§8.2.2). A dial that fails is retried every
`connect_retry_time` (120 s by default), and a connection from the peer is accepted meanwhile.

The wait is damped (`DampPeerOscillations`): each restart after a session that lasted under a
minute, or never established, doubles it, up to `max_idle_hold_time` (60 s). A session that stays
up for a minute brings it back to `idle_hold_time`.

Two kinds of restart are bounded by `automatic_retry_limit` (10 by default), as RFC 4486 §4
recommends:

- a peer that ends the session with a Cease of subcode Administrative Shutdown, Peer
  De-configured, Connection Rejected or Out of Resources, that many times in a row with no
  session established in between;
- a peer that exceeds `max_prefixes_v4` or `max_prefixes_v6` after that many
  `max_prefixes_restart` restarts in a row (a session ending for another reason starts the count
  again).

Past the bound the session stays down, neither dialling nor accepting, and an error is logged
(`ironbgp_session_automatic_restarts_stopped_total` counts the first case). `StartPeer` starts
it again with its settings unchanged, as does restarting the daemon. `automatic_retry_limit = 0`
retries without bound.

With Graceful Restart, a peer keeps our routes for our `graceful_restart_time` after a loss (RFC
4724 §4.2), so `idle_hold_time` must be well under it; `ironbgpd check` refuses one that is
not under it at all.

## Graceful Restart (RFC 4724)

### What ironbgpd asks of its peers

`graceful_restart_time` tells peers how long to hold your routes if the session is lost.
`restarting = true` additionally sets the Restart State (R) bit after a restart (remove it
afterwards):

```toml
[daemon]
local_as              = 65001
bgp_id                = "10.0.0.1"
graceful_restart_time = 120   # seconds
restarting            = true  # RFC 4724 R-bit — remove after restart completes
```

With `graceful_restart_time > 0`, every OPEN carries the GracefulRestart capability with that
restart time and the IPv4 and IPv6 unicast families. Peers that support RFC 4724 (GoBGP,
BIRD, FRR, most production routers) retain your routes as stale entries for up to that long
instead of withdrawing them at once.

Each family also has a Forwarding State (F) bit, which says that the kernel routes for it were
preserved. RFC 4724 §4.1 allows it only if they were, so it depends on whether this process has
already had an Established session with the peer:

| OPEN sent to a peer | R bit | F bit | The peer, on re-establishment |
|---|---|---|---|
| before any session with it since ironbgpd started | set if `restarting`, within `graceful_restart_time` of startup | clear | removes at once whatever it retained for us (RFC 4724 §4.2; GoBGP 4.5.0 waits for our End-of-RIB) |
| after one (a reconnect, or `RemovePeer` then `AddPeer`) | clear | set | keeps the retained routes until our End-of-RIB |

An attempt that fails before reaching Established changes nothing.

**Recommended values:** 120–300 seconds. The RFC maximum is 4095; values above 4095 are
silently clamped. Setting `graceful_restart_time = 0` (the default) lists no family: peers
still receive the GracefulRestart capability (required for EOR signalling) but withdraw your
routes immediately on session loss.

### Restarting ironbgpd

Do **not** rely on graceful restart to carry your routes across a restart of ironbgpd:

- On Linux, ironbgpd installs kernel routes with protocol tag `RTPROT_BGP`. They survive a
  crash, and a stop with `shutdown_mode = "retain"`, and keep forwarding while the daemon is
  down. A stop in the default `"withdraw"` mode removes them first
  ([Stopping ironbgpd](#stopping-ironbgpd)).
- When ironbgpd starts again, it removes them before the BGP event loop begins, so that
  nothing stale persists after an unclean shutdown. The cleanup is logged:

  ```
  INFO removing stale BGP routes v4=42 v6=0
  ```

- Its first OPEN to each peer therefore has the F bit clear. A peer keeps your routes while
  ironbgpd is down (up to the restart time). When the session re-establishes, a peer that
  follows RFC 4724 removes them at once, and learns them again as ironbgpd advertises them.
  Two opt-in settings, for `fib_install = false` only, set the F bit on evidence instead:
  `forwarding_state_after_restart` after a planned stop and `forwarding_state_after_crash`
  after any restart that read the originated-route store intact (see
  [PERSISTENCE.md](PERSISTENCE.md#setting-the-f-bit-after-a-planned-restart-opt-in)).

With `selection_deferral_time` set, that last gap lasts until ironbgpd's deferred
advertisement. [`replay_timeout`](PERSISTENCE.md#holding-sessions-until-the-controller-has-replayed)
(off by default) holds sessions until a controller has replayed its routes, which shortens the
gap but preserves no forwarding state. For **BGP blackhole advertisement** (RFC 7999), expect upstream peers to stop
discarding the attacked prefix from re-establishment until the blackhole is advertised again;
routes originated over gRPC must also be re-added after a restart. See
[PERSISTENCE.md](PERSISTENCE.md#graceful-restart-does-not-preserve-originated-routes) for what
two implementations were seen to do, and a proposed design.

Keeping the kernel routes across a restart, which would allow the F bit with
`fib_install = true`, is not implemented (see `TODO.md`).

### When a peer's session is lost

For a peer that advertised a non-zero restart time, ironbgpd keeps that peer's routes,
marked stale, until the session is back (for at most its restart time) and then until its
End-of-RIB, never longer than [the stale timer](#the-stale-timer-rfc-8538-41) allows. Whether
it keeps them depends on how the session ended and on the RFC 8538 "N" bit, which ironbgpd advertises whenever
`graceful_restart_time > 0`:

| How the session ended | Both sides set N | Otherwise |
|---|---|---|
| TCP failure, no NOTIFICATION either way | retained | retained |
| NOTIFICATION sent or received, including Hold Timer expiry and detected errors | retained | flushed |
| Hard Reset sent or received | flushed | flushed |
| Peer removal, maximum prefixes | flushed | flushed |

When both sides set N, only a Hard Reset tells the peer to drop what it learned from us, so
the two cases where ironbgpd deletes a peer's routes and keeps it down send one:

| Why | NOTIFICATION without N | With N on both sides |
|---|---|---|
| `RemovePeer` | Cease / Peer De-configured (6/3, RFC 4486 §4), without `shutdown_message` (RFC 9003 §2 allows one only with 6/2 or 6/4) | Cease / Hard Reset (6/9) carrying 6/3 (RFC 8538 §3.1, §5.1) |
| Maximum prefixes | Cease / Maximum Number of Prefixes Reached (6/1) | Cease / Hard Reset carrying 6/1 |

"Both sides set N" means on the last session with the peer that reached Established (RFC 8538
§2), including when `RemovePeer` arrives while a new connection is still opening. If there is
no connection at all when the peer is removed, nothing can be sent: a peer waiting out a
restart keeps our routes until its own timers remove them.

ironbgpd has no administrative reset operation, so it never sends Cease / Administrative
Reset. Stopping the daemon with SIGTERM or SIGINT sends Cease / Administrative Shutdown (see
[Stopping ironbgpd](#stopping-ironbgpd)); only a crash or SIGKILL sends no NOTIFICATION,
and leaves peers to retain its routes as for any lost session.

Without N, a peer lost again before its End-of-RIB also loses the routes it had not
re-announced since the previous loss.

When the session comes back, the new OPEN decides, per address family, what happens to the
retained routes (RFC 4724 §4.2):

| The new Graceful Restart capability | Retained routes of that family |
|---|---|
| includes the family with the Forwarding State (F) bit set | kept until End-of-RIB, which removes those not re-announced |
| includes the family with the F bit clear | removed at once |
| does not include the family | removed at once |
| is absent altogether | removed at once, both families |

"Removed" means from the RIBs, the kernel FIB (null routes included) and other peers. The
routes return as the peer re-announces them, so a peer that reconnects without setting the F
bit causes a brief withdrawal. If one capability lists a family twice, the F bit counts as set
only if every entry sets it.

### The stale timer (RFC 8538 §4.1)

`stale_route_time` (per peer, seconds, default `180`) bounds how long any route stays stale:

```toml
[[peers]]
address          = "10.0.0.2"
remote_as        = 65001
stale_route_time = 360   # 0 disables the timer
```

- The time runs from the session loss that made the route stale. Re-establishing the session
  does not restart it, so a peer that comes back and never sends End-of-RIB keeps its stale
  routes only until the time is up.
- Losing the session again does not restart it either, for a route that is still stale. A route
  the peer re-announced in between is fresh, and is timed from the later loss.
- When it expires, the routes still stale are removed from the RIBs, the kernel FIB (null routes
  included) and other peers. The routes the peer has re-announced stay.
- It applies while the session is down too. **With a restart time longer than
  `stale_route_time`, the routes go when the stale time is up**, not at the restart time. Raise
  it for peers that need longer, counting the time to send their whole table after reconnecting.
- `0` disables it: stale routes then last until the restart time while the session is down, and
  until End-of-RIB after it is back, which may be never.
- It applies whether or not the "N" bit was exchanged.

Peers added over gRPC (`AddPeer`) have the default; `AddPeer` does not carry the setting.

---

## Outbound queue overflow and recovery

Each Established session has its own queue of 16 outgoing UPDATE messages (256 before
[#411](https://github.com/dbrucknr/ironbgp/pull/411), which also bounds the
connection's unsent data to 64 KiB with `TCP_NOTSENT_LOWAT`). A full
queue does not reset the session (it did before
[#379](https://github.com/dbrucknr/ironbgp/pull/379)). The daemon keeps, per session
and address family, the prefixes the peer is owed, and builds each UPDATE from the
Adj-RIB-Out when there is room for it, so the peer is always sent the current
route. A peer that reads slowly gets its changes late, never stale, and other peers
are not affected.

A whole-table send (the initial update, an export-policy change, a ROUTE-REFRESH)
walks the table in prefix order, a few UPDATEs ahead of what the peer has taken.
Each hold of the daemon's state lock is bounded to 4,096 prefixes or 2 ms
([#281](https://github.com/dbrucknr/ironbgp/issues/281), ADR-022 in
[`DECISIONS.md`](../../DECISIONS.md)). A change made during a dump is sent within a few
UPDATEs, without waiting for the dump: walked prefixes and changes take turns, three
UPDATEs to one. End-of-RIB follows the last prefix of the initial update.

**A successful management request is not evidence of delivery.** `OriginateRoute`
and the other mutating calls return success when the daemon's own tables have
changed, whether or not the peers have been sent the change.

### How long recovery takes

| Situation | What bounds it |
|---|---|
| The queue is full | Nothing is dropped. The session's work waits for room and resumes when the peer reads. |
| A peer that reads nothing | The RFC 9687 SendHoldTimer closes the session after "the greater of: 8 minutes or 2 times the negotiated HoldTime". This is the only rule that closes a stuck peer's session. It is not configurable ([#205](https://github.com/dbrucknr/ironbgp/issues/205)). |
| After that close | ironbgpd reconnects after the peer's `idle_hold_time`, **1 s by default**, doubling up to `max_idle_hold_time` (60 s) while sessions keep ending within a minute of each other. Connections from the peer are refused until then. If the dial then fails, the next waits `connect_retry_time` (120 s by default) unless the peer connects first. The new session receives the whole table again. |

A peer that negotiated Graceful Restart with the RFC 8538 "N" bit may keep the old
routes, withdrawn ones included, until the new session. End-of-RIB removes any
that were not sent again.

### What to watch

| Signal | What it shows |
|---|---|
| `ironbgpd_bgp_outbound_pending_prefixes{peer,afi}` | Prefixes owed to the session that it has not yet been sent. Returns to 0 after each change. |
| `ironbgpd_bgp_outbound_oldest_pending_seconds{peer,afi}` | Age of the oldest of them: a leading indicator of delivery delay. |
| `ironbgpd_bgp_outbound_queue_full_total{peer}` | Times a pump found the session's queue full and waited for room. |
| `ironbgpd_bgp_outbound_walk_prefixes_walked{peer,afi}`, `..._remaining{peer,afi}` | Progress of a whole-table walk under way. |
| `ironbgpd_bgp_initial_export_seconds{peer,afi}` | Established to End-of-RIB, per session. |
| `ironbgpd_state_lock_hold_seconds{kind}`, `ironbgpd_state_lock_wait_seconds{kind}` | How long each kind of work held, or waited for, the daemon's state lock (`outbound_pump`, `event_batch`, `grpc_*`, ...). An `OriginateRoutes` or `WithdrawOriginatedRoutes` batch is one sample per hold (`grpc_originate_batch`, `grpc_withdraw_batch`, and `grpc_originate_batch_check` for its read holds), each at most 4,096 entries or 2 ms of work (ADR-064). |
| `ironbgpd_bgp_sessions_terminated_total{peer,reason}` | Sessions ended, by reason; a SendHoldTimer close is `reason="send_hold_timer_expired"`. |
| `ironbgpd_bgp_session_up`, `GetPeer` / `ListPeers` / `WatchPeers` | Session state; compare `uptime_seconds` rather than the state alone, as a poller can miss a short outage. |

`prefixes_advertised` counts what ironbgpd has put in the peer's Adj-RIB-Out,
including what is still waiting to be sent.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NOTIFICATION Code 2 Subcode 3` | `bgp_id` is in `127.0.0.0/8` | Use a non-loopback address, e.g. `10.0.0.2` |
| Session drops on first UPDATE | 4-byte ASN capability mismatch | Already enabled by default; do not remove `FourByteAsn` |
| GoBGP floods NOTIFICATIONs on startup | GoBGP without `passive-mode = true` dials itself | Add `passive-mode = true` to the GoBGP neighbor transport config |
| Peer stuck in Active after start | ironbgpd started before the peer was listening | Wait for the `connect_retry_time` timer (120 s by default), lower it, or restart ironbgpd after the peer is up |
| Peer stuck in Idle, log says the peer "keeps refusing the session" | The peer sent `automatic_retry_limit` Ceases in a row (RFC 4486 §4) | Fix the peer, then call `StartPeer` |
| `unknown service ironbgp.v1.PeerService` | CLI is hitting GoBGP's gRPC (port 50051) | Pass `--address http://127.0.0.1:50052` |
| `tcp connect error` from a remote host | The management API listens on loopback by default | See [Securing the management API](#securing-the-management-api) |
| `invalid [daemon.management]` at startup | A non-loopback address without mutual TLS, or an unusable certificate, key or list | Follow the message |
| `PERMISSION_DENIED` | The client certificate's name is not listed, or only in `read_clients` | Check the daemon's `management request denied` log line |
| `h2 protocol error`, `operation was canceled` or `transport error` against a TLS daemon | Plaintext client, or a certificate one side does not trust | Use `https://` with `--tls-*`; `RUST_LOG=info,tonic=debug` on the daemon shows the handshake error |
| MD5 session stuck in Active (Linux) | Key mismatch — kernel drops SYN | Verify both sides use the same `md5_password` / `auth-password` |
| MD5 peer never connects; log says `TCP MD5 is required but cannot be enforced` | Kernel without `CONFIG_TCP_MD5SIG` (e.g. Docker Desktop), macOS, or IPv6 peer | Run on native Linux, or set `[daemon] tcp_md5_enforcement = "best-effort"` for development |
| Log says `refusing inbound connections from <peer>` | The peer's key could not be installed on the BGP listener (same causes, or a `setsockopt` error); its inbound connections are closed | Fix the cause in the message; outbound connections are governed separately |
| `rejecting inbound BGP connection: TCP MD5 key changed` right after `AddPeer` | Connections queued before the key was installed are discarded | None needed; the peer's next attempt is authenticated |

---

## Crate dependencies

```
ironbgp-types
├── ironbgp-policy
│   └── ironbgp-rib
│       └── ironbgpd
└── ironbgp-session
    └── ironbgpd
ironbgp-sys
└── ironbgpd
ironbgp-client
└── ironbgp (CLI)
```

`ironbgpd` assembles all layers. It is the only binary crate that links against
`ironbgp-sys` for Linux FIB and TCP MD5 support.

---

## License

MIT
