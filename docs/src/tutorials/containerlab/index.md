# Tutorial: BGP with pathvector in containerlab

> **You'll need to know:** nothing about BGP. Words in links are explained in
> the [glossary](../../glossary.md), and the
> [plain-language introduction](../../start/index.md) gives the picture. You
> need a Linux machine with Docker, and to be at ease in a terminal.

**In short.** You will build a small network on your own machine:
`pathvectord`, a router, and two hosts that send traffic through the router.
pathvectord and the router form a BGP [session](../../glossary.md#session).
You will tell pathvectord to announce a route, see the router learn it, and
watch it drop traffic to one address and let it through again. Then you will
break things on purpose and see what each failure looks like. Every command
on this page was run against the lab in the repository, and the output shown
is what it printed, trimmed.

## 1. What containerlab is, and what you will build

[containerlab](https://containerlab.dev) builds networks out of containers.
A topology file lists the nodes (each a container: a router, a host, a BGP
speaker) and the links between them; `containerlab deploy` starts the
containers and wires each link as a virtual cable (a veth pair) between two
of them. `containerlab destroy` removes it all again. Because each node is an
ordinary container, you can open a shell in it, run its own command-line
interface, or capture its packets.

The lab is `lab/frr-block` in the repository. It is the same lab the
automated harness uses ([lab/README.md](https://github.com/dbrucknr/pathvector/blob/main/lab/README.md)),
so what you do by hand here is what the harness checks on every run.

```text
              your shell ── gRPC (management network) ──┐
                                                         ▼
                                    speaker: pathvectord, AS 64496
                                      eth1 198.51.100.2   2001:db8:100::2
                                         │  one eBGP session,
                                         │  IPv4 and IPv6 routes
                                      eth1 198.51.100.1   2001:db8:100::1
 source ── eth1 ─────────── eth2 ── router: FRR, AS 64497 ── eth3 ─────────── eth1 ── sink
 192.0.2.130            192.0.2.129                       203.0.113.1            203.0.113.10, .11
 2001:db8:300::2        2001:db8:300::1                   2001:db8:200::1        2001:db8:200::10, ::11
```

- **speaker** runs pathvectord. It announces routes; it does not forward
  traffic.
- **router** runs [FRR](https://frrouting.org), an open-source router. It
  learns routes from the speaker over BGP and forwards traffic between the
  source and the sink.
- **source** and **sink** are plain Linux hosts. The sink has two addresses
  per family: `.10` / `::10` is the one we will block, `.11` / `::11` is a
  control that must never be affected.
- Two helper containers, **fibmon** and **capture**, share the router's
  network stack: `fibmon` prints every change to the router's kernel routing
  table with a timestamp, and `capture` records packets. You will read
  `fibmon` below.

All addresses and AS numbers are reserved for documentation (RFC 5737,
RFC 3849, RFC 5398), so nothing here can clash with a real network.

## 2. Install and prerequisites

You need:

- **Linux** (any recent distribution) on x86-64. macOS and Windows need a
  Linux virtual machine; the lab has not been tried there.
- **Docker.**
- **containerlab** 0.83 or later: see its
  [installation guide](https://containerlab.dev/install/). Deploying creates
  network namespaces and veth pairs, which needs root. The installer sets the
  binary setuid root and creates a `clab_admins` group; add yourself to it
  (`sudo usermod -aG clab_admins $USER`, then log in again) and you can run
  `containerlab` without `sudo`. Every command below ran that way.
- **Rust** and **`protoc`** 3 or later, to build the `pathvector`
  command-line client. Its build compiles the API's `.proto` files, so it
  needs the Protocol Buffers compiler on the host (`apt install
  protobuf-compiler`; see the [README](https://github.com/dbrucknr/pathvector#readme)).

Check the tools:

```console
$ containerlab version | grep version
    version: 0.83.0
$ docker version --format '{{.Server.Version}}'
29.10.1
$ protoc --version
libprotoc 3.21.12
```

Build the pathvectord image and the client, from the repository root:

```sh
docker build --target pathvectord -f tools/pathvector-e2e/Dockerfile.pathvectord -t pathvector-lab:tutorial .
cargo build -p pathvector
export PATH="$PWD/target/debug:$PATH"
```

The first `docker build` compiles pathvectord and takes several minutes. The
FRR image (pinned by digest in the topology) and the host image
(`nicolaka/netshoot`) are pulled by containerlab when you deploy.

## 3. Deploy the lab

This is the whole topology file:

```yaml
{{#include ../../../../lab/frr-block/topology.clab.yml}}
```

Line by line:

- **`name`** names the lab; every container is called `clab-<name>-<node>`,
  so the router is `clab-pv-frr-block-router`. The `${VAR:=default}` form
  reads an environment variable and falls back to the default; the automated
  harness uses it to give every run a unique name.
- **`kind: linux`** is a plain container. containerlab has kinds for vendor
  routers too (`arista_ceos` in [section 8](#8-swap-the-router)), which know
  how to boot and configure them.
- **`image`** is the container image. The speaker image is the one you just
  built: set `PV_LAB_SPEAKER_IMAGE` to its tag.
- **`entrypoint`** and **`binds`** for the speaker: containerlab attaches
  `eth1` only after the container has started, so a small script waits for
  it, gives it its addresses, and then starts pathvectord with the bound
  configuration file.
- **`binds`** for the router put FRR's configuration files in place.
  **`sysctls`** turn on forwarding, so the router routes between its links.
- **`network-mode: container:router`** puts `fibmon` and `capture` in the
  router's network stack: they see the router's interfaces and routing table.
- **`exec`** runs commands in a node after it is wired: here, the hosts'
  addresses and their routes towards each other through the router.
- **`links`** are the virtual cables. `speaker:eth1` to `router:eth1` is the
  BGP link; the other two carry the test traffic.

pathvectord's configuration:

```toml
{{#include ../../../../lab/common/speaker/pathvectord.toml}}
```

It has one [peer](../../glossary.md#peer), the router, and no
[routes](../../glossary.md#route) of its own yet. The management API, which
the `pathvector` client talks to, listens on the lab's management network
without authentication: fine for a lab on your machine, never for anything
else ([Starting the daemon](../../dev/daemon.md) has the secure set-up).

Deploy it. `CLAB_LABDIR_BASE` keeps containerlab's working directory out of
the repository:

```console
$ cd lab/frr-block
$ export PV_LAB_SPEAKER_IMAGE=pathvector-lab:tutorial CLAB_LABDIR_BASE=/tmp
$ containerlab deploy -t topology.clab.yml
...
09:54:27 INFO Adding host entries path=/etc/hosts
╭───────────────────────────┬──────────────────────────────┬─────────┬───────────────────╮
│            Name           │          Kind/Image          │  State  │   IPv4/6 Address  │
├───────────────────────────┼──────────────────────────────┼─────────┼───────────────────┤
│ clab-pv-frr-block-capture │ linux                        │ running │ N/A               │
│ clab-pv-frr-block-fibmon  │ linux                        │ running │ N/A               │
│ clab-pv-frr-block-router  │ linux                        │ running │ 172.20.20.4       │
│ clab-pv-frr-block-sink    │ linux                        │ running │ 172.20.20.5       │
│ clab-pv-frr-block-source  │ linux                        │ running │ 172.20.20.2       │
│ clab-pv-frr-block-speaker │ linux                        │ running │ 172.20.20.3       │
╰───────────────────────────┴──────────────────────────────┴─────────┴───────────────────╯
```

The table is trimmed (it also lists images and IPv6 addresses). The
`172.20.20.x` addresses are on containerlab's management network, which only
your machine can reach; containerlab also adds the container names to
`/etc/hosts`, so `clab-pv-frr-block-speaker` resolves. Point the client at
the speaker's API:

```sh
export PATHVECTOR_ADDRESS=http://clab-pv-frr-block-speaker:51200
```

Before any BGP, check that traffic flows. Each container is reachable with
`docker exec`:

```console
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 203.0.113.10
64 bytes from 203.0.113.10: icmp_seq=1 ttl=63 time=0.113 ms
64 bytes from 203.0.113.10: icmp_seq=2 ttl=63 time=0.061 ms
64 bytes from 203.0.113.10: icmp_seq=3 ttl=63 time=0.054 ms
3 packets transmitted, 3 received, 0% packet loss, time 414ms
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 2001:db8:200::10
3 packets transmitted, 3 received, 0% packet loss, time 415ms
```

`ttl=63`: the packet crossed one router.

## 4. Watch the session come up

A BGP session is a TCP connection on port 179 between two speakers. Each
side sends an [OPEN](../../glossary.md#open) message saying who it is (its
[AS](../../glossary.md#autonomous-system-as) number and router ID) and what
it supports ([capabilities](../../glossary.md#capability)); if both are
satisfied the session is *Established* and they start exchanging routes.
[Sessions and UPDATEs](../../bgp/sessions-and-updates.md#bringing-a-session-up)
explains the steps.

Ask FRR. `vtysh` is its command-line shell:

```console
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp summary"

IPv4 Unicast Summary:
BGP router identifier 198.51.100.1, local AS number 64497 VRF default vrf-id 0
Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
198.51.100.2    4      64496         4         6        0    0    0 00:00:09            0        0 N/A

IPv6 Unicast Summary:
...
198.51.100.2    4      64496         4         6        0    0    0 00:00:09            0        0 N/A
```

The `State/PfxRcd` column holds a number once the session is Established:
the count of prefixes received (none yet). Anything else there (`Idle`,
`Active`, `Connect`, `OpenSent`) is a state on the way up, or a session that
is not coming up; see [Troubleshooting](#troubleshooting). Run it again a few
seconds after deploying if you see `Idle`.

The details, trimmed to what the OPEN messages negotiated:

```console
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2"
BGP neighbor is 198.51.100.2, remote AS 64496, local AS 64497, external link
  BGP version 4, remote router ID 198.51.100.2, local router ID 198.51.100.1
  BGP state = Established, up for 00:00:09
  Hold time is 90 seconds, keepalive interval is 30 seconds
  Configured hold time is 180 seconds, keepalive interval is 60 seconds
  Neighbor capabilities:
    4 Byte AS: advertised and received
    Extended Message: advertised and received
    Route refresh: advertised and received
    Address Family IPv4 Unicast: advertised and received
    Address Family IPv6 Unicast: advertised and received
    Graceful Restart Capability: advertised and received
      Remote Restart timer is 0 seconds
  Graceful restart information:
    End-of-RIB send: IPv4 Unicast, IPv6 Unicast
    End-of-RIB received: IPv4 Unicast, IPv6 Unicast
  Message statistics:
                         Sent       Rcvd
    Opens:                  1          1
    Updates:                2          2
    Keepalives:             1          1
```

- **Capabilities** "advertised and received" were offered by both sides, so
  both use them: four-byte AS numbers, both IPv4 and IPv6 routes on the one
  session, and so on.
- **Hold time** is the lower of the two offers: pathvectord offered 90
  seconds, FRR 180. If either side hears nothing for 90 seconds it closes the
  session; [KEEPALIVE](../../glossary.md#keepalive) messages every 30 seconds
  prevent that ([hold time](../../glossary.md#hold-time)).
- **Graceful Restart** is advertised by pathvectord, but with a restart time
  of 0: the router should not keep pathvectord's routes if the session drops.
  [Section 7](#7-break-things-on-purpose) changes that.
- **End-of-RIB** in each family marks the end of the initial table exchange
  ([End-of-RIB](../../glossary.md#end-of-rib)). Each side's two UPDATEs are
  those markers: neither had routes to send.

Now pathvectord's view of the same session:

```console
$ pathvector peer list
ADDRESS           REMOTE-AS  TYPE  STATE          UPTIME   RCV  ACC  ADV
198.51.100.1          64497  eBGP  Established  00:00:12     0    0    0
```

`RCV`, `ACC` and `ADV` count routes received, accepted by import policy, and
advertised. Its log says the same, and is often the quickest place to look:

```console
$ docker logs clab-pv-frr-block-speaker
...
INFO pathvectord::daemon::peer: session established peer=198.51.100.1 remote_as=64497 hold_time=90 peer_type=ebgp rib_prefixes=0
INFO pathvectord::daemon::route: received IPv4 End-of-RIB marker (RFC 4724 §2) peer=198.51.100.1
INFO pathvectord::daemon::route: received IPv6 unicast End-of-RIB marker (RFC 4724 §2) peer=198.51.100.1
```

## 5. Exchange routes

A route is announced in an [UPDATE](../../glossary.md#update) message: one or
more [prefixes](../../glossary.md#prefix), and
[path attributes](../../glossary.md#path-attribute) that describe the path,
such as the [next hop](../../glossary.md#next-hop) (where to send the
traffic), the [AS_PATH](../../glossary.md#as_path) (the ASes the route
passed through) and any [communities](../../glossary.md#community) (labels
the receiver's policy can act on). A
[withdrawal](../../glossary.md#withdrawal) removes it again.
[What an UPDATE carries](../../bgp/sessions-and-updates.md#what-an-update-carries)
has the detail.

pathvectord does not invent routes. A controller, or you with the client,
tells it to originate one. Announce a host route for the target in each
family, with the community `64496:666`:

```console
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666
Originated with next hop 198.51.100.2.
  peer 198.51.100.1 is sent next hop 198.51.100.2
note: ephemeral, lost when pathvectord restarts
$ pathvector route originate 2001:db8:200::10/128 --next-hop :: --community 64496:666
Originated with next hop ::.
  peer 198.51.100.1 is sent next hop 2001:db8:100::2
note: ephemeral, lost when pathvectord restarts
$ pathvector route list-originated
PREFIX               PEER             NEXT-HOP         AS-PATH              ORIGIN  MED
203.0.113.10/32      local            198.51.100.2     —                    IGP     —
2001:db8:200::10/128 local            —                —                    IGP     —
```

For IPv6, `--next-hop ::` means "pathvectord itself", which is sent as its
`local_ipv6` address. "Ephemeral" means the route lives in pathvectord's
memory only: restart it and the route is gone until the controller sends it
again.

FRR's BGP table now holds the route:

```console
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
BGP routing table entry for 203.0.113.10/32, version 1
Paths: (1 available, best #1, table default)
  Not advertised to any peer
  64496
    192.0.2.1 from 198.51.100.2 (198.51.100.2)
      Origin IGP, valid, external, best (First path received)
      Community: 64496:666
      Last update: Sat Dec  5 14:54:53 2026
```

- `64496` is the AS_PATH: pathvectord added its own AS when it sent the
  route to an eBGP peer.
- `from 198.51.100.2` is the speaker; the route is `valid` and `best`, so
  FRR uses it.
- The next hop is `192.0.2.1`, not the `198.51.100.2` pathvectord sent. FRR's
  import policy replaced it, because of the community. That is the subject of
  the next section.

A router acts on routes through its forwarding table
([FIB](../../glossary.md#fib)): what FRR selected (`show ip route`), and what
it installed in the Linux kernel, which does the actual forwarding:

```console
$ docker exec clab-pv-frr-block-router vtysh -c "show ip route 203.0.113.10/32"
Routing entry for 203.0.113.10/32
  Known via "bgp", distance 20, metric 0, best
  Last update 00:00:02 ago
  Flags: Recursion Selected
  Status: Installed
    192.0.2.1 (recursive), weight 1
  *   unreachable (blackhole), weight 1

$ docker exec clab-pv-frr-block-router ip route show exact 203.0.113.10/32
blackhole 203.0.113.10 proto bgp metric 20
$ docker exec clab-pv-frr-block-router ip -6 route show exact 2001:db8:200::10/128
blackhole 2001:db8:200::10 dev lo proto bgp metric 20 pref medium
```

Withdraw both routes, and they disappear from FRR's table and the kernel:

```console
$ pathvector route withdraw 203.0.113.10/32
$ pathvector route withdraw 2001:db8:200::10/128
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
% Network not in table
$ docker exec clab-pv-frr-block-router ip route show exact 203.0.113.10/32
$
```

`fibmon` recorded each change to the router's kernel table, with the time:

```console
$ docker logs clab-pv-frr-block-fibmon | grep 203.0.113
[2026-12-05T14:54:53.906388] blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T14:55:07.344589] Deleted blackhole 203.0.113.10 proto bgp metric 20
```

## 6. Block traffic for real

The kernel route above is a `blackhole`: packets to `203.0.113.10` are
dropped. Here is why, from FRR's configuration:

```text
{{#include ../../../../lab/frr-block/router/frr.conf:block-policy}}
```

1. A static route sends the address `192.0.2.1` to `blackhole`: a
   [discard route](../../glossary.md#discard-route).
2. The import policy (`route-map PV-IN-V4`) accepts a route from the speaker
   only if it carries the community `64496:666`, and rewrites its next hop to
   `192.0.2.1`. Anything else from the speaker is denied.
3. FRR resolves the next hop `192.0.2.1` through the static route, so the
   `/32` is installed as a blackhole. A `/32` is the most specific route
   there is, so it wins over the connected `203.0.113.0/24`
   ([longest-prefix match](../../glossary.md#longest-prefix-match)). Traffic
   to every other address is untouched.

This is remote triggered black hole filtering (RFC 5635), described in
[Why blocking by route works](../../start/index.md#why-blocking-by-route-works).
The community and the discard address are this lab's choice; a real network
chooses its own, and the well-known
[BLACKHOLE](../../glossary.md#blackhole) community (RFC 7999) is not used
here.

Block, test, unblock, test:

```console
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666
$ pathvector route originate 2001:db8:200::10/128 --next-hop :: --community 64496:666
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 -W 1 203.0.113.10
3 packets transmitted, 0 received, 100% packet loss, time 412ms
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 -W 1 2001:db8:200::10
3 packets transmitted, 0 received, 100% packet loss, time 409ms
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 -W 1 203.0.113.11
3 packets transmitted, 3 received, 0% packet loss, time 412ms
```

The target is unreachable and the control address beside it, on the same
host and the same link, is not. The route drops every packet to the target,
whatever its protocol.

Unblock:

```console
$ pathvector route withdraw 203.0.113.10/32
$ pathvector route withdraw 2001:db8:200::10/128
$ docker exec clab-pv-frr-block-source ping -c 3 -i 0.2 -W 1 203.0.113.10
3 packets transmitted, 3 received, 0% packet loss, time 415ms
```

How fast? The harness measures it: from the moment the request is sent to
pathvectord to the kernel route event, FRR took about 63 ms in this lab,
almost all of it inside FRR (pathvectord had the UPDATE on the wire within
about 2 ms). The automated run, which does the same with timed probe traffic
and fails if anything is off, is one command from the repository root:
`just lab`.

## 7. Break things on purpose

Run these in order on the lab you deployed. Each one starts with nothing
originated and the session Established.

### Deny the route with policy

Originate the target *without* the community:

```console
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2
$ pathvector peer list
ADDRESS           REMOTE-AS  TYPE  STATE          UPTIME   RCV  ACC  ADV
198.51.100.1          64497  eBGP  Established  00:00:22     0    0    1
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
% Network not in table
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2" | grep "Inbound filtered"
    Inbound filtered: 1
$ docker exec clab-pv-frr-block-source ping -c 2 -i 0.2 -W 1 203.0.113.10
2 packets transmitted, 2 received, 0% packet loss, time 204ms
$ pathvector route withdraw 203.0.113.10/32
```

pathvectord advertised the route (`ADV 1`); FRR received it and its import
policy filtered it out, so nothing is blocked. The sender's view alone would
have told you the block worked. Always check the receiving router.

### Reset the session

There are two ways a session ends. Either side can close it on purpose with
a [NOTIFICATION](../../glossary.md#notification) message saying why, or the
TCP connection can simply die (a crash, a cable, a firewall). Try both, with
the target blocked. First `clear bgp`, which makes FRR send a NOTIFICATION
and start again:

```console
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666
$ docker exec clab-pv-frr-block-router vtysh -c "clear bgp 198.51.100.2"
$ pathvector peer list
ADDRESS           REMOTE-AS  TYPE  STATE          UPTIME   RCV  ACC  ADV
198.51.100.1          64497  —     Idle                —     0    0    0
```

A few seconds later it is Established again and the route is back:
pathvectord still holds it, and sends it again on the new session. The
router's kernel table shows what happened in between (last lines):

```console
$ docker logs clab-pv-frr-block-fibmon | grep 203.0.113
[2026-12-05T15:02:44.102351] blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T15:02:45.144541] Deleted blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T15:02:46.136452] blackhole 203.0.113.10 proto bgp metric 20
```

For a second the target was reachable. Now kill the TCP connection instead,
with no NOTIFICATION: `ss -K` closes the speaker's BGP socket and prints it.

```console
$ docker exec clab-pv-frr-block-speaker ss -K -tn state established '( sport = :179 or dport = :179 )'
Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
0      0       198.51.100.2:58216 198.51.100.1:179
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2" | grep "Last reset"
  Last reset 00:00:08,  Peer closed the session (n/a)
$ docker logs clab-pv-frr-block-fibmon | grep 203.0.113
...
[2026-12-05T15:02:53.212347] Deleted blackhole 203.0.113.10 proto bgp metric 20
[2026-12-05T15:02:55.205595] blackhole 203.0.113.10 proto bgp metric 20
```

The same gap, two seconds this time. Whichever way a session ends, a router
removes every route it learned over it, unless both sides agreed otherwise.

### Keep routes across a reset: Graceful Restart

[Graceful Restart](../../glossary.md#graceful-restart) (RFC 4724) is that
agreement: when the connection dies, the router keeps the peer's routes,
marked *stale*, for the restart time the peer announced, and clears them
only if the peer does not come back and send them again. pathvectord
announced a restart time of 0 above. The lab has a second speaker
configuration that differs only in this:

```toml
{{#include ../../../../lab/common/speaker/pathvectord-gr.toml:graceful-restart}}
```

Redeploy with it (from `lab/frr-block`):

```console
$ containerlab destroy -t topology.clab.yml --cleanup
$ PV_LAB_SPEAKER_CONF=../common/speaker/pathvectord-gr.toml containerlab deploy -t topology.clab.yml
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2" | grep -E "BGP state|Remote GR|Received Restart"
  BGP state = Established, up for 00:00:04
    Remote GR Mode: Restart
      Received Restart Time(sec): 120
```

Block the target and kill the connection again:

```console
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666
$ docker exec clab-pv-frr-block-speaker ss -K -tn state established '( sport = :179 or dport = :179 )'
Recv-Q Send-Q Local Address:Port Peer Address:Port Process
0      0       198.51.100.2:179  198.51.100.1:52396
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
BGP routing table entry for 203.0.113.10/32, version 1
Paths: (1 available, best #1, table default)
  Not advertised to any peer
  64496, (stale)
    192.0.2.1 from 198.51.100.2 (198.51.100.2)
      Origin IGP, valid, external, best (First path received)
      Community: 64496:666
      Last update: Sat Dec  5 15:03:10 2026
      Time until Graceful Restart stale route deleted: 119
$ docker exec clab-pv-frr-block-router ip route show exact 203.0.113.10/32
blackhole 203.0.113.10 proto bgp metric 20
```

The session is down, the route is kept as `(stale)`, and the block is still
in the kernel. pathvectord reconnects within seconds, sends the route and an
End-of-RIB, and FRR clears the stale mark:

```console
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2" | grep -E "Last reset|F bit"
      F bit: True
      F bit: True
  Last reset 00:00:09,  NSF peer closed the session (n/a)
$ docker logs clab-pv-frr-block-fibmon | grep 203.0.113
[2026-12-05T15:03:10.889185] blackhole 203.0.113.10 proto bgp metric 20
```

One kernel event, no deletion: the target stayed blocked throughout. The
"F bit" (forwarding state preserved, one per address family) is set because
this is the same pathvectord process that had the session before.

What Graceful Restart does not cover:

- **A NOTIFICATION ends it.** `clear bgp` now gives the gap again: FRR marks
  the route `(removed)` and deletes it from the kernel until the new session
  brings it back.

  ```console
  $ docker exec clab-pv-frr-block-router vtysh -c "clear bgp 198.51.100.2"
  $ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
  ...
    64496, (removed)
      192.0.2.1 (inaccessible, import-check enabled) from 198.51.100.2 (198.51.100.2)
        Origin IGP, invalid, external, best (First path received)
  $ docker logs clab-pv-frr-block-fibmon | grep 203.0.113
  [2026-12-05T15:03:10.889185] blackhole 203.0.113.10 proto bgp metric 20
  [2026-12-05T15:03:20.085245] Deleted blackhole 203.0.113.10 proto bgp metric 20
  [2026-12-05T15:03:22.077559] blackhole 203.0.113.10 proto bgp metric 20
  ```

- **In this lab, stopping the speaker container takes the link down.**
  `containerlab stop --node speaker` (and `restart`) removes the speaker's
  end of the link; FRR resets the session for "Interface down" and deletes
  the route at once, Graceful Restart or not:

  ```console
  $ PV_LAB_SPEAKER_CONF=../common/speaker/pathvectord-gr.toml containerlab stop -t topology.clab.yml --node speaker
  $ docker exec clab-pv-frr-block-router vtysh -c "show bgp neighbors 198.51.100.2" | grep "Last reset"
    Last reset 00:00:02,  Interface down (n/a)
  $ docker exec clab-pv-frr-block-router vtysh -c "show bgp ipv4 unicast 203.0.113.10/32"
  % Network not in table
  $ PV_LAB_SPEAKER_CONF=../common/speaker/pathvectord-gr.toml containerlab start -t topology.clab.yml --node speaker
  ```

- **A restarted pathvectord starts empty.** Originated routes are ephemeral;
  the controller must send them again. The daemon's `replay_timeout` and
  `forwarding_state_after_restart` settings, described in
  [Restart and persistence](../../how/restart.md), are how a planned restart
  keeps the router's copy until it has.

[Graceful Restart and End-of-RIB](../../bgp/graceful-restart.md) has the
rules.

### A session that never comes up

Tell FRR to expect another AS, as a typo in either configuration would:

```console
$ docker exec clab-pv-frr-block-router vtysh -c 'conf t' -c 'router bgp 64497' -c 'neighbor 198.51.100.2 remote-as 64499'
$ docker exec clab-pv-frr-block-router vtysh -c "show bgp summary" | grep -A1 "^Neighbor"
Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
198.51.100.2    4      64499        15        19        0    0    0 00:00:17       Active        0 N/A
$ pathvector peer list
ADDRESS           REMOTE-AS  TYPE  STATE          UPTIME   RCV  ACC  ADV
198.51.100.1          64497  —     Idle                —     0    0    0
```

The OPEN from AS 64496 is not what FRR expects, so the session never reaches
Established, and both sides keep retrying. Put it back with
`remote-as 64496`, or destroy the lab.

## 8. Swap the router

The same lab with Arista cEOS as the router is `lab/ceos-block`: the same
node names, addresses, speaker and hosts, with `kind: arista_ceos` and an EOS
configuration doing what FRR's does. cEOS is not redistributable: download
cEOS-lab from Arista (a free account is needed) and import it,
`docker import cEOS-lab-4.32.0F.tar.xz ceos:4.32.0F`.

Destroy the FRR lab first, then deploy this one:

```console
$ containerlab destroy -t topology.clab.yml --cleanup
$ cd ../ceos-block
$ containerlab deploy -t topology.clab.yml
$ docker exec clab-pv-ceos-block-router Cli -c "show ip bgp summary"
BGP summary information for VRF default
Router identifier 198.51.100.1, local AS number 64497
  Neighbor     V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc
  198.51.100.2 4 64496              4         5    0    0 00:00:05 Estab   0      0
$ export PATHVECTOR_ADDRESS=http://clab-pv-ceos-block-speaker:51200
$ pathvector route originate 203.0.113.10/32 --next-hop 198.51.100.2 --community 64496:666
$ docker exec clab-pv-ceos-block-router Cli -c "show ip bgp 203.0.113.10/32"
BGP routing table entry for 203.0.113.10/32
 Paths: 1 available
  64496
    192.0.2.1 from 198.51.100.2 (198.51.100.2)
      Origin IGP, metric 0, localpref 100, IGP metric 0, weight 0, tag 0
      Received 00:00:01 ago, valid, external, best
      Community: 64496:666
$ docker exec clab-pv-ceos-block-router Cli -c "show ip route 203.0.113.10/32"
 B E      203.0.113.10/32
           directly connected, Null0
$ docker exec clab-pv-ceos-block-router ip route show exact 203.0.113.10/32
blackhole 203.0.113.10 proto gated scope nowhere
$ docker exec clab-pv-ceos-block-source ping -c 3 -i 0.2 -W 1 203.0.113.10
3 packets transmitted, 0 received, 100% packet loss, time 411ms
```

`Cli -c` runs one EOS command. Differences from FRR seen in this lab:

- cEOS shows the blocked route as "directly connected, Null0" rather than
  resolving through the discard address, and installs it in its container's
  kernel as `proto gated`. cEOS-lab forwards in that kernel, so the kernel
  table is still the place to check.
- It needs no `disable-connected-check`: FRR does, because the discard
  address is not on the link to the speaker.
- It installed blocks in about 3 ms against FRR's 63 ms, from the same
  UPDATE.

The harness runs the same scenario on it:
`just lab --router ceos --router-image ceos:4.32.0F`. Other routers (Nokia SR
Linux, Cisco XRd, BIRD) are not in the lab yet.

### Watch it live

`lab/observe` is this cEOS lab with Prometheus, Grafana and gnmic beside it:
pathvectord's metrics scraped every second, its process and BGP socket from
`/proc` and `ss`, block and unblock latency judged live from the probe logs
as the automated run judges them, and the router's
BGP state and prefix counts pushed over gNMI as they change, all on one
dashboard at `http://127.0.0.1:3000`. Its
[README](https://github.com/dbrucknr/pathvector/blob/main/lab/observe/README.md)
explains each panel and how to keep a run's data.

## 9. Clean up

From the lab's directory:

```console
$ containerlab destroy -t topology.clab.yml --cleanup
09:59:17 INFO Destroying lab name=pv-ceos-block
09:59:17 INFO Removed container name=clab-pv-ceos-block-capture
...
09:59:18 INFO Removing host entries path=/etc/hosts
$ docker ps -aq --filter label=containerlab | wc -l
0
```

`--cleanup` also removes the lab's working directory.

## Troubleshooting

Problems met while building this lab, and what they looked like:

- **`State/PfxRcd` says `Idle` or `Active`.** Right after deploying, wait a
  few seconds: pathvectord retries every 5 seconds in this lab. If it stays,
  check `show bgp neighbors 198.51.100.2` for `Last reset`, and compare the AS
  numbers and addresses in both configurations
  ([A session that never comes up](#a-session-that-never-comes-up)).
- **The route is not in FRR's table, although `pathvector peer list` shows it
  advertised.** The router's import policy rejected it: here, a missing
  community. `Inbound filtered` in `show bgp neighbors` counts them.
- **The route is in FRR's BGP table but not `best`, or not in the kernel.**
  Its next hop does not resolve. Setting the next hop to the target's own
  address makes the route resolve through itself, which FRR refuses; point
  it at the discard address. FRR also needs `disable-connected-check` when
  the next hop is not on the link to the peer.
- **IPv6 routes do not reach the router.** pathvectord needs `local_ipv6` to
  have a next hop to send with IPv6 routes to an eBGP peer.
- **A `clab-pv-frr-block/` directory appears in the repository.**
  containerlab writes its working files beside the topology unless
  `CLAB_LABDIR_BASE` is set. The repository ignores it; delete it after
  destroying.
- **`permission denied` from `containerlab`.** You are not in the
  `clab_admins` group yet (log in again after adding yourself), or use
  `sudo`.
- **The speaker exits at once with `permission denied` on its entrypoint.** A
  script bound into a container needs to be executable, or run through `sh`
  as the topology does.
- **Graceful Restart did not keep the route.** See the limits listed in
  [Keep routes across a reset](#keep-routes-across-a-reset-graceful-restart).

## Where to go next

- [lab/README.md](https://github.com/dbrucknr/pathvector/blob/main/lab/README.md):
  the automated harness, what each run asserts, its negative controls and
  its evidence.
- [Topologies](../../topologies/index.md): the other ways to run pathvectord
  against other routers.
- [Sessions and UPDATEs](../../bgp/sessions-and-updates.md) and
  [Communities and BLACKHOLE](../../bgp/communities.md): the protocol behind
  what you just saw.
