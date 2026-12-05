# Topologies: pathvector with other routers

> **You'll need to know:** [session](../glossary.md#session),
> [eBGP and iBGP](../glossary.md#ebgp-and-ibgp), and
> [Starting the daemon](../dev/daemon.md).

**In short.** To see pathvectord exchange routes you need something to peer
with. The repository already sets up several small networks, from a single
GoBGP on your laptop's loopback to dozens of containers running BIRD, FRR,
GoBGP and purpose-built mock peers. This page lists them, smallest first, with
the command that starts each one.

| Topology | Peers | Docker | Start with |
|---|---|---|---|
| [Local interop](#local-interop-without-docker) | one GoBGP | no | `just gobgp-up`, `just dev` |
| [Compose lab](#the-e2e-compose-lab) | one GoBGP | yes | `just e2e-up` |
| [pathvectord and GoBGP in Docker Compose](#pathvectord-and-gobgp-in-docker-compose) | one GoBGP | yes | `docker compose up` |
| [End-to-end suite](#the-end-to-end-suite) | GoBGP, BIRD, FRR, mock peers | yes | `just e2e` |
| [Load and soak](#load-and-soak-loopback-peers) | simulated peers | no | `just loadtest`, `just soak` |
| [Comparison harnesses](#comparison-harnesses-host-network) | BIRD, FRR, GoBGP | yes | `just headtohead`, `just capacity` |
| [containerlab](#containerlab) | FRR or cEOS, traffic hosts | yes | `just lab`; by hand: [the tutorial](../tutorials/containerlab/index.md) |

## Local interop, without Docker

```text
 GoBGP (AS 65001)                         pathvectord (AS 65002)
 127.0.0.2, dials out ──── eBGP ────▶ 127.0.0.1:1180   gRPC 127.0.0.1:50052
```

The repository's own `config.toml` and `gobgp.toml`. GoBGP dials in from
`127.0.0.2`, so the two ends have different addresses (a peer is never sent its
own address as next hop, RFC 4271 §5.1.3). On macOS add the address first:
`sudo ifconfig lo0 alias 127.0.0.2 up`.

```bash
just gobgp-up            # terminal 1: gobgpd -f gobgp.toml
just dev                 # terminal 2: pathvectord with debug logging
just pv peer list        # terminal 3: the CLI against port 50052
just exchange            # scripted announce/withdraw exchange
```

The longer walkthrough is
[Local interop with GoBGP](https://github.com/dbrucknr/pathvector/blob/main/pathvectord/README.md#local-interop-with-gobgp).

## The e2e compose lab

```text
 bridge 172.20.0.0/24
 ┌──────────────────────┐   eBGP   ┌───────────────────────────┐
 │ gobgpd  172.20.0.10  │◀────────▶│ pathvectord  172.20.0.11  │──▶ host 127.0.0.1:51200 (gRPC)
 └──────────────────────┘          └───────────────────────────┘
```

`pathvector-e2e/docker-compose.yml`, with configurations in
`pathvector-e2e/fixtures/`. For poking at a session by hand; the automated
suite does not use it.

```bash
just e2e-up     # build images and start
just e2e-logs   # follow both logs
just e2e-down   # stop and remove
```

## pathvectord and GoBGP in Docker Compose

A self-contained example using the published image. Save this as
`Dockerfile.gobgp`:

```dockerfile
FROM alpine

RUN wget -q https://github.com/osrg/gobgp/releases/download/v4.12.0/gobgp_4.12.0_linux_amd64.tar.gz \
    && tar xf gobgp_4.12.0_linux_amd64.tar.gz \
    && rm gobgp_4.12.0_linux_amd64.tar.gz

EXPOSE 179 50051

CMD ["./gobgpd", "--log-level=info", "--config-file=/gobgp.conf"]
```

This hardcodes `linux_amd64`; on Apple Silicon Docker Desktop runs it under
emulation, which works but is slower.

`docker-compose.yml`:

```yaml
services:
  pathvectord:
    image: ghcr.io/dbrucknr/pathvector:latest
    volumes:
      - ./config.toml:/etc/pathvectord/config.toml:ro
    command: ["/etc/pathvectord/config.toml"]
    ports:
      - "127.0.0.1:51200:51200"   # gRPC management API, host loopback only
    cap_add:
      - NET_ADMIN       # required for kernel route installation (RTPROT_BGP)
    networks:
      bgp:
        ipv4_address: 172.30.0.11
    depends_on:
      - gobgp

  gobgp:
    build:
      context: .
      dockerfile: Dockerfile.gobgp
    volumes:
      - ./gobgp.conf:/gobgp.conf:ro
    networks:
      bgp:
        ipv4_address: 172.30.0.10

# Fixed addresses, because both configurations name their peer by IP address:
# pathvectord does not resolve host names, and exits with "invalid IP address
# syntax" if given one.
networks:
  bgp:
    driver: bridge
    ipam:
      config:
        - subnet: 172.30.0.0/24
```

`gobgp.conf`:

```toml
[global.config]
  as        = 65001
  router-id = "1.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "172.30.0.11"   # pathvectord's fixed address
    peer-as          = 65002
  [neighbors.transport.config]
    passive-mode = true
```

`config.toml` for pathvectord:

```toml
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
grpc_port = 51200
# Needed for the published port: the default is loopback inside the container.
# Unauthenticated, so for a throwaway lab only; otherwise use mutual TLS
# (pathvectord/README.md, "Securing the management API").
management = { address = "0.0.0.0", allow_insecure = true }

[[peers]]
address        = "172.30.0.10"   # GoBGP's fixed address; an IP address, not a host name
remote_as      = 65001
import_default = "accept"
export_default = "accept"
```

`NET_ADMIN` is only needed for kernel route installation; omit it when
pathvectord only collects routes or applies policy. Then
`cargo run -q -p pathvector -- --address http://127.0.0.1:51200 peer list`.

## The end-to-end suite

Every test creates its own Docker bridge network and host ports, starts the
containers it needs, and removes them, so tests run concurrently. Peers
include GoBGP 4.12.0, BIRD, FRR, a mock RTR cache, and mock BGP peers built
for one behaviour each (a dialer, a fault injector, a collision peer, a
Graceful Restart peer, attribute and AS4_PATH senders). The test files in
`pathvector-e2e/tests/` are named for what they cover (`bird_session.rs`,
`frr_routes.rs`, `route_reflector.rs`, `graceful_restart_reconnect.rs`, …).
Commands: [End-to-end tests](../commands/e2e.md); what each file proves:
[TESTING.md](https://github.com/dbrucknr/pathvector/blob/main/TESTING.md#end-to-end-tests).

## Load and soak: loopback peers

No containers. The harnesses in `pathvector-loadtest` simulate peers from
their own addresses on loopback (`127.0.0.2` upwards; on Linux all of
`127.0.0.0/8` is loopback, macOS needs aliases). `soak`, for example, runs
two eBGP sources, eBGP and iBGP observers, a slow reader, a faulty source and
one-shot error peers against one pathvectord, plus a simulated controller.
See [pathvector-loadtest/README.md](https://github.com/dbrucknr/pathvector/blob/main/pathvector-loadtest/README.md)
and [Benchmarks and harnesses](../commands/benchmarks.md).

## Comparison harnesses: host network

`headtohead` and `capacity` run BIRD 3.4.1, FRR 10.7.1 and GoBGP 4.12.0 in
containers with host networking, and pathvectord natively, so all sessions run
over loopback on one machine. Linux only.
[HEADTOHEAD.md](https://github.com/dbrucknr/pathvector/blob/main/pathvector-loadtest/HEADTOHEAD.md#method)
and the [capacity reports](../gen/results/index.md) describe the set-up.

## containerlab

```text
                      speaker: pathvectord, AS 64496
                         │ eBGP, IPv4 + IPv6
 source ── router: FRR or cEOS, AS 64497 ── sink (target and control addresses)
```

`lab/frr-block` and `lab/ceos-block`: pathvectord on one eBGP session to a
receiving router that turns routes carrying a block community into discard
routes, with hosts on either side of the router to send traffic through it.
[Tutorial: BGP with pathvector in containerlab](../tutorials/containerlab/index.md)
walks through it by hand. `just lab` runs the automated scenario, which
blocks and unblocks a target and judges the result from the router's BGP
table, its kernel FIB and the traffic; `just lab-controls` shows that each of
those checks can fail. Not in CI yet. What a run asserts, its negative
controls and its evidence:
[lab/README.md](https://github.com/dbrucknr/pathvector/blob/main/lab/README.md).

```bash
just lab                     # FRR, one block-and-unblock cycle
just lab --cycles 10
just lab --router ceos --router-image ceos:4.32.0F
just lab-controls
```
