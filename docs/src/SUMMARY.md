# Summary

[Welcome](index.md)

# Start here

- [What pathvector does, in plain language](start/index.md)
- [What pathvector is for](overview/features.md)
- [Glossary](glossary.md)

# BGP for pathvector operators

- [BGP for pathvector operators](bgp/index.md)
  - [Sessions and UPDATEs](bgp/sessions-and-updates.md)
  - [Choosing the best path](bgp/best-path.md)
  - [Graceful Restart and End-of-RIB](bgp/graceful-restart.md)
  - [Route reflection](bgp/route-reflection.md)
  - [RPKI and origin validation](bgp/rpki.md)
  - [Communities and BLACKHOLE](bgp/communities.md)

# How pathvector works

- [How pathvector works](how/index.md)
  - [A route's lifecycle](how/route-lifecycle.md)
  - [Crate map](how/crates.md)
  - [Receiving routes](how/inbound.md)
  - [Restart and persistence](how/restart.md)
  - [Supervision, health and shutdown](how/supervision.md)

# Developer guide

- [Starting the daemon](dev/daemon.md)
- [Topologies: pathvector with other routers](topologies/index.md)
  - [Tutorial: BGP with pathvector in containerlab](tutorials/containerlab/index.md)
- [Testing](dev/testing.md)
- [The management API](dev/api.md)
- [BMP: the monitoring station](dev/bmp.md)
- [Maintainer workflow](workflow.md)
- [Where things live](catch-up/where-things-live.md)

# Deploying pathvector

- [Deploying pathvector](deploy/index.md)
  - [Configuration](deploy/configuration.md)
  - [Health and monitoring](deploy/health.md)
  - [Troubleshooting](deploy/troubleshooting.md)

# Reference

- [Command cheat sheet](commands/index.md)
  - [Build and test](commands/build-test.md)
  - [Lint, format and rustdoc](commands/lint.md)
  - [Fuzzing, coverage and mutation checks](commands/fuzz-coverage.md)
  - [End-to-end tests (Docker)](commands/e2e.md)
  - [Benchmarks and harnesses](commands/benchmarks.md)
  - [Running the daemon and CLI](commands/daemon-cli.md)
  - [Justfile recipes](commands/just.md)
- [Management API reference](gen/api.md)
- [RFC compliance](gen/rfc/index.md)
  - [pathvector-types](gen/rfc/pathvector-types.md)
  - [pathvector-policy](gen/rfc/pathvector-policy.md)
  - [pathvector-rib](gen/rfc/pathvector-rib.md)
  - [pathvector-session](gen/rfc/pathvector-session.md)
  - [pathvector-sys](gen/rfc/pathvector-sys.md)
  - [pathvector-rpki](gen/rfc/pathvector-rpki.md)
  - [pathvector-bmp](gen/rfc/pathvector-bmp.md)
  - [pathvectord](gen/rfc/pathvectord.md)
  - [RFC audit log](gen/rfc/audit.md)
- [Performance and comparisons](performance/index.md)
  - [Inbound: a real internet table](performance/inbound.md)
  - [Synthetic stress test and allocator](performance/stress.md)
  - [Capacity data](gen/capacity.md)
  - [Recorded results](gen/results/index.md)
    - [2026-12-04: IPv4 and IPv6, 1M and 3M](gen/results/2026-12-04-capacity-ipv4-ipv6.md)
    - [2026-12-03: paced table walk](gen/results/2026-12-03-outbound-walk.md)
    - [2026-12-03: interned originated attributes](gen/results/2026-12-03-intern-originated-attrs.md)
    - [2026-12-03: shared AS_PATH, pre-sized Adj-RIB-Out](gen/results/2026-12-03-adj-rib-out-aspath.md)
    - [2026-12-02: 3M origination against GoBGP](gen/results/2026-12-02-capacity-3m.md)
    - [Head-to-head: BIRD, FRR, GoBGP](gen/results/headtohead.md)

---

[About this book](about.md)
