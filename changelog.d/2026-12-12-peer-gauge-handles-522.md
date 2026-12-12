## 2026-12-12 (ironbgpd: per-peer Adj-RIB gauges through cached handles — issue #522)

Since #464 (#459) every change to what a peer has received or been sent
sets that peer's `ironbgpd_bgp_adj_rib_in_prefixes` /
`ironbgpd_bgp_adj_rib_out_prefixes` gauge, and a propagation pass does so for
every peer on every UPDATE. Each set formatted the peer's address and looked
the gauge up in the registry: +0.9 s of 28.6 s CPU at eight peers in the
#522 bisect. `DaemonState` now keeps each configured peer's two gauge handles
from its first count until the peer is removed, and a set is one atomic
store. The gauges are still set wherever the counts change, so they read the
same as before. An address that is not a configured peer keeps no handle.

Tests: a property test over announcements, withdrawals, peer removal and
re-adding, with three eBGP peers, checks after every step that each peer's
gauges equal what it announced and what its queue was sent, and that what it
was sent is what RFC 4271 selection gives once MRAI has run. A peer added
again under a new recorder gets new handles. Negative control: a removed
peer's handles kept (a test mutant).
