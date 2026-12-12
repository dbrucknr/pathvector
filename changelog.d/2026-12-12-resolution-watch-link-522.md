## 2026-12-12 (ironbgp-rib: link a prefix to a next hop only when it is new to the prefix — issue #522)

`LocRib::insert` added the prefix to its next hop's dependent set (ADR-034,
#421) on every insert, though another candidate of the prefix almost always
uses the same next hop already: eight peers sending one table insert each
prefix eight times into a set of about a million entries. Bisected as the
largest part of the inbound CPU regression in #522 (+3.0 s of 28.6 s at eight
peers). The insert now links only when no candidate of the prefix uses that
next hop yet; unlinking is unchanged.

Tests: a property test over random announcements (same or another next hop,
or none), withdrawals, peer teardowns and kernel route changes checks the
index against a model (each next hop's dependents are the prefixes with a
current candidate through it) after every step, and that a kernel change
re-runs selection for exactly the model's dependents of the next hops it
changed. Negative controls: the "already linked" check made after the new
candidate is stored (never links a new next hop), and a replacement through
another next hop that keeps the old link. A count of links shows eight peers
announcing one prefix twice through one next hop link it once (sixteen times
before).
