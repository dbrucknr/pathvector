# Architecture Decision Records

Decisions that shaped the codebase — what was chosen, what was rejected, and why.
Each entry is written after the fact so the rationale doesn't rot in git commit messages.

---

## ADR-001 — Policy engine dispatch: `Vec<Box<dyn EvaluateTerm>>` vs generics

**Date:** 2026-05  
**Status:** Accepted

### Context

The policy engine (`ironbgp-policy`) evaluates a sequence of Terms against a mutable
route. Terms consist of heterogeneous Conditions and Actions. The two dispatch options were:

- **Static (generics / enum dispatch):** `Term<C, A>` where `C` and `A` are concrete types;
  callers either use a closed enum or a monomorphized generic.
- **Dynamic (`dyn` trait objects):** `Vec<Box<dyn EvaluateTerm<R>>>` — allows arbitrary
  condition/action combinations without recompilation.

### Decision

Dynamic dispatch (`dyn EvaluateTerm`) was chosen.

### Rationale

BGP policy is **control-plane**, not data-plane. A policy is evaluated once per received
route (on UPDATE receipt) — not per forwarded packet. The vtable overhead of a single
indirect call is ~1–3 ns. At 1,000 routes/second (an aggressive BGP convergence event)
the entire policy engine overhead is under 1 µs. There is no measurable difference between
static and dynamic dispatch at this call rate.

Dynamic dispatch enables callers to compose conditions and actions at runtime without
knowing the concrete types at compile time, which is essential for a policy engine that
needs to be configurable (from config files, from gRPC) without recompilation.

### Consequences

- No vtable overhead concern in practice.
- Policy terms are heap-allocated (`Box`). At typical policy sizes (1–50 terms) this is
  one allocation per term at policy construction time — not per evaluation.
- A future enum-based closed set of built-in conditions/actions could eliminate the heap
  allocs entirely if benchmarks ever justify it. The `EvaluateTerm` trait boundary makes
  this a drop-in replacement.

---

## ADR-002 — RibSnapshot: `Arc::make_mut` copy-on-write for gRPC/event-loop isolation

**Date:** 2026-06-11  
**Status:** Accepted (with known follow-on, see ADR-002b)

### Context

`DaemonState` is protected by `Arc<RwLock<DaemonState>>`. The BGP event loop holds the
write lock to process incoming UPDATEs; gRPC management handlers hold the read lock while
iterating the RIB for `ListRoutes`, `GetBestRoute`, etc.

At internet scale (~950k IPv4 prefixes) a `ListRoutes` call iterates the full table in
several milliseconds. During that window the write lock cannot be acquired — every incoming
BGP UPDATE from every peer is queued. This creates hold-timer pressure: peers waiting for
their KEEPALIVEs to be processed may drop the session.

### Decision

Split the read-heavy state (`LocRib`, `originated_routes`, peer metadata, derived counts)
into a new `RibSnapshot` struct held behind `Arc<RibSnapshot>` inside `DaemonState`.

- **gRPC handlers:** call `state.read().await.snapshot()` → gets an `Arc` clone
  (O(1) atomic refcount increment), releases the outer `RwLock` immediately, then iterates
  the snapshot without holding any lock.
- **BGP event loop:** mutates via `Arc::make_mut(&mut self.rib)` — when refcount is 1
  (no concurrent gRPC readers) this is a zero-cost in-place mutation; when refcount > 1
  (a gRPC call is in-flight) it performs a deep clone of `RibSnapshot` before mutating.
- **Write-heavy fields** (`adj_ribs_in`, `adj_ribs_out`) stay directly on `DaemonState`
  since they are mutated on every UPDATE and benefit from no read-sharing.
- **Derived counts** (`prefixes_received`, `prefixes_advertised`) are synced into
  `RibSnapshot` via `sync_received` / `sync_advertised` after each mutation so gRPC can
  read them from the snapshot without accessing `adj_ribs_in/out`.

### Why `Arc::make_mut` over a plain `RwLock<RibSnapshot>`

A nested `RwLock<RibSnapshot>` would still block: the event loop would need a write lock
on the inner `RwLock` while gRPC holds a read lock, reproducing the original contention.
`Arc::make_mut` avoids any inner lock — the CoW only triggers when the outer refcount is
actually elevated, which happens only during the brief window of an active gRPC call.

### RFC correctness impact

**None.** All RFC 4271 protocol state machine logic (`on_established`, `on_route_update`,
`on_terminated`, best-path selection, export policy application) is unchanged. The
`RibSnapshot` split is purely a concurrency optimization for the management plane. The BGP
data path remains serial under the event loop write lock — this is correct per RFC 4271
§8.1 (FSM events are processed one at a time).

### Consequences

- Resolves performance items 4 and 5 from TODO.md.
- The CoW copy cost (deep clone of `RibSnapshot`) is O(N routes). This triggers only when
  a `ListRoutes` gRPC call is active simultaneously with a BGP UPDATE. At a 1 req/s
  management-plane rate and BGP update rates of ~10k routes/s during convergence, the
  probability of contention is low.
- `LocRib::Clone` required adding `Clone` to `RouteMap` in the `routemap` crate. Done
  via `#[derive(Clone)]` on `RouteMap<A, V>` and `TbNode<V>` (both are `Vec`-backed,
  derivation is correct).

### Known concern: CoW under long-lived gRPC streams

`Arc::make_mut` is the right primitive here — not `arc-swap`. `arc-swap` requires cloning
the full snapshot on *every* write (clone → mutate → swap pointer), so BGP UPDATE processing
would always be O(N routes). `Arc::make_mut` is O(1) in the common case and only pays the
clone cost when a snapshot Arc is actually held concurrently — strictly better for a
write-heavy event loop with rare management reads.

The remaining concern is a future long-lived streaming gRPC handler (e.g. `WatchRoutes`)
that retains a snapshot `Arc` across `await` points, turning every concurrent UPDATE into
a full RIB clone. The mitigation: streaming handlers must drop the snapshot before their
first yield point. Watch handlers already do this correctly — each event is carried by
the broadcast channel, not by a retained snapshot reference. New streaming RPCs must be
audited for this before merging.

---

## ADR-003 — `LOCAL_ORIGIN_PEER` sentinel for originated routes

**Date:** 2026-06-09  
**Status:** Accepted

### Context

Routes injected via the origination API (`OriginateRoute` gRPC) need a `PeerId` to
participate in `LocRib` best-path selection alongside peer-learned routes. Options:

- **Separate code path:** skip `LocRib` for originated routes; apply a priority rule.
- **Sentinel PeerId:** use a reserved address (`0.0.0.0`) as the peer identity for all
  locally originated routes. They compete in normal RFC 4271 best-path selection.

### Decision

Sentinel `PeerId` (`Ipv4Addr::new(0, 0, 0, 0)`, constant `LOCAL_ORIGIN_PEER`).

### Rationale

Keeping originated routes in the same `LocRib` best-path pipeline:
- Maintains one code path for RIB reads, export policy, UPDATE generation.
- Correctly handles the case where a peer-learned route and an originated route compete
  for the same prefix — RFC 4271 best-path rules apply, which is the correct behavior.
- Import policy is **not** applied to originated routes — they bypass `AdjRibIn` and go
  directly into `LocRib`. This matches GoBGP `TABLE_TYPE_GLOBAL` semantics: the caller
  asserts the route is correct as injected.

### Consequences

- `0.0.0.0` must never be a real peer address. This is enforced by `bgp_id` validation
  (RFC 4271 §6.2 requires a non-zero BGP Identifier) and by the fact that `0.0.0.0` is
  not a valid unicast router address.
- `peer_address = "0.0.0.0"` appears in `ListRoutes` output for originated routes,
  distinguishing them from peer-learned routes.

---

## ADR-004 — Static dispatch throughout the BGP data path

**Date:** 2026-06  
**Status:** Accepted

### Context

All hot-path functions in `ironbgpd` (`propagate_prefix`, `handle_update`,
`flush_updates`, `prepare_outbound`) could have been written as trait methods with dynamic
dispatch or as generic functions monomorphized at compile time.

### Decision

Concrete monomorphic functions taking `Ipv4Addr`-specialized types. No generics, no trait
objects in the BGP event loop.

### Rationale

The implementation is dual-stack (IPv4 and IPv6). Generics were introduced when IPv6 support
was added — `LocRib<A>`, `AdjRibIn<A>`, `AdjRibOut<A>` are all generic over `IpAddress`.
The outbound pipeline has parallel `propagate_prefix` / `propagate_prefix_v6` functions in
`crates/ironbgpd/src/outbound.rs` rather than a single generic function, because the wire format
differs substantially (MP_REACH_NLRI vs traditional NLRI fields) and the additional
abstraction would obscure the protocol differences without simplifying the code.

The only `dyn` usage in the data-adjacent path is:
- `Pin<Box<dyn Stream<...>>>` in tonic streaming handlers — required by tonic's trait
  definition, unavoidable.
- `Vec<Box<dyn EvaluateTerm<R>>>` in the policy engine — see ADR-001.

### Consequences

- Zero vtable overhead in the BGP event loop.
- The concrete types made the required IPv6 changes obvious when they were added.

---

## ADR-005 — A routing table of its own requires `next_hop_table`

**Date:** 2026-12-01  
**Status:** Accepted

### Context

`fib_table` used to be both the table BGP routes are installed into and the only table
`NEXT_HOP` was resolved against, so an empty table of its own held back routes the host
could forward (issues #300 and #186). `next_hop_table` now names the resolving table.

### Decision

A `fib_table` other than 254 or 0 requires `next_hop_table`; without it the daemon does not
start. With `fib_table` 254 or 0, an unset `next_hop_table` is the same as `fib_table`.

The refusal comes before anything is touched, and applies whether or not routes are
installed (`fib_install = false`, or a host other than Linux).

### Rationale

Neither table is a safe guess: the choice changes which routes are selected and
advertised.

### Consequences

- A configuration with its own `fib_table` needs one line added before an upgrade
  (`crates/ironbgpd/README.md`, "Upgrading a configuration with its own `fib_table`").
- Reading RFC 4271's one Routing Table (§3.2) as one of several Linux tables is an
  interpretation.

---

## ADR-006 — With `fib_required = true`, a blocked route fails readiness

**Date:** 2026-12-01  
**Status:** Accepted

### Context

On Linux the daemon never replaces or deletes a kernel route it did not add. A BGP route
whose prefix another source's route holds at `fib_metric` is therefore not installed: it
is *blocked*.

### Decision

A blocked route counts as a route not applied to the kernel
(`kernel_fib_routes_not_applied`). With `fib_required = true`, one blocked prefix makes
`/readyz` fail until the route is installed. Blocked RFC 7999 null routes count too.

### Rationale

`fib_required = true` says that forwarding depends on the kernel routes the daemon
installs.

### Consequences

- A route added by an operator or another daemon can take this one out of readiness. It
  is retried, and installed within 30 seconds of the other route going.
- The blocked route stays selected and advertised (ADR-008).
- `fib_required = true` cannot be combined with `fib_install = false`.

---

## ADR-007 — Self-recursive routes are excluded from selection

**Date:** 2026-12-01  
**Status:** Accepted

### Context

RFC 4271 §9.1.2: a route whose `NEXT_HOP` is not resolvable, "or if it would become
unresolvable if the route was installed in the routing table", MUST be excluded from the
Phase 2 decision function. §9.1.2.1 names a route resolved through itself.

### Decision

A genuinely self-recursive route is not selected, so neither installed nor advertised, and
is logged: for example one that covers its own `NEXT_HOP` more specifically than the route
resolving it.

The exception is installation into a table next hops are not resolved against, which cannot
affect resolution: such a route is selected. Installing into the resolving table means
`fib_table` is `next_hop_table`, or `next_hop_table` is 0 (every table).

### Rationale

The RFC clause above. Reading its one "routing table" as the resolving one of several Linux
tables is an **interpretation**; the RFC does not discuss several.

### Consequences

- A route that is excluded remains in the Adj-RIB-In, or among the originated routes, and
  is considered again when the routing table changes.
- The code also exempts some cases and restricts others. **This record does not accept
  them**; see ADR-009.

---

## ADR-008 — Routes the kernel does not hold are still advertised

**Date:** 2026-12-01  
**Status:** Recorded; **unresolved** (issue #317, gate PR-12)

### Context

Selection decides what is advertised, and the result of the kernel write is not fed back.
A selected route that the kernel does not hold is still advertised: for example when
another source's route holds its prefix, the kernel refuses the write, or the route
journal cannot be written.

### Decision

The behaviour is unchanged and the question is not settled. **Recording it here is not
approval for deployment**, and not a finding that the behaviour is acceptable.

### Rationale

RFC 4271 §9.1.3 forbids advertising a route unless its destination may be forwarded
appropriately by the Routing Table. Where nothing forwards the destination, or what does
discards it, the present behaviour conflicts with that; other cases are matters of
interpretation. `PRODUCTION_READINESS.md`, PR-12, sets them out.
`fib_install = false` is deliberate local policy and is not part of the gate.

### Consequences

- The failure is visible (`ironbgpd_bgp_fib_routes_uninstalled`,
  `ironbgpd_bgp_fib_routes_blocked`, the log, and `/readyz` with
  `fib_required = true`), but none of these withdraws anything from a peer.
- PR-12's exit criteria remain open.

---

## ADR-009 — Further next-hop resolution behaviour of the code

**Date:** 2026-12-01  
**Status:** **Existing behaviour, pending explicit acceptance.** Nothing here is accepted.

### Context

The code does more than ADR-007 accepts. It is recorded so that each case can be accepted
or changed. None of it was changed in recording it.

### Decision

None yet. The present behaviour:

| Case | Existing behaviour | What is known |
|---|---|---|
| A route covering its `NEXT_HOP` more specifically than the route resolving it, where an attached subnet resolves it | selected | **Interpretation:** the next hop is on that interface, and no route is followed to reach it |
| Same prefix, table and metric as the resolving route | excluded, attached or not | **No current justification found** (below) |
| Same prefix and table, lower metric than the resolving route | excluded unless attached | Without the exclusion the route is installed beside the resolving one, is preferred, and a lookup of `NEXT_HOP` matches it: it would resolve through itself |
| A BGP route, this daemon's or another speaker's | never resolves a next hop, so mutual recursion between BGP routes cannot arise | Narrower than §9.1.2.1, which lets a resolvable route resolve another: **local policy** |
| `fib_install = false` | nothing is excluded as self-recursive | **Interpretation:** no route is installed, so none can change resolution |
| Not Linux | nothing is excluded | No kernel table is read; every next hop counts as resolvable |

### The same prefix, table and metric

The exclusion was introduced on the grounds that the write would replace the resolving
route, and the later withdrawal would leave neither. That no longer holds: since route
ownership (#302) the writer adds with exclusive creation (`NLM_F_EXCL`) and never uses
`NLM_F_REPLACE`.

Checked on 2026-12-01 (Linux 7.0.14) in a private build with the exclusion removed:

- IPv4 and IPv6: the kernel refuses the write, the resolving route is kept, and a later
  withdrawal leaves it.
- IPv4, at a peer: the route is advertised although not installed, counted as blocked,
  and with `fib_required = true` `/readyz` answers 503. That is how every other blocked
  route is treated (ADR-006, ADR-008). Once the resolving route was removed, the route
  stopped being advertised.

So today the exclusion's effect is to keep this one kind of blocked route from peers and
from readiness. No reason found requires treating it differently. Whether to keep it is
open.

### Consequences

- Each row awaits explicit acceptance, or a change of behaviour.
- Resolution has other documented limits that neither this record nor ADR-007 decides:
  policy routing rules are not followed, only one table is looked at (issue #186), and a
  default route resolves (`crates/ironbgpd/README.md`, "Kernel routing tables").


---

## ADR-010 — The BMP station marks views it can no longer vouch for

**Date:** 2026-12-02  
**Status:** Accepted

### Context

`ironbgp-bmp` rebuilds each monitored peer's RIB from Route Monitoring
(RFC 7854 §5). Some UPDATEs cannot be read in full: one that does not decode,
one that carries another BGP message type, or one with an error that RFC 7606
answers with a session reset (§3(g), a repeated `MP_REACH_NLRI` or
`MP_UNREACH_NLRI`; §3(j), NLRI that cannot be located). Treat-as-withdraw
(RFC 7606 §2) is not one of them: every prefix it carried is known and
withdrawn, as the router did.

After such an UPDATE the view may keep a route the router withdrew, or miss
one it announced. BMP has no Route Refresh: the station cannot ask for the
RIB again, and RFC 7606 has no recovery procedure for a receiver that holds
no BGP session. The first version reported the error as an anomaly and
otherwise carried on, so a consumer had to notice that event to know the
view had become unreliable.

### Decision

- The view is marked: `RibView::out_of_sync` holds the first error, and
  `Event::ViewOutOfSync` is sent once, when the mark is set. Prefixes the
  decoder found in a reset-class UPDATE are still withdrawn.
- A Peer Up, Peer Down or Route Monitoring message whose BMP body does not
  decode cannot be tied to a peer, so the whole router is marked
  (`RouterMonitor::out_of_sync`, `Event::RouterOutOfSync`).
- The mark lasts until the view is replaced: a new Peer Up for the peer, or a
  new BMP session (the router re-sends everything, RFC 7854 §3.3, §5). A
  repeated Loc-RIB Peer Up keeps its routes (RFC 9069 §6.1.1) and so keeps
  the mark.
- The station never closes a session on its own for this. The embedding
  code decides, and can close the session to get a fresh dump.

### Rejected

- **Closing the BMP session on every such error.** It guarantees a fresh
  view, but one bad UPDATE would drop every peer's views from that router,
  and a router that keeps sending it would reconnect in a loop.
- **A configurable close.** Not needed yet: the event gives the embedding
  code everything it needs to close the session itself.
- **Reporting only.** The previous behaviour: a consumer that missed or
  ignored the anomaly would present a stale view as current.

### Consequences

- A view is either known to match the router's reports, or says why it may
  not; consumers should check `out_of_sync` before presenting a view as
  current.
- Verified by the `out_of_sync` tests in `crates/ironbgp-bmp/tests/monitor.rs`;
  the rest of the station's RFC-required behaviour and local policies are in
  `crates/ironbgp-bmp/RFC.md`, "Required by an RFC, and local policy".

---

## ADR-013 — `/metrics` binds loopback by default; other addresses are allowed with a warning

**Date:** 2026-12  
**Status:** Accepted (issue #307)

### Context

`/metrics` has no authentication or TLS, and its series are labelled by peer address. It
used to listen on `0.0.0.0` whenever `metrics_port` was set, while the management API and
the health endpoints already defaulted to loopback. No BGP RFC says where a metrics endpoint
listens: this is operational policy.

### Decision

- `[daemon] metrics_address` (an IP literal, as `health_address` is) chooses the address;
  it defaults to `127.0.0.1`. `metrics_port` stays the only switch that enables the
  endpoint.
- Any address that is not loopback, wildcards included, is accepted and logged as a
  warning at startup. The daemon cannot tell whether a firewall restricts it.
- If the address cannot be bound, the endpoint is not served and health reports it, as
  before; the daemon does not fall back to another address, the wildcard least of all,
  and BGP sessions are not torn down for the loss of optional observability.

### Rationale

- Prometheus's security model advises keeping instrumented binaries' HTTP endpoints off
  public networks; GoBGP's metrics and profiling listener defaults to `localhost`. Not every
  exporter does (`frr_exporter` listens on `:9342`), so this is a choice, not a convention.
- A management-network address with a firewall is a sound deployment, and TLS or
  authentication can be put in front by a proxy, so non-loopback addresses are not refused.
- An IP literal keeps startup independent of DNS.

### Consequences

- Breaking for deployments scraped from another host or through a published container
  port: they must set `metrics_address` (`crates/ironbgpd/README.md`, "Where `/metrics`
  listens"). The e2e harness sets `0.0.0.0` for its Docker bridge.
- `0.0.0.0` covers IPv4 only; whether `::` also accepts IPv4 depends on the platform.

---

## ADR-014 — A route-reflection loop is withdrawn; an AS_PATH loop is stored ineligible

**Date:** 2026-12-02  
**Status:** Accepted (issue #308, PR #346)

### Context

Both kinds of loop must keep the looped route out of selection and take the peer's
older route for the same NLRI out of service: a replacement withdraws it (RFC 4271
§3.1 (b), §9). Neither RFC says how the looped route itself is kept.

- AS_PATH loop (RFC 4271 §9.1.2: "should be excluded from the Phase 2 decision
  function"; issue #138): the route **is stored** in the Adj-RIB-In as an ineligible
  replacement (`import::import_ineligible`).
- Route-reflection loop, our BGP Identifier as ORIGINATOR_ID or our CLUSTER_ID in
  CLUSTER_LIST (RFC 4456 §8: "SHOULD be ignored"; issue #308): the announcements are
  **treated as withdrawn** (`ingress::treat_as_withdraw`), so the older route is removed
  and nothing of the looped route is stored.

### Decision

Keep the two different on purpose.

The reflection case reuses the withdrawal path that RFC 7606 §2 treat-as-withdraw
also uses (`import::withdraw_route`). That is a choice of mechanism, not an RFC 7606
error case: the looped UPDATE is well formed, and RFC 7606 does not revise RFC 4456 §8
(§7.9 / §7.10 cover only an external neighbor and a wrong length).

### Rationale

- Redundant reflectors in one cluster reflect each other's routes back as a matter of
  course. Storing those copies would count them toward the peer's max-prefix limit
  (RFC 4486) and the received-prefix count, and every soft reconfiguration would have to
  re-check them for the loop.
- The loop depends only on the received attributes and this router's BGP Identifier
  and CLUSTER_ID, not on import policy, so a policy change gives soft reconfiguration
  nothing to re-evaluate.
- Under Graceful Restart a looped refresh of a stale route removes it at once, and the
  End-of-RIB sweep that follows finds nothing left (RFC 4724 §4.2;
  `rr_loop_tests::looped_refresh_of_a_stale_route_withdraws_it_and_end_of_rib_changes_nothing`).

### Consequences

- A reflection-looped route is not in the Adj-RIB-In: it does not count toward
  max-prefix or `prefixes_received`, and it does not appear anywhere the retained
  Adj-RIB-In is shown, so it is **absent from rejected-route diagnostics**, unlike an
  AS_PATH-looped route. The only trace is a `debug`-level log line per UPDATE.
- An AS_PATH-looped route stays in the Adj-RIB-In, ineligible, counted toward
  max-prefix, and re-judged on soft reconfiguration.
- Aligning the two, in either direction, would be a separate decision.
- The check runs only on a reflector; applying the ORIGINATOR_ID check on other iBGP
  speakers is issue #356.

---

## ADR-015 — One configuration validator, and a peer in both the file and the sidecar is not an error

**Date:** 2026-12-02  
**Status:** Accepted (2026-12-02, after review on PR #345). Point 2 departs from the
wording of issue #234 and was accepted explicitly: the static file wins, with a warning,
and the saved entry and its stored policy restrictions are preserved. Point 4 (MD5
passwords checked while decoding) was accepted in the same review.

### Context

Static TOML got no comprehensive check before sessions started, and the checks that
existed lived in `main` (fib tables, management) or in the gRPC handler (`remote_as`
0 and 23456). The same input was judged differently by the file and by `AddPeer`.
Issue #234 asks for one validator, run before any side effect, used by startup and by
gRPC, with a dry-run command, and for duplicate peers "across static and persisted
dynamic config" to be rejected.

### Decision

1. **One validator.** `Config::validate()` (pure) and `check_paths` (behind the `Host`
   port) in `crates/ironbgpd/src/validation/`, driven by `preflight::prepare`, which both
   `ironbgpd <config>` and `ironbgpd check <config>` call. `AddPeer` calls the
   per-peer part (`validate_peer`) with the daemon's AS, confederation and MD5 policy.
2. **A peer in the file and the sidecar stays one peer and a warning.**
   `persistence::restore` merges the two before validation, the file's entry wins, and
   `validate()` rejects a duplicate in the merged list, so two sessions to one address
   cannot start. A name in both is reported, not refused.
3. **RFC "SHOULD NOT" is a warning.** RFC 7300 §5 says Last ASNs should not be treated
   as errors, so `local_as = 65535` warns. AS 0 (RFC 7607) and AS_TRANS (RFC 6793) are
   refused. A graceful restart time that does not fit 12 bits stays clamped, with a
   warning, because that behaviour is documented and tested.
4. **An invalid MD5 password stops decoding; it is not collected with the other
   errors.** Errors are collected once the file has decoded. Syntax errors, values of
   the wrong type and values that cannot be constructed, which includes an empty
   `md5_password` or one over 80 bytes, stop at the first one. Diagnostics never print
   the password.

### Rationale

Point 2: `PERSISTENCE.md` has promised since the sidecar was added that "the config file
wins" and that the saved entry takes effect again if the peer is later removed from the
file. Promoting a runtime peer into the file is the natural way to adopt it; refusing to
start because an operator did so would turn a tidy-up into an outage, and the hazard the
issue names (two sessions, shared state) cannot occur once the merge has picked one.
Rejecting would be a one-line change in `preflight::restore_notes` if wanted.

The saved entry stays in the sidecar, untouched, and its stored policy restrictions keep
applying; if the peer is later removed from the file, the saved entry takes effect again
(`preflight::tests::a_saved_peer_promoted_into_the_file_and_removed_again_is_restored`).
This is a local rule about which source owns a peer across restarts, not a duplicate
policy any RFC prescribes.

Point 4: `Md5Password` (`ironbgp-credentials`) cannot hold an invalid key and never
shows the secret in `Debug` or in its errors. It is shared by the configuration, the
sidecar, the CLI and gRPC. Checking it in `validate()` instead would mean carrying an
unchecked secret through runtime state and the sidecar format, which costs more than one
extra round of fixing a file. An unusable key must still fail before any session
changes. RFC 5925 §8: "When an endpoint is configured to require TCP MD5 for a
connection, it must be added to all outgoing segments and validated on all incoming
segments", and treating a bad key as no key would break that. If errors are to be
collected across this boundary later, add a separate input type at the parse boundary
that holds the raw string, collect its errors, and convert it to `Md5Password` only
afterwards. Runtime types stay validated.

### Consequences

- Settings the daemon used to log a warning for and ignore are now errors: `role` on an
  iBGP peer, `is_rr_client` on an eBGP peer, `confederation_member` without a
  confederation. A configuration that started before may now be refused; `check` names
  each. The runtime warnings remain for configurations built without the validator.
- The validator reads, never writes. What only the host can say (kernel TCP MD5 support,
  bind privilege, ACLs) is still reported by the daemon when it first needs it.

---

## ADR-016 — A handshake that fails during a Graceful Restart window keeps the retained routes

**Date:** 2026-12-02  
**Status:** Accepted (issue #218, PR #348). An interpretation where the RFCs are silent.

### Context

While a Graceful Restart peer's routes are retained (RFC 4724 §4.2), the session keeps
dialling. A new connection can fail before Established: TCP fails, or the peer sends a
NOTIFICATION, possibly a Hard Reset (RFC 8538 §3), in OpenSent or OpenConfirm. Before
issue #218, a failure in OpenConfirm was reported as `SessionTerminated` and the daemon
flushed the retained routes.

What the RFCs say:

- RFC 4724 §4.2: "If the session does not get re-established within the "Restart Time"
  that the peer advertised previously, the Receiving Speaker MUST delete all the stale
  routes from the peer that it is retaining."
- RFC 8538 §2: new Graceful Restart parameters "apply once the session has transitioned
  into ESTABLISHED state."
- RFC 4724 §4: "the normal BGP procedures MUST be followed when the TCP session terminates
  due to the sending or receiving of a BGP NOTIFICATION message."
- RFC 8538 §3.2: "Whenever a BGP speaker receives a Hard Reset, the speaker MUST terminate
  the BGP session following the standard procedures in [RFC4271]."

None of these says whether a NOTIFICATION, Hard Reset included, on a connection that
never reached Established ends routing state retained from an earlier session. The RFCs
do not exempt that case, and they do not make the Restart Time the only way retained
routes end (the RFC 8538 §4.1 stale timer and removing the peer also end them).

### Decision

Every failure before Established, Hard Reset included, keeps the retained routes and the
deadline the original loss set. The session emits no `SessionTerminated` before
Established. The daemon ignores a `Terminated` that arrives while a restart window is open
and no session has been Established since. Removing the peer still flushes, through
`Retired`.

### Rationale

- A failed handshake re-establishes nothing, so under RFC 4724 §4.2 it neither ends nor
  renews the Restart Time. Under RFC 8538 §2 the failed OPEN's parameters never apply.
- The connection carried no UPDATE. The RFC 4271 procedures release the connection's own
  resources, and it has none.
- Retention stays bounded by the Restart Time the peer advertised previously and by the
  stale timer.
- The review of PR #348 cites BIRD as separating the two cases the same way at source
  level: `bgp_conn_enter_close_state` and `bgp_conn_enter_idle_state` call
  `bgp_conn_leave_established_state` only when the previous state was Established. This
  supports the reading but is not an interoperability result.

**Rejected:** flushing on a pre-Established Hard Reset, by reading RFC 8538 §3.1 ("the
session is to be fully terminated") as covering routes retained from an earlier session.
That reading is defensible. Choose it if an operator needs a Hard Reset sent during the
handshake to clear retained state at once.

### Consequences

- A peer that keeps failing its handshakes keeps its stale routes until the Restart Time
  or the stale timer ends them, not sooner.
- `SessionTerminated` means what its documentation says ("after being Established").
  Handshake attempts do not count as session losses in metrics. Diagnostics for failed
  attempts, if needed, must come from somewhere else and must not reintroduce this event.
- Tests: `ironbgpd` `daemon::gr_handshake_failure_tests` and `ironbgp-session`
  `fsm::tests::no_failure_before_established_reports_a_terminated_session`.

---

## ADR-017 — What a coordinated shutdown tells peers, and when it counts as clean

**Date:** 2026-12-02  
**Status:** Accepted (issue #233, PR #349); follow-ups #340–#344

### Context

On SIGTERM or SIGINT the daemon closes every session with a NOTIFICATION, then withdraws
or keeps its kernel routes (`shutdown_mode`), within `shutdown_deadline`, and exits 0 or 1.
A service manager reads the exit status as whether the stop was clean.

### Decision

- **Default `withdraw`**: Cease / Administrative Shutdown (RFC 4486 §4), inside a Hard
  Reset where the RFC 8538 "N" bit was exchanged (§3.1, §5.2); every kernel route the
  daemon holds, null routes included, is removed. **Opt-in `retain`**: the plain Cease, so
  an N peer keeps our routes as stale (RFC 8538 §4), and the kernel routes stay.
  RFC 8538 §5.1 leaves when to send a Hard Reset to the implementation and suggests it for
  Administrative Shutdown; this is policy, not an RFC mandate for one mode.
- **Work in flight is discarded**, not drained, once producers are quiesced: UPDATEs not
  yet sent and changes not yet applied (with `withdraw`) are dropped.
- **Clean means verified.** The exit is 0 only if every session reported its NOTIFICATION
  written to the connection before it closed (or had no connection to write it to), and
  the kernel step finished: no route left that could not be removed (`withdraw`), no
  prefix left not as the Loc-RIB last chose (`retain`). Anything unknown counts as not
  done.
- "Written" is what a sender can know: handed to the operating system before the close,
  which RFC 4271 §3 assumes TCP then delivers. It is not proof of receipt (#344; how the
  connection is then closed is ADR-058).

### Rationale

A peer that does not receive the NOTIFICATION sees a lost connection and, if it is a
Graceful Restart helper, keeps our routes for its restart window (RFC 4724 §4.2) toward a
router whose kernel routes may just have been removed. Reporting such a stop as clean hid
exactly the case operators need to see. The 5-second default and the half-and-half split
of the deadline are operational choices, configurable, and not RFC requirements.

### Consequences

- `SessionEvent::Retired` carries a `NotificationDelivery`, and is emitted only after the
  closing connection has written its NOTIFICATION or given up.
- Retain without N cannot preserve the peer's routes (RFC 4724 §4: a NOTIFICATION means the
  normal procedures); a close without NOTIFICATION for that case is #340, decided in ADR-026.
- Real-kernel evidence (IPv4, IPv6, blackholes, retain and restart cleanup, failed writes,
  journal contents) remains a deployment gate in `PRODUCTION_READINESS.md`.

---

## ADR-018 — Originated routes: eBGP next-hop rewriting stays the default, preservation is explicit

**Date:** 2026-12-02  
**Status:** **Accepted; implemented.** PR #352 implements items 1-5 and item 6 except its
per-peer readback, which ADR-066 (`GetExportStatus`, #359) implements. (Issue #280, also
#323, #322.)

### Context

`OriginateRoute` takes a `next_hop`, documented as the forwarding next hop. Toward an eBGP
peer the daemon replaces it with the session's own address (`prepare_outbound`), with no
error or log; for IPv6 the supplied next hop was ignored altogether (see the comments on
#280). A controller that signals a black hole through a discard next hop gets a successful
RPC and the router receives a different next hop.

### Decision

1. The conventional default stays: toward an eBGP peer the next hop is rewritten.
2. Add a **per-peer, per-address-family** setting that preserves the next hop of an
   originated route.
3. The API distinguishes "use the normal export policy" from "this exact next hop is
   required". An exact next hop that cannot be honoured toward some peer is **rejected
   before it is committed**, so a successful RPC never means "advertised with a different
   next hop".
4. Expose the next hop that was actually advertised, so a controller can reconcile what
   happened.
5. For black-hole signalling, prefer an agreed community (RFC 7999) with the receiving
   router applying the discard policy, where the operator controls that router.
   Next-hop-based operation stays available for existing deployments.
6. The exact-next-hop contract, to be specified with #280:
   - it names the peers and address families it applies to, and which of them are
     eligible under export policy;
   - validation runs before any mutation, under the same state and configuration
     generation that commits the route;
   - the exactness constraint is stored with the route, so a later peer addition, policy
     change or reconnect cannot silently rewrite it: an incompatible configuration is
     rejected, or the affected export is suppressed or withdrawn with an observable reason;
   - a disconnected peer is reported as pending, not treated as making an otherwise valid
     request impossible (ADR-066, #359);
   - RPC success acknowledges local acceptance only; per-peer readback distinguishes
     eligible, queued, sent and suppressed (ADR-066, #359). Acceptance or
     discard at the receiving router still needs an independent check there.

### Rationale

Clauses re-read from the RFC texts on 2026-12-02:

- RFC 4271 §5.1.3: toward a one-hop external peer a locally originated route may carry a
  "third party" next hop only as an interface address of the router through which the
  network is reachable, "provided that peer X shares a common subnet with this address". A
  discard address that is on no shared subnet is not covered by that clause. The defaults
  in §5.1.3 are `SHOULD`, so an explicit configuration that departs from them is a
  **configured deviation from a default, not a `MUST` violation**, and is documented as
  that rather than as something the RFC authorises.
- RFC 4271 §5.1.3, multihop: the speaker "MAY be configured to propagate the NEXT_HOP
  attribute" applies when advertising "a route that the speaker learned from one of its
  peers". It says nothing about originated routes and is **not** a basis for preserving an
  originated route's next hop.
- RFC 4271 §5.1.3: "A route originated by a BGP speaker SHALL NOT be advertised to a peer
  using an address of that peer as NEXT_HOP." This is the one `SHALL NOT` in the area and
  binds the preserved path as well as the default path (#306 does this for the default).
- RFC 2545 §§2-3 (IPv6): the next hop is a global address, with the link-local address
  included if and only if the speaker shares a common subnet with the entity it names and
  with the peer; address scope must be respected. `::` is not usable (BIRD 2.0.12 rejects
  it, #280).
- RFC 7999 (Informational): use of the BLACKHOLE community in a bilateral relationship
  "MUST be agreed upon by the two networks before advertising it" (§3.1); a receiver must
  honour it only for a prefix the neighbour may advertise and on a session where it agreed
  (§3.3); a network element "SHOULD NOT discard" without explicit configuration (§4);
  receivers SHOULD add `NO_ADVERTISE` or `NO_EXPORT` (§3.2). On origin validation §3.3 is
  qualified, not a blanket exemption: "An operator MUST ensure that origin validation
  techniques (such as the one described in [RFC6811]) do not inadvertently block
  **legitimate** announcements carrying the BLACKHOLE community", alongside the two
  acceptance conditions (a covering prefix the neighbour is authorised to advertise, and
  agreement on that session), and §6 says the receiver "SHOULD verify by applying strict
  filtering ... that the peer announcing the prefix is authorized to do so. If not, the BGP
  announcement should be filtered." The community alone therefore never bypasses origin
  validation. This daemon's receive side already scopes it that way:
  `blackhole_authorized_prefixes` per session, default denied, and only an authorised
  request is judged by the agreement instead of ROV (`blackhole_tests.rs`:
  `authorized_blackholes_are_exempt_from_origin_validation`,
  `blackholes_outside_the_authorized_scope_are_denied`, `agreement_is_per_session`).
  Honouring it at a downstream router is that router's policy choice, so this speaker can
  only attach it; attaching it confers no guarantee of discard.
- Amendments: the RFCs that update RFC 4271 (4724, 6286, 6608, 6793, 7606, 7607, 7705,
  8212, 8654, 9072, 9687, 9774) were checked by subject; none concerns NEXT_HOP
  construction. RFC 2545 and RFC 7999 have no updates. RFC 8950 (IPv4 NLRI with an IPv6
  next hop) is out of scope here.

BIRD's `next hop keep` and FRR's `attribute-unchanged next-hop` were cited in review as
existing configuration controls for explicit preservation. They show such a control exists;
they are not evidence of identical semantics for originated routes.

### Consequences

- The implementation of #280 follows this record; its acceptance criteria stand. PR #352
  implements it except the per-peer readback of item 6, which ADR-066 (#359) adds.
  Acceptance at the receiving router stays a check made there (#278).
- The preservation setting and the exact-next-hop request need their own RFC-derived tests
  for IPv4 and IPv6, including the `SHALL NOT` case, and an assertion at a receiving router.
- #323 (an originated IPv4 route passed to the FIB) and #322 are decided separately.

---

## ADR-019 — Restart of the speaker: a replay hold and a bounded, measured gap

**Date:** 2026-12-02  
**Status:** **Accepted; the replay hold exists (#303), the measurements do not** (issue #282, #283).
The removed-peer question raised in PR #329 is resolved: an accepted limitation, decision 8.

### Context

Originated routes are held in memory only. After a restart they are absent until the
controller sends them again, so downstream blocks are lifted for that window. PR 303 added
an optional hold: with `replay_timeout` set, BGP sessions are not opened or accepted until
the controller signals that its replay is complete, or the timeout passes.

### Decision

1. The controller stays the authoritative owner of dynamic originated routes; they are not
   persisted by the daemon (consistent with the #237 contract).
2. The replay hold is enabled for controller-managed deployments and stays optional for
   general routing deployments.
3. The contract is: **sessions start after a complete replay, or after the documented
   timeout, which may expose partial state.** Replay completion and timeout are observable
   separately from daemon readiness.
4. **No uninterrupted blocking across a restart is claimed.** The supported contract is a
   withdrawal and re-announcement gap that is measured at a receiving router (#283).
5. Automatic persistence is not added to imply continuity.
   *Amended by ADR-073:* `forwarding_state_after_crash`, opt-in, persists the originated set as
   evidence for the F bit after a crash; the routes are still not restored or advertised from it.
6. The Forwarding State bit is not set because the controller's replay completed. Replay
   completion is not preserved forwarding state (RFC 4724 §4.1, below).
   *Partially reversed by ADR-027:* `forwarding_state_after_restart`, opt-in, sets it after a
   planned restart where `fib_install = false` and the replay hold is on.
7. Release on timeout is the chosen recovery policy for a partial replay: sessions start
   with whatever the controller has sent. The hold bounds the **startup delay**, not the
   **missing-block interval**: if the controller never completes its replay, routes it has
   not sent stay missing after the timeout, and `replay_timeout` does not bound that.
   *Amended by ADR-062:* the timeout starts the sessions but End-of-RIB waits for
   `CompleteReplay`, so a router that retained the routes with F = 1 keeps them until the
   controller declares the table complete, or its stale timer.
8. **A peer removed during the replay hold** (resolved in the PR #329 review): During
   replay hold, removing a peer prevents its session from starting, including after
   release. No connection is created to notify a removed peer. The operation does not
   acknowledge that the receiving router has flushed retained routes. Any retained routes
   remain subject to the Restart Time this speaker previously advertised and applicable
   receiver-side retention limits. Deployments requiring earlier revocation must arrange
   and verify removal at the receiving router.
   - Why the RFC 4486 §4 `SHOULD` is not met here: it asks for a NOTIFICATION, and during
     the hold there is no BGP connection to carry one. Keeping the peer stopped is the
     Idle-state behaviour of RFC 4271 §8.2.2. Opening a connection only to send Cease is
     not done: it would need its own protocol design (the old peer and authentication
     state, failure handling, receiver evidence), and even a delivered NOTIFICATION would
     not prove that the receiver removed the routes.
   - For a **live** session the policy is the one RFC 4486 §4 and RFC 8538 describe: a
     Cease, sent inside a Hard Reset when the "N" bit was exchanged (RFC 8538 §§3.1, 4,
     5.1). `RemovePeer` already sends its Cease as a Hard Reset when the "N" bit was
     exchanged (`SessionCommand::HardStop`). Its subcode was Administrative Shutdown (2),
     which carried the RFC 9003 shutdown message; it is Peer De-configured (3) since
     ADR-024.
   - For #278 this is acceptable only where the deployment's permitted stale-block
     duration covers that retention window. Where immediate removal is required, the
     operator flushes or disables the neighbour with the receiving router's own management
     and verifies its RIB and FIB; changing ironbgpd's configuration or closing TCP
     cannot provide that. #283 measures the removed-peer case. If such a requirement
     arises, a future issue should specify **bounded, receiver-observed revocation**, not
     assume that sending a Cease is a complete solution.

### Rationale

Clauses re-read from the RFC texts on 2026-12-02:

- RFC 4724 §4.2: once the session is re-established, if the Forwarding State bit for a
  family is not set (or the family or capability is absent), the Receiving Speaker "MUST
  immediately remove all the stale routes from the peer that it is retaining for that
  address family". The bit is read from the OPEN, before any End-of-RIB, so delaying
  End-of-RIB cannot prevent the flush.
- RFC 4724 §4.1: the Forwarding State bit "can be set only if the forwarding state has
  indeed been preserved" (unless allowed by configuration). A restarted daemon has not
  preserved forwarding state for routes it has not yet been given, so the bit must stay
  clear for them.
- RFC 4724 §4.2, Procedures for the Receiving Speaker: "If the session does not get
  re-established within the "Restart Time" that the peer advertised previously, the
  Receiving Speaker MUST delete all the stale routes from the peer that it is retaining."
  In this scenario ironbgpd is the Restarting Speaker and the downstream router is the
  Receiving Speaker, so the governing value is **the Restart Time ironbgpd advertised
  before it restarted** (`graceful_restart_time` of the previous run), not the Restart Time
  the downstream router advertises; that one governs the opposite direction. Example: if
  ironbgpd advertised 30 s and the router advertised 120 s, a 60 s hold outlasts the
  router's retention even though it is under 120 s. The budget is downtime before the
  process starts, plus the hold, plus reconnection, all within that previously advertised
  value and any lower limit the receiving router applies locally. Holding sessions does not
  extend that time; it consumes it, and a hold that outlasts it only loses the retained
  routes sooner. With `graceful_restart_time = 0` no family is listed and peers retain
  nothing, so there is nothing to budget.
- Restart Time is a **reconnection deadline, not a cap on total retention**. It bounds how
  long the receiver keeps stale routes while the session is down. Once the session is
  re-established it no longer applies, and §4.2 decides what happens next: with the
  Forwarding State bit clear the receiver removes the stale routes at once; with it set,
  "The Receiving Speaker MUST replace the stale routes by the routing updates received
  from the peer. Once the End-of-RIB marker for an address family is received from the
  peer, it MUST immediately remove any routes from the peer that are still marked as
  stale", subject to the receiver's stale timer (next bullet). After a process restart
  ironbgpd's first OPEN to each peer has the bit clear (decision 6), so in this ADR's
  scenario a receiver following §4.2 keeps stale routes until the earliest of the session
  returning, the Restart Time ironbgpd advertised running out, or a receiver-side limit.
  A session that drops and returns within one process may carry the bit set, and then
  retention can outlast the Restart Time until updates, End-of-RIB or the stale timer end
  it.
- RFC 8538 §4.1 (updates RFC 4724) makes a stale timer mandatory ("an implementation MUST
  support a (configurable) timer, called the "stale timer"", suggested default 180 s); that
  is the receiver's own upper bound on stale retention, before and after reconnection, and
  does not change which side's Restart Time applies. §4 repeats that when the Forwarding
  State bit is not set "the relevant routes will be flushed" under RFC 4724 §4.2; it does
  not remove the rule.
- Persistence alone restores routes that may be obsolete, and does not stop the receiver's
  flush at reconnect.
- RFC 4486 §4, on decision 8: "If a BGP speaker decides to de-configure a peer, then the
  speaker SHOULD send a NOTIFICATION message with the Error Code Cease and the Error
  Subcode "Peer De-configured"." RFC 9003 updates RFC 4486 only to add a shutdown
  message to Administrative Shutdown and Administrative Reset; it does not change this
  clause. RFC 4271 §8.2.2, Idle state: "BGP FSM refuses all incoming BGP connections for
  this peer."
- RFC 8538 (updates RFC 4724), on decision 8: when the "N" bit has been exchanged a Cease
  other than Hard Reset is "Graceful", and §4.1 has the receiver retain routes after it, so
  a plain Cease no longer ends retention. §3.1: "When the "N" bit has been exchanged, a
  Hard Reset message is used to indicate to the peer that the session is to be fully
  terminated", encapsulating the original Cease. §4: "A BGP speaker SHOULD NOT send a Hard
  Reset to a peer from which it has not received the "N" bit", so without it the ordinary
  Cease is used. §5.1 suggests Hard Reset for subcode 3, Peer De-configured, and calls its
  table "suggestions, not requirements".

### Consequences

- A requirement that blocks **survive** a speaker restart needs more than this record:
  redundant speakers that receive the same durable controller state, with the receiving
  router shown to keep enforcing through either speaker's restart (#285), or genuine
  forwarding-state preservation, which is a separate design with its own evidence.
- The operator decision in #278 is unavoidable: how long an obsolete block may remain, and
  how long a required block may be missing. RFC compliance permits more than one policy.
- The operator values in #278 are required deployment inputs with no daemon default: no
  RFC or default supplies the acceptable stale-block and missing-block durations. Where a
  gap from a single speaker is unacceptable, redundancy must be demonstrated independently
  (#285).
- Continuity and latency claims belong in `PRODUCTION_READINESS.md`, qualified by the
  evidence from #283 and #285.
- Accepted limitation (decision 8, from the comment on #282 and the PR #329 review): a
  peer removed while sessions are held receives no NOTIFICATION. If it retained our
  routes, the peer may keep them until the Restart Time ironbgpd advertised before the
  restart expires, or an applicable receiver-side retention limit removes them earlier.
  The removal is not observed by that peer; this is documented rather than remedied.
- To do: document that `replay_timeout` is budgeted against the Restart Time ironbgpd
  itself advertised before the restart (`graceful_restart_time`), less downtime and
  reconnection time, and against any lower limit at the receiving routers.

---

## ADR-020 — Outbound overflow and lock holds: sequencing after PR 324

**Date:** 2026-12-02  
**Status:** **Accepted; PR 324 merged 2026-12-02, #281 may proceed** (issues #281, #107)

### Decision

PR 324 lands first. Paced, resumable outbound delivery (#281) follows it. Neither gate is
treated as closed by the other:

- Faster enqueueing does not fix overflow: PR 324 reproduces the overflow on a live session
  (the peer received 19 of about 170,000 UPDATEs before the reset) and does not fix it.
- Its coalescing budget is not a maximum lock-hold guarantee, so #107 and PR-1 stay open.

### Consequences

- #281 was not started before PR 324 merged, to avoid rewriting the same code twice. PR
  324 has merged, so #281 can proceed.
- A change for #281 must provide bounded per-peer work and memory; must not wait for queue
  capacity while holding the daemon write lock; must reconcile announcements and
  withdrawals that arrive during a paced dump; must invalidate an in-progress dump when the
  session changes; and must send End-of-RIB only after the initial export is complete.
- Its evidence must show, at a receiving peer, that a healthy peer is not reset by a table
  with more distinct attribute sets than the channel capacity, with a stopped peer present
  alongside it and still bounded; and it must include a deliberate stale-dump violation
  that makes the test oracle fail.
- #107 and PR-1 stay open until their own timing criteria are demonstrated.

---

## ADR-021 — Subnets of end-to-end test networks: Docker's refusal is the lock

**Date:** 2026-12-03  
**Status:** Accepted (issue #361)

### Context

End-to-end tests give containers fixed addresses, so a test needs its Docker network's
subnet before its containers start. nextest runs each test in its own process. The
subnets used to be derived from a hash of the process ID, modulo 256 in most harnesses, so
two concurrent tests could ask for the same subnet; Docker refused the second, the test
panicked without Docker's message, and nextest's e2e retries reported it as flaky.

### Decision

One module, `tools/ironbgp-e2e/src/subnet.rs`, owns allocation. A subnet is reserved by
creating the network on it (`DockerNetwork::create_in`). Docker refuses a subnet that
overlaps another network's, whichever process or run created that one, so its refusal is
the cross-process lock and nothing is held in memory. Only that refusal ("Pool overlaps
with other one on this address space") moves on to the next subnet of the pool, at most
32 times, starting from a random one. Any other error fails at once with Docker's message.
The subnet is released by the network's removal in `Drop`, which reports a failed removal
instead of ignoring it.

Rejected: letting Docker choose the subnet and reading it back. It needs every harness to
write its peer configs after the network exists, and Docker's default pools are shared
with every other network on the host; the fixed pools keep test networks apart from them.

### Consequences

- The per-family `*_test_subnet(test_id)` helpers are gone; addresses come from
  `DockerNetwork::subnet()`.
- A network left behind by a killed test keeps its subnet; later tests pass over it.
- Whole-test retries are not a remedy for setup collisions. The e2e retry in
  `.config/nextest.toml` stays for the host-port race it documents.

## ADR-023 — Automatic restarts: a damped IdleHoldTimer, bounded per RFC 4486 §4

**Date:** 2026-12-03  
**Status:** Accepted (issues #108, #225)

### Context

RFC 4271 leaves restarting a session that has gone to Idle to local policy (§8.1.1
`AllowAutomaticStart`), with an `IdleHoldTime` "the BGP peer is held in the Idle state
prior to allowing the next automatic restart" and optional `DampPeerOscillations`. The
session used the ConnectRetryTimer for this, so it waited `connect_retry_time` (120 s by
default, the §10 suggestion) in Idle, refusing the peer's connections. For a blocking
controller with one eBGP peer, that is two minutes without its routes after any reset,
and it can exceed the Restart Time a Graceful Restart peer keeps them for (RFC 4724
§4.2). Lowering `connect_retry_time` would also shorten the pace of failing dials, which
§8.2.2 says "SHOULD be sufficiently large to allow TCP initialization", and would retry
a refusing peer quickly forever. RFC 4486 §4 recommends damping and "an upper bound on
the number of consecutive automatic retries" after a refusing Cease.

### Decision

- The FSM starts an IdleHoldTimer, never the ConnectRetryTimer, on every teardown to Idle
  that should come back; its expiry is the AutomaticStart. Idle ignores ConnectRetry
  expiry (§8.2.2). ConnectRetry paces only Connect and Active.
- The transport owns the hold's length (`IdleHoldPolicy`, `Damping`): 1 s, doubling per
  restart after a session shorter than 60 s (or none), capped at 60 s; reset by 60 s
  Established or `ManualStart`. Floor 1 s.
- RFC 4486 §4 bound: after `cease_retry_limit` (10) consecutive restarts ended by the
  peer's Cease Administrative Shutdown, Peer De-configured, Connection Rejected or Out of
  Resources (Hard Reset judged by its inner subcode), the session stays Idle until `Start`.
  Other ends (connection loss, hold expiry, Administrative Reset) are retried without
  bound: they are the losses the blocking controller must recover from.
- The daemon applies the same knob (`automatic_retry_limit`) to `max_prefixes_restart`.
- `StartPeer` is the administrative intervention: `ManualStart` plus release of a
  maximum-prefix hold-down, keeping the peer's settings. Its `Start` must reach the
  session after any hold-down stop the event loop has already decided, which it sends
  after releasing the state lock: such a stop is registered (`UnqueuedStops`) under the
  lock until its send returns, and `StartPeer` returns `UNAVAILABLE` meanwhile. Queued
  first, the `Start` would be ignored by the still-Established session.

Rejected: retrying immediately (no hold): a peer that rejects every OPEN would be dialled
in a loop. Unbounded retries after a refusing Cease: contrary to RFC 4486 §4's SHOULD.
Jitter on the hold: §10 asks it for ConnectRetry, not IdleHold; left with the ConnectRetry
jitter item in `TODO.md`.

### Consequences

- A lost session redials after about 1 s; a dial that then fails waits
  `connect_retry_time` in Active, accepting the peer's connection.
- A peer that answers every OPEN with Administrative Shutdown stops being dialled after
  10 tries until `StartPeer`; `automatic_retry_limit = 0` disables the bound.
- The session-level stop is visible only as an error log and
  `ironbgp_session_automatic_restarts_stopped_total`, not in `ListPeers`.

---

## ADR-022 — Whole-table outbound work is a paced walk in prefix order, with bounded lock holds

**Date:** 2026-12-03  
**Status:** Accepted (issue #281, part 3)

### Context

After #281 part 2, a session's initial update, an export-policy change and a ROUTE-REFRESH
were paced on the wire but still evaluated export policy for the whole table in one pass
under the `DaemonState` write lock: 2.5–5 s at 3M routes, during which every other peer's
events and every management request waited (PR-1, ADR-020).

### Decision

- **A walk per (session, family).** Each whole-table producer starts a walk with a mode
  (initial, re-evaluate, refresh), a cursor (the last prefix visited) and an end (the last
  prefix of the Loc-RIB when it began). The pump steps it only as far as the walk's next
  share of the session's room can carry. Export policy and the Adj-RIB-Out are updated at
  step time. There is no snapshot of the table. A step can visit only prefixes it need
  not send (export-rejected, or unchanged on re-evaluation), so with anything pending to
  send it gets at most half of what is left of the hold, and an owed later-change turn goes
  before it: walking never takes every hold until the walk ends.
- **Order: the `Nlri` order (address, then length).** It comes from a sorted index of the
  Loc-RIB's prefixes with a best route, maintained at the one point where a prefix's
  winner changes. It resumes after any prefix in O(log n), whatever was added or removed
  meanwhile, and it is shared by every session. The prefix tree (`routemap`) has no seek,
  so resuming it means iterating again from the start. A per-walk copy of the prefixes
  would cost memory proportional to the table for each session.
- **Changes against the cursor.** Every change during a walk is marked and sent as a
  later change, whether the walk has reached the prefix or not: a block made during a dump
  sorts anywhere in the table, and left to the walk it waited most of a dump (2.6 s at 1M
  routes in the capacity harness). During the initial walk, a change ahead of the cursor
  is also recorded, so the walk does not send the prefix again. When the walk reaches
  it, a still-pending UPDATE moves to the walk's set and goes before End-of-RIB; one
  already sent is skipped. Re-evaluation and refresh passes start once the Adj-RIB-Out
  is what the peer holds. Withdrawals are covered by the change that removes the prefix
  from the Loc-RIB: the Adj-RIB-Out is a subset of the Loc-RIB at every lock release,
  and the model test checks that.
- **End-of-RIB** (RFC 4724 §4: "MUST be sent ... once it completes the initial routing
  update"). The initial routing update is complete when the initial walk has passed its
  end and every UPDATE it marked has been accepted. End-of-RIB is then the family's next
  UPDATE. Prefixes added beyond the end are later changes,
  so a stream of additions cannot postpone it.
- **Follow-ups** (RFC 2918 §4: "re-advertise to that peer the Adj-RIB-Out"). A refresh or
  policy change during a pass is a fresh pass from the start once the current one ends,
  never a resumption at the cursor. Several coalesce, and a refresh covers a
  re-evaluation.
- **Bounded holds.** A pump stops after `HOLD_PREFIXES` (4,096) prefixes walked or sent,
  or after `HOLD_TIME` (2 ms), whichever comes first. If work is left, it asks for another
  turn through the event loop's existing room wake-up: no spawned task, no wait under the
  lock. Tokio's `RwLock` is FIFO-fair, so a queued writer or reader gets the lock between
  two holds. Both bounds are internal constants, justified in `outbound_queue.rs`'s state
  contract.

### Consequences

- A management request waits for at most one hold, not a table pass. A change made during
  a dump reaches the peer behind the queue and a few walk UPDATEs, not behind the rest of
  the dump.
- The Loc-RIB keeps one more index entry per prefix with a best route.
- Other whole-table work under the lock is not walked yet: peer teardown propagation, GR
  stale marking, RPKI re-evaluation and dropping an Adj-RIB-Out. These remain PR-1 work
  (#281 part 4, #107).

### Amendment (2026-12-04): what may wait ahead of a change, outside the daemon

The walk lets a change made during a dump go before the rest of the dump. On its own that
did not get the change to the wire. With a 3M-route dump to a receiver that reads slower
than the daemon writes, a block went into the session's queue within milliseconds. It
then reached the wire 0.5 s (p50) to 3.9 s (p99) after the call, in tcpdump. Two FIFOs it
cannot pass sat ahead of it:

- the session's UPDATE queue, 256 deep;
- the kernel send buffer, which autotuned to `tcp_wmem`'s 4 MiB maximum.

**Decision.**
- The kernel may hold at most 64 KiB of unsent data on a BGP connection
  (`TCP_NOTSENT_LOWAT`, Linux; `ironbgp-session` `link::NOTSENT_LOWAT`).
- The session's UPDATE queue is 16 deep (`UPDATE_CHANNEL`). A wait for room asks for half
  of it.
- Nagle's algorithm is off (`TCP_NODELAY`). The session batches its own writes, and with
  Nagle on, a lone UPDATE waited up to a round trip for the ACK of earlier data.
- The rest of the dump stays pending in the daemon, where changes take turns with it.

Most of what is still ahead of a change is the receiver's own socket buffer, which the
sender cannot shrink.

**Measurements.** 3M routes, 4,096-octet messages, one BIRD receiver, delay to the wire
in tcpdump from the call's start. Added round-trip time was netem delay in the
receiver container's own namespace, on a Docker bridge. Dump time is first UPDATE to
End-of-RIB on the wire, re-dumps to a receiver that already held the table.

| Added RTT (srtt) | Queue / unsent | Runs | Re-dump, median | Mid-dump block p50 | p99 | Steady-state p99 |
|---|---|---|---|---|---|---|
| +1 ms (8.6 ms) | 32 / 128 KiB | 2 | 11.4 s | 110-161 ms | 381-421 ms | 1.2-6.1 ms |
| +1 ms (8.6 ms) | 16 / 64 KiB | 2 | 11.8 s | 95-102 ms | 275-323 ms | 8.2-8.9 ms |
| +10 ms (21 ms) | 32 / 128 KiB | 2 | 11.4 s | 133-137 ms | 329-407 ms | 10.2-10.4 ms |
| +10 ms (21 ms) | 16 / 64 KiB | 2 | 11.7 s | 87-100 ms | 270-273 ms | 3.6-10.2 ms |
| +30 ms (39 ms) | 32 / 128 KiB | 4 | 11.3 s | 128-141 ms | 323-905 ms | 27.0-27.7 ms |
| +30 ms (39 ms) | 16 / 64 KiB | 4 | 11.5 s | 68-85 ms | 246-316 ms | 27.1-27.9 ms |
| +30 ms (44 ms) | 16 / 64 KiB, no Nagle | 1 | 10.0 s | 77 ms | (see below) | 0.6 ms |

- At +30 ms, the first dump to an empty receiver took a median of 2.90 s at 32 / 128 KiB
  and 2.99 s at 16 / 64 KiB.
- In every +30 ms run, about one change per dump was made between the receiver's
  Established and the daemon's. It became part of the table and went out at its place
  in the walk, up to 14 s later. It sets the max and, in one run, the p99.

**Trade-offs.**
- *Throughput.* Only unsent data is bounded, so the congestion window is not. But a pump
  that runs late can leave the socket idle sooner. With the receiver at 30 ms, re-dumps
  were 2% and first dumps 3% slower in median at 16 / 64 KiB, within the run-to-run
  spread (re-dumps 9.5-12.3 s). Longer paths were not measured. Both values are
  constants; if a deployment needs more, they can become settings, or the unsent bound
  can scale with the measured round-trip time.
- *Latency at smaller scale.* At 32 / 128 KiB and 1M routes, the p50 delay of a mid-dump
  block rose from about 19 ms to 23-29 ms while the p99 fell from about 660 ms to
  230-260 ms. The shallower queue is refilled more often, so a change more often finds it
  non-empty.
- *Teardown.* The Adj-RIB-Out a session replaces, at teardown or at establishment, is
  freed on a blocking thread (`retire_off_lock`). That was half a second of a 1.0 s
  teardown hold at 3M. Collecting the whole Loc-RIB for teardown propagation (#405) is
  the other half.

**Alternatives not taken.**
- A priority lane for live changes. To keep per-prefix order (a later change must never
  be overtaken by an earlier one), it needs sequence tracking of what is in flight.
- jemalloc background threads. They did not shorten holds in a 3M run, and more pump
  holds went over 4 ms.

---

## ADR-024 — `RemovePeer` sends Cease / Peer De-configured, without the shutdown message

**Date:** 2026-12-03  
**Status:** Accepted (issue #226)

### Decision

`RemovePeer` sends Cease / Peer De-configured (subcode 3) with no data, inside a Cease /
Hard Reset when the RFC 8538 "N" bit was exchanged, as before. A peer's configured
`shutdown_message` is **not** sent on removal. It is still sent, with Administrative
Shutdown (2), when the daemon stops.

### Context

Until now `RemovePeer` sent Administrative Shutdown carrying the peer's `shutdown_message`.
The two RFCs pull in different directions when a message is configured:

- RFC 4486 §4: "If a BGP speaker decides to de-configure a peer, then the speaker SHOULD
  send a NOTIFICATION message with the Error Code Cease and the Error Subcode "Peer
  De-configured"."
- RFC 9003 §2 (updates RFC 4486): "The Error Subcode value MUST be one of the following
  values: 2 ("Administrative Shutdown") or 4 ("Administrative Reset")." A message cannot go
  with subcode 3.
- RFC 8538 §5.1 suggests a Hard Reset for subcode 3 as for 2, so the Hard Reset behaviour
  of ADR-019 decision 8 and issue #217 is unchanged. §5.2 (a Shutdown Communication inside
  a Hard Reset) no longer applies to removal.

### Options

1. **Subcode 3, never a message** (chosen). Meets the RFC 4486 SHOULD in every case and
   cannot break RFC 9003 §2. The peer learns the session is gone for good, which RFC 4486
   §4 lets it act on (DampPeerOscillations for subcode 3). Removal is permanent, so a
   maintenance-style message ("back in 2 hours", RFC 9003 §3's example) would mislead.
2. Subcode 2 with the message when one is configured, subcode 3 otherwise. Keeps the
   message, but departs from the SHOULD exactly when the operator configured something,
   and the peer cannot tell a removal from a shutdown.
3. Subcode 3 with the message as data. Violates RFC 9003 §2's MUST; a receiver would treat
   it as an error.

### Consequences

- `shutdown_message` now means the reason sent when the daemon stops (the coordinated
  shutdown, ADR-017). The README, `PeerConfig` docs, both `management.proto` copies and the
  `ironbgp-client` docs say so.
- An operator who wants to tell a peer why it is being removed has to do so out of band.
  Should that be needed, a per-call reason on `RemovePeer` would have to choose option 2
  for that call; nothing asks for it yet.


---

## ADR-025 — Originated routes share one attribute set per distinct value

**Date:** 2026-12-03  
**Status:** Accepted (related to #281's memory work)

### Context

A memory profile at 3M originated IPv4 routes with one eBGP peer, the deployment's shape,
found that every originated route carried its own `Arc<RareAttrs>` and community `Vec`:
about 208 bytes per route, 595 MiB in all, about 22% of the 1-peer RSS. All 3M routes
carried the same attributes. Received routes already share one `RareAttrs` per UPDATE, and
the Adj-RIB-In, Loc-RIB and Adj-RIB-Out copies of a route share it. Originated routes are
built one by one from management requests, so nothing shared them.

### Decision

1. **Where.** `DaemonState::originate_routes` and `originate_routes_v6` intern each route's
   `rare` before inserting it into the Loc-RIB. Every origination passes through them,
   whatever the caller (`OriginateRoute`, `OriginateRoutes`, tests), so the gRPC layer keeps
   only parsing. Received routes are not interned.
2. **What.** A `RareAttrsInterner` (`ironbgp-rib`), a hash set of `Arc<RareAttrs>`, owned
   by `DaemonState` and shared by both families (no `RareAttrs` field depends on the
   family). It is not in `RibSnapshot`, which readers clone: a clone would hold a second
   reference to every entry.
3. **Equality.** `RareAttrs` derives `Eq` and `Hash` (`UnknownAttribute` gains `Hash`), so
   both cover every field, including `next_hop_required`, which is never sent. Two routes
   share an allocation only when equal in all of them. List order counts: `[a, b]` and
   `[b, a]` are different attributes on the wire.
4. **Eviction.** The interner holds a strong reference. A sweep drops entries it alone
   references, and shrinks the table after a large release. After each origination or
   withdrawal batch it sweeps if it holds fewer than 1,024 entries, or once the routes
   originated and withdrawn since the last sweep reach the number of entries that sweep
   kept. Every originated route counts, with or without rare attributes: one with none
   (`rare` is `None`) may replace a route whose set is now unused. Only these four batch
   functions add, replace or remove originated routes; peer paths cannot, since no peer
   may have the unspecified address that keys them.
   So after any batch it holds fewer than 1,024 entries or fewer than twice the sets in use
   at the last sweep, and the sweep costs O(1) per route, amortized. A set still referenced
   elsewhere (a reader's snapshot, an Adj-RIB-Out the pump has not reached) is kept until a
   later sweep finds it unused.

### Options considered

- **Intern in the gRPC handler** (the profiling prototype). Smaller diff, but any other path
  that originates would miss it, and the prototype only reused the previous route's value.
- **`HashMap<value, Weak<RareAttrs>>`.** Frees the value when the last route goes, but a dead
  `Weak` still pins its 192-byte allocation and its map entry, so a sweep is needed anyway,
  and dead keys can no longer be compared.
- **Intern in `RouteBuilder` or the Loc-RIB.** Would reach received routes too; see the open
  question below.

### Consequences

- No wire or behaviour change. Updates are grouped by encoded attribute bytes and the
  Adj-RIB-Out compares routes by value, never by pointer, so sharing cannot change what is
  sent. A golden of the UPDATE bytes for a fixed set of originations, recorded before this
  change, still matches (`origination_interning_tests`).
- `Route::rare_mut` is copy-on-write, so a route whose attributes are changed later (export
  policy) copies them as before. The interner's own reference only means that a copy that
  would otherwise have been made in place is now made by `Arc::make_mut`.
- Persistence and replay are unchanged: originated routes are ephemeral and never stored.

### Open question: received routes

The same interner could serve received routes (a GoBGP-style path-attribute cache in the
UPDATE decoder or `AdjRibIn::insert`). That would share sets across UPDATEs and peers, but it
puts a lookup on the receive path and a peer could fill it with distinct sets, so it needs
its own bound and measurement. Not decided; the origination-only deployment does not need it.

---

## ADR-026 — A `retain` shutdown closes a Graceful Restart peer without "N" with no NOTIFICATION

**Date:** 2026-12-03  
**Status:** Accepted (issue #340). Amends ADR-017's `retain` policy for one kind of peer.

### Context

`shutdown_mode = "retain"` is for a planned restart: the kernel routes stay, and peers should
keep our routes for it. ADR-017 had `retain` send a plain Cease / Administrative Shutdown. A
peer that exchanged the RFC 8538 "N" bit keeps the routes after it (RFC 8538 §4), but one that
negotiated Graceful Restart without "N" does not: RFC 4724 §4, "the normal BGP procedures MUST
be followed when the TCP session terminates due to the sending or receiving of a BGP
NOTIFICATION message". For that peer `retain` was no gentler than `withdraw`.

### Decision

1. `ironbgp-session` gets `SessionCommand::StopForRestart(notification)`. By the OPENs of
   the last session to reach Established (as for `HardStop`; RFC 8538 §2), it either sends the
   NOTIFICATION as given or, where Graceful Restart was negotiated and "N" was not exchanged,
   closes the TCP connection **without any NOTIFICATION** (`FsmInput::CloseWithoutNotification`).
   "Negotiated" means our last Graceful Restart capability lists at least one family with a
   non-zero Restart Time and the peer's OPEN carries the capability.
2. `FsmInput::CloseWithoutNotification` is RFC 4271 §8.2.2's `ManualStop` (Event 2) without
   "sends the NOTIFICATION message with a Cease": every timer running in the state is stopped,
   the connection dropped, `SessionTerminated` reported from Established only, Idle, and no
   automatic restart.
3. `retain` uses `StopForRestart`. `withdraw` and `RemovePeer` are unchanged.

| `shutdown_mode` | GR peer with "N" | GR peer without "N" | peer without GR |
|---|---|---|---|
| `withdraw` | Hard Reset carrying Cease 6/2 (flushes) | Cease 6/2 (flushes) | Cease 6/2 (flushes) |
| `retain` | Cease 6/2 (retains, RFC 8538 §4) | no NOTIFICATION (retains, RFC 4724 §4.2) | Cease 6/2 (flushes) |

### Rationale

- RFC 4724 §4.2: "When the Receiving Speaker detects termination of the TCP session for a BGP
  session with a peer that has advertised the Graceful Restart Capability, it MUST retain the
  routes received from the peer for all the address families that were previously received in
  the Graceful Restart Capability and MUST mark them as stale routing information." §5 puts it
  in the FSM: on `TcpConnectionFails` (Event 18), "if ... the Graceful Restart Capability with
  one or more AFIs/SAFIs has been received for the session", the peer "retains all routes
  associated with this connection".
- RFC 8538 §4: with "N" exchanged a NOTIFICATION other than a Hard Reset already invokes the
  Receiving Speaker rules, so there the Cease, and with it the operator's RFC 9003 message, is
  kept.
- RFC 4486 §4 says a speaker that administratively shuts down a peering "SHOULD send" Cease /
  Administrative Shutdown. Here it is not sent, deliberately: sending it defeats the purpose of
  `retain` for exactly this peer, and RFC 4724 §4.2 itself closes a connection this way ("no
  NOTIFICATION message should be sent -- the previous TCP session is simply closed"). The cost
  is that this peer gets no shutdown message and logs a lost connection, not an administrative
  stop.
- The session decides, not the daemon, because only it knows what the connection it is
  closing negotiated, including after a reconnection the daemon has not yet seen.

### Consequences

- A Graceful Restart peer without "N" keeps our routes stale across a `retain` stop, until
  the session returns, the Restart Time this run advertised passes, or its stale timer fires.
  Shown with GoBGP (e2e `retain_shutdown_leaves_a_graceful_restart_peer_without_n_holding_our_routes_stale`,
  which fails against `main` before this change); not shown on the target router.
- That retention ends when the new process's session comes up with the Forwarding State bit
  clear (RFC 4724 §4.2): this change does not close the restart gap of #282.
- In `retain`, `SessionEvent::Retired` reports `NotOwed` for such a peer; the shutdown counts
  it clean once the connection is closed.

---

## ADR-027 — Opt-in Forwarding State bit after a planned restart

**Date:** 2026-12-04  
**Status:** **Accepted by the owner as opt-in and off by default** (issue #282, related, not
closed). Partially reverses ADR-019 decision 6 and `PERSISTENCE.md` "Not done: setting the F bit"
for one configuration. The answers from the router's operators are still open (below).

### Context

ADR-019 left a restart gap. With `shutdown_mode = "retain"` (ADR-026) a Graceful Restart router
keeps our blocks stale while the daemon is down and held for the replay. But the new process's
first OPEN has the Forwarding State (F) bit clear, and RFC 4724 §4.2 then has the router "MUST
immediately remove all the stale routes from the peer that it is retaining for that address
family". At 3M routes and one BIRD 3.4.1 receiver the router was short of the table for 6.84 s
in each of two runs; a throwaway build that forced F = 1 left a gap of 0 s (issue #282,
measurement of 2026-12-03).

**This design assumes the router flushes when F = 0.** That is what RFC 4724 §4.2 requires, and
RFC 8538 keeps the rule (§4: if the bit is not set "the relevant routes will be flushed").
GoBGP 4.5.0 was seen keeping stale routes until End-of-RIB with F = 0; that is one
implementation's behaviour, and nothing here or in the operator documentation relies on it.

### Decision

1. `[daemon] forwarding_state_after_restart` (bool, default `false`). When on, the first OPEN to
   each peer after a **planned restart** sets F for IPv4 and IPv6 unicast. Every other OPEN is
   unchanged: before this the first OPEN after any start had F = 0, and an OPEN that
   re-establishes a session this process already had has F = 1 (RFC 8538 §4); the R bit is still
   decided by `restarting` alone.
2. **Planned restarts only.** A planned restart is a stop on SIGTERM or SIGINT, with
   `shutdown_mode = "retain"` and the setting on, that ran its shutdown sequence. The stopping
   process records it in a file, `[daemon] planned_restart_record`, by default
   `<config file>.planned-restart`. Every start removes that file before
   any session exists, whether the setting is on or off, and believes it only if the removal
   succeeded. So:
   - a crash, a SIGKILL, an abandoned stop (a second signal), a `withdraw` stop or a stop with
     the setting off leaves no record, and the next first OPEN has F = 0;
   - a record serves at most one start, so a crash after that start is unplanned again;
   - a start that exits before any session has still removed the record, so the next start has
     F = 0;
   - **a start that cannot remove the record still starts, with F = 0, degraded** (the
     owner's decision, replacing an earlier refuse-to-start design). F is cleared before any
     OPEN and the start takes the normal cold-start path: the replay hold, then End-of-RIB.
     R is unaffected: R says the speaker restarted, F says forwarding was preserved, and a
     cleanup failure only removes the evidence for the second. The start reports
     `planned_restart_record_stuck` as degraded for its whole life, on `/readyz` and in
     `ironbgpd_health_degraded{reason}`, with the path, the removal error and the taint
     (below) in the detail and in a structured error log line.

     Refusing to start was rejected. It turns a cleanup failure into withdrawing everything
     the daemon originates, and blocks recovery. Starting with F = 0 has a cost: the router
     removes the routes it kept (RFC 4724 §4.2, "if the "Forwarding State" bit for a specific
     address family is not set in the newly received Graceful Restart Capability ... the
     Receiving Speaker MUST immediately remove all the stale routes from the peer that it is
     retaining for that address family"). So blocking can lapse until the replayed routes
     arrive. That is the same cost as a restart without the setting, and the daemon stays up to
     repair it;
   - **the intent: a record is evidence for the first start after its planned stop.** A start
     that could not remove the record is that first start, so a later start must not believe
     the record, including the one that finally removes it. The failing start must leave a
     trace that later starts see. It cannot write to the record's directory (that is what
     failed), so it changes the record file itself, which needs no directory permission:
     - it rewrites the file in place to `state = untrusted`, which needs write permission on
       the file. Only a record holding the line `state = planned`, which only the stop writes,
       is believed;
     - failing that, it sets the file's modification time to the epoch, which needs only
       ownership. That puts it past any Restart Time.

     So reuse is prevented when either the removal or one of the taints succeeds, and only
     then. Other mechanisms were considered:
     - a nonce or boot-id binding checked against "seen" state needs that state written
       somewhere;
     - a taint marker in a second directory needs a second location that is writable when
       the first is not, and none is guaranteed (the FIB journal and the sidecar default to the
       configuration's directory, which is often the read-only one);
     - comparing with evidence of a later start needs a write the daemon does not otherwise
       make at each start.

     When neither removal nor taint works, reuse is not prevented: see "Accepted limitation"
     below;
   - a record is also believed only if it is no older than the Restart Time this configuration
     advertises (from its modification time; a time in the future is not believed). RFC 4724
     §4.2: "If the session does not get re-established within the "Restart Time" that the peer
     advertised previously, the Receiving Speaker MUST delete all the stale routes from the
     peer that it is retaining." So an older record could not preserve anything. This bounds,
     for example, a planned stop followed by days down.

   - **the removal is made durable before the record is believed**: after the unlink, the
     record's directory is flushed, as the stop's write is. Otherwise, after a power loss once
     sessions are open, the record could reappear and be believed by a start after an unplanned
     stop. A flush that fails gives F = 0 and `planned_restart_record_not_durable`, degraded;
   - **nothing at the record's path is followed.** The path may be in a directory others can
     write. The start checks it without following it (`lstat`) and opens it with `O_NOFOLLOW`,
     continuing only if the opened descriptor is a regular file (`fstat`). The taint truncates and
     backdates only through such a descriptor, never through the name. A symlink, a directory or
     anything else that is not a regular file is not a record: it is left untouched, F = 0, and
     the start reports `planned_restart_record_not_a_file`, degraded, whatever the setting.
     `ironbgpd check` warns on a record path that is a symlink. The stop's write and the
     startup probe already never follow one: they unlink the temporary name, create it with
     `O_EXCL`, and rename over the record's name.

   Errors fall to the old behaviour, F = 0, except in the accepted limitation below.
3. **Validation refuses the setting** (`ironbgpd check` and startup alike, ADR-015) unless
   all of the following hold, with one error for each that does not:
   - `graceful_restart_time > 0`, or no family is listed and there is no bit to set;
   - `replay_timeout > 0`, so that End-of-RIB follows the controller's replay (below);
   - `replay_timeout` below the advertised (clamped) Restart Time: the hold alone must fit inside
     the router's reconnection deadline. Without the setting this is still only a warning;
   - `fib_install = false`;
   - `shutdown_mode = "retain"`.
4. End-of-RIB ordering is unchanged and is what makes the bit safe. The replay hold (ADR-019)
   starts no session before `CompleteReplay` or `replay_timeout`. Each session's initial update
   is the whole Adj-RIB-Out, and End-of-RIB is sent once every prefix of it has been sent
   (`outbound_queue.rs`, "End-of-RIB"). So at the router, End-of-RIB follows the replayed set,
   and its §4.2 sweep removes exactly the blocks the controller did not replay.
   *Amended by ADR-062:* this held only for a replay completed before `replay_timeout`. A
   timeout release sent End-of-RIB after a partial set, and the sweep removed the blocks not
   yet replayed. End-of-RIB now waits for `CompleteReplay` whatever started the session.

### Rationale

**The clauses**, re-read from rfc-editor.org on 2026-12-04. RFC 4724 is updated only by RFC 8538
(rfc-editor.org metadata), which does not change the clauses below except where noted.

- RFC 4724 §3 defines the bit: "the Forwarding State (F) bit, which can be used to indicate
  whether the forwarding state for routes that were advertised with the given AFI and SAFI has
  indeed been preserved during the previous BGP restart. When set (value 1), the bit indicates
  that the forwarding state has been preserved."
- RFC 4724 §4.1: "Unless allowed via configuration, the "Forwarding State" bit for an address
  family in the capability can be set only if the forwarding state has indeed been preserved for
  that address family during the restart."
- RFC 4724 §4.1: "If one wants to apply graceful restart only when the restart is planned (as
  opposed to both planned and unplanned restart), then one way to accomplish this would be to set
  the Forwarding State bit to 1 after a planned restart, and to 0 in all other cases." Decision 2
  is this sentence.
- RFC 4724 §4.2: once re-established with F clear the receiver "MUST immediately remove all the
  stale routes"; with F set it "MUST replace the stale routes by the routing updates received from
  the peer. Once the End-of-RIB marker for an address family is received from the peer, it MUST
  immediately remove any routes from the peer that are still marked as stale for that address
  family." And: "If the session does not get re-established within the "Restart Time" that the
  peer advertised previously, the Receiving Speaker MUST delete all the stale routes".
- RFC 4724 §4: "The End-of-RIB marker MUST be sent by a BGP speaker to its peer once it completes
  the initial routing update". Decision 4.
- RFC 8538 §4: "Once the session is re-established, both BGP speakers SHOULD set their Forwarding
  State bit to 1. If the Forwarding State bit is not set, then, according to the procedures in
  Section 4.2 of [RFC4724], the relevant routes will be flushed". This SHOULD is about sessions
  where "N" was exchanged and a NOTIFICATION other than Hard Reset ended the session.
  **"N" is not a prerequisite for this setting**: it matters only where a NOTIFICATION ends the
  session, and only if both peers sent it (RFC 8538 §§2–4). After a `retain` stop a router with
  "N" exchanged retains through the Cease (RFC 8538 §4), and one without "N" retains because no
  NOTIFICATION is sent (RFC 4724 §4.2, ADR-026). Either way the F bit is what decides the flush.
- RFC 8538 §4.1 makes the receiver's stale timer mandatory, suggested default 180 s: a second
  deadline, independent of the Restart Time.

**Why an origination-only speaker with `fib_install = false` may set the bit.** §3 speaks of "the
forwarding state for routes that were advertised". For a router that is its own FIB: the entries
that carry traffic for those routes through it. ironbgpd with `fib_install = false` programs
no forwarding state at all. The host's forwarding table is not written by BGP, so a restart of
the daemon neither removes nor changes anything in it, and the traffic for the advertised blocks
is forwarded (or discarded) by the router and by whatever the next hops name, none of which
depends on the daemon process. In that reading the forwarding state for the advertised routes
is unchanged by the restart, so "has indeed been preserved" is literally true.

**The weakness, stated plainly.** That reading is an interpretation. RFC 4724 was written for a
speaker whose forwarding plane outlives its control plane; a speaker that forwards nothing makes
the claim vacuously true rather than demonstrated. The bit also carries a second meaning to the
receiver: "keep my old routes until my End-of-RIB", which is a statement about the **control
plane** (the old routes are still what I mean to advertise), and a daemon that lost its
originated routes on restart cannot know that until the controller has replayed. This decision
relies on §4.1's "Unless allowed via configuration" for that part, and on decision 4 to make it
true by the time it matters: End-of-RIB is sent only after the replay, so the routes the router
keeps until then are exactly those the controller is about to confirm, and the sweep removes the
rest. Where the advertised next hops are this host and the router forwards to it, or a block's
meaning depends on anything that runs only with the daemon, the claim is false, and no check
here can detect it. **So this is a deliberate, opt-in deviation from the default rule of §4.1,
permitted by its configuration clause, for an operator who has confirmed those conditions.**

**Why planned restarts only.** The §4.1 sentence above names this split. After a crash the same
forwarding argument holds, but the stop was not chosen: nothing ensured the controller is ready
to replay, and the restart may repeat. With F = 0 after a crash the router flushes at
reconnection, which bounds how long a block withdrawn during the outage can stay (below). Whether
crashes should also set the bit is an **open question for the owner**, pending the router team.
This does not mean blocks vanish at once after a crash: a Graceful Restart router keeps them
stale until the session returns, the Restart Time passes or its stale timer fires (the
obsolete-block bound below, F = 0 column).

### The two bounds

Times are measured from the stop (for a crash, from when the router detects it):

- `D` downtime, `S` startup to ready, `P` replay until `CompleteReplay` (at most `replay_timeout`,
  then release with what was sent), `C` connect retries and session establishment, so the
  session is back at `R = D + S + P + C`;
- `U` from Established until a block's UPDATE is processed at the router, and `E` until
  End-of-RIB is (`U ≤ E` for a block in the initial update);
- `RT` the Restart Time the stopped process advertised, capped by any local limit at the router;
  `ST` the router's stale timer. When each starts is router-specific (an operator question).

| | Planned, setting on (F = 1) | Setting off, or a crash (F = 0) | `withdraw`, or no Graceful Restart |
|---|---|---|---|
| Longest a wanted block is missing | **0** if `R < RT` and `R + E < ST`; otherwise from `min(RT, ST)` to `R + U`. A block replayed only after a timeout release: from `R + E` to its UPDATE | from `R` to `R + U` (≈ `U`); if `R ≥ RT`, from `RT` | from the stop to `R + U` |
| Longest an obsolete block (withdrawn while down) lingers | `min(R + E, ST)` if `R < RT`, else `min(RT, ST)` | `min(R, RT, ST)` | 0 (withdrawn at the stop) |

So the setting trades a shorter missing interval for a longer obsolete one: by `E`, the time
the initial update takes, at most `ST`. A longer `RT` or `ST` lengthens both the window in which
the restart can succeed and how long an obsolete block can stay.

Measured with BIRD 3.4.1 (2026-12-04; details in `PERSISTENCE.md`). At 3M routes, one receiver,
2 runs each: the setting on never left the receiver short (minimum 3,000,000); off, with `retain`,
it fell to 0 and was short for 6.63 and 8.25 s. With three blocks and 2 s down, the block withdrawn
while down was gone 2.50 s after the stop with the setting (End-of-RIB) and 2.48 s without (the
flush), and BIRD logged no removal of a wanted block only with the setting after a planned stop.

**The budget.** `D + S + P + C` must fit comfortably inside `RT` (validation refuses
`replay_timeout ≥ RT` with the setting on, but cannot know `D`, `S` or `C`), and `R + E` inside
`ST`. The operator questions are in `PILOT_RUNBOOK.md` section 6.

### Alternatives

- **Persist the originated set and re-advertise it at startup** (issue #282 option b): a second
  owner of origination state, older than the controller's intent; with F = 0 the flush still
  happens. Rejected.
- **Hold End-of-RIB alone** (option c): already done by the replay hold; without F = 1 the flush
  happens at the OPEN, before End-of-RIB.
- **Accept and document the gap** (option d): what the setting's default keeps.
- **Longer stale timers** extend survival only by also extending how long obsolete blocks stay.
  For stronger continuity the preferred direction is **two speakers fed the same authoritative
  state, withdrawals included** (#285), so that a restart of one is covered by the other. Not
  implemented here.

### Accepted limitation: a record that can be neither removed nor tainted

Accepted by the owner. It is recorded here and as an operational boundary in
`PRODUCTION_READINESS.md` (PR-7).

- **Condition.** A start finds a record and can neither remove it nor taint it: a read-only
  filesystem, or a file the daemon neither owns nor can write. That start runs with F = 0 and
  reports `planned_restart_record_stuck` with "NOT tainted" in the detail. A later start that
  *can* remove the record, while it is still within the Restart Time, believes it and sets F = 1
  on its first OPEN.
- **Consequence.** That F = 1 is false. It tells the router that forwarding state was preserved
  across a restart that was not the planned one. The routes the router then keeps as stale are
  those of the process in between, which ended without a planned stop. Their next hops may no
  longer forward. The result can be a **temporary forwarding blackhole**, not only obsolete
  blocks staying too long.
- **Duration.** The Restart Time bounds only how long a record is *accepted*. It does not bound
  the disruption that follows. Once the session is back, the router keeps the stale routes until
  updates replace them, until our End-of-RIB, or until its stale-route timer, whichever comes
  first. RFC 4724 §4.2: "The Receiving Speaker MUST replace the stale routes by the routing
  updates received from the peer. Once the End-of-RIB marker for an address family is received
  from the peer, it MUST immediately remove any routes from the peer that are still marked as
  stale for that address family. To put an upper bound on the amount of time a router retains
  the stale routes, an implementation MAY support a (configurable) timer that imposes this upper
  bound." RFC 8538 §4.1 changes that MAY to "MUST support a (configurable) timer, called the
  "stale timer"", default 180 s, which "MAY provide the option to disable the timer". So the
  timer may be absent (a router following only RFC 4724) or disabled. The disruption then lasts
  until our updates and End-of-RIB arrive: the replay hold plus the initial update, normally,
  and longer if the controller does not replay.
- **Why a second writable location was not required.** None is guaranteed. The FIB journal
  and the sidecar default to the configuration's directory, which is often the read-only one.
  A runtime directory does not survive a reboot. Requiring one would add a configuration
  dependency for a case that needs a read-only filesystem or broken ownership, and that already
  raises an alarm.
- **Mitigation.** It needs an operator to act. On `planned_restart_record_stuck` with "NOT
  tainted", delete the record before the next start, or turn the setting off until it is gone
  (`PILOT_RUNBOOK.md` section 5).

### Consequences

- With the setting off, behaviour is unchanged, except that every start removes a stale
  record if one exists.
- The record's path, and its temporary file, may not be the configuration file, the sidecar or
  the FIB journal, or their temporary files. This is checked on resolved paths (relative paths,
  `..` and symlinked directories followed), and with the setting off too, since every start
  removes the record whatever the setting.
- A record directory the daemon cannot write makes the setting a no-op. That is reported at
  startup, but it is not refused, because the fallback is F = 0 and refusing would stop all
  origination. Specifically: a validation warning, a WARN, and
  `planned_restart_record_unwritable` as degraded on `/readyz` and the metrics. A record path
  shared with another file is refused.
- The router must be a Graceful Restart helper that reads the bit, and accept our Restart Time;
  neither is verified on the target router.
- Open questions for the owner and the router's operators: should a crash also set the bit; does
  the router honour F (flushing at F = 0); its local restart-time cap and stale timer and when
  each starts; whether the advertised next hops forward without this host.
- Evidence: `crates/ironbgpd/tests/forwarding_state_after_restart.rs` (the bit on the wire after a
  planned stop, a crash, a crash after a planned restart, and with the setting off; End-of-RIB
  after exactly the replayed set); `tools/ironbgp-e2e/tests/forwarding_state_bird.rs` (BIRD
  receives F set after a planned restart with the setting, keeps the blocks and ends the restart
  at End-of-RIB; it receives F clear without the setting or after a crash and ends the restart at
  establishment, before End-of-RIB; the withdrawn block goes by End-of-RIB); unit tests for the
  encoding and each refusal.

## ADR-028 — RTR: a contradictory record ends the session, and the resume point is the last completed serial

**Date:** 2026-12-04  
**Status:** Accepted (issue #92).

### Context

RFC 8210 §5.6 (RFC 6810 §5.6 for version 0): "Should the router client receive an IPvX PDU with a
{Prefix, Len, Max-Len, ASN} identical to one it already has active, it SHOULD raise a Duplicate
Announcement Received error." §12 defines that as code 7 and the withdrawal of a record the
receiver does not hold as code 6, both fatal. The client deduplicated the first and ignored the
second, so a router and cache that disagreed about the data carried on as if they agreed. The
duplicate rule is a SHOULD; departing from it needs a reason.

### Decision

1. Follow it. A duplicate announcement (code 7) or unknown withdrawal (code 6) is answered with an
   Error Report carrying the PDU, the session is dropped, and nothing of that transfer is
   published. A withdrawal in a Reset Query response of a record that response announced breaks
   §5.5 ("MUST have the value 1 (announce)") and has no code of its own: code 0.
2. "Active" means: for a Reset Query response, the records of that response so far; for a Serial
   Query response, the installed set as changed by the response so far.
3. **Resume policy.** A Serial Query always names the serial of the last *completed* transfer,
   and records staged by an unfinished one are discarded. A replay of the same changes is judged
   against the same set as the first attempt, so recovery cannot produce a false duplicate.
4. After a conflict the completed data stays in use and the serial is forgotten: the next query
   is a Reset Query (§8.1, for a router that "fears that it has otherwise lost its way"). The same
   Serial Query would draw the same change set.
5. An update whose base data expired or was flushed while it was in flight is not judged. It was
   relative to a table that is gone, and it is discarded and replaced by a full load.

### Consequences

- A cache that persistently serves a duplicate cannot update the router. The last completed data is
  used until its Expire Interval runs out, then every route is `NotFound`; a cache that does so
  from the start never provides any data. `status().last_error` and the log name the record, and
  attempts are spaced by the Retry Interval.
- Routinator and StayRTR deduplicate before serving (source read 2026-12-04; StayRTR 0.5.0 shipped a
  bug that served one record twice, its issue 93). Other validators were not checked, and no live
  validator was run against this change.
- Two PDUs that differ only in address bits beyond the Prefix Length are one record (RFC 6811 §2),
  so announcing both is a duplicate.
- An update is staged as its net change set: one entry per distinct record, one installed-table
  lookup per Prefix PDU. Applying 20 000 changes to a 500 000-record table held the write locks for
  2.7–3.0 ms on an M2 Max, against 2.0–2.8 ms for the previous ordered list (three runs each, on a
  loaded machine); staging them took about 1.8 ms outside the write locks. Full-load sync time did
  not measurably change.
- Router Keys are decoded and discarded, so codes 6 and 7 do not apply to them here.

### Alternative rejected

Keep deduplicating and only log. It ignores a SHOULD for no gain with the validators checked, and
leaves it unknown which of two announcements a later single withdrawal was meant to leave behind.

---

## ADR-029 — RTR: deadlines on a silent cache, and timers that outlive the connection

**Date:** 2026-12-04  
**Status:** Accepted (issue #93).

### Context

A connection attempt that never completed, a query that was never answered and an answer that
stopped part way through were all waited on forever. The data still expired on time, but the client
never left that cache to try again. Separately, the intervals a cache advertised were dropped with
the connection, so the retry after a lost connection used the configured Retry Interval. RFC 8210
§6: "The router SHOULD NOT retry sooner than indicated by this parameter. ... Countdown for this
timer starts upon failure of the query and restarts after each subsequent failure until a query
succeeds."

RFC 8210 and RFC 6810 set no time limit on a response. The deadlines below are this project's.

### Decision

1. A connection attempt has 30 s (`RtrConfig::connect_timeout`).
2. A query has 60 s without progress (`response_timeout`). Progress is a complete PDU of the answer,
   so a large load that keeps arriving has no total limit. A Serial Notify may arrive at any time
   (§5.2) and is not progress; the allowance is also checked after each one, so a cache that never
   pauses cannot outrun it.
3. Between queries there is no deadline: silence is normal until the Refresh Interval.
4. A timeout drops the connection without an Error Report (no received PDU is at fault), keeps the
   completed data and the serial, and is a failed query for the Retry Interval.
5. The intervals learned from the last completed version 1 sync stay in force across connections.
   Before the first, and after a version 0 sync, which carries none, the configured ones apply.
   The wait after any lost connection is that Retry Interval, including one lost while idle.
6. A cache that answers a version 1 resume at version 0 is still reconnected to at once: §6 says a
   protocol version mismatch overrides the interval ("MAY send the first Serial Query or Reset
   Query immediately").
7. Configured intervals and timeouts are held to their supported ranges at spawn, with a warning,
   so a zero cannot become a busy loop. `RtrConfig::validate` still reports them as errors.

### Consequences

- A cache that takes more than 60 s to produce the first PDU of an answer, or pauses that long
  inside one, needs a larger `response_timeout`. `ironbgpd` does not expose either timeout; it
  uses the defaults. No live validator was run against this change.
- There is no limit on the total length of an answer. A cache that keeps sending distinct records
  and never sends End of Data is not stopped by these deadlines. (ADR-077 bounds the records an
  answer may stage instead.)
- A cache may advertise a Retry Interval of up to 2 h, and it is now honoured after a lost
  connection too. If its Expire Interval is not longer, which §6 requires of it, the data expires
  before the retry. The one downgrade left waiting is a cache that rejects version 1 outright and
  then closes: the override above is a MAY.
- The response deadline is armed only for reads from the socket, not for PDUs already received. A
  10 000-record full load still got slower: best of 101 runs 2.24–2.30 ms against 2.10–2.15 ms
  without deadlines (three alternating runs each, M2 Max, loaded machine).

### Alternative rejected

A limit on the whole exchange. No value suits both a small cache over a fast link and a full table
over a slow one, and a load cut off for being large would be cut off again on every retry.

---

## ADR-030 — An incorrect multiprotocol attribute resets the session

**Date:** 2026-12-04  
**Status:** Accepted (issue #353).

### Context

RFC 7606 §3(j) allows treat-as-withdraw only when the NLRI and any `MP_REACH_NLRI` /
`MP_UNREACH_NLRI` were successfully parsed. Otherwise "the "session reset" approach (or the
"AFI/SAFI disable" approach) MUST be followed", and §7.11 says the same of an unexpected
next-hop length. The RFC leaves the choice between the two.

### Decision

1. Reset the session, with UPDATE Message Error / Optional Attribute Error and the attribute
   as Data (RFC 4760 §7, RFC 4271 §6.3).
2. Judge the next hop and NLRI only for the families whose encodings are implemented
   (AFI 1 and 2, SAFI 1 and 2). For another family the attribute does not reset the session:
   nothing of that family is ever installed, so there is no route to protect, and its
   encoding being unknown here is not evidence that the peer is wrong. Framing and attribute
   flags are common to every family and are judged for all.

### Why not AFI/SAFI disable

It would keep the other families up, but needs per-family state in the session and the RIB:
remove that family's routes from this peer, ignore its later UPDATEs until the session
restarts, stop advertising to it, and decide how this interacts with Graceful Restart,
Route Refresh and End-of-RIB. RFC 4760 §7 also permits ending the session, and a reset
reuses a path that is already tested.

### Consequences

* One broken IPv6 attribute also takes down the IPv4 routes of that session.
* A peer that sends the same attribute after every reconnect makes the session cycle,
  paced by the IdleHoldTimer (ADR-023).
* Where Graceful Restart with the RFC 8538 "N" bit was negotiated, routes may be retained
  across the reset, as after any other error NOTIFICATION.
* AFI/SAFI disable can be added later without changing which UPDATEs are judged incorrect:
  `MpAttrError` already separates the verdict from the reaction.

---

## ADR-031 — Coverage reports the product and the test tooling separately

**Date:** 2026-12-04  
**Status:** Accepted

### Context

Codecov reported one number for the whole workspace. Adding the soak harness and the
head-to-head benchmark tooling to `ironbgp-loadtest` lowered it from about 98% to about
92%, although coverage of the daemon and its libraries did not drop (about 97%). The
coverage job also ran only on `main`, so a PR showed no coverage of the lines it changed.

### Decision

1. `codecov.yml` defines two components: **product** (the daemon, the CLI and the library
   crates) and **tooling** (`ironbgp-e2e`, `-fuzz`, `-loadtest`, `-mrt`, `-stress`).
   Tooling coverage is still uploaded and shown; it is not ignored.
2. The headline `codecov/project` status covers product paths only. A separate
   `codecov/project/tooling` status is informational. The README badge still shows the
   whole workspace; switch it to `badge.svg?component=product` once Codecov reports the
   product component for `main` (until then that badge reads "unknown").
3. The coverage job runs on pull requests, and `codecov/patch` reports coverage of the
   changed lines. It is informational: it always passes.

### Why patch coverage is informational

* Coverage measures which lines ran, not whether a test checks the right outcome
  (ENGINEERING_PRINCIPLES.md, "Validate the tests and their oracles"). A hard gate invites
  tests written to touch lines rather than to check behavior.
* Some changed lines can't be run in a unit test (binary `main`, real-terminal paths,
  Linux-only kernel calls; see TESTING.md). A blocking gate would need exclusions or
  overrides for those.
* With `target: auto`, the bar is the base commit's whole-workspace coverage. While the
  tooling crates sit far below the product crates, that bar is not a meaningful threshold
  for either.

The number is shown on every PR, so a reviewer can ask about untested changes. Making it
blocking later is a one-line change once a target has been chosen from observed values.

### Consequences

* Each PR runs the coverage job (about ten minutes, in parallel with the other jobs).
* A new workspace crate must be added to one of the two path lists in `codecov.yml`, or it
  counts toward neither component nor the headline status.
* In the negative controls Codecov did not post any `codecov/project` status. Its pricing
  page lists project coverage only on the Pro plan, which is the likely reason. The controls
  on #416 confirmed that components and the informational patch status work, and that the
  product component dropped from 96.90% to 94.27% when untested product code was added,
  but no project status was posted to pass or fail. The status configuration takes effect
  only on a plan that includes project coverage.

---

## ADR-032 — A dead session task is a lost connection, and is replaced after a backoff

**Date:** 2026-12-04  
**Status:** Accepted (issue #223)

### Context

A peer's session task can end without being retired: it panics, or returns where it
should not. Before this decision the daemon only noticed (`peer_session_task_dead`,
issue #235): the peer stayed registered with every route it had sent, the peer was
still treated as having been sent what its Adj-RIB-Out held, and no session was started
until `RemovePeer`. For an origination-only deployment that means the blocks stop
changing and nothing recovers by itself.

When the task dies its socket is dropped without a NOTIFICATION. To the peer, that is a
TCP connection that closed. To this daemon, it is the same: RFC 4271 §8.2.2 Event 18
(`TcpConnectionFails`) in Established, where the local system "deletes all routes
associated with this connection".

### Decision

1. **Routes: the same teardown as a lost connection.** If the session was Established,
   the event loop runs `handle_session_terminated` with `TerminationReason::Unclean`,
   the path a connection that drops without a NOTIFICATION takes. That includes Graceful
   Restart. RFC 4724 §4.2: "When the Receiving Speaker detects termination of the TCP
   session for a BGP session with a peer that has advertised the Graceful Restart
   Capability, it MUST retain the routes received from the peer for all the address
   families that were previously received in the Graceful Restart Capability and MUST
   mark them as stale routing information." RFC 8538 §1 gives the same reasoning for a
   reset this side chooses: "When a BGP session is reset, both speakers operate as
   "Receiving Speakers" according to [RFC4724], meaning they retain each other's routes",
   so that the speaker can "continue forwarding while the BGP speaker restarts the session
   to handle errors detected in BGP".

   Retention is honest here. Graceful Restart protects the *peer's* routes against a
   break in the session, and the peer did not fail: its forwarding is unaffected, which
   is the case retention is meant for. What the peer had sent was applied by the event
   loop, not by the dead task, so the Adj-RIB-In is exactly what the peer advertised up
   to the last UPDATE the session forwarded; anything lost in flight is lost as on a
   dropped connection, and the replacement session's End-of-RIB sweeps it (§4.2). The
   retention is bounded as for any loss: by the Restart Time the peer advertised, by
   RFC 8538 §4.1's stale timer, and without the "N" bit by deleting still-stale routes on
   a further loss. The peer sees a TCP close without a NOTIFICATION and may retain this
   daemon's routes in turn, which is what it would do for any unplanned loss.

   If the session was not Established there is nothing to tear down: any earlier session
   has already reported its end. A Graceful Restart window that is open stays open with
   its original deadline (as in issue #218).

2. **Adj-RIB-Out.** The non-GR teardown resets the peer's Adj-RIB-Out, as after any
   loss; with GR the replacement's `Established` resets it. Either way the replacement
   session is sent the whole table.

3. **Restart: the command processor spawns a replacement.** It owns session spawning
   (`AddPeer`), so it is the one place a peer's session is created; the event loop only
   schedules. The replacement is built from the peer's configuration as `AddPeer` builds
   one (`peer_session`), with the Graceful Restart bits that `AddPeer` would use for a
   peer this process has been Established with. It is not started while the startup
   gate holds sessions or a maximum-prefix hold-down is in force: whatever releases those
   starts it, as it would the original. That is decided when its command sender is
   installed, under the state write lock that releasing a hold also takes, not when it
   is built: a hold that expired in between would otherwise find no sender and leave the
   replacement stopped for good (review of #419).

4. **Backoff.** The delay is 1 s after the first death, doubling with each death in a
   row up to 5 min. A death more than 10 min after the previous one starts a new run.
   So a session that panics on every restart is replaced at most a dozen times an hour
   once the cap is reached, and never in a loop.

5. **Reporting.** The existing machinery, unchanged in shape: the death is counted in
   `ironbgpd_task_failures_total{task="peer_session"}`, the peer is listed in the
   degraded reason `peer_session_task_dead` (`/readyz` stays ready; the reason is
   optional) until its replacement is Established or the peer is removed, and each
   replacement is counted in `ironbgpd_task_restarts_total{task="peer_session"}`.
   Each death is logged at error level with its count in the run and the delay.

Rejected:

- **Flushing the peer's routes even with Graceful Restart** ("a panic is not a planned
  restart"). RFC 4724 §4.2 does not depend on why the connection ended, and the peer
  cannot be told otherwise: there is no NOTIFICATION, so the Hard Reset that RFC 8538
  provides for a full reset cannot be sent. Flushing would make a local fault cost the
  peer's routes, which GR exists to prevent, while the peer keeps ours.
- **Restarting from the event loop.** It cannot spawn sessions; giving it the spawner
  would create a second place sessions are made.
- **Giving up after N deaths.** The deployment needs the session back; the capped
  backoff bounds the cost, and the degraded reason and counters make a crash loop
  visible.
- **Clearing the degraded reason when the replacement is spawned.** The fault is
  recovered only once the replacement is Established; a peer that never comes back stays
  reported.

### Consequences

- A session that dies is withdrawn from (or retained for) the other peers within one
  event, and is back after about 1 s plus its handshake.
- A peer that never re-establishes after its task died stays degraded until
  `RemovePeer`.
- A session that had stopped retrying under RFC 4486 §4 (ADR-023) and then dies is
  started again by its replacement, as `StartPeer` would. The bound is per session task;
  the backoff here is the bound across them.
- The death of the forwarding task that relays a session's events (not the session
  task) is not covered: it holds no state and has no code path that can panic, so it is
  not supervised.

---

## ADR-033 — Whole-table management reads walk the RIB in chunks, without a held snapshot

**Date:** 2026-12-04  
**Status:** Accepted (issue #107).

### Context

The daemon keeps both Loc-RIBs in an `Arc<RibSnapshot>` and changes them with
`Arc::make_mut`. A handler that clones the `Arc` can read the table without the lock, but
while that clone lives, the next write copies both Loc-RIBs under the write lock. `ListRoutes`,
`WatchRoutes` and `ListOriginatedRoutes` with `page_size = 0` held such a clone while they
walked the whole table. At 3M routes the copy takes 0.47–0.54 s
(`lock_hold_survey_originated`), and the write that pays for it is whatever comes next:
in the deployment profile, a block.

### Decision

1. Those listings, and the pages of a paginated `ListRoutes` or `ListOriginatedRoutes`,
   read the table 2,048 entries per hold of the read lock, whatever `page_size` asks for.
   One reader, `read_in_chunks`, takes every such hold. It releases the guard, grows the
   result and yields between chunks. Each chunk resumes after the last entry read. No
   clone of the snapshot is kept across a listing. Writes go between chunks and change the
   RIB in place.
2. `GetBestRoute` and `ListCandidates` read under the guard rather than from a clone.
3. A listing is no longer one atomic view of the table. A prefix changed while the listing
   runs appears as it was when its chunk was read, and one removed before its chunk is
   absent. No prefix appears twice.
4. Pagination keeps its guarantees across pages and across the chunks of a page:
   - pages follow the listing's order: prefix string for `ListRoutes`, address (IPv4,
     then IPv6) for `ListOriginatedRoutes`;
   - the page token is the last prefix returned, and the next page starts at the first
     prefix after it, whether or not the token's prefix still exists;
   - a prefix present for the whole listing appears in exactly one page;
   - a prefix added or removed meanwhile may or may not appear, at most once.

   Tests in `grpc_listing_tests.rs` check this while another thread adds and removes
   prefixes interleaved with the listed ones.

### Consequences

* A block's hold no longer depends on whether a client is reading the table.
* `WatchRoutes` subscribes before it reads, so every change made during the read is also in
  the live stream that follows `EndInitial`. A subscriber that applies events in order ends
  with the current table, as before. Its initial snapshot may already include some of those
  changes, so the same change can be reported twice.
  (Superseded by ADR-083: the snapshot now leaves out prefixes changed since the
  subscription, which follow `EndInitial` with their state then, once each.)
* A paged `ListRoutes` call reads every key to sort by prefix string, then converts its page
  a chunk per hold. A route removed in between is left out of the page.
* Other users of `snapshot()` that keep the clone only while the read guard is held (route
  refresh, metrics) never overlap a write and are unchanged.

### Alternative rejected

A persistent (structurally shared) map for the Loc-RIB would make the copy cheap and keep
listings atomic, but changes the RIB's core data structure and its memory profile at 3M
routes. Chunked reads fix the hold with a change confined to the handlers.

---

## ADR-034 — A kernel routing-table change re-runs selection only where a next hop resolves differently, in bounded holds

**Date:** 2026-12-04  
**Status:** Accepted (issue #421, part of #107)

### Context

Every Linux daemon tracks the kernel table next hops resolve against, whether or not it
installs routes. Each change to that table woke `on_fib_change`, which re-ran best-path
selection for every Loc-RIB prefix (`LocRib::recompute_all`) in one hold of the state
write lock: 1.7–2.2 s at 3M originated routes, for any route change on the host, even
one no next hop resolves through. A block made meanwhile waited for all of it; the
steady-state budget is a p99 of 100 ms.

RFC 4271 §9.1.2 says what has to happen: "If either the immediate next-hop or the IGP
cost to the NEXT_HOP (where the NEXT_HOP is resolved through an IGP route) changes,
Phase 2 Route Selection MUST be performed again", and a route whose NEXT_HOP "is not
resolvable, or [...] would become unresolvable if the route was installed in the routing
table [...] MUST be excluded from the Phase 2 decision function". Selection for a prefix
reads nothing about the kernel table except its candidates' next hops, so a change that
does not alter how any of those resolve owes it nothing. None of the RFCs that update
RFC 4271 (4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212, 8654, 9072, 9687, 9774)
amends §9.1.2 or §9.1.2.1.

Originated routes are not exempt: their `NEXT_HOP` comes from the request (ADR-018) and
is resolved like any other, so in the origination-only profile every route depends on
the one or few next hops the controller uses.

### Decision

1. **What a next hop's answers depend on.** `NextHopOracle` gains two optional methods:
   - `generation()`: a counter that never falls and is raised by every change that can
     alter an answer, before that answer can be read. The kernel snapshot raises it under
     its own write lock, together with the change, exactly when it signals the change.
   - `resolution_token(next_hop)`: a value, compared for equality only, that covers
     everything the oracle's answers about the next hop depend on except the
     destination. For the daemon's oracle: the reachability and metric lookups and the
     full resolution (resolving route's length, table and metric, whether it is
     attached, the immediate next hop) of each address the next hop carries. The
     immediate next hop is included because §9.1.2 asks for selection to run again when
     it changes, even though selection's result cannot change with it.
2. **Index.** The Loc-RIB keeps, per next hop, the set of prefixes with a candidate
   through it, maintained where candidates are inserted, replaced and removed, and the
   token of each next hop as of the last re-resolution. A prefix is in a next hop's set
   exactly while one of its candidates uses it, so an insert through a next hop another
   candidate of the prefix already uses leaves the set alone (#522: inserting it anyway
   cost about 10 % of the daemon's CPU taking in eight full tables).
3. **Re-resolution.** On a kernel change, `reresolve` reads one token per distinct next
   hop and queues the dependents of every next hop whose token changed. It evaluates
   nothing. A next hop that changes again while its dependents are being walked starts
   its walk again.
4. **Changes undone before they are seen.** An evaluation made at a generation other
   than the one the tokens were read at (a block between a change and its notification)
   marks its prefix dirty, and the next re-resolution owes it a re-run. Without this, a
   change undone before the next re-resolution would leave the token as cached and the
   prefix as evaluated in between. For the same reason a token is cached only if it was
   read with no change in between at the generation the cache describes (the first
   read sets it); a token read at any other generation is cached as unknown, so the
   next re-resolution queues its next hop.
5. **Bounded holds.** The owed prefixes are re-run one at a time against the live oracle
   and candidates, at most 4,096 or 2 ms per hold (the outbound walk's bound,
   ADR-022), and what changed is programmed and propagated in the same hold. The event
   loop takes the next step through an always-ready `select!` branch while work is
   owed, so session events, timers and management writes interleave, and a loop that
   replaces another picks the work up.
6. **Oracles that cannot tell.** An oracle without a generation (test oracles, any
   future one) re-runs every prefix with a next hop on every change, still paged.

Rejected:

- **Paging the whole recompute without an index** (the issue's alternative): it bounds
  the holds but still re-runs 3M prefixes for a change that touches none of them, and
  keeps the daemon busy for seconds after every host route change.
- **Indexing by the kernel prefix that changed**, from netlink: it needs the change set
  carried through the coalescing watch channel, and the longest-match rules (a new more
  specific route, a reject route, the self-resolution check) would be computed a second
  time outside the oracle. Comparing the oracle's own answers per next hop is exact by
  construction, and the number of distinct next hops is small.
- **Re-reading a token on every insert** instead of the generation check: one more
  longest-prefix match per route on the origination path.

### Consequences

- A kernel change no next hop resolves through costs one token per distinct next hop
  and re-runs nothing.
- A change that alters the resolution of the deployment's next hop still re-runs every
  route through it, in holds of a few milliseconds; routes not yet reached keep their
  previous selection until the walk gets to them (about 1 s at 3M for a change that
  changes no selection, 5–8 s for one that withdraws or restores them all).
- A chunked listing (ADR-033) can read between two steps of a walk, so it may show some
  of a next hop's dependents re-selected and others not yet. That is the same
  non-atomic view ADR-033 accepts for any write between chunks; each prefix it shows is
  as selection last left it.
- The re-run is bounded, but what it changed is propagated in the same hold. When a
  change withdraws or restores every route, building that outbound work made a hold of
  up to 31 ms in the daemon and up to about 100 ms in the in-process survey, against
  single holds of 7–25 s before. Bounding that propagation is part of #107.
- The index costs about 45 MiB at 3M originated routes (RSS +2,074 MiB after
  origination, against +2,029 MiB before).
- The token is only as complete as the oracle makes it. `DaemonOracle` builds it from
  the same lookups `is_reachable`, `igp_metric` and `is_resolvable_for` use; the install
  slot, their only other input, is fixed at start-up.

---

## ADR-050 — The Loc-RIB keeps no prefix tree; longest-prefix match probes each length

**Date:** 2026-12
**Status:** Accepted

### Context

The Loc-RIB kept each prefix's winning peer in a `routemap::RouteMap`, a stride-4
tree bitmap without path compression, beside the candidate hash map and the ordered
set of prefixes that resumable walks use (ADR-022). A /128 with its own interface ID
built a chain of 16–20 single-child nodes. Measured on the structure alone: 143 bytes
a prefix for IPv4, 2,850 for the capacity harness's IPv6 mix (75% /128s each in its
own /64, 22% /64s, 3% /48s) and 5,100–5,500 for random /128s. ironbgpd held 9.5 GiB
at 3M originated IPv6 routes against 1.5 GiB for IPv4, so IPv6 could not be offered
at the same scale.

The tree's one capability that the hash map and ordered set lack is longest-prefix
match. `LocRib::longest_match` had no caller outside tests and a benchmark: the daemon
resolves next hops through the kernel's table (`ironbgp-sys`), not the Loc-RIB, and
the next-hop dependency tracking of #421 indexes prefixes by next hop, not by covering
prefix.

### Decision

1. **The winner is an index into the prefix's candidate list**, stored in the
   candidate map's entry (`best_table::Candidates`). It takes four bytes of what was
   padding in the bucket, needs no key of its own, and is read by the hash lookup the
   Loc-RIB already does for the candidates. `BestTable::set` remains the only way to
   change a winner, and updates the per-peer win counts and the ordered set with it.
2. **`best_routes()` walks the ordered set**, so it yields prefixes in ascending
   order, as `best_prefixes_after` does. Before, it followed the tree's depth-first
   order; nothing depended on that (its production caller, Graceful Restart expiry,
   collects the prefixes; the management listings walk `best_prefixes_after`, ADR-033).
3. **`longest_match` probes each prefix length**, longest first: at most 33 hash
   lookups for IPv4 and 129 for IPv6. It keeps its contract and its tests.
4. **The Adj-RIB-Out is keyed by each route's own NLRI** (a `hashbrown::HashTable`),
   not by a copy of it, which saved 24 of an IPv6 bucket's 120 bytes and 8 of IPv4's 96.

Rejected:

- **A hash map from prefix to winner, beside the candidates.** 85–110 bytes a prefix
  at 1M–3M, where the index costs 11–17, and a second hash lookup per mutation.
- **A `BTreeMap` from prefix to winner, replacing the ordered set.** 45–68 bytes a
  prefix, but each lookup walks the tree: 47 ns for the IPv6 mix and 200–600 ns for
  random /128s at 1M–3M, against 27–30 ns for a hash probe, on a path taken several
  times per insert.
- **A path-compressed tree, kept for `longest_match`.** Nothing in production needs
  longest-prefix match over the Loc-RIB. If something does, it can build a compressed
  tree where it is needed.
- **A single-candidate inline list.** Would save the 32-byte list allocation of a
  prefix with one candidate, but grows every bucket by 8 bytes, which the map's
  power-of-two capacity multiplies by 1.1–2.3: a net 15–20 bytes a prefix for a type
  on the hot path (estimated from the bucket sizes, not measured). Not taken.

### Consequences

- At 20,000 prefixes (dhat, requested bytes, `crates/ironbgp-rib/tests/memory_per_prefix.rs`),
  Loc-RIB state is 113 bytes a prefix for IPv4 (230 before), 161 for the IPv6 mix
  (2,968) and 154 for random /128s (5,630). The test holds it to 200 / 250 and fails
  on the tree.
- IPv6 now costs about what IPv4 does per route; see the changelog for the daemon's RSS
  at 1M and 3M.
- `longest_match` is O(address width) rather than O(stride depth). A caller that
  forwards through the Loc-RIB at a high rate would need its own structure.
- `ironbgp-rib` no longer depends on `routemap` (`ironbgp-policy` and
  `ironbgp-rpki` still do).

---

## ADR-055 — IPv4 unicast is negotiated per session; an OPEN with no Multiprotocol capability negotiates it

**Date:** 2026-12-04  
**Status:** Accepted (issue #426)

### Context

ironbgpd treated IPv4 unicast as negotiated with every peer. A peer whose OPEN listed
only `<AFI=2, SAFI=1>` (a BIRD receiver with an `ipv6` channel only) was walked the IPv4
table, sent IPv4 changes, and sent the IPv4 End-of-RIB, a 23-octet UPDATE, which was seen
on the wire. IPv6 had been gated on the peer's capability (`ipv6_capable_peers`) all
along.

- RFC 4760 §8: "To have a bi-directional exchange of routing information for a particular
  <AFI, SAFI> between a pair of BGP speakers, each such speaker MUST advertise to the
  other (via the Capability Advertisement mechanism) the capability to support that
  particular <AFI, SAFI> route."
- RFC 5492 §3: "a given capability can be used on a peering if that capability has been
  advertised by both peers. If either peer has not advertised it, the capability cannot
  be used."
- RFC 4724 §3: routes are "explicitly associated with a particular AFI and SAFI using the
  encoding of [BGP-MP] or implicitly associated with <AFI=IPv4, SAFI=Unicast> if using the
  encoding of [BGP-4]". IPv4 routes in the base UPDATE fields are `<1, 1>` routes, and
  §8's MUST covers them.
- RFC 4724 §2: "For the IPv4 unicast address family, the End-of-RIB marker is an UPDATE
  message with the minimum length". It marks the completion of that family's initial
  update.

No later RFC amends these clauses: RFC 7606 updates RFC 4760 for error handling only,
RFC 8538 updates RFC 4724 for NOTIFICATION handling only, and RFC 8810 updates RFC 5492
to deprecate capability codes only.

RFC 4760 does not say what a peer that lists no Multiprotocol capability at all has
negotiated. Such a peer is a base BGP-4 speaker (RFC 4271), whose only family is IPv4
unicast and whose routes are implicitly `<1, 1>`.

### Decision

1. IPv4 unicast is negotiated with a peer if its OPEN lists the Multiprotocol capability
   for `<1, 1>`, or lists no Multiprotocol capability at all
   (`capabilities::negotiates_ipv4_unicast`). A peer that lists only other families,
   `<2, 1>` or `<1, 2>` for example, has not negotiated it. This is the rule the session
   already applied to our own OPEN when answering ROUTE-REFRESH (`advertised_family`).
   Our own OPEN always lists `<1, 1>` (`build_local_capabilities`), so the peer's OPEN
   decides.
2. `ipv4_capable_peers` holds the established peers with IPv4 unicast negotiated. It has
   the same lifecycle as `ipv6_capable_peers`: set or cleared at every `on_established`
   from that session's OPEN, and cleared by `on_terminated` (which a dead session task's
   teardown also runs, ADR-032) and `remove_peer`. A reconnect therefore never inherits
   the previous session's families.
3. Every IPv4 send path checks it: the table walk (`walkable_v4`, which covers the
   initial dump and its End-of-RIB, the selection-deferral catch-up, ROUTE-REFRESH and
   export-policy re-walks), incremental propagation (`propagate_to_all_peers`, which
   covers origination, import-policy changes, MRAI flushes and next-hop re-resolution),
   a session loss's re-propagation (`repropagate_peer_prefixes_v4`), and the Graceful
   Restart stale prune (`prune_stale_nlri`). An `EXACT` origination is judged only at
   peers that negotiated the family (`unmet_required_next_hop_v4`).
4. RFC 4724 §4.1's selection-deferral wait-set for IPv4 excludes peers that did not
   negotiate IPv4 unicast, as the IPv6 wait-set already excluded peers without IPv6
   unicast: such a peer has no IPv4 End-of-RIB to send, so waiting for it only ran the
   Selection_Deferral_Timer out.

Rejected:

- **Treating a peer with no Multiprotocol capability as having negotiated nothing.**
  RFC 4760 §8 is about Multiprotocol Extensions; a base BGP-4 speaker uses none, and
  RFC 4724 §3 associates its routes with `<1, 1>`. Sending it nothing would break every
  peer that does not implement RFC 4760, and it is not what other implementations do.
- **Gating in the pump, where UPDATEs are packed.** The Adj-RIB-Out would still record
  routes the peer was never sent, and management listings and `advertised_next_hops`
  read it.

### Consequences

- A peer that lists `<2, 1>` only gets no IPv4 UPDATE and no IPv4 End-of-RIB; its IPv4
  Adj-RIB-Out stays empty.
- Inbound is unchanged: IPv4 NLRI from a peer that did not negotiate IPv4 unicast is
  still accepted, as IPv6 NLRI from a peer that did not negotiate IPv6 unicast is.
  RFC 4760 §8 states what each side must advertise, not what a receiver does with a
  family it did not negotiate. See #426.
  *Superseded for inbound by ADR-057:* such routes are now discarded and counted.

---

## ADR-056 — The configuration file and the sidecar refuse a key they do not define

**Date:** 2026-12
**Status:** Accepted

### Context

Issue #438: only `[daemon.management]` and `[daemon.management.tls]` refused an
unknown key. The top level, `[daemon]`, `[daemon.rpki]` and `[[peers]]` dropped one,
so `max_prefixes = 10` (the real keys are `max_prefixes_v4` and `max_prefixes_v6`)
left a peer with no prefix limit and `ironbgpd check` reported `ok`. A safety
setting that is silently off is worse than a start that does not happen.

The dynamic-peer sidecar (`persistence/format.rs`, #295) already refused an unknown
key in an entry, and gave the format a version so that a file from a newer build is
refused as newer rather than as corrupt.

Refusing unknown keys has a cost for rollback (#238): a file that uses a key added in
a later release is refused by an earlier binary, where it used to start without the
setting.

### Decision

1. **Every table of the configuration file refuses an unknown key**
   (`#[serde(deny_unknown_fields)]` on `Config`, `DaemonConfig`, `RpkiConfig` and
   `PeerConfig`, as on the management tables). No struct is flattened or untagged, so
   the attribute covers each table. The error names the key, its table and its line,
   and quotes no value. The table is found from the parsed document (which key's span
   holds the error), not by scanning the text for a header, and its name is printed
   only from a fixed list of this file's tables. A scan of the text read a header-shaped
   line inside a multiline `md5_password` as the table and printed the password (PR #441
   review); with neither the scan nor text copied into the name, a value cannot reach it.
2. **A renamed key keeps its old spelling** with `#[serde(alias = "…")]` for at least
   one release, and the changelog names both. No key has been renamed yet (checked
   against the code, `CHANGELOG.md` and `changelog.d/`), so there is no alias today.
3. **The sidecar stays strict, as before.** Every peer entry key is listed
   (`PEER_KEYS`) and anything else is refused; a new key needs a new format version.
   Tolerating unknown keys there would let an earlier build rewrite the file without
   them, losing a setting the operator made over gRPC with no error. Refusing makes a
   rollback across a format change visible at `check`, and the operator decides.
4. **Rollback across a new key is refused, not degraded.** An earlier binary refuses a
   file with a key it does not know. Run `ironbgpd check` with the binary being
   rolled back to; it names the key to remove. This is preferred to starting without a
   setting the operator wrote down.

### Consequences

- A file that started before can be refused after the upgrade. The changelog says how
  to find the key; it had no effect before.
- `config::examples_tests` loads every example configuration in the repository, so a
  document that shows a key the parser does not define fails a test.
- serde does not support `deny_unknown_fields` together with `#[serde(flatten)]`.
  A flattened or untagged configuration struct needs its own check of unknown keys;
  the per-table tests fail if one is added without it.

---

## ADR-057 — Routes of a family the session did not negotiate are discarded and counted

**Date:** 2026-12-05  
**Status:** Accepted (follows #426 / ADR-055)

### Context

ADR-055 gated what ironbgpd *sends* on the families a session negotiated, and left
inbound unchanged: IPv4 NLRI from a peer without IPv4 unicast, and IPv6 NLRI from a peer
without IPv6 unicast, were applied like any other. Its End-of-RIB branches likewise
recorded the marker, pruned that family's stale routes (RFC 4724 §4.2) and recomputed
selection deferral without asking whether the family was negotiated. So a peer could
change routing state in a family it had not negotiated.

The clauses, read from rfc-editor.org:

- RFC 4760 §8: "To have a bi-directional exchange of routing information for a particular
  <AFI, SAFI> between a pair of BGP speakers, each such speaker MUST advertise to the
  other (via the Capability Advertisement mechanism) the capability to support that
  particular <AFI, SAFI> route."
- RFC 5492 §3: "a given capability can be used on a peering if that capability has been
  advertised by both peers. If either peer has not advertised it, the capability cannot
  be used."
- RFC 4724 §3: routes are "implicitly associated with <AFI=IPv4, SAFI=Unicast> if using
  the encoding of [BGP-4]", so the base NLRI and Withdrawn Routes fields are `<1, 1>`.
  RFC 4724 §2: "For the IPv4 unicast address family, the End-of-RIB marker is an UPDATE
  message with the minimum length [BGP-4]. For any other address family, it is an UPDATE
  message that contains only the MP_UNREACH_NLRI attribute [BGP-MP] with no withdrawn
  routes for that <AFI, SAFI>."
- RFC 4760 §6: "An implementation MAY support all, some, or none of the Subsequent
  Address Family Identifier values defined in this document."
- RFC 4760 §7, for an *incorrect* MP attribute: delete "all the BGP routes received from
  that neighbor whose AFI/SAFI is the same" and "ignore all the subsequent routes with
  that AFI/SAFI"; RFC 7606 calls this "AFI/SAFI disable". Its consequences are scoped to
  the one family.

None of these says what a receiver does with a *well-formed* route of a family that was
not negotiated. RFC 7606 (which updates RFC 4271 and RFC 4760) governs malformed UPDATEs
and does not cover this case: §3(j), §5.3, §7.11 and §7.12 concern MP attributes that
cannot be parsed, and §5.4's discard is for "routes with unrecognized NLRI types within
that address family" — a family the speaker advertised. RFC 8538 (updating RFC 4724) and
RFC 8810 (updating RFC 5492) do not touch these clauses either.

Other implementations disagree:

- FRR 10.7.1 (`bgp_packet.c`) skips the family's NLRI and logs, but keys on whether the
  family is enabled locally rather than negotiated.
- BIRD 3.1.2 (`packets.c`, `bgp_decode_nlri` / `bgp_rx_end_mark`) discards with an
  "unexpected family" diagnostic.
- GoBGP 4.12.0 (`validate.go`) rejects the UPDATE with a session reset by default.

### Decision

1. **Discard and count, per family.** In `on_route_update`, ahead of End-of-RIB handling,
   stale-route bookkeeping, RIB changes, propagation and route events
   (`daemon/family_gate.rs`):
   - the base Withdrawn Routes and NLRI fields are removed unless IPv4 unicast is
     negotiated, and each `MP_REACH_NLRI` / `MP_UNREACH_NLRI` is removed unless its
     family is. The rest of the UPDATE is applied: a mixed UPDATE keeps its negotiated
     part (RFC 4271 §9 processes routes one by one, and RFC 4760 §7 scopes even an
     incorrect attribute's effect to its own family);
   - an End-of-RIB of a family not negotiated (either form) is discarded before any EOR
     state, stale prune or selection-deferral recompute. An UPDATE emptied by the discard
     is not taken for an End-of-RIB, nor is one holding only an empty `MP_UNREACH_NLRI`
     for `<1, 1>`: RFC 4724 §2 defines that form for "any other address family", the
     IPv4 unicast marker being the minimum-length UPDATE only.
2. **What "negotiated" means** is ADR-055's: `ipv4_capable_peers` (the peer listed
   `<1, 1>`, or no Multiprotocol capability at all — the base BGP-4 exception) and
   `ipv6_capable_peers`. Our OPEN lists only `<1, 1>` and `<2, 1>`, so every other family
   is never negotiated. Both sets are rebuilt at each `on_established` and cleared at
   `on_terminated`, so no permission survives a reconnect.
3. **Malformed input keeps its own handling.** `ironbgp-session` decides RFC 7606 /
   RFC 4760 errors (duplicate MP attribute §3(g), bad NLRI §5.3, next-hop length §7.11)
   with no knowledge of negotiation, before the daemon sees the UPDATE. The daemon's own
   RFC 7606 checks in `process_update` (§3(d) missing mandatory attributes, §5.2 missing
   NLRI, RFC 5065 AS_PATH, NEXT_HOP syntax) judge the UPDATE *as received*
   (`WireShape`), so discarding a family neither hides a required reset nor turns a
   treat-as-withdraw into a reset. A family not being negotiated is never itself a reason
   for treat-as-withdraw or a reset.
4. **Observable.** `ironbgpd_bgp_unnegotiated_family_discarded_total{peer, family,
   kind}` counts one per discarded part (field, MP attribute or End-of-RIB). `family` is
   one of `ipv4_unicast`, `ipv6_unicast`, `ipv4_multicast`, `ipv6_multicast`, `other`, and
   `kind` one of `announcement`, `withdrawal`, `end_of_rib`, so a peer cannot create a
   series per AFI/SAFI pair it makes up. A warning is logged at the session's first
   discard of each family label, then at most one summary per 60 s with the parts and
   prefixes since; the rate-limit state is keyed by the same bounded labels.

Rejected:

- **Session reset (GoBGP's default).** This deployment runs one eBGP peer per daemon
  carrying the whole table; a reset for a well-formed message withdraws every route of
  every family, which is disproportionate when the offending routes can simply be left
  out, and no RFC requires it.
- **Treat-as-withdraw of the UPDATE.** It is an RFC 7606 remedy for malformed attributes;
  here nothing is malformed, and it would withdraw the negotiated part of a mixed UPDATE.
- **Dropping the whole UPDATE.** Same objection: the negotiated part is valid.
- **Counting prefixes.** A family whose NLRI encoding is not decoded reports none, so the
  counter counts parts; the log carries prefix counts where they are known.

### Consequences

- ADR-055's "Inbound is unchanged" no longer holds: both directions now follow the
  negotiated families.
- Test fixtures that established a session without the family they then sent were
  updated to negotiate it.
- A peer sending only an un-negotiated family stays up, and its routes are visible only
  in the counter and the log.

---

## ADR-058 — A retired session ends at once; its connection is drained, bounded and owned, until the peer ends it

**Date:** 2026-12
**Status:** Accepted (issue #344). Decision 4 is amended by ADR-075: shutdown holds the drains until a
grace before the whole `shutdown_deadline`, not its sessions' half, and a `withdraw` stop with
`unconfirmed` above 0 exits 3

### Context

PR #446 (#253) made a session close write its NOTIFICATION, end its sending
direction, and read until the peer ends the connection, within
`CLOSE_FLUSH_TIMEOUT` (5 s). A connection dropped with received data unread is
reset, and the reset discards what the kernel had not sent yet. RFC 9293 §3.6.1:
"a host is permitted to continue sending data in the open direction on a
half-closed connection", and a host that "issues a CLOSE call while received data
is still pending in the TCP connection, or if new data is received after CLOSE is
called, ... SHOULD send a RST to show that data was lost (SHLD-3)".

Retirement (`SessionCommand::Retire`: peer removal, a configuration change, daemon
shutdown) was left out. It ended its sending direction, discarded only what had
already arrived, dropped the socket and reported `Retired`. The reason given was
that 27 tests would wait 5 s and that shutdown would slow down per peer. Codex's
review showed the premise was wrong: shutdown already sends its commands to every
session at once and collects `Retired` under one shared deadline
(`daemon/shutdown.rs`, `shutdown::policy`). The risk was real:
`retire_delivers_notification` shows a peer that sends after `Retired` gets a
reset and no Cease, with `Retired(Written)` reported.

The NOTIFICATION decides what a Graceful Restart helper does with our routes.
Without one it "MUST retain the routes ... as stale" (RFC 4724 §4.2). A Hard Reset
has it terminate "following the standard procedures in [RFC4271]" (RFC 8538 §3.2),
which removes them, and any other NOTIFICATION, once "N" was exchanged, has it
retain them (§4). A lost Cease or Hard Reset on peer removal or a `withdraw` stop
leaves our routes stale at the router: up to 3M blocking routes kept for the
restart time, the opposite of the intent.

### Decision

1. **Logical retirement and transport close completion are separate.** A
   retiring session writes the NOTIFICATION (bounded by the close deadline),
   ends its sending direction, and reports `Retired` at once, as before: it sends
   nothing more, takes no command, and cannot revive the removed peer. Its
   connection is not closed then.
2. **The drain has an owner: `CloseDrains`** (`ironbgp-session`, a
   `tokio_util` `TaskTracker`), given to every session in
   `SessionConfig::close_drains`. Before it emits `Retired`, the session hands
   over the connection, which is read and discarded until the peer ends it,
   the read fails, or the close deadline passes: `CLOSE_FLUSH_TIMEOUT` from the
   close, writing included. No new constant. A drain needs no one to wait for it,
   and nothing is left running: it ends on its own deadline at the latest, and is
   counted until then (`in_progress`). A drain cancelled with its runtime closes
   its connection.
3. **An expiry is observable.** The session logs "close drain expired,
   NOTIFICATION delivery not confirmed" and counts
   `ironbgp_session_close_drain_expired_total{peer}`.
4. **The daemon owns one `CloseDrains`** (`DaemonState::close_drains`), shared by
   every session it spawns (`SpawnConfig`, `peer_session`). A removed peer's drain
   outlives its registry entry and is still tracked. Shutdown, after collecting
   `Retired`, waits for every drain at once until the same sessions deadline
   (`shutdown_deadline / 2`). Drains still running then are reported as
   `Closed::unconfirmed` and logged. They do not make the stop incomplete: the
   NOTIFICATION was written, and waiting past the deadline is what the deadline
   rules out.
5. **`NotificationDelivery::Written` is a local write**: the bytes were handed to
   the local operating system and the sending direction was ended. It does not
   prove that they left the host, or that the peer read or processed them.
6. **Not used:** `SO_LINGER` (a non-zero linger blocks or resets, and says nothing
   about the peer's data), ACK accounting, or polling TCP state. Reading until the
   peer's FIN is the only signal that unread data can no longer reset the
   connection.

The NOTIFICATION each mode sends is unchanged (ADR-026 and `shutdown::policy`).

### Consequences

- Shutdown can take up to the sessions' budget longer when peers do not end their
  side. With the default 5 s deadline that is the same 2.5 s that collecting
  `Retired` could already take, and no longer per peer:
  `shutdown_waits_for_held_drains_together_until_the_sessions_deadline` (four
  held peers: 2.5 s, not 4 × 5 s).
- A test peer that stays open after the daemon's close now makes a stop wait out
  the sessions' budget. The real-process harness's peer ends its side once it
  has read the daemon's close (`closed_by_daemon`, `messages_until_closed`), as a
  speaker does, so `tests/shutdown.rs` did not slow down. Tests that never wait on
  their `CloseDrains` are not slowed at all, and the drain tests use a paused
  clock.
- `Closed` gains `unconfirmed`, and the exit log shows it.
- Evidence from a real Graceful Restart helper (FRR: routes removed after a Hard
  Reset, kept stale after a Cease with "N" or after none) belongs to the lab work in
  #283.

---

## ADR-059 — RFC 7606's internal and external neighbors, for a confederation member

**Date:** 2026-12
**Status:** Accepted

### Context

Issue #406: RFC 7606 §7.5, §7.9 and §7.10 handle LOCAL_PREF, ORIGINATOR_ID and
CLUSTER_LIST by the kind of neighbor that sent them. "If received from an external
neighbor, it SHALL be discarded using the approach of 'attribute discard'"; from an
internal neighbor a malformed one (LOCAL_PREF and ORIGINATOR_ID: "length is not equal
to 4"; CLUSTER_LIST: "not a non-zero multiple of 4") makes the UPDATE
"treat-as-withdraw". The decoder was never told which kind of neighbor it was decoding
for.

RFC 7606 does not say which kind a confederation member is. RFC 4271 §1.1 calls a peer
"in a different Autonomous System" external, and a member of another Member-AS is one.
RFC 5065 lifts some restrictions for it, each by name: §5.2, "the restriction against
sending the LOCAL_PREF attribute to peers in a neighboring autonomous system within
the same confederation is removed", and §5.3 for path selection. RFC 4271 §5.1.5
already carved out the same exception for receiving LOCAL_PREF ("MUST be ignored ...
except in the case of BGP Confederations"). RFC 4456 says nothing about
confederations, and RFC 5065 lifts nothing for ORIGINATOR_ID or CLUSTER_LIST.

The daemon already decided the same question for well-formed attributes: it keeps
LOCAL_PREF from `Internal` and `ConfedMember` peers (`route.rs`, RFC 4271 §5.1.5), and
ORIGINATOR_ID and CLUSTER_LIST only from `Internal` peers (issue #69), and strips the
two toward a confederation member on the way out.

### Decision

1. **The decoder takes the sender's `PeerType` explicitly.**
   `BgpMessage::decode_with_limit_and_caps` and `UpdateMessage::decode` have a
   `peer_type` parameter beside `asn_width`. The FSM decides the type at
   `SessionEstablished` (`SessionInfo::peer_type`), and the transport hands it to the
   codec there (`BgpReader::set_peer_type`), next to the ASN width. Applying the rule in
   the FSM after decoding was rejected: the decoder records a policy for each error,
   and the transport logs it and `ironbgp-bmp` reports it, so it would have been
   wrong wherever it was read before the FSM corrected it.
2. **A confederation member is internal for LOCAL_PREF and external for ORIGINATOR_ID
   and CLUSTER_LIST** (`is_external_neighbor_for` in `update.rs`). It matches what the
   daemon does with a well-formed one: the attribute the daemon keeps is judged, and
   one it drops anyway is discarded rather than withdrawing the route.
3. **From an external neighbor, any error in one of the three is attribute discard,**
   conflicting Attribute Flags included. §3(c) makes a flags conflict
   treat-as-withdraw "unless the specification for the attribute mandates different
   handling", and §7.5, §7.9 and §7.10 discard the attribute from an external neighbor
   without condition.
4. **A well-formed one from an external neighbor still reaches the daemon,** which
   drops it as before. The decoder does not remove valid attributes, so a BMP view of
   a peer's Adj-RIB-In still shows what was received.
5. **With no session, decoding is as for an internal neighbor.** `BgpMessage::decode`
   and `decode_with_limit` (tests, fuzzing, MRT) have no peer. Internal is the type
   under which every one of the three is judged rather than discarded unread. So is
   `PeerType::Local`, which never sends an UPDATE, and the codec before the session
   is Established, when the FSM answers any UPDATE with an FSM Error.

### Consequences

- An eBGP peer's malformed LOCAL_PREF no longer withdraws its route; an iBGP peer's
  malformed ORIGINATOR_ID or CLUSTER_LIST, or an empty CLUSTER_LIST, does.
- Every caller of `decode_with_limit_and_caps` states a peer type. `ironbgp-bmp`
  passes the monitored peer's (internal when the two OPENs carry the same AS).
- If RFC 5065 or a later RFC says a confederation member is internal for route
  reflection, item 2 and the daemon's issue #69 rule change together.

---

## ADR-060 — Shipped crates in `crates/`, test and development tooling in `tools/`

**Date:** 2026-12
**Status:** Accepted

### Context

Every workspace crate was a top-level directory: the eleven crates the released
binaries are built from sat beside the six that only test or measure them (the
end-to-end suite, fuzz targets, the containerlab runner, the load, soak and stress
harnesses, and the MRT replayer), and beside `docs/`, `lab/`, `proto/` and the root
documents. Nothing in the tree said which was which. `codecov.yml` kept the split as
two hand-maintained lists of crate names, and `scripts/check-codecov-paths.py` failed
CI when a new crate was in neither; a reader of the repository, or of a coverage
report, had to know the lists.

### Decision

- `crates/` holds what ships: `ironbgp` (CLI), `ironbgpd`, `ironbgp-bmp`,
  `ironbgp-client`, `ironbgp-credentials`, `ironbgp-policy`, `ironbgp-rib`,
  `ironbgp-rpki`, `ironbgp-session`, `ironbgp-sys`, `ironbgp-types`.
- `tools/` holds test and development tooling: `ironbgp-e2e`, `ironbgp-fuzz`,
  `ironbgp-lab`, `ironbgp-loadtest`, `ironbgp-mrt`, `ironbgp-stress`.
- `proto/`, `lab/`, `docs/`, `scripts/` and the root documents stay where they were.
- The root `Cargo.toml` lists the members as `crates/*` and `tools/*`, excluding
  `tools/ironbgp-fuzz`, which stays its own workspace with its own `Cargo.lock`.
- `codecov.yml`'s product and tooling lists are `crates/**` and `tools/**`.
  `scripts/check-codecov-paths.py` still fails CI for a crate covered by neither list
  or both; with directory lists that means a crate outside `crates/` and `tools/`,
  and the script says so. It also fails on a crate directory left at the top level.
- No crate is renamed: package names, `-p` arguments and `use` paths are unchanged.

### Rationale

- The split coverage reports (product and tooling, ADR-031) and the one a reader of
  the tree sees are now the same split, and it is visible without opening
  `codecov.yml`.
- A new crate must choose a side when it is created, by where it is put, instead of
  by a later edit to a list that is easy to forget.
- The coverage lists become two globs that never need editing.

### Consequences

- Links to the old paths on GitHub (`blob/main/ironbgpd/...`) break; GitHub does
  not redirect moved files. Accepted: the repository's own links were updated, and
  history (`git log --follow`) follows the moves, which were committed as renames
  with no content change.
- Historical records keep the paths they were written with: `CHANGELOG.md`, the
  `changelog.d/` fragments written before the move, and measurement notes that name
  a git object at an older commit.
- Open branches that touch moved files conflict once; git's rename detection
  resolves most of it on merge.
- A crate found from the repository root by its manifest directory
  (`CARGO_MANIFEST_DIR`) is now two levels below it, not one; the build scripts and
  tests that do this say so.

---

## ADR-061 — A request that changes state is answered within the limit it was sent under

**Date:** 2026-12
**Status:** Accepted

### Context

`OriginateRoutes` took the state lock, committed the batch, and then answered each
route with what every peer had for it in its Adj-RIB-Out (`OriginatedRouteResult`:
the prefix and one `AdvertisedNextHop` per peer). The response grew with routes times
peers and was built after the commit; the request was taken up to tonic's default
4 MiB. A client then saw an error for a batch that had been applied
([#461](https://github.com/dbrucknr/ironbgp/issues/461)): a controller that retries
loops on a batch that keeps succeeding, and one that gives up believes routes are
missing that are advertised.

Measured on `main` before this change, with tonic's generic client at its default
4 MiB receive limit (`crates/ironbgpd/tests/originate_response_bound.rs`): 50,000
/32s (a 1.3 MB request) to four established peers drew a 5,900,306-byte response, the
client got `OUT_OF_RANGE`, and `ListOriginatedRoutes` held all 50,000 routes. A
request of exactly 4 MiB drew 6,214,155 bytes with one peer and 17,035,080 with four.

ENGINEERING_PRINCIPLES.md: "A response must fit within the limits of the requests it
answers", and a bound that is reached refuses before applying anything, with a
documented error, and shows when it is hit.

### Decision

1. **`OriginateRoutesResponse` carries the count and the persistence class only.**
   `results` stays in the schema, marked `deprecated`, and is always empty. What each
   peer has for each route is read with `ListOriginatedRoutes`
   (`Route.advertised_next_hops`), which pages by encoded size (3 MiB). The response is
   at most 8 bytes: field 1 (`count`, a `uint32`: a tag byte and at most 5 varint
   bytes) and field 2 (`persistence`: 2 bytes). That does not depend on the request,
   the routes or the number of peers, so every batch the daemon accepts is answered
   within any client's limit.
2. **The request limit is stated, not inherited.** `grpc::MAX_REQUEST_BYTES` (4 MiB,
   gRPC's usual default) is set on every service. tonic refuses a larger request with
   `OUT_OF_RANGE` while decoding it, before the method runs, so nothing is applied.
   The proto documents the status for every RPC, and the daemon returns `OUT_OF_RANGE`
   for nothing else.
3. **The refusal is counted.** A server layer (`management::CountTooLarge`) counts
   `OUT_OF_RANGE` answers in `ironbgpd_grpc_requests_too_large_total{method}` and
   logs a warning.
4. **`ironbgp-client`'s `OriginateRoutesOutcome` loses `results`** (and
   `OriginatedPrefix` goes): a field that is always empty would read as "no peer has
   this route". The client docs say `OUT_OF_RANGE`, which is what tonic returns for a
   size refusal at either end, where they said `RESOURCE_EXHAUSTED`.

### Rationale

- A size may affect performance, never correctness. With a constant response, a batch
  of any size up to the request limit is either applied and answered, or refused whole
  before the lock is taken. Nothing depends on choosing a batch small enough.
- **Rejected: refuse before committing a batch whose per-peer response would not fit.**
  The response would depend on how many sessions are established at that moment, so the
  same batch could be accepted now and refused a minute later, and the largest
  acceptable batch would shrink with every peer. The bound would have to be a
  worst case (next hops of up to 39 characters), so it would refuse batches that fit.
  The per-peer list would still be built under the write lock, routes times peers, which
  is the hold #281 is about.
- **Rejected: an opt-in flag for the per-peer list.** Whoever sets it is back at the
  first problem and needs the check above anyway.
- **Rejected: a result per route with its canonical prefix but no peers.** The
  response is then about the size of the request, plus its own fields: a 4 MiB request
  of entries that are only a prefix gets back slightly more than 4 MiB, so a size check
  is still needed. The canonical prefix is something a client can compute (clear the
  host bits) or read from `ListOriginatedRoutes`.
- **Rejected: raising the client's receive limit.** It moves the failure to a larger
  batch or more peers; it does not remove it.
- The per-peer observation was never a delivery receipt (ADR-018); reading it from the
  listing loses nothing it promised, and the listing already bounds each page.

### Other RPCs checked for the same shape

- **`OriginateRoute`** lists one `AdvertisedNextHop` per peer with an entry for the
  prefix: at most about 84 bytes each (two 39-character addresses and their tags), so
  4 MiB needs about 50,000 peers with an entry. It grows with peers, not with the
  request, and stays as it is: it is the per-call next-hop feedback ADR-018 asks for.
- **`WithdrawOriginatedRoute(s)`, `AddPeer`, `RemovePeer`, `SoftReset`, `StartPeer`,
  `CompleteReplay`, `SetImportDefault`, `SetExportDefault`, `ClearStoredPolicy`**
  answer with fixed-size messages (a count, a persistence class, an outcome).
- **Listings** (`ListPeers`, `ListRoutes`, `ListCandidates`, `ListOriginatedRoutes`,
  `ListStoredPolicies`) and the RPKI reads change nothing, so a response over a
  client's limit fails a read, not a write. `ListOriginatedRoutes` pages by bytes;
  `ListRoutes` pages by count, and a page size of 0 is the whole table
  ([#115](https://github.com/dbrucknr/ironbgp/issues/115)).
- **Watch streams** send one event per message.

### Consequences

- A client that read `results` from `OriginateRoutes` gets an empty list. One that
  compared each peer's next hop with the one it asked for must read
  `ListOriginatedRoutes` instead, or ask for `NEXT_HOP_REQUIREMENT_EXACT`. Nothing in
  this repository read it but `ironbgp-client`, which no longer exposes it.
- A request over 4 MiB is refused for every RPC, as before, but now with a documented
  status and a metric.
- `tests/originate_response_bound.rs` drives the bound from both sides with 1 and 4
  peers: a request of exactly 4 MiB is applied and answered in the same 8 bytes with
  either; one of 4 MiB + 1 is refused, applies nothing (read back with
  `ListOriginatedRoutes`) and is counted.

---

## ADR-062 — End-of-RIB waits for `CompleteReplay`; the replay timeout only starts the sessions

**Date:** 2026-12-06  
**Status:** Accepted (issue #282, in part). Amends ADR-019 decision 7 and ADR-027 decision 4.

### Context

With `replay_timeout` set, a starting daemon holds its BGP sessions until the controller
calls `CompleteReplay` or the timeout passes (ADR-019). Until this decision the timeout did
both things a `CompleteReplay` does: it started the sessions, and each session's initial walk
then ended in End-of-RIB, over whatever had been replayed by then. A bounds audit at
`23d760d` (comment on #282) found the consequence. After a planned restart with
`forwarding_state_after_restart` (ADR-027) the first OPEN has F = 1, so a Graceful Restart
router keeps our routes, stale, until End-of-RIB, and then removes every route still stale:
every block the controller had not replayed yet. The same holds for a session that
re-establishes within the process (F = 1 there, RFC 8538 §4) after the timeout and before
the replay is complete, and for a router that, like GoBGP 4.5.0, retains until End-of-RIB
whatever F says.

So the timeout had to be long enough for the slowest replay of the largest table, yet short
enough for the router's Restart Time: a correctness property that depended on a duration
being tuned just right, which `ENGINEERING_PRINCIPLES.md` rules out ("A size may affect
performance, never correctness").

### Decision

1. **Invariant: End-of-RIB is never sent for an originated table the controller has not
   declared complete.** With `replay_timeout > 0`, End-of-RIB is withheld on every session,
   for both families, from the start of the process until `CompleteReplay`, however long
   that takes. The startup gate (`startup_gate.rs`) owns this: holding, then (at the
   timeout) timed out, then (at `CompleteReplay`) released; or holding, then released. Each
   session's outbound queue copies the gate when the session starts, and `CompleteReplay`
   clears every copy and pumps; nothing else writes it.
2. **The timeout starts the sessions and nothing else.** It still exists because the
   router's Restart Time is counting from the stop (RFC 4724 §4.2): a session held past it
   loses everything the router retained, while a session started without End-of-RIB keeps
   it (with F = 1). After the timeout the sessions carry what has been replayed, the rest of
   the replay as it comes, and no End-of-RIB.
3. **A late `CompleteReplay` sends End-of-RIB, after everything accepted before it.** It
   returns `TIMED_OUT`, as before. The invariant: End-of-RIB is never sent while any prefix
   whose latest change was accepted before `CompleteReplay` is unsent, through any path. It
   is enforced in one place (`ReplayBarrier`, checked only by
   `FamilyQueue::owes_before_replay_barrier`), which the call sets per session and family
   over every structure that can hold an unsent prefix, however far behind a slow peer is:
   - `changes` (changes from outside a walk): End-of-RIB waits for those marked before the
     call.
   - A walk under way or queued (`walk`, `follow_up`: the initial walk, or a follow-up for an
     export policy re-evaluation or ROUTE-REFRESH): a pass asked for before the call owes
     every prefix of its range it has yet to visit, so End-of-RIB waits until those passes
     have ended. A prefix such a pass reaches while it is pending as a change made after the
     call moves into `walked`, so it is covered too.
   - `walked` (what those walks found owed): End-of-RIB waits for what was marked before the
     last of them ended, and the walk's window offers exactly that ahead of End-of-RIB. A
     change to a prefix already there joins its entry, which keeps its sequence number, so
     it is covered.

   `changed_ahead` holds no prefix of its own (it indexes `changes`). Outside the queue, the
   coalescing buffers are marked into `changes` before the barrier is taken. A structure
   added later must be added to `ReplayBarrier`, whose documentation lists these.

   The barrier must not stall the pump either. While End-of-RIB is owed, walked prefixes
   queued after it (by a pass asked for after the call) wait for it, so they are not work
   the pump can send yet: the pump chooses its work by `FamilyQueue::can_send`, which agrees
   with what `window` offers, not by whether anything is pending. Choosing by "pending" let
   such prefixes win the turn, send nothing, and end it, every turn, with the later changes
   End-of-RIB waited for never sent. So the router's
   End-of-RIB sweep (RFC 4724 §4.2) removes exactly the routes the controller did not
   replay. This is an ordering, not a timing: a controller may call
   `CompleteReplay` as soon as its last `OriginateRoutes` returns. A change accepted after
   the call does not hold End-of-RIB back: it is not part of the table the controller
   declared complete, so it is a later update, not "the initial routing update" End-of-RIB
   closes (§4), and a peer that receives it after End-of-RIB holds it as a fresh route; were
   it counted, a steady stream of changes would put End-of-RIB off for good. A route held
   back by MRAI (RFC 4271 §9.2.1.1) needs no barrier: it is held only when the same
   destination was announced on the session less than an interval earlier, so the peer
   holds it from this session, not stale, or that announcement is pending before the
   barrier. A second call changes nothing.
   *Without a timeout* (`CompleteReplay` while sessions are held) no session exists at the
   call, so there is nothing to order: each session starts after it, and its initial walk
   covers every route accepted before it; a change during the walk ahead of its cursor is
   folded into the walk (`changed_ahead`), and one behind it was made after the call. The
   same holds for any session established after the call.
4. **A controller that never calls `CompleteReplay`** (a legacy or broken one) gets this
   defined behaviour: that process never sends End-of-RIB. A router that retained our routes
   keeps them until its own stale timer (RFC 8538 §4.1) removes them, or the session ends;
   what the controller does send is advertised as usual. Blocks are therefore not lifted by
   this speaker; obsolete ones (withdrawn while the daemon was down, and not sent again)
   linger up to the router's stale timer. The state is loud: a WARN at the timeout,
   `ironbgpd_replay_timeouts_total`, `ironbgpd_replay_incomplete` = 1 with
   `ironbgpd_replay_incomplete_seconds` growing, and `replay_incomplete` as a degraded
   reason on `/readyz`. It stays ready: readiness must not wait for the controller, or a
   controller that waits for readiness never replays. The operator's ways out: have the
   controller call `CompleteReplay` (any gRPC client can, with the instance id from
   `ListOriginatedRoutes`), or run with `replay_timeout = 0`, which promises nothing about
   the replay and sends End-of-RIB after the initial walk of whatever is there.
5. **`replay_timeout = 0` is unchanged.** Nothing waits for a controller, End-of-RIB follows
   the initial walk, and `forwarding_state_after_restart` stays refused (ADR-027 decision
   3), so F is 0 and a router following §4.2 removes what it retained at the OPEN anyway.
6. **While End-of-RIB is withheld it is not work.** A session with nothing else owed is not
   pumped for it (no spin, no room requests), and a follow-up pass (a ROUTE-REFRESH or an
   export policy change) is not held behind it: while the initial update is open-ended, the
   pass's prefixes go as they come. Once End-of-RIB is released it goes before anything the
   follow-up pass marked later, as before.

### Rationale

Clauses re-read from rfc-editor.org on 2026-12-06. RFC 4724 is updated only by RFC 8538
(rfc-editor.org index), which changes the clauses below only where noted.

- RFC 4724 §4: "The End-of-RIB marker MUST be sent by a BGP speaker to its peer once it
  completes the initial routing update (including the case when there is no update to send)
  for an address family after the BGP session is established." §2 calls it the marker of
  "the completion of the initial routing update". For a table whose content is the
  controller's, the initial routing update is complete when the controller says it is; until
  then the speaker has not completed it, and the MUST does not yet apply. This is a reading,
  stated as one: the RFC does not contemplate a speaker whose Loc-RIB is filled by an
  external party after the session is up. The other reading (the update is complete when the
  walk of the current Loc-RIB ends) is the one that produced the defect.
- RFC 4724 §4.2, the receiver, once the session is back with F set: "The Receiving Speaker
  MUST replace the stale routes by the routing updates received from the peer. Once the
  End-of-RIB marker for an address family is received from the peer, it MUST immediately
  remove any routes from the peer that are still marked as stale for that address family."
  So an early End-of-RIB is a withdrawal of every route not yet replayed.
- RFC 4724 §4.2: "To put an upper bound on the amount of time a router retains the stale
  routes, an implementation MAY support a (configurable) timer". RFC 8538 §4.1 replaces it:
  "an implementation MUST support a (configurable) timer, called the "stale timer", that
  imposes this upper bound. A suggested default value for the stale timer is 180 seconds. An
  implementation MAY provide the option to disable the timer (i.e., to provide an infinite
  retention time) but MUST NOT do so by default." That bounds decision 4 at the router; this
  speaker does not set it.
- RFC 4724 §4.2: "If the session does not get re-established within the "Restart Time" that
  the peer advertised previously, the Receiving Speaker MUST delete all the stale routes".
  This is why the timeout still starts the sessions (decision 2): holding past that deadline
  loses more than starting does. Restart Time no longer applies once the session is back
  (ADR-019).
- RFC 4724 §4.2: with F clear "the Receiving Speaker MUST immediately remove all the stale
  routes from the peer that it is retaining for that address family", at the OPEN, before
  any End-of-RIB. Withholding End-of-RIB changes nothing for such a router: after a crash,
  or without `forwarding_state_after_restart`, a timeout release still exposes the routes not
  yet replayed. That residual is the F = 0 part of #282, which this decision does not change.

### Alternatives rejected

- **Hold the sessions until `CompleteReplay`, with no timeout.** The router's Restart Time
  runs from the stop; a session not back within it loses every retained route, so a slow
  controller would lose all blocks instead of none. It would also delay everything else the
  sessions carry (learned routes, kernel routes) without limit.
- **Hold the sessions until a deadline derived from `graceful_restart_time`.** The daemon
  cannot know how long it was down before it started, so it cannot compute the router's
  remaining Restart Time; this is `replay_timeout` again under another name, with the same
  tuning problem for End-of-RIB.
- **Send End-of-RIB at a second, longer timeout.** Moves the defect to a larger table or a
  slower controller: whatever the value, a replay longer than it lifts the blocks not yet
  replayed.
- **Send End-of-RIB at the timeout and have the controller re-originate on `TIMED_OUT`.**
  The router has already swept; re-originating shortens a missing-block interval, it does
  not prevent it.
- **Make End-of-RIB at the timeout a configuration choice.** A switch whose one setting
  lifts blocks after a slow replay is the correctness switch this decision removes; an
  operator who wants End-of-RIB without a controller runs with `replay_timeout = 0`.
- **Close the sessions at the timeout and retry.** A session lost before End-of-RIB makes a
  Graceful Restart router delete the routes it had already marked stale (RFC 4724 §4.2, "a
  route (from the peer) previously marked as stale MUST be deleted", unless "N" was
  exchanged, RFC 8538 §4), so it loses blocks rather than keeping them.

### Consequences

- In ADR-027's bounds, for a timeout release with F = 1: a wanted block the controller
  replays before the router's stale timer is never missing (it was "from `R + E` to its
  UPDATE"); an obsolete block (withdrawn while down) lingers until `min(R + P' + E, ST)`,
  where `P'` is the time from the start of the hold to the late `CompleteReplay`, instead of
  `min(R + E, ST)`. Without any `CompleteReplay`, until `ST`.
- `replay_timeout` is now an alert and a session-start deadline, never a correctness switch
  for End-of-RIB. It still has to be shorter than the router's remaining Restart Time;
  validation and the startup warning are unchanged.
- Evidence: `crates/ironbgpd/tests/forwarding_state_after_restart.rs`
  (`a_planned_restart_whose_replay_outlasts_the_timeout_withholds_end_of_rib`, F = 1);
  `crates/ironbgpd/tests/replay_gate.rs` (`a_partial_replay_waits_for_the_timeout`;
  `a_replay_slower_than_the_timeout_gets_its_end_of_rib_from_complete_replay`, 2,000 routes
  replayed in batches paced to outlast the timeout; `without_complete_replay_end_of_rib_is_never_sent`);
  `crates/ironbgpd/src/daemon/replay_end_of_rib_tests.rs`; `replay_tests.rs` (a day past
  the timeout on a paused clock); the gate and queue unit tests. The ordering of decision 3:
  `replay_gate.rs` `end_of_rib_follows_every_route_accepted_before_complete_replay` (20,000
  large routes in both families, `CompleteReplay` right after the last `OriginateRoutes`,
  the peer not reading with a 16 KiB receive buffer; on the first version of this change the
  IPv6 End-of-RIB came 2,192 routes early, a Codex review finding on PR #467);
  `end_of_rib_follows_a_replay_queued_by_a_policy_reevaluation` (the replay owed by an export
  policy re-evaluation still under way at the call, with controller updates absorbed into its
  queued entries; from a second Codex finding); the queue tests
  `a_change_absorbed_by_a_walked_entry_holds_end_of_rib` and
  `a_pass_asked_for_before_complete_replay_holds_end_of_rib`;
  `replay_end_of_rib_tests::a_pass_asked_for_after_complete_replay_does_not_stall_end_of_rib`
  (the pump, with a ROUTE-REFRESH after the call); and the randomized
  `end_of_rib_follows_every_change_accepted_before_complete_replay` (changes, passes over
  several steps, absorbed changes, sends in random order and the call at a random point,
  against the test's own model of what is owed from before the call; it also checks that
  `can_send` agrees with `window` and that the pump can always go on). Each of the four
  integration tests fails on `main` at `b3b991a` at its End-of-RIB assertion. Not yet shown
  at a real receiving router with F = 1 and a slow replay (#283).

---

## ADR-063 — A collision candidate outlives the failure of the session's connection

**Date:** 2026-12
**Status:** Accepted

### Context

The session runs one RFC 4271 state machine and tracks a second connection to the same
peer (an inbound connection, or its own late dial) as a staged §6.8 collision candidate.
The candidate is sent our OPEN when it is staged, and once its OPEN is validated it may
wait for the session's own connection to reach `OpenConfirm` before §6.8 can decide.

If the session's connection failed to Idle in that time (a decode error, #397; a
NOTIFICATION; an OPEN rejected; a hold timer), the candidate was installed as the
session's connection and the FSM was fed `TcpConnected` and the candidate's OPEN. §8.2.2
Idle ignores both: "Any other event (Events 9-12, 15-28) received in the Idle state does
not cause change in the state of the local system." The candidate was left open and
unanswered until a later restart or timer disposed of it (#165). It is reachable on a
reconnect after a restart or failover where both speakers dial at once and the peer
resolves the collision early: §6.8 lets a speaker that "knows the BGP Identifier of the
peer by means outside of the protocol" examine `OpenSent` connections, and §8.2.2
`OpenSent`'s `OpenCollisionDump` (Event 23) closes the loser with a Cease, which takes
our connection to Idle while the connection §6.8 keeps is our candidate.

### Decision

The candidate is a connection with a state machine of its own. RFC 4271 §8.2.1: "For each
incoming connection, a state machine MUST be instantiated" and "Each FSM corresponds to
exactly one TCP connection"; §8.2.1.2: "There is one FSM per BGP connection." The other
connection's failure is not an event of the candidate's machine, and §6.8 notes that "a
connection collision cannot be detected with connections that are in Idle, Connect, or
Active states". So:

1. **An automatic restart is pending** (the `IdleHoldTimer` is armed): the session leaves
   Idle by RFC 4271 Event 5, `AutomaticStart_with_PassiveTcpEstablishment` ("listens for
   a connection that may be initiated by the remote peer, and changes its state to
   Active"; new `FsmInput::AutomaticStartPassive`), takes the candidate as the accepted
   connection (Event 17, `OpenSent`; the OPEN already sent on it is not repeated), and
   answers its OPEN with a KEEPALIVE (Event 19, `OpenConfirm`). It is Established only on
   the candidate's KEEPALIVE (Event 26). A candidate that cannot complete fails like any
   connection in `OpenConfirm` (for example Finite State Machine Error, RFC 6608 subcode
   2, for an unexpected message, or Hold Timer Expired), and the session restarts on its
   `IdleHoldTimer` as usual.
2. **No automatic restart is pending** (RFC 4486 §4's bound on retries after a refusing
   Cease is reached, or an OPEN refused for a missing required capability, which RFC 5492
   §3 says "SHOULD NOT be re-established automatically"): the session stays down. Idle
   "refuses all incoming BGP connections for this peer" (§8.2.2), and the candidate gets
   Cease / Connection Rejected (RFC 4486 §4: a connection disallowed "after the speaker
   accepts a transport protocol connection").
3. Deliberate stops (`ManualStop`, `NotificationToSend`, an Established `AutomaticStop`,
   `CloseWithoutNotification`) still evict the candidate before the FSM processes the stop.

Both orders give the same result: a candidate whose OPEN is read after the failure is no
longer refused for not pairing with the connection that is gone.

### Alternatives considered

- **Rejected: close the candidate whenever the session is Idle.** It reads §8.2.2 Idle
  for the whole peer, but it closes the connection §6.8 keeps in the early-resolution
  case above, so both connections are gone and the session waits out an `IdleHoldTime`
  (and the peer, seeing Connection Rejected, may damp too, RFC 4486 §4). A per-connection
  implementation would keep it.
- **Rejected: restart through `IdleHoldTimer_Expires`/`AutomaticStart` (Event 3) and drop
  its dial.** Event 3 "initiates a TCP connection"; withholding that output would make the
  FSM's record of what it did wrong. Event 5 is the transition that does not dial.
- **Kept as is: the candidate does not wait out the `IdleHoldTime`.** The hold delays this
  side's next attempt; the candidate is not one, it is a connection the peer already made
  while the session was alive.

### Consequences

- `crates/ironbgp-session/src/transport/candidate_idle_tests.rs` covers the decode-error
  path in both orders, a candidate that cannot complete, a held-down session, and a
  simultaneous dial on reconnect with each identifier ordering. Negative controls switch on
  the old half-open adoption (`Mutant::HalfOpenAdoptionInIdle`) and the missing
  restart-pending check (`Mutant::HeldDownSessionRevived`).
- `tests/error_recovery.rs`'s staged-connection test expected the session to dial again
  and the staged connection to be closed; it now expects recovery over the staged
  connection.

## ADR-064 — A management batch is applied in bounded holds, in request order, and is not atomic

**Date:** 2026-12-06
**Status:** Accepted (issue #281, the batch-hold finding)
*Amended 2026-12-12 (#523):* with the originated-route store on (ADR-073), decision 1 did
not hold: a batch kept the store's journal for all of its holds. A batch now takes the
journal for one hold at a time; see "Amendment: one hold at a time with the store too" at
the end.

### Context

`OriginateRoutes` and `WithdrawOriginatedRoutes` took the state write lock once and
applied the whole batch in that hold. The only limit on a batch is the request limit,
4 MiB (`MAX_REQUEST_BYTES`, ADR-061): some 144,000 /32s. A single `OriginateRoute` (a
block) made meanwhile waited for all of it, so its latency depended on the size of
whatever batch was ahead of it. Measured on `main` at `b3b991a`, release build, one
established peer (`tests/originate_response_bound.rs`,
`a_single_change_does_not_wait_for_a_batch_of_the_largest_size`):

| Batch | Holds | Longest batch hold | Longest single change, end to end |
|---|---|---|---|
| 144,277 routes (4,194,240 bytes) | 1 | ≤ 250 ms bucket | 147 ms |
| 36,413 routes (1 MiB) | 1 | ≤ 50 ms bucket | 28 ms |

In a debug build the same was 1.08 s and 262 ms. ENGINEERING_PRINCIPLES.md asks that an
urgent change not queue behind bulk work, and that a size affect performance, never
correctness; the deployment profile's provisional steady-state block target is a p99
of 100 ms.

### Decision

1. **Bounded holds, like the outbound walk (ADR-022).** A batch is applied as
   consecutive runs of its entries, in request order. Each hold of the write lock stops
   after `HoldLimits::DAEMON` (4,096 entries or 2 ms, whichever comes first, the clock
   read after every 64 entries), then releases the lock and yields. tokio's `RwLock` is
   first in, first out, so a writer that queued during a hold gets the lock before the
   batch's next one: a single change waits for at most one hold of a batch, whatever its
   size. Each run is applied by the same `originate_routes` / `withdraw_originated_routes`
   path as a single change, with its propagation to peers, its route events and its
   kernel writes, all in that hold (`grpc_batch.rs`).
2. **Refuse before apply stays true.** Parsing, the duplicate check and the `EXACT`
   next-hop check (ADR-018) see the whole request before its first entry is applied. The
   `EXACT` check reads the state, so it runs in holds of the read lock with the same
   limits (`grpc_originate_batch_check`), not in one hold.
3. **No atomicity for readers.** A listing, a `WatchRoutes` subscriber and every peer
   can see the first runs of a batch before the rest; each entry is applied whole.
4. **Per-prefix order is the lock's order.** A single change to a prefix the batch also
   names lands before or after the batch's entry for it, and the later one stays. Two
   calls in flight at once have no order the caller can rely on in any case; a change
   made after the batch was answered is always later, because the batch is answered
   only once its last run is applied.
5. **Stopping part way is honest.**
   - Shutdown: every hold first checks, under the lock, whether management changes are
     refused (step 1 of the shutdown sequence). If so the batch stops and the call
     fails with `UNAVAILABLE`, naming how many entries were applied: exactly the first
     ones, in request order. A batch that has started is not finished during a shutdown.
   - A caller that goes away (a cancelled call, a deadline, a lost connection) drops the
     handler at its next `await`, which is between two holds. The entries applied so far
     stay, nothing more is applied, and there is no answer. The batch is not finished in
     the background: a controller that gave up and sent a corrected batch must not have
     the old one overwrite it.
   - Both are an unknown outcome, which the controller contract already covers: the
     reconcile loop reads `ListOriginatedRoutes` or sends its desired state again. Only a
     batch applied whole is answered with its count.
6. **Persistence and replay.** Originated routes are ephemeral (`Persistence::Ephemeral`):
   nothing is stored per batch, and after a restart the controller replays its desired
   state before `CompleteReplay`. A replayed batch is applied in holds like any other;
   the replay hold and End-of-RIB (ADR-019, #282) are unchanged.
7. **Metrics.** Each hold is one sample of `ironbgpd_state_lock_hold_seconds{kind}`
   (`grpc_originate_batch`, `grpc_withdraw_batch`, and the read holds of the check,
   `grpc_originate_batch_check`), so the histogram's count is the number of holds and
   each sample its duration. `ironbgpd_state_lock_wait_seconds{kind="grpc_originate"}`
   is what a single change waited. No new metric.
8. **A refusal fits in its trailer.** A refused request is answered with a status
   whose message is at most 1 KiB (`grpc_batch::MESSAGE_BYTES`): for a refusal over
   many entries (conflicting duplicates, unmet `EXACT` entries), the number of
   problems, as many of the first as fit, and how many are not shown; any other
   message (one that echoes a field) is cut at that length. The bound comes from the
   receiver's limit, not from a test: the message is the `grpc-message` trailer, in the
   response's last HTTP/2 header block, which a client refuses above its
   `SETTINGS_MAX_HEADER_LIST_SIZE` (hyper, under tonic: 16 KiB; gRPC's C core: 8 KiB).
   Percent-encoding at most triples it, to 3 KiB. Before this, a 4 MiB batch of
   conflicting pairs was refused with a message of megabytes, and a tonic client got
   `RESOURCE_EXHAUSTED` ("h2 protocol error", GOAWAY `too_many_continuations`) in
   place of `INVALID_ARGUMENT`: it could not tell that nothing had been applied. The
   count plus the first problems is the contract; a caller that needs every problem
   fixes the first and sends the request again, or validates with smaller requests.
   Every refusal still comes before anything is applied.
9. **Judging a batch runs off the async workers.** Parsing and the duplicate check take
   no lock but cost CPU in proportion to the batch: about 600 ms for the largest batch
   in a debug build on a loaded 2-CPU host, 70–135 ms for a 1 MiB one. They run on
   tokio's blocking pool (`grpc_batch::off_the_runtime`). On an async worker that worker
   ran nothing else meanwhile, and a single change whose connection was queued on it
   waited before it ever asked for the lock. That was the 580 ms single change in CI
   on the first version of this change (see Consequences). Decoding the request
   message is still done by tonic on a worker, before the handler runs.

### Why origination can do without atomicity

What a batch is for is a set of independent routes, one per prefix. Nothing reads two
prefixes together: best-path selection, export and the kernel are per prefix, and peers
already receive a batch as many UPDATEs that arrive over time, never as one unit.
Applied in one hold, a batch was atomic only to readers inside the daemon, and the
controller cannot observe that either: a listing of a large table is itself read in
chunks (ADR-033). What the controller relies on is that an answered batch is fully
applied, that a refused one changed nothing, and that anything else is an unknown
outcome it reconciles. All three still hold.

### What the `EXACT` check can and cannot promise now

ADR-018 asks that validation run "under the same state and configuration generation that
commits the route". In one hold that was literally true. Now a peer can come up, or an
export policy change, between the check and the hold that applies an entry. That is the
same as the change happening just after a batch applied in one hold: the send path
(`outbound::finish_export`) never advertises a route that requires its next hop with
another one; it suppresses it toward that peer, logs a warning, and the per-peer listing
shows no entry for that peer. So the check is the caller's early refusal, and the send
path is the guarantee, as it already was for any later configuration change.

### Alternatives not taken

- **A documented maximum number of routes per request.** It bounds the hold only by
  making the maximum small, and every bound picked that way trades block latency
  against batch throughput. It also changes the API contract for an internal reason.
  Holds bound the latency at any request size.
- **An urgent lane: a separate queue or priority for single changes.** The lock is
  already a FIFO that a single change joins; with bounded holds it waits for one hold,
  which is what a lane would buy. A real priority lane would let a single change
  overtake a batch entry for the same prefix that was applied before it, so per-prefix
  order would need sequence tracking (the same reason ADR-022's amendment did not add one
  for outbound UPDATEs).
- **Finishing the batch in a spawned task when the caller goes away.** It keeps "all or
  nothing" for a cancelled call, but an orphaned batch can then overwrite a newer one
  sent by a controller that timed out and retried, and it needs its own owner and
  shutdown behaviour. Stopping at the caller's departure keeps the unknown outcome the
  contract already has.
- **Checking `EXACT` again in each apply hold.** A later hold could then refuse after
  earlier holds applied, so refuse-before-apply would no longer hold; and the send path
  enforces the requirement anyway.
- **Building the batch's Loc-RIB changes off the lock and swapping them in.** The table
  is copy-on-write (`Arc::make_mut`), so a swap copies it; and propagation to peers needs
  the state anyway.

### Consequences

- Measured after, same test and build: the largest batch (144,277 routes) took 68–73
  holds in four runs, the 1 MiB one 16–21. The longest single change during the largest
  batch was 13.9–15.9 ms in three runs and 3.4–4.5 ms during the 1 MiB one, with its lock
  wait in the ≤ 15–25 ms bucket and ≤ 4–5 ms. One run had a single change of 71 ms whose
  lock wait was still ≤ 15 ms: the time was outside the lock (the gRPC server and the
  test's client on a loaded host). The batch itself took 237–254 ms with 98–1,342 single
  changes interleaved, against 218 ms in one hold.
- The longest hold of the largest batch (≤ 15–25 ms) is not the 2 ms budget. A hold in
  which one of the table's hash maps grows moves every entry, so its cost grows with the
  table, not with the batch; a single change that triggers growth pays it too. That is
  #107's (and ADR-022's) remaining whole-table cost, not a batch effect.
- CI, 2-CPU runner, debug build: on the first version of this change one single change
  during the largest batch took 580 ms end to end, with every lock wait in the ≤ 100 ms
  bucket. It was reproduced pinned to 2 CPUs with two busy loops: 663 ms, 377 ms, and
  147–221 ms at 1 MiB. Each such change began within the first 25 ms of the batch call,
  before the batch's handler had judged the request, and its own handler never took
  more than 63 ms. The batch's parse and duplicate check took 580–630 ms (70–135 ms at
  1 MiB) on an async worker, so the change was waiting for a CPU on that worker, not
  for the lock. With judging moved to the blocking pool (decision 9), six runs under
  the same load had no start-of-batch stall at 1 MiB (longest 51 ms). At the largest
  size, five of six had none (longest 63 ms, a hold where a hash map grows). One run
  still had a 318 ms stall at the start, which is tonic decoding the 4 MiB message on
  a worker. The end-to-end latency in `originate_response_bound.rs` is therefore
  printed, not asserted; the hold count is asserted there.
- In-process, with every hold traced (`grpc_batch_tests.rs`), the order of lock events
  is recorded as sequence numbers: a write's place once it is in the lock's queue
  (taken after its first poll returned pending), its grant, and its release. At either
  size no single change was granted after more than one batch hold that was still held
  once it had queued, and no batch hold did more than 2 ms + 40 ms of CPU time in a
  debug build (the longest was 10.3 ms at the largest size, 2.5 ms at 1 MiB). The
  check fails for a batch in one hold, where single changes wait for a hold of 312 ms
  of CPU. A clock-based version of the order check (overlap of the time the lock was
  asked for) could report a false overtaking when a thread was descheduled between
  taking the time and joining the queue; sequence numbers taken after queuing cannot.
- The property test drives a batch past its hold limit (one to five entries a hold) with
  random single changes between holds, and checks after every hold and at the end against
  a model that applies the writes one at a time in lock order; with no single change it
  also checks equality with the same batch applied in one hold.

### Amendment: one hold at a time with the store too (2026-12-12, #523)

**Defect.** ADR-073 added a second lock in front of the state lock: the originated-route
store's journal, a first-in, first-out mutex that every origination and withdrawal holds
from before its store write until after it is applied, so that the store's order is the
RIB's. A batch took the journal once, wrote the whole batch, applied it in holds and
released it after the last hold. A single change takes the journal first, so it waited for
the whole batch and its write, not one hold. Every latency figure above, and ADR-082's,
was measured without a store; the latency test ran with `store: None`. With
`forwarding_state_after_crash` on, a debug build measured 386 ms for a single change
behind a quarter-size batch, against 3 ms without the store (the audit of 2026-12-12).

**Decision.** With a store, a batch takes the journal for **one hold of the state lock at
a time** (`grpc_batch::apply_journalled`), and writes only what that hold applies:

1. Take the journal. If the daemon is stopping, stop (nothing more is written).
2. For originations: write and flush that hold's run.
3. Take the state lock, check for a stop as before, apply the run, release the lock.
4. For withdrawals: write and flush what the hold applied.
5. Release the journal.

A single change queued for the journal meanwhile is granted it before the batch's next
turn (the mutex is first in, first out), so it waits for what is left of the turn under
way: one hold and one store write. Without a store nothing changes.

**Why the order still holds** (ADR-073 decision 2: the store's order is the RIB's, and
the store is never short of the RIB):

- Every change to originated routes, single or a batch's run, is written and applied in
  one turn at the journal, and the state lock is taken for originated routes only inside
  such a turn (the RPCs are the only writers). Turns are totally ordered, so two changes
  to one prefix are applied in the order of their turns and written in that order too.
  Within a run, records are in request order, which is the order the run applies them.
- In a turn, what is written before the hold is an origination and what is written after
  is a withdrawal. A turn cut off (a stop, a caller that goes away, a failed write) can
  only leave the store with an origination not applied or without a withdrawal applied:
  extra routes, never missing ones.

**Rejected: write the whole batch first, then release the journal between holds.** Not
equivalent. A single change to a prefix the batch has written but not yet applied would be
written after the batch's record and applied before the batch's entry: a single
withdrawal leaves the store without a route the RIB then holds. For a withdraw batch
written after its last hold, a single origination between a hold that withdrew the prefix
and the final write is followed by the batch's withdrawal record: the same. Both are
negative controls below.

**The run of an origination hold is fixed before the hold.** It is written before the
hold, so the hold must apply all of it; a hold that stopped at the clock would leave
written but unapplied entries behind it when the journal is released, which is the case
just rejected. So with a store an origination hold applies its whole run, and the time
limit sizes the next run instead: the entries the hold applied before the clock said it
was over, or, if it never did, what the time used says would fit, at most twice the run
(`grpc_batch::next_run`); the first run is 16 entries and the count limit (4,096) bounds
every run. With steady cost a hold takes about the time limit, as before; a cost that
rises between two holds overruns once, by that rise, and the next run is smaller.
Withdrawal holds stop at the clock as before, since they write after.

**Costs.** One write and `fdatasync` per hold of a batch with the store on, in place of
one per batch: for the largest batch (some 144,000 routes), some 35–70 holds in a release
build, so as many flushes, each in the batch's own time and outside the state lock. The
first holds of a batch are small (16 entries, then growing) until the rate is known. Not
measured on the target disk; the outbound and origination benchmarks are to be re-run.

**Observable.** `ironbgpd_originated_store_journal_wait_seconds{kind}` records how long a
single change (`grpc_originate`, `grpc_withdraw`) waited for the journal. Each batch counts
the holds it finished under the journal, and a single change reads every batch's count
when it joins the journal's queue and when it gets the journal. With several batches
under way it may rightly wait for one turn of each, so what is judged is the most any one
batch advanced. More than one, which the design rules out, is counted in `ironbgpd_single_change_waited_past_one_hold_total{kind}` and
logged at WARN with `batch_holds` and `waited_ms`.

**Evidence** (`grpc_batch_tests.rs`):

- `with_a_store_a_single_change_between_two_holds_does_not_wait_for_the_batch`: a batch
  paused after its first hold; a single change made then is applied and written while the
  batch stays paused. Fails on `main` before the fix for both batch kinds.
- `with_a_store_a_single_change_waits_for_at_most_one_batch_hold`: `singles_during`'s
  harness with the store on for both, a quarter-size batch originated and then withdrawn
  with `HoldLimits::DAEMON`. The batch holds each single change waited through are
  counted from the state lock's trace between its place in the journal's queue and its
  grant (sequence numbers, not clocks): at most one, and some changes waited for exactly
  one; no batch hold over the work bound. Negative control
  `the_store_latency_check_fails_when_the_batch_holds_the_journal`
  (`Mutant::BatchHoldsJournal`, the code before the fix): a single change waited through
  234–253 holds.
- `with_a_store_the_store_replays_to_the_rib_whatever_the_interleaving` (proptest):
  random batches (originate or withdraw), one to five entries a hold, random single
  changes, often to the batch's own prefixes, between holds, and a caller that goes away
  at a random hold. After every hold and at the end, the store read by the test's own
  fold of the record format equals the routes the daemon lists, MED included, and the
  model; the file reads back whole. Negative control
  `the_store_order_check_fails_when_a_batch_is_written_whole`
  (`Mutant::BatchWrittenWhole`, the rejected alternative): the store ends short of the RIB
  for each direction.
- Failure paths: a shutdown between holds
  (`with_a_store_a_batch_stopped_by_a_shutdown_leaves_the_store_the_rib`); a caller gone
  after a run is written and before it is applied
  (`with_a_store_a_batch_cut_off_after_writing_leaves_the_store_a_superset`, then later
  single changes are written in order after it); a withdrawal cut off before it is applied
  (the existing `a_withdrawal_cut_off_before_it_is_applied_leaves_the_route_in_the_store`).
- `a_single_change_that_waited_past_one_batch_hold_is_counted_and_logged`: the metric,
  the counter and the WARN line.
- Against the binary: `originate_response_bound.rs`,
  `with_the_store_a_single_change_does_not_wait_for_a_batch_of_the_largest_size` (the
  largest batch and a quarter of it with the store on; every single change's journal wait
  recorded and none counted past one hold), and `forwarding_state_after_crash.rs`,
  `a_crash_during_a_batch_with_single_changes_keeps_every_acknowledged_change` (SIGKILL
  during alternating 20,000-route batches and single changes; every acknowledged single
  change is in the store as answered, and the next start reads it intact and sets F).

---

## ADR-065 — A session's TTL is per peer; eBGP defaults to one hop; GTSM is opt-in

**Date:** 2026-12-06
**Status:** Accepted (issue #338)

### Context

No socket option set the IP TTL (IPv6 hop limit) of a BGP session, so every session sent
with the operating system's default (Linux `net.ipv4.ip_default_ttl`, 64 unless changed)
and accepted any. The daemon behaved as "eBGP multihop 64" toward every peer, without
saying so, and had no RFC 5082 GTSM. The pilot deployment peers over eBGP multihop
with TTL 2, and a router that requires GTSM could not be given a matching session.

What the RFCs say, read from the text (rfc-editor.org, 2026-12-06):

- **RFC 4271** sets no TTL. §5.1.3 distinguishes an external peer "one IP hop away from
  the speaker" from one "multiple IP hops away from the speaker (aka "multihop EBGP")",
  for the choice of NEXT_HOP only. §8 and the Security Considerations say nothing about
  TTL. Nothing in RFC 4271 is amended on this point.
- **RFC 5082** (GTSM; obsoletes RFC 3682; not updated since) §3: GTSM "SHOULD NOT be
  enabled by default in order to remain backward-compatible"; when enabled, "The TTL
  field in all IP packets used for transmission of messages associated with
  GTSM-enabled protocol sessions MUST be set to 255"; received packets of the session
  whose "TTL values are NOT within the expected range" are *Dangerous*, and an
  implementation "MAY drop packets classified as Dangerous" and "MUST NOT drop (as part
  of GTSM processing) packets classified as Trusted or Unknown". §2 item 3: GTSM "can be
  configured on a per-peer (group) basis". §2.1: it is configured manually on both
  ends; there is no negotiation. §5.5 and Appendix A (non-normative): a multi-hop form
  would check "that the TTL is within a configured number of hops from 255".
- **RFC 7454** §5.2 (BCP): "Instead of sending TCP packets with TTL value of 1, the BGP
  speakers send the TCP packets with TTL value of 255"; operators "SHOULD implement TTL
  security on directly connected BGP peerings"; multi-hop GTSM "is not as effective
  because anyone inside the TTL diameter could spoof the TTL".

### Decision

1. **Two per-peer settings.** `ebgp_multihop = n` (1 to 255) sends with TTL `n` and
   checks nothing. `ttl_security_hops = h` (1 to 254) is GTSM: send with TTL 255 and
   have the kernel drop every segment from the peer below `256 − h` (`IP_MINTTL`,
   `IPV6_MINHOPCOUNT`). `h = 1` accepts only 255, RFC 5082 §3's directly connected
   case; larger values are Appendix A's multi-hop form. 0 hops could never be met and
   255 checks nothing, so both are refused.
2. **They are alternatives.** RFC 5082 §3 sends every GTSM packet at 255, so a multihop
   TTL beside it would never be used. Setting both is a configuration error, not a
   precedence rule.
3. **Defaults.** An eBGP session, confederation members included, sends at **TTL 1**
   unless `ebgp_multihop` says otherwise. An iBGP session keeps the OS default, and
   `ebgp_multihop` on one is refused (it is most likely a mistyped `remote_as`). GTSM
   is off unless configured, as RFC 5082 §3 requires.
4. **Both directions, before any byte.** The session applies its TTL and minimum to the
   outbound socket before `connect()`, so the SYN carries the TTL and the SYN-ACK is
   checked, and to an accepted connection before it reads or writes anything on it. A
   socket the setting cannot be applied to is not used: the dial fails, or the accepted
   connection is closed, and the reason is logged at error level.
5. **The listening socket sends at TTL 255,** both families. The SYN-ACK of a passive
   open leaves from the listening socket, with its TTL, before anyone knows which peer
   the SYN came from; a GTSM peer drops a SYN-ACK below 255, so a lower listener TTL
   would make every passive open from a GTSM peer fail. A higher TTL on a SYN-ACK
   costs nothing for other peers: it only lets the reply travel as far as the SYN came.
   An accepted socket inherits the listener's 255, so the session replaces it with its
   own setting; for an iBGP session that means putting the OS default back (`-1` for
   `IP_TTL` and `IPV6_UNICAST_HOPS` on Linux), so a passive iBGP session sends exactly
   what an active one does.
6. **Fail closed where GTSM cannot be enforced.** `ttl_security_hops` on a build other
   than Linux is refused by `check` and at start, and a kernel that answers
   `ENOPROTOOPT` makes the connection unusable. Unlike TCP MD5 there is no best-effort
   mode: a GTSM session that does not drop anything is not one.
7. **`AddPeer` is unchanged.** Peers added over gRPC get the defaults (TTL 1 for eBGP,
   no GTSM). Carrying the two settings in `AddPeerRequest` and the sidecar is left for
   when a dynamic multihop peer is needed (`TODO.md`).

### Why TTL 1 for eBGP, a changed default

The old behaviour was never chosen: it was whatever the kernel did. Three options:

- **Keep the OS default.** No configuration breaks, but an eBGP session reaches any
  peer within 64 hops, `ebgp_multihop` would mean nothing unless it were below 64, and
  the daemon's behaviour would differ from a router's on the same link, the opposite of
  what an operator configuring both ends expects.
- **TTL 1 (chosen).** Routers conventionally send eBGP at TTL 1 unless multihop is
  configured, and RFC 7454 §5.2 describes TTL 1 as the baseline GTSM improves on. With
  it, an eBGP peer farther than the operator said fails to connect instead of
  connecting silently, so the configuration states the topology, and the same
  `ebgp_multihop` value means the same on both ends.
- **TTL 255.** Reaches as far as 64 and offers nothing without a receive check.

The cost is compatibility: an existing eBGP peer more than one router hop away, set up
before this change, stops connecting until `ebgp_multihop` is set. Directly connected
peers, including those across a bridge or container network (the e2e suites, the lab),
and loopback are one hop and are unaffected. The project has no released version and
its first deployment is being configured now, so the change is made now and stated in
the changelog and the README. A `traceroute` counts the hops.

### What is not enforced, and why

- **The passive handshake, and segments before the session takes the connection.**
  Linux keeps one `min_ttl` per socket. The listening socket is shared by every peer of
  its family, so it cannot carry a per-peer minimum; the check can start only on the
  accepted socket. The SYN, the final ACK, and any data that arrives between the
  handshake and the session's `setsockopt` are not checked. An off-path spoofer cannot
  complete the handshake without the SYN-ACK's sequence number, so this exposes the
  session only to an attacker who sees the path; RFC 5082 §3 makes the drop a MAY in any
  case. Ways to close it, not taken here: `TCP_SAVE_SYN` to read the SYN's TTL after
  `accept()`, or a minimum on the listening socket when every peer of the family uses
  GTSM with the same hops.
- **A connected check.** Routers conventionally also refuse an eBGP peer that is not on
  a connected subnet unless multihop is configured. The daemon does not; TTL 1 alone
  makes such a session fail to establish.
- **Fragments.** RFC 5082 §5.4: non-initial fragments carry no TCP header and cannot be
  classified. The kernel checks the reassembled datagram's TTL; nothing more is done.
- **Other platforms.** Only Linux has an adapter for the minimum (`ironbgp-sys`,
  `min_ttl`). The outbound TTL uses portable `IP_TTL` / `IPV6_UNICAST_HOPS` and works
  everywhere.

### Evidence

- `ironbgp-sys` `min_ttl`: the minimum set is the minimum the kernel reports, both
  families, ends of the range; a TTL set to 255 and restored reads back as a fresh
  socket's.
- `ironbgp-session` `transport::ttl_tests`, on loopback where a packet arrives with
  the TTL it was sent with, so a client's own `IP_TTL` stands in for distance and no
  privilege is needed:
  - read back with `getsockopt`: the dialled socket, and the accepted socket (through a
    duplicate descriptor taken before it was handed over, read after the session sent
    its OPEN on it), hold the configured TTL and minimum, IPv4 and IPv6;
  - through the daemon's own listener, an iBGP (OS default) session puts the inherited
    255 back to what a fresh socket sends with before its OPEN; the precondition reads
    the inherited 255 first, and with the restore removed the test fails;
  - passive GTSM on the wire: a client at TTL 254 gets the session's OPEN, its own OPEN
    is dropped (no KEEPALIVE, `TCPMinTTLDrop` rises), and the kernel's retransmission of
    the same OPEN at 255 is answered; a client at 255 is answered at once;
  - active GTSM on the wire: a listener requiring 255 never sees a SYN at TTL 1 and
    accepts the GTSM dial.
- `transport::listener` tests: the listening socket, and its replacement after a key
  change, send at 255; a client requiring 255 completes its handshake with it.
- `ironbgpd`: `peer_session` gives each peer type its TTL; validation and
  `ironbgpd check` refuse each invalid combination with a message naming the key
  (`validation/tests.rs`, `tests/check_command.rs`).
- Against a router, `lab/ceos-multihop` (Arista cEOS 4.32.0F two IP hops away
  through a Linux router, IPv4 and IPv6, image built from this change), judged by
  the router's own neighbor state, 2026-12-06:
  - `ebgp_multihop = 2` with the router's `ebgp-multihop 2`: both sessions Established.
  - Control, the default (TTL 1): neither came up in 180 s. The router stayed in
    OpenSent, and `mid` sent 42 ICMPv4 and 55 ICMPv6 Time Exceeded: our packets
    died at the first hop.
  - `ttl_security_hops = 2` with the router's `ttl maximum-hops 2` (EOS also needs
    `ebgp-multihop` for a peer off its connected subnets, and still reports "TTL is
    255"): both sessions Established.
  - Control, `ttl_security_hops = 1`: neither came up. The router reached
    OpenConfirm, so our OPEN, sent at 255, reached it over a connection the router
    opened. Its OPEN and KEEPALIVE, arriving at 254, were dropped by the speaker's
    kernel (`TCPMinTTLDrop` 131). The router's handshake itself was not checked,
    as stated above.
  - Each family is judged on its own, and a control fails if either family is
    Established at any observation. Control for that judgment, `half` (multihop on
    the IPv4 peer only): the router ended at "Established OpenSent", IPv4 up and IPv6
    never, and the verdict was `v4`. Judged only on "both Established", as the
    runner first was, it would have been `down`: a pass for a control that had
    regressed in one family. A second run of all five cases passed.

---

## ADR-066 — Per-peer export readback is derived from the send path, and never claims more than a local handoff

**Date:** 2026-12-06
**Status:** Accepted (issue #359; completes item 6 of ADR-018)

### Context

`OriginateRoute` and its batch form answer when the daemon has accepted a route. They say
nothing about any peer. ADR-018 item 6 asks for a per-peer readback that tells apart
eligible, queued, sent and suppressed, and reports a peer with no session as pending. A
controller needs it to tell "the daemon will never send this to that peer" (a policy, an
exact next hop that cannot be met) from "it is on its way" and from "it was handed over".

There are now several places a prefix can wait between the Loc-RIB and a peer: the MRAI
hold, the coalescing buffer, the outbound queue's `changes` and `walked` sets, a table walk
that has yet to reach it, a queued follow-up walk (ADR-062, #467), selection deferral
(RFC 4724 §4.1), and the session's own UPDATE channel. A readback that kept its own record
of these would drift from them as each changes; this project has had that bug class before.

RFC 4271, re-read 2026-12-06:

- §3.2: "The Adj-RIBs-Out stores information the local BGP speaker selected for
  advertisement to its peers. The routing information stored in the Adj-RIBs-Out will be
  carried in the local BGP speaker's UPDATE messages and advertised to its peers."
- §9.2.1.1 governs only when: "the minimum amount of time that must elapse between an
  advertisement and/or withdrawal of routes to a particular destination by a BGP speaker to
  a peer".
- §2: TCP "eliminates the need to implement explicit update fragmentation, retransmission,
  acknowledgement, and sequencing".

No later RFC adds an acknowledgement of an UPDATE. A speaker cannot know that a peer
received a route, let alone installed it.

### Decision

1. **One read-only RPC**, `OriginationService.GetExportStatus(peer, prefixes)`, answering
   per prefix with two separate axes:
   - **eligibility**: whether the peer is to hold the selected route now, by the export
     rules, and if not, why (`ExportSuppression`: no selected route, export policy, the
     exact next hop cannot be met, the peer's own address, no IPv6 next hop or
     `local_ipv6`, source peer, reflection, iBGP split horizon, unknown originator, family
     not negotiated);
   - **delivery**: `PENDING` (no session, or selection deferred), `QUEUED` (with the stage,
     the action it will leave the peer with, and the walk that owes it, if any), `SENT`, or
     `NOT_ADVERTISED`.

   Each status also carries the selected route's source and next hop, the originated
   request (next hop, `NextHopRequirement`, and whether its next hop resolves, RFC 4271
   §9.1.2), the next hop the peer is to be sent, and the next hop of what its Adj-RIB-Out
   holds.
2. **`SENT` means handed to the session's outgoing queue**, the furthest this daemon can
   see. It is documented as that everywhere, never as received or installed. Whether the
   receiving router installed the route must be checked there.
3. **Derived, not recorded.** Eligibility is the send path's own verdict:
   `propagate_prefix` is now `apply_verdict(export_verdict(...))`, and the readback calls
   the same `export_verdict`. Delivery is read from the outbound queue
   (`pending_entry`, `revisit`), the MRAI tracker, the coalescing buffer and the Adj-RIB-Out.
   Whether a walk owes a prefix is the walk's own rule (`walk::visit_owes`), applied to the
   same verdict. End-of-RIB status is `FamilyQueue::end_of_rib_status`, the one decision the
   pump sends End-of-RIB by (`end_of_rib_ready` now compares against it). There is no state
   kept only for the readback except the configuration generation (item 4).
4. **Scope.** Every response carries an `ExportScope`: the daemon instance id, the peer's
   export configuration generation (new when the peer is defined or its export default
   changes), its session generation (0 with no session), and each family's negotiation,
   deferral and End-of-RIB status. A request may pin both generations
   (`expect_*_generation`); one that no longer matches is refused with
   `FAILED_PRECONDITION`.
5. **Bounds.** At most 1,024 prefixes per request (`INVALID_ARGUMENT` otherwise, including
   zero, so there is no "0 means everything", cf. #115). The largest status encodes in
   under 400 bytes (a test encodes the worst case), so a response is under 512 KiB. The
   request is read in holds of the shared lock of at most 256 prefixes or 2 ms
   (`HoldBudget`, the pump's own `HOLD_TIME`), yielding between them, so a readback keeps a
   writer waiting no longer than a pump turn does. If the scope changes between holds the
   request fails with `ABORTED`, so one response is never of two sessions or two
   configurations. Within one scope a prefix is read as it is when its hold reads it: the
   response is not a snapshot of one instant, as with `ListOriginatedRoutes` (ADR-061).
6. **Unknown inputs.** A peer that is not configured is `NOT_FOUND`. A prefix with no route
   at all is answered (eligibility `SUPPRESSED`/`NO_SELECTED_ROUTE`), not refused: "not
   originated" is an answer a controller needs.

### Consequences

- A blocking controller can read back, per peer, what it asked for, and tell a refusal that
  will not resolve itself from one that waits for a session.
- The readback is `Read` access, like the other listings.
- Every place a prefix can wait must be visible to `status`: a new stage in the send path
  needs a matching delivery stage. The model test (`export_status_tests`, random runs of
  originations, withdrawals, policy changes, flaps and a peer that reads slowly, checked
  against a model and the wire) is what catches one that is missed; it found two while this
  was written (an MRAI hold of a route since suppressed, and a prefix both pending and ahead
  of a follow-up walk). Review found a third (a walk under way that owes a prefix nothing
  hid a ROUTE-REFRESH follow-up that does); the model now also asserts that, between
  changes, a prefix reported with nothing owed neither comes to owe an UPDATE nor gets one,
  and it fails at once with that bug put back.
- Not covered: a learned route's per-peer status is answered the same way, but the
  acceptance criteria and tests are written for originated routes. Measured hold time is
  under 0.25 ms CPU for a full request against 100,000 routes in a release build; the
  test bound is 2 ms plus a debug-build tolerance.

---

## ADR-067 — A message is sent, for the `SendHoldTimer`, when the peer's TCP has acknowledged it

**Date:** 2026-12-07
**Status:** Accepted (issue #204; amends the "sent" of #102 / PR #161)

### Context

PR #161 counted a message as sent, for the RFC 9687 `SendHoldTimer`, when the local
socket accepted its last byte. On an idle session the only messages are KEEPALIVEs, 19
bytes each, one per `KeepaliveTime`. Behind a peer's zero receive window each one still
goes into the local socket, and each one restarted the timer. `TCP_NOTSENT_LOWAT` (64 KiB,
ADR-022 amendment) is the only thing that stops the socket taking them: 3,449 KEEPALIVEs,
28.7 hours at a 90 s `HoldTime`. The timer starts to run only after that. Measured
with a 3 s `HoldTime` (a KEEPALIVE a second), a 4 s `SendHoldTime` and the smallest peer
receive buffer: closed 3,516 s after the session went idle (debug build, loopback).

RFC 9687, re-read 2026-12-07 (not updated by any later RFC):

- §3: a peer "advertising a TCP Receive Window (RCV.WND) of size zero ... prevents the
  local system from sending KEEPALIVE, UPDATE, or any other critical BGP messages across
  the network socket to the remote speaker."
- §4.1: "SendHoldTime determines how long a BGP speaker will stay in the Established
  state before the TCP connection is dropped because no BGP messages can be transmitted
  to its peer."
- §4.3: "Each time the local system sends a BGP message, it restarts the SendHoldTimer".
- §5: "If the local system does not send any BGP messages within the period specified in
  SendHoldTime, then a NOTIFICATION message ... MAY be sent and the BGP connection MUST be
  closed."
- §7: "When the local system recognizes that a remote speaker has not processed any BGP
  messages for the duration of the SendHoldTime".

RFC 4271 does not define when a message is sent either. Its HoldTimer (§4.4, §6.5,
§8.2.2 Event 10) is the receiving side and is unchanged. Its KeepaliveTimer is restarted
"each time the local system sends a KEEPALIVE or UPDATE message" (§8.2.2); that is the
local act of sending, and stays as it was.

So "sends" in §4.3 means transmitted to the peer (§4.1), and §3 names a KEEPALIVE that
cannot cross the network socket as not sent. A socket accepting it does not send it.
Counting it was a misreading.

Measured on Linux 7.2 over loopback, with a peer that stops reading and 19-byte writes
(a probe script, in the evidence for issue #204's PR): with the smallest receive buffer Linux allows (2,304
bytes) the peer's TCP takes 60 KEEPALIVEs before its window is zero; with 8 KiB, 287; with
256 KiB, 11,329. Then the local socket takes 64 KiB more and refuses. A zero-window probe
carries no new data, so its acknowledgement does not move `snd_una`.

### Decision

1. **A message is sent when the peer's TCP has acknowledged its last byte.** On Linux the
   writer reads `SIOCOUTQ` (`write_seq − snd_una`: bytes written and not acknowledged).
   The sink already keeps each message's boundaries; it now also keeps where each written
   message ends in the stream, and a message counts once the acknowledged prefix covers
   its end. Part of a message still does not count (PR #161).
2. **The session asks after every write, at the deadline, and every `SendHoldTime / 8`
   while a message is outstanding** (`Timer::SendHoldCheck`, `SEND_HOLD_CHECKS`). The
   deadline's own look comes first: the timer expires only if a fresh look finds no
   message acknowledged since it last restarted.
3. **Expiry takes the existing path:** Event 29, the §5 error log, the
   `send_hold_timer_expired` reason, the NOTIFICATION queued without waiting for it, and
   an aborted connection.
4. **Where the transport cannot tell** (a mock, any OS but Linux, or a failed `ioctl`,
   which is logged once and stops the tracking for that connection), a written message
   counts as sent, as before.

### What this bounds, and what it cannot

- **Closed window.** A peer whose TCP takes no whole message is closed between
  `SendHoldTime` and `SendHoldTime × 9/8` after the last one it took: 480–540 s at the
  default. Measured with `SendHoldTime` 4 s: 4.0 s after the peer's last whole message, in
  the idle test and in the KEEPALIVE-only one. The idle test passed 20 of 20 runs pinned
  to two CPUs shared with four busy loops.
- **Before the window closes, nothing can tell.** Until the peer's receive buffer is full,
  its TCP acknowledges what it is sent whether or not the BGP process reads it. That is
  transmission to the peer, by §4.1, and no local mechanism can distinguish a stopped
  reader from a slow one by then. An UPDATE closes the window at once. With KEEPALIVEs
  alone the time is the peer's buffer divided by 19 bytes per `KeepaliveTime`: about 55
  s with the smallest buffer and a 1 s `KeepaliveTime` (measured 58.2 s idle, then
  `SendHoldTime`), and hours with a large buffer at 30 s. A peer in that state also sees
  none of our KEEPALIVEs, so its own HoldTimer is the bound on its side.
- **A slow peer that still reads.** It is closed only if it completes no message for
  `SendHoldTime`. Reading steadily at `r` bytes a second behind a backlog, it completes a
  message of `L` bytes about every `L / r` seconds, so the boundary is `r ≈ L /
  SendHoldTime`. Measured with 4,027-byte UPDATEs and a 4 s `SendHoldTime` (predicted
  1,007 B/s): a peer reading 1,050 B/s stayed up for 40 s, one reading 964 B/s was closed.
  At the default 480 s: 8.5 B/s for 4,096-byte messages, 137 B/s for 65,535 (RFC 8654).
- **The boundary before this change.** A message counted when a write completed, and
  behind a slow peer writes complete only when the kernel wakes the writer. With
  `TCP_NOTSENT_LOWAT` set, Linux accepts writes while fewer than `lowat` bytes are unsent
  but reports the socket writable only below `lowat / 2` (`tcp_stream_memory_free` with
  `wake`). Observed with a probe (edge-triggered epoll, as tokio uses): the writer blocks
  at 65,659 unsent bytes and is woken at 32,251, every time; with `lowat` 16 KiB, at 16,699
  and 8,059. So a backlogged session completed a write once per 32 KiB the peer took, and
  a peer was closed if `32,768 / r > SendHoldTime`: 8,192 B/s at 4 s, **68 B/s at the
  default 480 s**. Measured on `main` (loopback reads come in plateaus): at 4 s, peers
  reading 2.5, 5.7 and 5.9 KB/s were closed at 4.0 s and 11.5 KB/s stayed up; at 7 s
  (boundary 4.7 KB/s), 5.8 KB/s stayed up for 70 s. Production was at risk only from a
  peer averaging under 68 B/s behind a backlog, far below a router taking a table. Since
  this change the wake-up granularity no longer affects the timer on Linux; it still does
  wherever a written message counts as sent (macOS, other systems).
- **Cost.** One `ioctl` per write and per check: 76 ns each (release build, this host).
  The message ends kept per session are those the kernel still holds unacknowledged, at
  most its send buffer over 19 bytes.

### Considered and not chosen

- **`TCP_USER_TIMEOUT`.** tcp(7) documents it for "buffered data [that] may remain
  untransmitted (due to zero window size)", and on Linux 7.2 a 3 s value did close a
  zero-window connection 3.3 s after the last acknowledgement. But the kernel closes the
  socket with `ETIMEDOUT`: the session sees a TCP failure, not Event 29, so there is no §5
  log or `send_hold_timer_expired` reason, and no NOTIFICATION attempt. It also changes
  how long retransmitted data may go unacknowledged on a lossy path (RFC 793's user
  timeout, which RFC 5482 lets a peer advertise), a second policy coupled to this one. It
  counts bytes, not messages. Its zero-window behaviour is Linux-specific and was not
  checked on older kernels. In the same probe it also closed a reader taking 100 B/s
  through an 8 KiB buffer.
- **A smaller `TCP_NOTSENT_LOWAT`.** At 1 byte the socket would refuse a KEEPALIVE while
  one is unsent, and the timer would run. But it is a throughput setting (ADR-022
  amendment), the first KEEPALIVE behind a newly closed window would still count, and it
  ties a correctness timer to a tuning value.
- **Counting transmission (`SIOCOUTQNSD`).** Behind a zero window it stops as acknowledgement
  does, but it counts data that may still be lost; acknowledgement is the furthest this
  side can see.
- **Watching the peer's advertised window** for signs that its application reads. Linux
  delays window updates until a read frees a useful amount, so a healthy idle peer reading
  every KEEPALIVE can leave the window's right edge still for a long time; this would close
  it.

### Consequences

- Linux only. macOS has `SO_NWRITE` (`so_snd.sb_cc`, which for TCP holds data until it is
  acknowledged), but nothing has been run there, so a written message still counts as
  sent on macOS and the issue stands there (`TODO.md`). macOS also sets no
  `TCP_NOTSENT_LOWAT`, so its local buffer is larger.
- The `SendHoldTimer` restarts up to `SendHoldTime / 8` after the acknowledgement that
  earned it, never before it.
- Tests: `tests/send_hold_zero_window.rs` (real TCP; the idle test fails without the fix,
  never closing in 30 s), unit tests of the session's looks with a mock that acknowledges
  on command, a property of the sink's accounting against a model, and
  `ironbgp-sys::send_queue`'s own tests on a real socket.

---

## ADR-068 — A pump hold ends within its time at every reading of the clock; a walk UPDATE goes out full unless that would delay it

**Date:** 2026-12-07
**Status:** Accepted (amends ADR-022's bounded holds and its packing of walked prefixes)

### Context

ADR-022 bounds each pump hold of the state lock to `HOLD_TIME` (2 ms) or `HOLD_PREFIXES`
(4,096 prefixes). Measured in a release build sending 1M–3M IPv4 routes to loopback
receivers, the bound did not hold: pump holds had p99 2.06–2.09 ms and a longest of
2.42 ms. Three causes, found by timing each piece of a hold:

- the clock was read every 64 units of work (`TIME_CHECK`), and a reading ended the hold
  only once the time had passed, so every time-bound hold overran by up to one stretch of
  64 units;
- a window's decisions were grouped by attributes and encoded in one unpaced step after
  the last reading (`UpdatePacker::new`, 0.15–0.42 ms for a window);
- a walk step with nothing yet sendable got the whole budget, not half.

The same runs found the UPDATEs of a dump short: 643–680 prefixes each on average, where
810 /32s fit in 4,096 octets (RFC 4271 §4.3: 23 octets of header and lengths, the path
attributes, then 5 octets per /32). A pump's window was capped by what was left of the
hold (about 2,048 prefixes after the walk's half), so each hold sent two full UPDATEs and
one of the remainder. Changes arriving during a dump made it worse, up to 42 % more
UPDATEs, as later-change turns cut walk windows shorter still.

RFC 4271 §4.3, re-read 2026-12-07: an UPDATE's length is at most 4,096 octets, raised to
65,535 for all but OPEN and KEEPALIVE by RFC 8654 §6 once the receiver advertises the
Extended Message capability; "An UPDATE message SHOULD NOT include the same address prefix
in the WITHDRAWN ROUTES and Network Layer Reachability Information fields". Nothing
requires a speaker to send a route at any particular moment beyond the MRAI (§9.2.1.1), so
holding a walked route back for the next hold is allowed; End-of-RIB (RFC 4724 §2) must
still follow every route of the initial update.

### Decision

1. **Every kind of work under the lock is paced, one unit each:** a walk visit; a decision
   built from the Adj-RIB-Out (the lookup, read one pending prefix at a time) and grouped
   with its UPDATE's attributes, which encodes them (`Grouping`, replacing the unpaced
   `UpdatePacker::new`); and an UPDATE handed to the session.
2. **The clock is read every 16 units (`TIME_CHECK`), and each reading predicts the
   next:** the hold is over once the time left is less than the last stretch between
   readings took (`HoldBudget::check`). So with work of steady cost a hold ends before its
   time, and it runs past it only by as much as one stretch takes longer than the one
   before: at most 16 units of the costliest work (a walk visit, up to 1.9 µs in the
   slowest steps measured at 3M routes: some 30 µs) or one UPDATE handed over (some
   20 µs). 16, not fewer: a reading costs about 10 ns, and units of 0.23–0.5 µs make 16
   of them a reading every 4–8 µs, under 0.3 % of the work.
3. **The flush rule.** An UPDATE is open when its group ran out of prefixes while one more
   of the family's longest would still have fitted. Every UPDATE goes as soon as it is
   built, except an open UPDATE of walked prefixes that is the last of its window, while
   the family's walk is under way and End-of-RIB holds none of `walked` back, and that
   does not carry the window's oldest prefix: it stays pending at the front of `walked`
   for the next hold to fill. A window of walked prefixes smaller than one UPDATE is not
   started once the pump has sent one of that family. Windows are rounded down to whole
   UPDATEs at the size of the last full one (a guess for performance only, first made
   from the message size). The walk marks no more than its hold can then send in whole
   UPDATEs (`s` sent after `s - pending` visited, within the hold's `left` units, when
   `s <= (left + pending) / 2`), and once that is not one UPDATE more and the hold has
   sent one, it waits for the next hold: what a hold marks it sends while its entries are
   still in the cache.
4. **Later changes are never held back:** each still goes in the next later-change turn,
   full or not. The walk's own UPDATEs do not wait past the walk: once it ends, or while
   End-of-RIB waits only for what is already in `walked`, they all go.

### Consequences

- The oldest pending prefix is never held back, so every pump of walked prefixes sends at
  least one UPDATE and a held-back prefix waits only for those ahead of it, in practice
  one hold. A held-back prefix is pending like any other: the replay barrier (ADR-062) and
  End-of-RIB wait for it unchanged.
- What is held back is built twice. With windows of whole UPDATEs that is little (1.0 % of
  prefixes at 3M routes to 8 peers). Counting an UPDATE the group filled exactly as open
  had made it 41 % in this change's first measurement, and the send 20–25 % slower; a test
  now bounds it (`a_dump_holds_back_at_most_two_updates_worth`).
- A hold under the flush rule ends at the last whole UPDATE it can both mark and send: two
  of 814 prefixes, 3,256 of its 4,096 units. So there are about a quarter more holds,
  each shorter (p50 1.06–1.45 ms against 1.34–1.85 ms). Measured at 3M routes to 8 peers,
  the pump holds the lock 1.6–6 % longer in all and the send takes 1.5–6 % longer; at 1M
  routes, or to one peer, there is no difference beyond the spread (Measured, below).
- Holds still run past 2 ms, but rarely (0.02–0.07 % past 2.05 ms), and those that were
  examined were caused by the kernel, not by unpaced work (Measured, below).
- Tests (`outbound_packing_tests`) decode every UPDATE of a dump, with and without changes
  during it and with Extended Messages, check each against RFC 4271 §4.3's layout and the
  size limit, that no prefix repeats within an UPDATE, that the peer ends with exactly the
  table, and that End-of-RIB follows the initial update; they count the walk's UPDATEs
  against the fewest that layout allows, computed independently. Other tests count the
  units of each kind done between two clock readings (at most 16), check the predictive
  reading on steady work (on a frozen clock), bound what is built twice, and bound what a
  pump leaves walked but unsent. Each has a mutant that must fail it: the old stride of 64,
  unpaced grouping, an unpredicted check, no flush rule, held-back prefixes lost, full
  UPDATEs counted as open, and the walk marking past whole UPDATEs.
- `grpc_batch.rs` applies a management batch `TIME_CHECK` entries at a time, so it now
  reads the clock every 16 entries, with the same predictive check.

### Measured 2026-12-07

Release builds of `main` (07ebf87b) and of this change, each with temporary timing of
every lock hold added (written off the lock), on one x86-64 host with 32 threads, loopback.
The throughput-envelope harness originates the table, then sends it 3 times to each of 1
or 8 receivers that read as fast as they can and check every prefix arrives exactly once;
"with changes" adds one change every 20 ms, 16 in flight. Two repetitions, before and after
interleaved, each run under the shared benchmark lock, each started only once the host's
1-minute load was under 2.5 (it was 0.8–1.8). Ranges are over the 6 sends, or the 2 runs
for lock time (summed over a run's 3 sends).

| | before | after |
| --- | --- | --- |
| 1M × 1: UPDATEs per send, prefixes per UPDATE | 1,485–1,605, 623–673 | 1,230–1,232, 812–813 |
| hold p50 / p99 / longest | 1.34–1.45 / 2.06–2.09 / 2.09–2.28 ms | 1.06–1.13 / 2.00–2.02 / 2.03–2.26 ms |
| holds past 2.05 ms | 2.6 % | 0.05 % |
| send time; pump lock time | 0.73–0.77 s; 2.22–2.24 s | 0.73–0.77 s; 2.20–2.23 s |
| 3M × 1: UPDATEs, per UPDATE | 4,423–4,481, 670–678 | 3,689–3,690, 813 |
| hold p50 / p99 / longest | 1.42–1.49 / 2.07–2.08 / 2.20–2.40 ms | 1.11–1.20 / 1.99–2.02 / 2.03–2.30 ms |
| holds past 2.05 ms | 2.1–2.3 % | 0.02–0.05 % |
| send time; pump lock time | 2.26–2.35 s; 6.73–6.89 s | 2.26–2.40 s; 6.76–7.03 s |
| 1M × 8: UPDATEs (all receivers), per UPDATE | 11,918–11,957, 669–671 | 9,844–9,855, 812–813 |
| hold p50 / p99 / longest | 1.40–1.49 / 2.08–2.09 / 2.33–2.59 ms | 1.09–1.15 / 2.01–2.02 / 2.03–2.26 ms |
| holds past 2.05 ms | 2.9–3.2 % | 0.01–0.04 % |
| send time; pump lock time | 6.02–6.21 s; 18.06–18.32 s | 6.01–6.23 s; 18.05–18.42 s |
| 3M × 8: UPDATEs, per UPDATE | 35,740–37,077, 647–672 | 29,519–29,535, 813 |
| hold p50 / p99 / longest | 1.64–1.85 / 2.07–2.15 / 2.36–2.83 ms | 1.37–1.45 / 2.02 / 2.10–2.22 ms |
| holds past 2.05 ms | 2.4–5.1 % | 0.02–0.04 % |
| send time; pump lock time | 20.3–23.6 s; 61.8–67.1 s | 21.3–22.3 s; 64.7–65.6 s |
| 3M × 1 with changes: UPDATEs, per UPDATE | 6,196–6,353, 481–494 | 3,928–3,937, 786–788 |
| hold p50 / p99 / longest | 1.49–1.55 / 2.06–2.08 / 2.12–2.36 ms | 1.18–1.22 / 1.99–2.02 / 2.03–2.34 ms |
| holds past 2.05 ms | 1.8–2.2 % | 0.02 % |
| send time; pump lock time | 2.33–2.44 s; 6.08–6.18 s | 2.38–2.44 s; 6.26–6.29 s |

The first 3M × 8 run before this change was disturbed (5.1 % of holds past 2.05 ms, 67.1 s
of lock time, against 2.4 % and 61.8 s in the second); against the second, the change took
4.7–6.1 % more lock time and its 3 sends 4.8–6.2 % longer (65.1–65.9 s against 62.1 s).
Two more pairs at 3M × 8, run the same way, gave 62.4–62.5 s of lock time before and
63.5–63.9 s after, and sends of 62.7–62.9 s and 63.8–64.3 s: 1.5–2.2 % more. So at 3M × 8
the change costs 1.5–6 %, and runs after it vary more than runs before.

**Where the 3M × 8 cost goes.** A diagnostic build with each part switchable at start-up,
timing each hold's walk steps, decisions and sends, 3M × 8, two runs each:

- The clock read every 64 units instead of 16: no difference beyond the spread. A reading
  costs 10 ns (measured: 20M `Instant::now()` calls), and a 3M × 8 run makes 9.6M of them:
  0.1 s of 63 s.
- The reading not predicting the next: no difference beyond the spread.
- The flush rule, before the walk change below: with it, the time building decisions was
  13 % higher than with it off (26.9 s against 23.9 s): the walk marked half the hold's
  budget (about 2,048), the hold sent whole UPDATEs of it (1,628), and the rest waited for
  a later hold, by when its Adj-RIB-Out entries had left the cache. A CPU profile agreed:
  28 % more samples in `AdjRibOut::get`, the decision's lookup. Pump lock time was 4–9 %
  above `main`.
- So the walk now marks only what its hold can then send in whole UPDATEs. Building
  decisions now takes less time than with the flush rule off (22.5–23.0 s against
  23.7–24.2 s: fewer UPDATEs), and walking takes 8 % more (39.0–39.7 s against
  36.2–36.6 s), with a quarter more, shorter holds. A profile puts the extra walking in
  `LocRib::best` (28 % more samples), the walk's lookup of each prefix's route, a cache miss
  in a 3M-route table. At one peer the walk takes 3 % more and the total is the same (6.81
  and 7.01 s against 6.79 and 7.09 s); at 1M routes to 8 peers there is no difference. Why
  smaller walk steps make that lookup dearer only for a large table and many peers is not
  established; that 8 walks of one table share cache lines in it, and share them less when
  they move in smaller steps, fits but is not shown.

The remaining 1.5–6 % at 3M × 8 is the price of whole UPDATEs: 17–20 % fewer UPDATEs for
every receiver to parse, the narrow stage when it is a router (ADR-022), and 38 % fewer
when changes come during the send.

**The holds past 2 ms.** In the diagnostic build every pump hold over 2.05 ms recorded its
thread's minor and major page faults, voluntary and involuntary context switches (from
`/proc/thread-self`), its time on the CPU (`schedstat`), and its time per kind of work.
All were on the thread that took the lock.

- 3M × 8 on a quiet host: 10 of 45,352 holds, at most 2.24 ms. All 10 took 945–1,223
  minor page faults, 97 % of their time in walk steps; no context switches. That is the
  first write to memory the kernel then supplies a page at a time: the Adj-RIB-Out is
  reserved for the whole table when the walk starts (ADR-022) but its pages are touched
  only as the walk inserts into them. The reservation itself never fell in a pump hold.
- 3M × 1: 3 of 5,650 holds. Two had about 945 page faults; one, of 2.28 ms, had no faults
  and no context switch, but was 281 µs off the CPU (wall time less time on the CPU):
  interrupts.
- Before the walk change, on a busier host, 98 holds passed 2.25 ms (up to 34 ms) at
  3M × 8; 92 of them had involuntary context switches: the thread was descheduled.

So the holds that still pass the budget are the kernel's: page faults, interrupts and the
scheduler, none of which item 2 bounds. Pre-faulting the Adj-RIB-Out when it is reserved
would move the faults into the hold that reserves it; that hold is not paced, so this is
left as it is, and a hold past 2 ms by up to 0.35 ms, at most about 1 in 2,000 on a quiet
host, is the measured result.

---

## ADR-070 — A client `Prefix` is one value per destination

**Date:** 2026-12
**Status:** Accepted

### Context

`ironbgp_client::types::Prefix` checked that its text was CIDR but kept the text as
given, and its `Eq`, `Hash` and `Ord` compared that text. `10.0.0.1/8` and `10.0.0.0/8`
were different prefixes, and so were `2001:DB8::/32` and `2001:db8::/32`. A controller
that keeps its desired set as `Prefix` values and compares it with what the daemon
lists (`originated_routes`, `get_export_status`) would see a difference where there is
none, and withdraw or re-originate a route that is already right.

RFC 4271 §4.3 (UPDATE, Network Layer Reachability Information), on the Prefix field:

> The Prefix field contains an IP address prefix, followed by enough trailing bits to
> make the end of the field fall on an octet boundary. Note that the value of the
> trailing bits is irrelevant.

RFC 4760 §5 says the same of `MP_REACH_NLRI` ("Note that the value of trailing bits is
irrelevant"). None of the RFCs that update RFC 4271 (4724, 6286, 6608, 6793, 7606,
7607, 7705, 8212, 8654, 9072, 9687, 9774) changes this clause; RFC 7606 §5.3 deals only
with NLRI whose lengths overrun the field. A prefix is therefore a length and the bits
it covers, and the daemon already treats it so: `OriginateRoute` with `10.1.2.3/8` and
with `10.200.0.1/8` makes one route, listed as `10.0.0.0/8`
(`issue_71_originate_with_host_bits_is_one_canonical_destination` in
`crates/ironbgpd/src/grpc.rs`). An IPv6 address has many spellings (RFC 4291 §2.2);
RFC 5952 §4 gives the one systems "SHOULD" generate (lowercase, no leading zeros, the
longest run of zero fields as `::`, never for a single field), and Rust's
`Ipv6Addr` `Display` writes it.

### Decision

1. **Parsing canonicalises.** `Prefix::from_str`, `TryFrom<String>` and serde clear
   the bits past the length and store `"{network}/{length}"`, with the address written
   by `std`'s `Display` (RFC 5952 for IPv6, dotted-quad for IPv4 and for
   IPv4-mapped IPv6).
2. **`Eq`, `Hash` and `Ord` stay derived on the stored text**, which is now one
   spelling per destination, so they compare by value. The address family is part of
   the value: `::ffff:10.0.0.0/104` is not `10.0.0.0/8`. `Ord` is a total order
   consistent with `Eq`, by text, not numeric.
3. **Comparing with a string parses the string** (`PartialEq<str>`, `&str`,
   `String`): another spelling of the same prefix is equal, and text that is not a
   prefix is not.
4. **`Prefix::network()`** returns the network address. `address()`, which returned
   the address with its host bits as given, is deprecated and now returns the same.
5. This ships in `ironbgp-client` 0.2.0, a breaking release.

### Rationale

- One representation keeps everything consistent: two equal prefixes print, serialize
  and `Deref` to the same text, and `Hash` agrees with `Eq` with no extra code.
- It costs nothing per prefix. Keeping the given text and comparing parsed values
  instead would either parse on every comparison (slow for a table of millions) or
  store the parsed form next to the text (about 20 bytes more per prefix, some 60 MB
  for the 2.9 million routes of the first deployment).
- A separate canonical type next to a text-equal `Prefix` was rejected: a BGP
  consumer never wants spelling equality, so the default type would be the wrong one,
  and two prefix types invite mixing them.
- Nothing is lost that the protocol keeps: the host bits never reach the wire as
  meaning, and the daemon answers in the canonical spelling.

### Consequences

- A caller that wanted the text exactly as written must keep its own `String`.
- Ordering is not numeric (`10.0.0.0/8` sorts before `9.0.0.0/8`); sort by
  `(network(), length())` for that.
- The CLI's dashboard keys its route table by `(network(), length())` alone, as the
  text no longer distinguishes spellings.
- Tests: `crates/ironbgp-client/src/prefix.rs` (`ipv4_host_bits_are_cleared`,
  `ipv6_spellings_are_one_prefix`, `equal_prefixes_hash_alike`,
  `different_destinations_differ`), with expected values worked out from the RFCs, not
  from the code. Removing the masking or the respelling, or comparing strings as text,
  fails them.

---

## ADR-071 — Tables of the table's size grow a segment at a time; a teardown looks only where the peer's routes are; a flush pumps for one budget

**Date:** 2026-12-08
**Status:** Accepted (amends ADR-022's reservation of the Adj-RIB-Out for a dump, and ADR-068's account of the page faults it moved)

### Context

ADR-022, ADR-064 and ADR-068 bound the pump's holds and a management batch's holds
of the state lock to 2 ms or 4,096 entries. #107 lists the holds left unbounded. Each
was measured first, in a release build, with an ignored harness
(`daemon/hold_envelope_tests.rs`) that runs the real daemon (`build_daemon`, the event
loop, session tasks over loopback TCP) with 1 or 8 eBGP receivers, originates 3M IPv4
/32s through the same bounded-hold function the gRPC batch handlers use, and records
every hold of the lock by kind (`lock_timing::trace`). Phases: `replay` (3M routes, no
session up), `dump` (every receiver takes the table), `changes` (100 single originations
and withdrawals, 5 ms apart), `flap` (each receiver drops its connection; teardown,
reconnection, dump again), `grow` (1.5M more routes with every session up).

Before this change (`main` at 947121ea, 3M routes, wall-clock longest hold per kind):

| Phase, hold kind | 1 receiver | 8 receivers |
| --- | --- | --- |
| `replay`, `grpc_originate_batch` | p99 2.03, longest 64.6 ms | p99 2.23, longest 62.4 ms |
| `dump`, `event_batch` | 3.3 ms | 13.2 ms |
| `dump`, `outbound_pump` | p99 2.01, longest 2.07 ms | p99 2.03, longest 2.49 ms |
| `changes`, `grpc_originate` / `grpc_withdraw` | longest 0.08 ms | longest 0.45 ms |
| `flap`, `event_batch` (teardown) | 52.7 ms | p50 50.7, longest 55.2 ms |
| `grow`, `grpc_originate_batch` | p99 2.02, longest 239 ms | p99 2.01, longest 1,711 ms |

(Host load 7–9 on 32 hardware threads; a CPU-time longest within 1 % of each wall-clock
longest, so the holds are work, not scheduling.)

Three causes, each found by timing the piece:

- **Growth.** A `hashbrown` table that runs out of room allocates one twice the size and
  moves every entry into it, in the insert that found it full; one whose deleted slots
  have used up its room is rebuilt in place the same way. At 3M routes that is 60 ms
  for the Loc-RIB (the `replay` maximum). With eight sessions up, one management batch
  hold grew the Loc-RIB, eight Adj-RIBs-Out' worth of queued changes (`DirtySet`) and
  eight peers' MRAI stamp maps in the same hold: 1.7 s. A 3M-entry table of 96-byte
  entries, filled one insert at a time, has a longest insert of 129–486 ms
  (`growing_longest_insert`, depending on the host's load).
- **Teardown.** `LocRib::withdraw_peer` looked at every prefix of the table for the
  peer's candidates: 50–55 ms per session at 3M routes, even for a peer that had sent
  nothing, as every receiver here and every peer of the first deployment.
- **The flush.** An event batch ends with `flush_pending`, which pumped each session
  with decisions buffered for a hold's budget of its own: eight sessions, eight budgets,
  in one hold.

### Decision

1. **Tables that grow to the size of the table grow a segment at a time**
   (`ironbgp_rib::growing`). `GrowingTable` is an extendible hash table: a directory
   of `2^depth` slots, each naming a segment, each segment a `hashbrown` table of at
   most `SEGMENT_BUCKETS` (1,024) buckets. Hash bits 32 and up choose the
   slot. A full segment at its largest is split in two on its next bit, into two new
   tables (so neither keeps deleted slots), and only the slots that named it change; if
   it was as deep as the directory, the directory doubles first (a copy of 4 bytes per
   slot). Used for the Loc-RIB's candidates, each Adj-RIB-In and Adj-RIB-Out, each
   session's queue of changes and its index of changes ahead of the walk, and each
   peer's MRAI stamps.

   *Worst case of one operation, from the design:* it touches one segment. The costliest
   are a split (move at most `SEGMENT_ENTRIES` = 7/8 of a segment's buckets into two new
   segments), `hashbrown` growing a segment not yet at its largest or rebuilding one
   whose deleted slots used up its room (at most `SEGMENT_ENTRIES` moved), and the
   directory doubling (4 bytes per slot: some 32 KB at 3M entries). None depends on the
   size of the table except the directory copy, which is a memcpy of kilobytes. A segment
   at `MAX_DEPTH` (2^24 slots, far beyond any table) grows as a `hashbrown` table does:
   correct, but unbounded; it cannot be reached below billions of entries.

   An insert may split a segment in each table it touches, and a hold touches several
   (the Loc-RIB, each session's queue, each MRAI map): the pacing of ADR-022 and ADR-064
   counts the insert as one unit of work, so the clock reading after it ends the hold.
   What a split adds to a hold is its own cost, which is measured below.

   Because growth is now a segment at a time, nothing reserves room for a dump: ADR-022's
   reservation of the Adj-RIB-Out (`reserve_for_walk`) is gone, and the page faults that
   ADR-068 traced to the first writes into the reserved table now fall at each split.

2. **A teardown looks only where the peer's routes are.** The Loc-RIB counts each
   peer's candidates. `withdraw_peer_from(peer, likely)` returns at once for a peer with
   none; otherwise it withdraws the prefixes `likely` names (the peer's Adj-RIB-In,
   collected before it is cleared), and only if candidates remain does it look at every
   prefix. So the result is the same whatever `likely` holds, and the scan runs only if
   the Adj-RIB-In and the Loc-RIB disagree. The peer's Adj-RIB-In, MRAI stamps and
   outbound queue are freed on a blocking thread, as ADR-022 part 4 already did for the
   Adj-RIB-Out (`retire_off_lock`).

3. **A flush pumps for one budget.** `flush_pending` marks every session's buffered
   decisions, then pumps them within one `HoldBudget` between them (`pump_buffered`);
   a session the budget does not reach is given a turn of its own, as the heartbeat's
   `pump_all` already did. Marking is not paced: it is one entry per decision the batch
   made, which the batch's events bound.

4. **The allocator purges on its own threads.** `ironbgpd` builds `tikv-jemallocator`
   with `background_threads`. Segments are allocated and freed as tables grow, and
   without it jemalloc returned freed pages to the kernel inline, in whichever hold
   allocated next: up to 28.5 ms of system time in one hold (Evidence).

### What is still unbounded

- **The teardown of a peer that sent N routes** withdraws them, and re-runs selection
  for each, in one hold: O(N). Paging it would leave the peer's routes in the Loc-RIB
  (and possibly selected) after the session is down, for as many holds as it takes;
  RFC 4271 §9.1 (routes of a peer whose session closed are unfeasible) then needs every
  reader to filter them, which is a larger change. Out of the first deployment's profile,
  where peers send nothing; it stays open in #107.
- **An event batch's first event** runs to completion. Its cost is bounded by the event:
  an UPDATE (at most 4,096 octets, or 65,535 with RFC 8654), an Established (O(1) set-up
  and one pump within budget), a ROUTE-REFRESH (marks a walk, one pump), or a Terminated
  (the teardown above). `MAX_BATCH_HOLD` (10 ms) still bounds only how long a batch
  takes more events.
- **MRAI flush** (`take_ready`) scans every pending destination each time it runs.

### Evidence

**Model of the RIBs** (`ironbgp-rib/src/size_model_tests.rs`): 3 seeds × 120,000
steps of announcements, withdrawals and session ends (with the teardown's list of the
peer's prefixes cut short at random) on a table that grows through eight segments' worth
of prefixes, checked against RFC 4271 §9.1.2 computed from a model of each peer's
Adj-RIB-In, and against the replayed change stream. Negative controls: a teardown that
trusts its list (`WithdrawPeerTrustsLikely`) and a split that leaves the directory
(`SplitLeavesDirectory`) both fail it.

**Growth bound** (`growing::tests`): against `std`'s `HashMap` over 1.25M operations
(inserts only, churn at a steady size, churn in one segment), no operation moves more
than `SEGMENT_ENTRIES` entries; every key of the model is looked up every 4,096 steps.
Controls: a table that never splits (`GrowAllAtOnce`) moves more than 10,000 in one
insert; a split that leaves the directory loses entries.

**Flush bound** (`daemon/flush_budget_tests.rs`, count side of the budget, no clock):
one flush to 8 sessions sends at most one budget and one UPDATE; every session still
ends up with every route. Control: a budget per session (`FlushBudgetPerPeer`) fails it.

**ADR-062 and ADR-068** tests (`replay_tests`, `outbound_model_tests`,
`outbound_packing_tests`) pass unchanged.

**Measured after.** Interleaved runs of `main` (947121ea) and this change, two rounds
at 1 and at 8 receivers, 3M routes, release builds, load 1.0–2.7 on 32 hardware threads.
Ranges are over the two rounds; ms, wall clock; CPU time within 0.1 ms of each longest:

| Phase, hold kind | 1 rx, before | 1 rx, after | 8 rx, before | 8 rx, after |
| --- | --- | --- | --- | --- |
| `replay`, `grpc_originate_batch` longest | 60.5–61.5 | 2.28–2.32 | 61.1–62.3 | 2.27–2.29 |
| `dump`, `event_batch` longest | 3.39–3.41 | 1.34–1.40 | 12.5–13.1 | 6.67–6.94 |
| `dump`, `outbound_pump` p99 / longest | 2.00–2.02 / 2.06 | 2.03 / 2.11–2.14 | 2.02–2.03 / 2.28 | 2.03 / 2.26–2.33 |
| `flap`, `event_batch` (teardown) longest | 52.4–53.5 | 1.54–1.59 | 53.8–55.5 | 1.67–1.92 |
| `flap`, `outbound_pump` p99 / longest | 2.00 / 2.04–2.22 | 2.02 / 2.06–2.08 | 2.00–2.02 / 2.19–2.26 | 2.03 / 2.19–2.29 |
| `grow`, `grpc_originate_batch` p99 / longest | 2.01–2.03 / 246–379 | 2.10–2.13 / 2.28–2.35 | 2.01 / 1,817–1,825 | 2.14–2.16 / 2.43–2.46 |
| phase times, s: dump / flap / grow | 2.35–2.48 / 3.36–3.39 / 2.43–2.47 | 2.59–2.60 / 3.49–3.53 / 2.61 | 20.8–23.2 / 26.6–28.2 / 14.4–15.0 | 21.3–21.6 / 28.1–28.2 / 16.4 |

At 8 receivers the `dump` `event_batch` (6.7–6.9 ms) is one batch of several
Established events, each starting a dump with a pump of its own budget; `MAX_BATCH_HOLD`
(10 ms) bounds how long a batch takes more of them.

**A regression found and fixed: allocator purging under the lock.** The first
interleaved series of this change (jemalloc's defaults) had, at 8 receivers only, `flap`
pump holds of up to 28.5 ms and `grow` batch holds of up to 49.6 ms (76.6 ms in an
earlier run), against 2.4 ms on `main`. The hold trace now records the holding thread's
`getrusage(RUSAGE_THREAD)` counters and the segments it grew or split
(`ironbgp_rib::growing::stats`). Every hold over 5 ms was kernel time without page
faults: a 15.3 ms pump hold was 14.0 ms system and 1.3 ms user, 0 minor faults, 24
splits taking 14.8 ms; a 14.1 ms batch hold 14.0 ms system, 6 splits taking 13.2 ms; and
a 7.9 ms hold was all system time with one 5 µs split, so it is not the work of moving
entries. A split frees a segment and allocates two (a jemalloc large size class), and
without background threads jemalloc purges dirty pages (`madvise`) inline, on whichever
thread allocates as a decay epoch passes. Alternating runs of the same build: with
jemalloc's defaults `flap` pump longest 8.6 and 15.3 ms, `grow` 14.1 and 9.6 ms; with
`background_thread:true`, 2.31 and 3.96 ms (CPU 2.27 and 2.39) and 2.91 and 3.01 ms
(CPU 2.39 and 2.38). `perf` was not available on the measuring host. So the daemon now
builds `tikv-jemallocator` with `background_threads`: purging runs on jemalloc's own
threads. The table above is with it.

**What it costs.** The phases take longer: at 1 receiver the dump 5–10 % (2.59–2.60 s
against 2.35–2.48 s), `grow` 6–7 %; at 8 receivers `grow` 9–14 % (16.4 s against
14.4–15.0 s), the dump no longer than the spread. Lookups go through the directory and
segments are allocated as the table grows, where the old tables were reserved once.
Holds past 2.05 ms in `grow` rose from 8–10 to 360–370 of 9,000–11,000 at 8 receivers
(p99 2.14–2.16 ms): a split falls between clock readings, and a hold that inserts into
seventeen tables can split several.

### Consequences

- Lookups go through the directory first: filling and looking up 3M entries
  (`growing_longest_insert`, 4,096-bucket segments, a loaded host) took 1.67 s and
  0.52 s, against 2.11 s and 0.43 s for `hashbrown`'s own: lookups some 20 % dearer.
- The daemon's allocator runs background purging threads (jemalloc
  `background_thread`), so freed memory is returned off the threads that hold the lock.
- `grpc_batch_tests`' tolerance for a batch hold falls from 40 ms to 10 ms: it allowed
  for the hold that grew a table of the table's size, and a whole batch of a quarter of
  the largest size in one hold now takes some 11 ms, so its negative control now uses the
  largest batch.
- `AdjRibOut::reserve` is gone; `AdjRibIn::clear` returns what it removed, and
  `MraiTracker::remove_peer` what it took, for the caller to free off the lock.

---

## ADR-073 — Opt-in Forwarding State bit after a crash, on the evidence of a durable originated-route store

**Date:** 2026-12-08
**Status:** Accepted (issue #282, the owner's decision of 2026-12-08). Partially amends
ADR-019 decisions 1, 5 and 6; ADR-027 and ADR-062 are unchanged.
*Amended 2026-12-10 (#501):* a store begun by a start that did not believe its predecessor
is believed only once confirmed; see "Amendment: a new store is confirmed before it is
believed" at the end.

### Context

After a crash the first OPEN has the Forwarding State (F) bit clear, and RFC 4724 §4.2 has a
Graceful Restart router remove every route it retained from us when the session returns. For a
blocking service that is close to lifting every block for the length of the replay
(`lab/xrd-restart`, scenarios `sigkill` and `sigkill-slow`, #283). The owner chose an explicit
opt-in that sets F after a crash too, off by default, with one constraint: **the bit must not
be set without a basis in RFC 4724**, and the ADR has to say what "forwarding state preserved"
means for a speaker that installs nothing in a FIB.

### What "forwarding state preserved" means here

Clauses re-read from <https://www.rfc-editor.org/rfc/rfc4724.txt> on 2026-12-08. RFC 4724 is
updated only by RFC 8538 (rfc-editor.org metadata). RFC 8538 changes §4.2's "consecutive
restarts" sentence (only without the "N" bit), makes the receiver's stale timer mandatory
(§4.1 of RFC 8538), and says both speakers "SHOULD set their Forwarding State bit to 1" once a
session is re-established after a Hard Reset (§4). It does not change the definition of the
bit (§3) or the Restarting Speaker's procedures (§4.1), which are what this decision rests on.

- §3: the F bit "can be used to indicate whether the forwarding state for routes that were
  advertised with the given AFI and SAFI has indeed been preserved during the previous BGP
  restart."
- §4.1: "When the Restarting Speaker restarts, it MUST retain, if possible, the forwarding
  state for the BGP routes in the Loc-RIB and MUST mark them as stale. It MUST NOT
  differentiate between stale and other information during forwarding."
- §4.1: "Unless allowed via configuration, the "Forwarding State" bit for an address family
  in the capability can be set only if the forwarding state has indeed been preserved for
  that address family during the restart."
- §4.1: "prior to route selection, the speaker has no routes to advertise to its peers and no
  routes to update the forwarding state", and "After the BGP speaker performs route
  selection, the forwarding state of the speaker MUST be updated and any previously marked
  stale information MUST be removed. The Adj-RIB-Out can then be advertised to its peers.
  Once the initial update is complete for an address family ... the End-of-RIB marker MUST
  be sent."

For a router, the forwarding state of the routes it advertised is its FIB: packets keep
flowing along it while BGP restarts. ironbgpd with `fib_install = false` forwards nothing.
The routes it advertises name a next hop elsewhere (the router's discard route, or the next
hop the controller chose), and the forwarding they direct happens at the router; this
process's restart does not touch it. What the process does hold is the **set of routes it
originated**, the Loc-RIB routes those advertisements came from. That set, and only that set,
is this speaker's forwarding state for the routes it advertised:

> **Preserved** means: the routes this speaker had originated when it stopped, every one a peer
> could have been sent, were on stable storage, and the new process read all of them back,
> intact, before any session existed. It holds them as stale (§4.1, "MUST mark them as
> stale") until its own route selection, which for originated routes is the controller's
> replay, ends with `CompleteReplay`; then the stale ones are removed (§4.1, "any previously
> marked stale information MUST be removed") and End-of-RIB is sent (ADR-062).

Anything less is not preservation, and F stays 0: no store (a first start), a damaged one, one
that cannot be read or is not a regular file, or one that a write failure in the previous
process invalidated.

The bit is also "allowed via configuration" (§4.1): the setting is that configuration, and
the conditions on it (decision 4) are what keep it honest, as for ADR-027.

**What the store does not change at the router.** The routes read back are not originated
again and are sent to no peer: §4.1's speaker has "no routes to advertise" before selection,
and the router already holds them. So with a good store a crash looks to the router exactly
like ADR-027's planned restart. The store is the basis for the claim; its effect on routing is
that a start that **cannot** show the state was preserved does not claim it.

### Decision

1. **`[daemon] forwarding_state_after_crash`** (bool, default `false`). When on, the first
   OPEN to each peer sets F for IPv4 and IPv6 unicast if this start read the
   originated-route store intact before any session; otherwise F is as without it. It is
   independent of `forwarding_state_after_restart` (ADR-027): F is set if either setting has
   its evidence. R is unchanged. Re-established sessions are unchanged (F = 1, RFC 8538 §4).
2. **The store** (`originated_store.rs`), at `[daemon] originated_route_store`, by default the
   configuration file's path with `.originated` appended:
   - **The store is never short of the RIB.** Every accepted origination or withdrawal
     (`OriginateRoute(s)`, `WithdrawOriginatedRoute(s)`, the only writers of originated
     routes) is appended and flushed (`fdatasync`) under a lock held from before it is
     applied until after, so the store's order is the RIB's (a batch holds it, and writes,
     one hold of the state lock at a time: ADR-064's amendment, #523). An **origination is written
     before** it is applied, a **withdrawal after**: whatever cuts a request off (a stop,
     a caller that goes away, a batch stopped part way), the store holds every route the
     RIB does, and perhaps more. A refused request writes nothing. So the store holds a
     superset of what any peer could have been sent, which keeps the claim true. (Writing
     a withdrawal first, as first written, let a withdrawal cut off before it was applied
     retire a route the RIB still originated; Codex review of #481.) An origination that
     replaces a route's attributes and is cut off leaves the store with the new
     attributes and the RIB with the old: the prefix is held either way.
   - **A write belongs to the store, not to the request.** It runs on a blocking thread that
     owns the writer until it finishes. A request cancelled meanwhile (a client that gives
     up) leaves it running; whoever takes the lock next waits for it and takes the writer
     back, or fails the store if it failed. So a cancelled request can neither turn the
     store off unnoticed nor let a later change overtake its write.
   - **Records** are framed and checksummed (CRC-32); an origination carries the route as
     `ListOriginatedRoutes` returns it. A start reads every record, checks each, and believes
     the file only if all are good. A record cut short at the end is an append a crash
     interrupted before its flush, so before its change was applied: it is cut off and the
     rest believed. A whole record that is wrong anywhere is damage.
   - **A start that read it intact** appends a mark: what precedes it is stale.
     `CompleteReplay` compacts the store without the stale part; the daemon does this
     when it processes the command, so a caller that goes away does not leave it undone. Compaction otherwise runs
     when what was appended since the last one exceeds both 64 MiB and what that one left;
     it writes a new file beside the old, flushes it, renames it over the old and flushes
     the directory, holding the lock only to copy what was appended meanwhile and rename.
     A crash during it leaves the old file, whole; the next start removes the leftover.
   - **Failures.** A damaged store is moved to `<path>.corrupt` and a new one started. One
     that cannot be read, or is not a regular file (a symlink is never followed), is
     invalidated and a new one started. **Whenever a start ends without a writer**, whatever
     is at the path is invalidated, a store it had just begun included (a new file's header
     can be on disk before a later step fails). A write or compaction that fails (a full disk, a
     directory flush that fails after the rename) does **not** stop the change: blocks
     matter more than the claim. The store is invalidated and off until the next start,
     which then has F = 0. **Invalidated** means truncated to nothing and flushed (no start
     believes a file without its header), then removed and the directory flushed; either
     step suffices, and when both fail the degraded reason says "NOT invalidated".
   - **With the setting off**, every start invalidates a store at the path, so that a later
     start with it on cannot believe routes this process changed without writing them.
3. **Reporting.** Each outcome at start is logged (INFO intact, WARN missing, ERROR
   otherwise) and the failures are degraded reasons on `/readyz` for the process's life:
   `originated_store_corrupt`, `originated_store_unusable`, `originated_store_failed`.
   Readiness does not wait for the store.
4. **Validation** refuses the setting unless `graceful_restart_time > 0`,
   `replay_timeout > 0` and below the advertised Restart Time, `fib_install = false` and
   `shutdown_mode = "retain"`, each a separate error (ADR-027's conditions, for the same
   reasons; `withdraw` has the router drop our routes at every stop).
5. **The controller's replay is still required**, and End-of-RIB still waits for
   `CompleteReplay` (ADR-062). Nothing in the store is advertised, so the routes a peer is
   sent after a crash are exactly the replay; the controller contract is unchanged (a new
   `daemon_instance_id` means an empty table to replay, `ListOriginatedRoutes` lists only
   what this process originated, responses still say `EPHEMERAL`).

### Stale blocks, and how long they can last

A block the controller withdrew while the daemon was down is one the router retained and the
replay does not send:

- With `CompleteReplay`: the router keeps it until our End-of-RIB, then removes it (§4.2:
  "Once the End-of-RIB marker for an address family is received from the peer, it MUST
  immediately remove any routes from the peer that are still marked as stale"). End-of-RIB
  follows every route accepted before `CompleteReplay` (ADR-062), so it lingers for the
  downtime plus the replay.
- Without `CompleteReplay`: this process never sends End-of-RIB (ADR-062 decision 4), and the
  router's own timer bounds it. RFC 8538 §4.1: "an implementation MUST support a
  (configurable) timer, called the "stale timer", that imposes this upper bound. A suggested
  default value for the stale timer is 180 seconds. An implementation MAY provide the option
  to disable the timer ... but MUST NOT do so by default." The bound is that timer as the
  router is configured; this speaker cannot set or read it. While the session is down the
  Restart Time bounds retention instead (§4.2, "If the session does not get re-established
  within the "Restart Time" ... MUST delete all the stale routes").
- Because the stored routes are never re-sent, nothing here refreshes a stale route at the
  router: the router's own bounds are the only ones, as with ADR-027.

A second crash before `CompleteReplay`: the router deletes the routes still stale from the
first (§4.2, "a route (from the peer) previously marked as stale MUST be deleted", without
"N"), and the next start reads the store, which still holds them, as stale. The claim stays
true; it covers more than the router kept.

### Alternatives rejected

- **F = 1 after a crash on configuration alone** (`lab/xrd-restart` evidence; §4.1 "Unless
  allowed via configuration"). Same router behaviour with a good store, but a claim about
  state the process cannot show it has. The owner's constraint asks for the basis.
- **Reload the stored routes into the RIB and advertise them.** That would make them fresh
  at the router, so the router's stale timer would no longer bound a block withdrawn during
  the outage; it changes the controller contract (the table is no longer empty after a
  restart, so a controller that replays without reading back would leave such blocks for
  good); and a sweep of "routes the controller did not touch" at `CompleteReplay` would
  withdraw every route a reconciling controller found already correct and left alone. §4.1
  also has the restarting speaker advertise nothing before selection.
- **Write an origination after applying it, or flush periodically.** Then a crash can leave a route a peer was
  sent missing from the store, and the claim would cover less than was advertised.
- **Refuse a change when the store cannot be written.** For a blocking service, refusing a
  block to keep a claim true inverts the priority the owner set.
- **Snapshot the whole set on every change.** Rewrites a table-sized file per batch.

### Consequences and costs

- A write and a flush per change, under a lock that serializes originations with each other
  (not with the rest of the daemon), before the change is applied. Measured below. A batch
  holds that lock for one hold of the state lock at a time, writing only what that hold
  applies, so a single change waits for one hold of a batch (ADR-064 decision 1); as first
  written a batch held it for all of its holds, and a single change waited for the whole
  batch (#523, ADR-064's amendment).
- Disk: about one table's size, twice over at most between compactions; a crash loop without
  `CompleteReplay` grows it by one replay per start until a `CompleteReplay` compacts it. A
  full disk falls back to F = 0 at the next start (decision 2).
- A start reads the whole store before any session, which delays the sessions by that read,
  inside the router's Restart Time. Measured below.
- Compaction holds, transiently, one map entry per prefix in the file.
- Not done: the `.corrupt` copy is overwritten by the next damaged store; the store has no
  `ironbgpd check` path warning yet beyond what startup reports.

**Measured** (`originated_store_tests::store_at_table_size`, release build, this
workstation's NVMe disk; ignored test, run by hand):
2.9M IPv4 /24s, each a 10,000-route batch persisted as `OriginateRoutes` would (load average
about 6–9 from other work on the host):

| Step | Result |
|---|---|
| Write the table, 290 batches | 2.55 s in all, about 9 ms a batch; slowest batch 57 ms (a compaction running alongside) |
| Store size | 162 MB (about 56 bytes a route) |
| Read back at start | 0.47 s |
| After a full replay on top | 324 MB |
| Compaction at `CompleteReplay`, dropping the stale part | 3.59 s, off the lock but for the tail copy and rename; back to 162 MB |

The per-batch write is added to the batch's response time, before the routes are applied;
it is not in the pump's holds (ADR-022/071). The target disk is not this one.

### Evidence

- `originated_store_tests.rs`: every start outcome (missing, intact, torn tail, each kind of
  damage, unreadable, symlink), a full disk while persisting (`/dev/full`, ENOSPC) with its
  control, a store that cannot be removed (emptied instead), a crash during compaction, a
  rename that fails and one that is not durable, compaction against the test's own fold of
  randomized operations over three restarts, and changes written during a compaction.
- `gr_local.rs`: the F decision for every combination of both settings and their evidence.
- `validation/tests.rs`: each refused condition, naming the setting.
- `tests/forwarding_state_after_crash.rs` (the real binary, SIGKILL, a peer on loopback): F = 1
  with an intact store and End-of-RIB after exactly the replay; the setting off (F = 0, the
  store removed, and a later start with it on claims nothing); a damaged store (F = 0, kept
  aside, `originated_store_corrupt`); an unreadable store; a planned restart covered by the
  store; consecutive crashes, with the stale part dropped from the store after
  `CompleteReplay`.
- Negative controls, each run and each failing as expected: the store's evidence ignored in
  the F decision (3 integration tests fail); every opened store counted as preserved (5
  fail); the setting off without invalidation (fails); `persist` a no-op (5 fail);
  `CompleteReplay` not dropping the stale part (fails); the checksum not checked
  (`every_kind_of_damage_is_refused` fails); a torn tail taken for damage (fails); a failed
  write not invalidating (2 fail). After the Codex review of #481: the write awaited with the
  slot empty, as first written (`a_cancelled_write_finishes_and_the_next_change_is_recorded`
  fails); a failed start invalidating only a store it had read
  (`a_new_store_that_cannot_be_started_is_not_left_to_be_believed` fails); a compaction's
  new writer forgetting a `CompleteReplay` that came during it
  (`complete_replay_during_a_compaction_still_drops_the_stale_part` fails); a withdrawal
  written before it is applied, single or batch
  (`grpc::batch_tests::a_withdrawal_cut_off_before_it_is_applied_leaves_the_route_in_the_store`
  fails for each); the stale part dropped by the RPC instead of the daemon
  (`replay_tests::complete_replay_drops_the_stale_store_records_with_the_caller_gone`
  fails).
- At XRd vRouter 25.2 (`lab/xrd-restart`, `sigkill-retain`, #283): SIGKILL at the lab's three
  table sizes; XR reported the forwarding state preserved, kept the whole table (no
  shortfall, nothing installed again) and removed the withdrawn block at End-of-RIB. The
  same session's `sigkill` with F = 0 lost most of the largest table. One software release
  of the target router's OS, not the target router.

### Amendment: a new store is confirmed before it is believed (2026-12-10, #501)

**Defect.** Decision 2 begins a new, empty store whenever a start finds none, or one it cannot
believe (damaged, unreadable, invalidated). Nothing stopped a later start from believing that
new store. Process A crashes and leaves a damaged store; B sets it aside, begins a new one and
dies before any session (a port in use, a crash loop, SIGKILL); C reads B's store intact and
sends F = 1. The peer never had a session with B. It still retains A's routes as stale, and
B's store holds none of them. C's claim says A's forwarding state was preserved, which by
the definition above it was not. Decision 2's "whenever a start ends without a writer" rule
could not cover this: B ended with a writer, and nothing runs at SIGKILL. Found while fixing
the harness defect of #500.

**Clauses**, re-read from <https://www.rfc-editor.org/rfc/rfc4724.txt> on 2026-12-10, with
RFC 8538, its only update, checked for changes to them (none: RFC 8538 §4 concerns a session
re-established after a Hard Reset, and its change to §4.2 concerns consecutive restarts at
the receiver, without "N"):

- §3: F indicates "whether the forwarding state for routes that were advertised with the given
  AFI and SAFI has indeed been preserved during the previous BGP restart."
- §4.1: F "can be set only if the forwarding state has indeed been preserved for that address
  family during the restart."
- §4.2: "Once the session is re-established, if the "Forwarding State" bit for a specific
  address family is not set in the newly received Graceful Restart Capability ... the
  Receiving Speaker MUST immediately remove all the stale routes from the peer that it is
  retaining for that address family."

The "previous BGP restart" is the peer's: from its side, A to C is one restart, because it
never had a session with B. So a store can support the claim only if it holds every route
a peer may still retain from us. A store begun without believing its predecessor does not
hold the predecessor's routes. It holds every route any peer may retain from us only once no
peer retains a route from before this process.

**Decision.**

1. The store's header carries a **belief byte** (format version 2, `IRONBGP-ORIG\0\2` and
   the byte; version 1 had none, and no store was ever deployed, so a version 1 file is
   damage and there is no compatibility code). A store begun by a start (decision 2: no store,
   damaged, unreadable, not a file, invalidated) is **unconfirmed**. A store read intact keeps
   the byte it has; compaction copies it.
2. A start that reads an intact but unconfirmed store does not believe it (F = 0, WARN
   `did not believe the store before it`). It keeps it, unconfirmed, with a mark, as for an
   intact one.
3. The store is **confirmed** (the byte rewritten in place and flushed; INFO `the
   originated-route store is confirmed`) once every peer configured in this process has had an
   Established session with it, provided every first OPEN this process sends clears F. Per
   §4.2 each such peer removed whatever it retained when it received that OPEN, and
   Established means it answered the OPEN. From then on no peer retains a route from before
   this process, and the store holds every route this process originated (decision 2), which
   is the definition of *preserved* above.
4. When this start's first OPENs set F on another account (a planned restart,
   `forwarding_state_after_restart`, ADR-027), sessions confirm nothing. The peer kept what it
   retained, which the new store does not hold. The store stays unconfirmed for the process's
   life, and the next start after a crash sends F = 0.

**Rejected: confirming at `CompleteReplay`** (proposed in #501). A completed replay says what
this process originates. It says nothing about what a peer retains. Sessions are held until
`CompleteReplay` (ADR-062), so a process killed just after it has had no session at all, and
the peer still retains the predecessor's routes
(`a_store_begun_by_a_start_killed_before_any_session_claims_nothing`).

**Rejected: confirming at our End-of-RIB.** That would also cover decision 4's planned restart:
End-of-RIB has the peer remove what is still stale (§4.2). But this process sees only that the
End-of-RIB was queued to the session, not that the peer received it. A crash right after
would leave a confirmed store and a peer that still retains the routes. The gain is small:
one crash start with F = 0 after a planned restart that began a new store.

**Costs and limits.**

- One F = 0 start more than before, in two cases. After a planned restart (with
  `forwarding_state_after_restart`) that began a new store, the next crash sends F = 0
  (decision 4). And while a store is unconfirmed, a crash sends F = 0: this is the point of
  the change.
- A configured peer that never comes up keeps the store unconfirmed for the process's life.
- Peers this process is not configured with, or one removed before its session came up, are
  not waited for: this process cannot tell them anything. Each removes what it retained once
  the Restart Time it was given passes without a session (§4.2). So the check runs again
  when a peer leaves the set (`RemovePeer`, and the removal at `Retired`), not only at
  Established (Codex review of #504).
- A confirmation that cannot be written fails the store, as a failed append does (decision 2).
  The byte is rewritten in place, so a crash leaves either value; unconfirmed costs only
  F = 0.

**Evidence.**

- `tests/forwarding_state_after_crash.rs`, against the binary with a peer on loopback:
  `a_store_begun_by_a_start_that_died_at_a_port_claims_nothing` (the management port held
  by another socket; the start is run by hand so that the harness's retry does not put the
  store back) and `a_store_begun_by_a_start_killed_before_any_session_claims_nothing`
  (SIGKILL after `CompleteReplay` and the daemon's dial). Run against `origin/main`
  (47aaa161), both fail with F = `[true, true]`. Also
  `a_store_begun_after_damage_is_believed_once_the_peer_was_told` (F = 1 after a crash once
  confirmed) and `a_store_begun_at_a_planned_restart_is_not_confirmed_by_a_session_with_f_1`.
  The tests that crash a first process now wait until its store is confirmed.
- `originated_store_tests`: `a_store_begun_after_damage_is_not_believed_until_it_is_confirmed`,
  `a_first_store_is_not_believed_until_it_is_confirmed`,
  `compaction_keeps_what_the_header_says`, `a_confirmation_during_a_compaction_is_kept`, the
  new header bytes, and version 1 and other belief bytes refused as damage.
- `daemon::store_confirmation_tests`: one peer of two does not confirm and the second does; a
  start whose first OPENs set F does not confirm; a peer being removed is not waited for;
  removing the last peer not yet told confirms the store, at `Retired`
  (`removing_the_last_peer_not_told_confirms_the_store`) and at `RemovePeer`
  (`replay_tests::remove_peer_of_the_last_peer_not_told_confirms_the_store`).
- Negative controls, each run and each failing as expected: the belief byte ignored at start
  (7 fail, both regression tests among them); a session with F = 1 confirming too
  (`a_store_begun_at_a_planned_restart_is_not_confirmed_by_a_session_with_f_1` fails); any
  one peer confirming
  (`the_store_is_confirmed_once_every_configured_peer_has_had_a_session` fails); compaction
  dropping the confirmation (4 fail); `confirm` writing nothing (14 fail); no check at
  `RemovePeer` (its test fails); no check at the removal at `Retired` (its test fails).

---

## ADR-075 — A stop gives its peers until just before the deadline to end their side, and a `withdraw` stop that cannot confirm one exits 3

**Date:** 2026-12-09
**Status:** Accepted for the bound. The exit status (decision 4) is proposed, pending the
owner's veto. Amends ADR-058 decision 4 and its consequence that `unconfirmed` leaves the
exit status alone. Follows #344.

### Context

An IOS-XR lab run (a Graceful Restart helper without "N", about 2.9M IPv4 routes, one eBGP
session) stopped the daemon in `withdraw` mode three times. Once, the router kept our routes
as stale until its restart timer ran out instead of removing them at the stop. The daemon had
written its Cease, logged "close drain expired, NOTIFICATION delivery not confirmed", counted
`ironbgp_session_close_drain_expired_total`, and exited 0.

What the connection does, read from the code and checked over loopback TCP
(`ironbgp-session/tests/close_drain_no_reset.rs`):

- A retired session writes the NOTIFICATION, ends its sending direction (a FIN) and hands
  the connection to `CloseDrains`. The drain reads and discards whatever arrives
  (`discard_until_closed`, raw 4 KiB reads) until the peer's FIN, a read error or its
  deadline. Ended by the peer's FIN, it closes with nothing unread, after which the peer
  can send nothing more: no reset is possible. A KEEPALIVE the peer sends meanwhile is read
  and acknowledged, not reset.
- When the deadline passes first, the connection is closed with the peer still able to send.
  RFC 9293 §3.6.1: "if new data is received after CLOSE is called, its TCP implementation
  SHOULD send a RST to show that data was lost (SHLD-3)". Linux does
  (`data_after_a_drain_gave_up_is_answered_with_a_reset`). The peer's TCP then flushes its
  queues (§3.10.7.4: "All segment queues should be flushed"), so a Cease it had not yet read
  is lost, and RFC 4724 §4.2 has it "retain the routes received from the peer ... as stale".
  The process exiting closes every connection the same way.
- The drain's deadline was the session's close deadline (`CLOSE_FLUSH_TIMEOUT`, 5 s from the
  close, writing included), and shutdown stopped waiting at the sessions' half of
  `shutdown_deadline` (2.5 s by default). So the drain was bounded by the smaller of the
  two, and raising `shutdown_deadline` above 10 s did not lengthen it at all.

A busy router reads a Cease after everything queued ahead of it. How long that takes depends
on the router and its load, not on anything the daemon knows, so no fixed value is right.

### Decision

1. **The bound is derived from `shutdown_deadline`.** Before anything is closed, shutdown holds
   every drain, running or still to start, to one deadline: a grace (250 ms,
   `coordinator::GRACE`) before the end of `shutdown_deadline`, and never before the
   sessions' half (`CloseDrains::hold_until`, `Sessions::hold_drains`). The held deadline
   replaces each drain's own, later or earlier. Shutdown waits for the drains (`confirm`)
   beside the kernel step, not after it, so the stop is no longer than before for a peer that
   ends its side, and never longer than `shutdown_deadline`. With the default 5 s a peer now
   has 4.75 s from the signal, not 2.5 s; with 30 s, 29.75 s, not 5 s.

   Considered and not chosen: a separate `close_drain` setting (a second number that has to
   fit inside the first, whose only sensible value is "whatever the stop has left"), and a
   larger fixed value (a guess at one router's speed). `shutdown_deadline` is already the
   number the operator sets for "how long may a stop take", and the one the service
   manager's stop timeout has to exceed.
2. **What the bound protects, and what happens past it.** Invariant: a stop never takes longer
   than `shutdown_deadline`, and within it every peer that ends its side is confirmed, however
   slowly it reads. The bound decides only how long a slow peer is waited for. Past it the
   connection is closed, the expiry is logged per peer and counted, and a `withdraw` stop
   exits 3 (decision 4). That is safe in this sense: the NOTIFICATION was written, and a
   connection closed with nothing unread is not reset, so the kernel goes on sending the
   Cease; only data the peer sends after the close draws a reset. At worst a Graceful Restart
   peer keeps our routes as stale until its restart timer ends (at most the Restart Time we
   advertised, `graceful_restart_time`, or its own stale timer), and a peer without Graceful
   Restart removes them on the reset anyway. That outcome is bounded and is reported, never
   silent.
3. **At expiry, what has arrived is read once more before the close,** so that the close
   itself is not a reset (RFC 9293 SHLD-3, "received data is still pending").
4. **A `withdraw` stop with an unconfirmed peer exits 3** (`EXIT_UNCONFIRMED_WITHDRAWAL`) when
   it is otherwise complete. Status 1 (something not done: a NOTIFICATION not written, a
   session outstanding, a kernel route not removed) takes precedence. `retain` is not
   affected: a peer that keeps our routes keeps them with or without the Cease, and one that
   does not keep them drops them on a reset too. The WARN lines and the counter stay. To
   revert to exit 0, delete the match arm marked ADR-075 in `Stopped::exit_code`; the tests
   that assert 3 say so.
5. **Removing a peer at runtime is unchanged:** its drain keeps `CLOSE_FLUSH_TIMEOUT`. The
   process stays up, and an expiry is logged and counted.

### Consequences

- A stop whose peer never ends its side takes `shutdown_deadline` less 250 ms (it took half).
  A stop whose peers all end their side is no slower.
- `shutdown_deadline` is now the knob for a slow peer. For the deployment profile it should
  be set from a measurement of how long the router takes to end its side after a Cease at
  full table, which has not been made (PRODUCTION_READINESS.md, PR-3). The pilot runbook's
  20 s gives a peer 19.75 s.
- The service manager must allow more than `shutdown_deadline` for a stop: systemd's
  `TimeoutStopSec` (90 s by default) and a container runtime's stop timeout (10 s by default
  for Docker) must exceed it, or the daemon is killed mid-stop. Exit 3 is a failure to
  systemd; an operator who wants it otherwise can list it in `SuccessExitStatus=`. systemd
  does not restart a unit it stopped itself, so `Restart=on-failure` does not restart a
  `systemctl stop` that ends in 3.
- Tests: `close_drain_no_reset` (no reset while the drain reads; control: a reset after a
  drain gave up); `shutdown_drain_tests` (the held deadline, its outlasting the close deadline,
  a drain expired before the stop not counted, the counter); `coordinator` (the bound and the
  wait beside the kernel); `bootstrap::exit_code_tests`; `tests/shutdown.rs`
  (`withdraw_stop_exits_3_*`, `withdraw_stop_exits_0_when_the_peer_speaks_*`,
  `retain_stop_exits_0_*`).

## ADR-076 — Our own next hop is the session's local address in the route's family; `local_ipv6` and the router ID are fallbacks, and a missing IPv6 next hop is reported

**Date:** 2026-12-09
**Status:** Accepted (issue #309). Related: #384 (the link-local address beside the global
one), #280, ADR-018.

### Context

Where the daemon puts its own address in a next hop (toward an eBGP peer, under
`next_hop_self`, and for a route originated "from this speaker"), an IPv4 route took the
session's local address when the session ran over IPv4, and the router ID otherwise. An IPv6
route always took the single `[daemon] local_ipv6`, never the session's own address. So with
several IPv6 sessions on different subnets, at most one of them could be sent an address on its
own link. And without `local_ipv6`, a peer that negotiated IPv6 unicast was sent no IPv6 route
that needed our address, with nothing in the log or the metrics to say so. The first deployment
sends IPv4 and IPv6 blocks to one eBGP router, so an unset `local_ipv6` would lose every IPv6
block without a word.

The clauses, read from the RFC text:

- RFC 4271 §5.1.3, toward an external peer X one hop away: "By default (if none of the above
  conditions apply), the BGP speaker SHOULD use the IP address of the interface that the
  speaker uses to establish the BGP connection to peer X in the NEXT_HOP attribute." For a
  locally originated route toward an internal peer: "the BGP speaker SHOULD use its own IP
  address for the NEXT_HOP attribute (the address of the interface that is used to reach the
  peer)."
- RFC 4760 §3 applies those rules to `MP_REACH_NLRI`'s next hop: "The rules for the next hop
  information are the same as the rules for the information carried in the NEXT_HOP BGP
  attribute (see Section 5.1.3 of [BGP-4])." It does not amend them.
- RFC 2545 §3: "A BGP speaker shall advertise to its peer in the Network Address of Next Hop
  field the global IPv6 address of the next hop, potentially followed by the link-local IPv6
  address of the next hop." A link-local address may follow a global one, never stand alone.
- RFC 8950 §4: "A BGP speaker MUST only advertise the IPv4 or VPN-IPv4 NLRI with an IPv6 next
  hop to a BGP peer if the BGP speaker has first ascertained via the BGP Capability
  Advertisement that the BGP peer supports the Extended Next Hop Encoding capability for the
  relevant AFI/SAFI pair." ironbgpd does not advertise or negotiate that capability, so an
  IPv4 route always carries an IPv4 next hop.

### Decision

1. **One rule, in one place.** `RibSnapshot::own_next_hop_v4` and `own_next_hop_v6` give the
   address of ours that a peer is sent. Every send path (a change, the table walk, Graceful
   Restart re-propagation and sweep), the `EXACT` next-hop check and the export readback call
   them, so they cannot disagree.
2. **IPv4 route:** the session's local address when the session runs over IPv4; otherwise the
   router ID (RFC 8950 is not negotiated, so the IPv6 session address cannot be used). The
   daemon logs at INFO when a session over IPv6 negotiates IPv4 unicast. Unchanged in effect.
   RFC 6286 §2.1 made the BGP Identifier "a 4-octet, unsigned, non-zero integer", not
   necessarily an address, so this fallback is right only where `bgp_id` is an IPv4 address
   of this speaker that the peer can reach. An IPv4 session needs no such care.
3. **IPv6 route:** the session's local address when the session runs over IPv6 and that
   address may stand alone in the next hop (not `::`, multicast or link-local); otherwise
   `[daemon] local_ipv6`. The session's address wins over `local_ipv6`: RFC 4271 §5.1.3's
   default is the interface address of the session, and only it is right on every link when
   there are several. `local_ipv6` is now the address for sessions that have no IPv6 address of
   their own: those over IPv4, and those whose local address is link-local.
4. **No IPv6 next hop is never silent.** When a session comes up having negotiated IPv6
   unicast and neither address exists, the daemon logs a WARN that names the peer and
   `local_ipv6`, and sets `ironbgpd_bgp_ipv6_next_hop_missing{peer}` to 1 until the session
   ends. The routes concerned are withheld as before (an `MP_REACH_NLRI` with `::` is not a
   valid next hop, RFC 4271 §6.3), and `GetExportStatus` reports each one as withheld for want
   of a local IPv6 address. Not chosen: refusing to start. The daemon offers IPv6 unicast to
   every peer, and whether a peer takes it is known only once its session is up, so a startup
   check would refuse IPv4-only deployments that are correct.
5. **Link-local next hops (#384) are not changed here.** A link-local session address is never
   sent alone (RFC 2545 §3); the session then falls back to `local_ipv6`. Sending the
   interface's link-local address after the global one, when the peer shares the subnet,
   remains #384.
6. **The ingress check is not changed.** RFC 4271 §6.3's "MUST NOT be the IP address of the
   receiving speaker" still compares a received IPv6 next hop with `local_ipv6` only, not with
   the session's own IPv6 address.

### Consequences

- A deployment with `local_ipv6` set and IPv6 sessions now sends each such session its own
  local address instead of `local_ipv6`. Where `local_ipv6` was the session's address, as in
  the #280 acceptance runs, nothing changes on the wire.
- A deployment that sends IPv6 routes over an IPv4 session (the first deployment's single
  dual-family session, if it runs over IPv4) still needs `local_ipv6`; the WARN and the gauge
  say so on the first session that lacks it.
- Tests: `daemon/session_next_hop_tests.rs` (two IPv6 sessions on different subnets, one over
  IPv4 and one link-local; a change, the initial table and an origination; with and without
  `local_ipv6`; the gauge; the rule for every kind of session address).

## ADR-077 — RTR: a cache's answer may stage at most `max_answer_records` records; one more refuses the transfer

**Date:** 2026-12-09
**Status:** Accepted (issue #413). Amends ADR-029's consequence that there is no limit on an
answer's length.

### Context

Records of a transfer in flight are staged (`cache::Staged`) until a validated End of Data
commits them (ADR-028). ADR-029's deadlines bound silence, not size: every Prefix PDU is
progress. A cache that keeps sending distinct records and never sends End of Data therefore
grew the staged set, and the client's memory, without limit (#413). ADR-029 rejected a limit on
the *duration* of an exchange, because no duration suits both a small cache and a full table
over a slow link. A limit on the number of *staged records* does not have that problem: it does
not depend on the link.

RFC 8210 sets no limit. It says what to do with an error of this kind: §12, "1: Internal Error
(fatal): The party reporting the error experienced some kind of internal error unrelated to
protocol operation (ran out of memory, a coding assertion failed, et cetera)", and "Errors which
are considered fatal MUST cause the session to be dropped." §5.11: "If the error is generic
(e.g., "Internal Error") and not associated with the PDU to which it is responding, the
Erroneous PDU field MUST be empty". The RFC Editor lists no update to RFC 8210.

What a staged record costs, measured as resident-memory growth while staging 1 000 000
distinct /24 records (release build, x86_64 Linux, glibc; `table::tests::staged_memory_report`):
about 223 bytes in a full load (`Snapshot`) and 69 bytes in an update (`ChangeSet`). Real tables
share more structure than distinct /24s, so these figures are an upper estimate.

How many records a real answer has: the global RPKI held 1 045 005 unique VRPs on 2026-12-09
(console.rpki-client.org). A full load is one record per VRP; an incremental one is one per
distinct record it mentions, which is never more than the records withdrawn plus those
announced.

### Decision

1. **The bound.** `RtrConfig::max_answer_records` (a `NonZeroUsize`, default 2 000 000, about
   1.9 times today's global table, so about 450 MB for a full load in flight at the bound) limits the records one answer stages: the distinct records of
   a full (Reset Query) load, or the distinct records an incremental (Serial Query) update
   mentions. It counts what occupies memory, not PDUs: a record repeated in an update is staged
   once. `[daemon.rpki] max_answer_records` sets it in `ironbgpd`.
2. **Invariant.** Once a PDU has been judged, a transfer in flight holds at most
   `max_answer_records` staged records. The record that would make it one more is staged,
   found to be over, and dropped with the transfer at once, so the memory of an answer is
   bounded by one record more than the bound, whatever the cache sends.
3. **Overflow.** The Prefix PDU that would stage one more record refuses the transfer: the
   client sends an Error Report with code 1 ("Internal Error") and an empty Erroneous PDU field
   (§5.11, §12), drops the session, and discards everything staged. Nothing of that transfer is
   published; the completed generation, its serial and its expiry deadline are left exactly as
   they were, so refusing a transfer never extends how long the old data is trusted (it expires
   at the deadline its own End of Data set, RFC 8210 §6). The next connection, after the Retry
   Interval, asks again from the same serial. `status().last_error` names the bound, and
   `ironbgpd`'s `RpkiCacheDisconnected` health condition reports it.
4. **Why that is safe.** The client behaves as it does for a cache it cannot reach: it keeps
   validating with the last completed data until that data expires, then every route is
   `NotFound` (ROV fails open, as already documented for expiry). It never publishes a partial
   answer. Whether the bound is 1 or a billion, no partial or stale-beyond-expiry data is used;
   the value decides only how large an honest answer can be before this client treats the cache
   as unusable, and how much memory a dishonest one can make it spend.
5. **Not chosen.** A default of 4 000 000 (3.8 times today's table): about 0.9 GB that a
   misbehaving cache could take, for headroom the setting provides anyway. Forgetting the
   resume state on overflow: the serial is not implicated, and a Reset Query would ask for at
   least as much. A fixed, unconfigurable bound: the global table has grown and will grow, and
   the operator must be able to raise the bound without a release.
6. **Early warning.** A refusal should not be the first the operator hears of the bound. When
   an answer's staged count reaches three quarters of the bound (rounded up: 1 500 000 at the
   default), the client logs one WARN for that answer, giving the count, the bound, the room
   left and the setting to raise. The count of one answer never falls, so it reaches that
   point once; the next answer to reach it warns again. `status().largest_answer_records`
   holds the most records one answer has staged since the client started: each completed
   answer, and an unfinished one at the warning and at its refusal (bound + 1), so a cache
   whose table jumps past the bound in one answer is still seen. It never falls; with
   `status().max_answer_records` it says how close the cache has come. `ironbgpd`
   publishes both as gauges, `ironbgpd_rpki_answer_records` and
   `ironbgpd_rpki_answer_records_limit`, each heartbeat, so alerting needs no logs (an
   answer that crosses the warning and never completes sends no change notification, which
   is why the heartbeat publishes them). `GetRpkiStatus` carries them as
   `largest_answer_records` and `max_answer_records`, new fields 8 and 9, which older clients
   ignore. The gauges carry no `cache` label: the daemon has one cache. Three quarters was
   the owner's choice (2026-12-09): at today's growth it leaves time to raise the setting,
   and the default was kept at 2 000 000.

### Consequences

- A cache whose honest answer exceeds the bound cannot update this router; the last completed
  data is used until it expires. The log, `last_error` and the health condition say why, and
  the setting can be raised.
- Tests: `regression_tests/answer_bound.rs` (a full load and an incremental update that never
  end are refused at the bound, with Error Report code 1 and an empty PDU field; the completed
  data stays and still expires at its own deadline; an answer of exactly the bound commits;
  a record repeated in an update counts once; an answer that reaches three quarters of the
  bound warns once, the next such answer warns again, and one just below it does not;
  `largest_answer_records` follows completed and refused answers). `ironbgpd`:
  `daemon::tests::rpki_rov` (the gauges carry the status, and are absent without RPKI) and
  `grpc::tests::get_rpki_status_reports_the_answer_size_and_its_bound`.

## ADR-078 — With `RUST_LOG` unset the daemon logs WARN and above

**Date:** 2026-12-09
**Status:** Accepted (issue #489).

### Context

`fn main` filtered the log with `EnvFilter::from_default_env()`. With `RUST_LOG` unset or
empty that filter enables ERROR only, so every WARN line was discarded unless the operator
set `RUST_LOG`. Several of those lines are the signal the design records point operators to:
an unconfirmed NOTIFICATION delivery at a `withdraw` stop (ADR-075), a peer that has no IPv6
next hop (ADR-076), an RTR answer near `max_answer_records` (ADR-077), close-drain expiry,
and configuration warnings at a start. `ironbgpd check` printed its warnings, but a start
of the same file did not.

The default could be INFO or WARN. The INFO lines are of two kinds:

- once per event an operator wants to see: startup, listeners, `daemon ready`, a session
  established or terminated, Graceful Restart and replay transitions, a stop;
- once per message or call: a line per received UPDATE (`crates/ironbgpd/src/daemon/route.rs`,
  with its accepted, rejected and withdrawn counts) and a line per single-route
  `OriginateRoute` and `WithdrawOriginatedRoute` call (`crates/ironbgpd/src/grpc.rs`).

The second kind grows with the table and with choices the daemon does not make. A peer that
sends a 3-million-route table one route per UPDATE writes 3 million lines; the same table
packed into full UPDATEs writes thousands. A controller that originates or replays a table
one route per call writes a line per route; one that uses the batch calls writes a line per
batch. These counts come from the code, not from a run at that size.

### Decision

With `RUST_LOG` unset, empty, or holding no valid directive, the filter is WARN
(`fn log_filter` in `crates/ironbgpd/src/main.rs`). A `RUST_LOG` that names at least one
directive replaces the default, as before: `RUST_LOG=info` adds INFO, `RUST_LOG=error`
narrows to errors, and a per-crate filter logs only that crate.

WARN rather than INFO because a default must hold at any table size and with any peer or
controller, and an unbounded line count is not safe to turn on without the operator
choosing it. A WARN line is meant to name something to act on or check. The lifecycle INFO lines
stay one setting away, and the deploy docs say what that setting costs.

### Consequences

- A start's configuration warnings, and every operational WARN, are logged with no
  configuration. Lifecycle lines such as `daemon ready` and `ironbgpd stopped` need
  `RUST_LOG=info`; health and metrics report the same states without logs.
- Some WARN lines are also once per route, but only while something fails for each route:
  a kernel install refused for every route (no `CAP_NET_ADMIN`) logs a line per route. That
  volume follows a fault, which also shows in `ironbgpd_bgp_fib_write_failures_total`
  and as `kernel_fib_routes_not_applied` in `/readyz`.
- Moving the per-message INFO lines to DEBUG would make INFO safe as a default. That is the
  level rule issue #258 asks for ("no INFO-or-above logs per route") and is left to it.
- Tests: `crates/ironbgpd/tests/default_log_level.rs` runs the binary with `RUST_LOG`
  removed and empty (a configuration warning is logged at WARN and an INFO line is not),
  and with `RUST_LOG=error` and `RUST_LOG=info` (each overrides the default).

## ADR-079 — Logging conventions; session lines on by default; nothing per route or per message above DEBUG

**Date:** 2026-12-10
**Status:** Accepted (issue #258).

### Context

ADR-078 made WARN the default because some INFO lines were written once per received
UPDATE or once per management call, and left the level rule to issue #258. The speaker this
daemon is to replace logs, at its default level, each session coming up and going down with
the NOTIFICATION that ended it, and operators send that log to syslog. With ADR-078's
default, ironbgpd logged neither a session coming up nor one ended by the peer's Cease,
and a session refused before Established (a Bad Peer AS, an unsupported capability) left
nothing in the log at any level but DEBUG. Nothing tied a line from a session's task to
its peer except a `peer` field that each line had to remember to add.

### Decision

**Levels.** ERROR: the daemon cannot do something it must. WARN: something to look at. INFO:
a change an operator follows, at most once per event; never once per route, per UPDATE or
per management call. DEBUG and TRACE: detail whose volume may grow with the table and with
what peers and controllers send. The per-UPDATE summary (`daemon/route.rs`) and the
`OriginateRoute`, `OriginateRoutes`, `WithdrawOriginatedRoute` and
`WithdrawOriginatedRoutes` lines (`grpc.rs`) move from INFO to DEBUG.

**Session lines**, on the target `ironbgpd::session`
(`ironbgp_session::transport::SESSION_LOG_TARGET`):

- `session established`, INFO, with `peer`, `peer_as`, `peer_bgp_id`, `local_address`,
  `hold_time`, `peer_type`.
- `session down`, one per Established session that ends (it replaces the two
  `session terminated` lines), with `peer`, `peer_as`, `reason` (the label of
  `ironbgpd_bgp_sessions_terminated_total`), the NOTIFICATION's `error_code`,
  `error_subcode` and `notification` (its names), and `routes` (`withdrawn`, or the families
  kept stale for Graceful Restart with `restart_time`). INFO when the daemon was asked to
  stop the session (`operator_stop`), WARN for any other end: the session went down
  without anyone here asking.
- `NOTIFICATION received`, WARN, with `fsm_state`, and `NOTIFICATION sent`, WARN for an
  error or a limit and INFO for an administrative Cease (subcodes 2, 3, 4, 6 and 7, or a
  Hard Reset, subcode 9, that carries one of them: RFC 8538 §3.1), with the same code
  fields. Written by the session task in every state, so a session that never
  reaches Established is reported too. A collision candidate's NOTIFICATIONs (RFC 4271
  §6.8) are logged the same way, with `connection="collision_candidate"` and no
  `fsm_state`: the candidate has no FSM of its own.

The names come from RFC 4271 §4.5 ("If no appropriate Error Subcode is defined, then a zero
(Unspecific) value is used"), RFC 4486 §3, RFC 6608, RFC 7313, RFC 9687 and the IANA BGP
error registries; a value with no registered name is `Unknown`.

**Span.** Each session task runs in a span `session{peer, peer_as}`
(`ironbgp_session::transport::session_span`), at ERROR level so that any filter that
logs a line enables it: a disabled span adds nothing to the lines inside it, and the default
filter is WARN.

**Default filter.** With `RUST_LOG` unset, empty or naming no valid directive, the filter is
`warn,ironbgpd::session=info`. The session lines are one per session event, so their
number follows the peers' sessions, not the table, which is the condition ADR-078 set for
a default. A `RUST_LOG` that names a directive still replaces the default whole.

The rest of INFO stays off by default. After the moves above it is also safe at any table
size, and `RUST_LOG=info` turns it on; making it the default would add startup, stop and
Graceful Restart lines that the session lines, health and metrics already cover, and is left
to the owner.

### Consequences

- An operator sees each session come up, go down and why, and each refused OPEN, with no
  configuration. A peer that keeps refusing the session logs one `NOTIFICATION received`
  per attempt, as often as the IdleHoldTimer allows (1 s, doubling to 60 s by default).
- `RUST_LOG=info` no longer writes a line per UPDATE or per origination call.
- The `peer` field stays on lines written outside a session task (the event loop's,
  the API's); the span covers lines from inside it.
- Tests: `transport/tests/session_log.rs` (ironbgp-session) checks the NOTIFICATION lines'
  levels, fields and span for a received Cease, a sent Bad Peer AS and a sent
  administrative Cease, that every line from a session task is in its span, and that the
  span is at ERROR. `message::notification::tests` checks every (code, subcode) pair's name
  against the IANA registries, copied into the test. `daemon/session_log_tests.rs` checks
  `session established` and `session down` for each kind of end. `log_filter_tests` in
  `main.rs` checks what the default and several `RUST_LOG` values let through, and
  `tests/default_log_level.rs` still holds unchanged.

## ADR-080 — Per-route lines at DEBUG, a timed summary at INFO; syslog through the journal

**Date:** 2026-12-10
**Status:** Accepted (issue #258).

### Context

The speaker this daemon replaces logs a line for each route its controller adds or
withdraws, and operators send its log to syslog. ADR-079 keeps INFO free of anything written
per route, per message or per call, because the first deployment originates about
2.9 million routes and a default must hold at any table size. Two questions were left: how
an operator gets the per-route lines when they want them, and how the log reaches syslog
with its levels intact. Under systemd the daemon's standard output goes to the journal,
which gives every line of a stream the same priority (`SyslogLevel=`, `info`) unless the
line starts with a `<N>` prefix (systemd.exec(5), `SyslogLevelPrefix=`, on by default). So
before this change a WARN line reached syslog as `info`. The `fmt` layer also wrote ANSI
colour escapes into the journal.

### Decision

**Per-route lines.** On the target `ironbgpd::route`, at DEBUG: `route originated`
(`prefix`, `next_hop`, `afi`) and `route withdrawn` (`prefix`, `afi`), one per route an
origination call applies. They are written after the call has applied its routes, with the
state lock released, and for a batch on the blocking pool, where the batch was parsed
(ADR-064). A call checks once whether the target is enabled at DEBUG; when it is not, it
copies nothing and writes nothing per route. The lines are DEBUG, not INFO on their own
target, so that `RUST_LOG=info` stays bounded. They can be turned on alone with
`RUST_LOG=warn,ironbgpd::session=info,ironbgpd::route=debug`.

**Summary.** `originated routes changed`, INFO, on the same target. It gives the routes
originated and the originated routes withdrawn in each family since the last summary, the
totals, and the seconds since the last summary. It is written from the event loop's
heartbeat, at most once per `SUMMARY_INTERVAL` (10 s) and only after a change. So its number
is bounded by time: at most 8,640 lines a day, whatever the table size and however the
controller batches. The interval sets only how fresh the summary is; the counts are kept
whole between summaries, so every change is in exactly one. The default filter becomes
`warn,ironbgpd::session=info,ironbgpd::route=info`.

**Syslog: through the journal, with priorities.** When standard output is the stream
`JOURNAL_STREAM` names (its device and inode, compared as systemd.exec(5) asks), each line
starts with the RFC 5424 §6.2.1 severity of its level: ERROR `<3>`, WARN `<4>`, INFO `<6>`,
DEBUG and TRACE `<7>`. journald takes that as the line's priority and removes it; rsyslog
(`imjournal`) or journald's `ForwardToSyslog=` passes it on. Colour is written only to a
terminal without `NO_COLOR`.

No syslog output of the daemon's own (RFC 5424 to `/dev/log` or over the network). The
journal already gives priority, identifier, rotation and forwarding. A second path would
add its own failure modes (a blocked or lost socket, message size, its own rate limit) and
a dependency. In a container the runtime's log driver does the same job, without per-line
priority.

### Consequences

- An operator who wants the replaced speaker's per-route lines sets one directive. With it
  on, a full table writes one line per route. Measured at 2.9M IPv4 routes in
  batches of 100,000 (release build, written to a file, one run): the load went from 3.18 s
  to 5.35 s, and the log was 719 MB. With the lines off, the check whether they are on cost
  nothing measurable.
- journald drops a service's lines beyond 10,000 in 30 s by default (journald.conf(5),
  `RateLimitIntervalSec=`, `RateLimitBurst=`), so per-route lines sent to the journal need
  `LogRateLimitIntervalSec=0` in the unit, or standard output sent to a file. The book's
  Logging page says so.
- A `route withdrawn` line is written for every prefix a withdrawal names; the summary counts
  only routes that were originated.
- Tests: `grpc_route_log_tests.rs` checks one DEBUG line per route for each of the four
  calls, with the canonical prefix; none under the default filter or `info`; and the
  summary's counts, its interval, and that each change is counted once.
  `event_loop/timers.rs` checks that the heartbeat writes the summary when it is due.
  `log_output.rs` checks the prefixes, and `JOURNAL_STREAM` matching.
  `tests/default_log_level.rs` runs the binary with `JOURNAL_STREAM` naming its standard
  output (ERROR `<3>`, WARN `<4>`, INFO `<6>` at the start of the line) and naming another
  stream (no prefix). The cost was measured by `per_route_lines_cost_at_a_full_table`
  (ignored, run by hand).

## ADR-081 — The project will be renamed `ironbgp`

**Date:** 2026-12-10
**Status:** Accepted. Done in three stages on 2026-12-10.

### Context

An established, unrelated open-source BGP project already uses the project's previous
name. Anyone searching for this project finds that one first, and the two are easily
confused. Nothing is deployed yet, so no dashboards, configurations or scripts depend on the
current names: the rename will never be cheaper than now.

Candidates considered, and why they were not chosen:

- **RFC-numbered names (`rs4271`, `bgp4271`).** Numbers are accepted practice in crate
  names, but the Rust API Guidelines (C-CASE) advise against an `rs`/`rust` prefix or
  suffix, and "RS" usually means *route server* (RFC 7947) to BGP operators. `bgp4271`
  is clear but plain, and the project implements far more than RFC 4271.
- **Plain words (`reach`, `origin`, `forge`, `oxide`, `anvil`, `ingot`, `rivet`, and
  others).** Taken on crates.io or heavily used by well-known projects. `origin` also
  collides with git's default remote; `forge` names code-hosting sites, and
  `forgebgp` invites "forged routes", the term for a BGP hijack.
- **Steel names (`stahl`, `inox`, `edelstahl`).** `stahl` and `inox` have existing
  trademarks in software classes; `edelstahl` is clear of conflicts but hard to spell
  for English speakers.

### Decision

The project, its crates and its programs will be named `ironbgp`: the daemon
`ironbgpd`, the CLI `ironbgp`, crates `ironbgp-*`. "BGP" says what it is; "iron" nods
to Rust (rust is iron oxide). At the time of the decision the name was unused on
crates.io and GitHub, no software project or trademark by that name was found, and
the matching domains were unregistered. That check was a search, not legal clearance.

### Consequences

- The GitHub repository is renamed by the owner. GitHub redirects the old URLs and
  remotes, provided no new repository with the previous name is created on the account.
- The rename is done in stages, each its own PR: crates and programs; wire and
  operator-facing names (gRPC package, metric prefix, config and environment names,
  container image); documentation and the book. Each stage says what an existing
  user must change.
- Nothing was deployed under the previous name, so the repository keeps no reference
  to it: the third stage rewrote the changelog, earlier ADRs, results files, the lab's
  abbreviations and the on-disk headers of the FIB journal and the originated-route
  store as well, with no compatibility for files in the old format (owner decision,
  2026-12-10). Only git history and closed issues and pull requests still carry it.

---

## ADR-082 — A single change goes ahead of the later changes a session still owes

**Date:** 2026-12-10
**Status:** Accepted (issue #281). *Reconfirmed 2026-12-12 (#523):* the figures below were
measured without the originated-route store; with it, the one-hold bound this ADR builds on
did not hold until ADR-064's amendment of that date. The decision is unchanged.

### Context

ADR-064 bounds how long a single `OriginateRoute` or `WithdrawOriginatedRoute` waits for
the state lock while a large batch is applied: one hold (with the originated-route store
on, one hold and its store write; ADR-064's amendment). That is the time until the
change is applied, not until it reaches the peer. A batch's routes are marked, per
session, in the set of later changes (`FamilyQueue::changes`), which is sent oldest
first. A peer that reads slower than the daemon applies a batch leaves a backlog there,
and a single change made meanwhile was marked behind all of it.

Measured at the peer (`crates/ironbgpd/tests/urgent_during_batch.rs`: one eBGP peer
in the test process that parses each UPDATE as it reads it; 2.9M IPv4 /32s in
`OriginateRoutes` batches of 100,000, then withdrawn in batches; a block/unblock pair
started every 20 ms throughout; release build, loopback, 3 interleaved runs):

- A peer that reads as fast as it can keeps up with the batches: a block made during
  the load reached it in 7–11 ms at p99, about the API call's own time. The bound that
  decides here is ADR-064's; with the batch applied in one hold instead, p99 was
  1.1–3.7 s.
- A peer that takes in 1 MB/s (the 2.9M routes in about 13 s), with a 128 KiB receive
  buffer: the daemon's backlog of later changes reached 1.6–1.8M prefixes, the oldest
  8–9 s old. A block made during the load reached the peer after 3.3–3.5 s (p50) and
  6.6–6.9 s (p99); during the withdrawal, 8.4–8.5 s (p99). The provisional target
  during a full send is 500 ms at p99.

The send path builds each UPDATE from the Adj-RIB-Out when it sends it, and holds each
prefix pending at most once (ADR-022). So the order in which pending prefixes go
decides nothing about what a peer ends up holding. RFC 4271 §9.2 says only that "All
newly installed routes and all newly unfeasible routes for which there is no
replacement route SHALL be advertised to its peers by means of an UPDATE message"; it
does not order the UPDATEs of different prefixes, and §3.1's replacement rule is per
prefix. MRAI (§9.2.1.1) is applied before a prefix is marked, so going ahead does not
bypass it. What may not happen is a prefix's older state reaching the peer
after its newer one, and the pending set cannot do that: it holds the prefix, not a
version of it.

### Decision

- A single change through the management API puts whatever each session still owes
  for its prefix ahead of the session's other later changes
  (`DaemonState::put_single_change_ahead`, `DirtySet::put_ahead`). It goes in the next
  later-change UPDATE, after only the single changes put ahead before it.
- A prefix put ahead keeps its sequence number, and its place in the set's age. The
  replay barrier (ADR-062) and the oldest-pending metric read it where it was first
  marked, so neither End-of-RIB nor the metric can go early because of it.
- A prefix already sent (nothing pending) is left alone, and so is one a walk has
  pending: walked prefixes have their own turns (ADR-022), and a change during a dump
  already does not wait for the walk.
- Batches (`OriginateRoutes`, `WithdrawOriginatedRoutes`) are not put ahead: they are
  the bulk work the single changes should not wait behind.

### Alternatives not taken

- **A priority lane in the session's UPDATE queue or the socket.** Both carry built
  UPDATEs, so a later version of a prefix could overtake an earlier one there; that is
  why ADR-022's amendment did not add one. The daemon's pending set has no versions,
  so the lane goes there. What a change still waits for is bounded by the session's
  queue (16 UPDATEs) and the kernel's unsent data (64 KiB), as before, and then by the
  peer's own receive buffer.
- **Push back on the batch call until the peer has taken it.** It would bound the
  backlog, but a controller's batch would then take as long as the slowest peer, and
  single changes would still queue behind what is in flight.
- **Deciding urgency by the size of the request.** A single-route `OriginateRoutes` is
  still a batch call; the API already names the single-change methods, so the urgent
  lane follows the method.

### Consequences

- Measured after, same method, interleaved with `main` (3 runs each). With the 1 MB/s
  peer, a block made during the load reached it after 275–303 ms (p50) and 376–389 ms
  (p99, longest 404 ms); during the withdrawal, 445–451 ms (p99); unblocks the same.
  That is about what the session's queue, the 64 KiB of unsent data and the peer's
  128 KiB buffer hold at 1 MB/s; the backlog in the daemon no longer counts. At 2 MB/s,
  p99 fell from 285–339 ms to 173 ms during the load and from 1.58–1.67 s to 221–227 ms
  during the withdrawal (2 runs each). With a peer that keeps up, and in steady state
  (p99 under 1 ms), nothing changed. The whole table reached the peer in the same time.
- Single changes can delay the batch's routes, by one UPDATE each. They cannot starve
  them unless single changes arrive faster than the session sends UPDATEs, which one
  write-lock hold per change rules out in practice.
- A batch call still returns before its routes reach a slow peer: the backlog is
  bounded by the table (each prefix once), not pushed back to the controller.
- Tests: `a_single_change_during_a_batch_backlog_goes_ahead_of_it` (a 6,000-route
  batch to a peer that stopped reading; the block and unblock arrive within 18 UPDATEs,
  against about 6,000 before), with the negative control
  `the_backlog_check_fails_when_single_changes_wait_behind_the_batch`
  (`Mutant::SingleChangesNotAhead`); `DirtySet` unit tests for the order, the kept
  sequence number, the horizon and the lane's bound; and single-change steps in the
  outbound model proptest, against the same RFC 4271 §3.1 oracle (a `put_ahead` that
  loses the prefix fails it).

---

## ADR-083 — A `WatchRoutes` subscriber is owed prefixes, not events, and is never cut off for being slow

**Date:** 2026-12-10
**Status:** Accepted (issue #462). Amends ADR-033's consequence for `WatchRoutes`.

### Context

`WatchRoutes` subscribed to a broadcast channel of 1,024 route events, built the whole
snapshot as events (every route, in memory, per subscriber), and then streamed it at the
client's pace. More than 1,024 changes before the client had read the snapshot, or at any
time later, ended the stream with `DATA_LOSS`. Under churn above about 1,024 changes per
snapshot time a watcher never converged: it reconnected, built another whole-table
snapshot, fell behind again. The only test stayed under the bound on purpose.

The bound decided correctness, which "A size may affect performance, never correctness"
in `ENGINEERING_PRINCIPLES.md` rules out. No value of it is right: the churn a watcher
sees during a 3M-route snapshot depends on the client and the network, not the daemon.

The outbound queue (#281, ADR-022) already solves the same problem for peers: it owes
each peer prefixes, not messages, each pending once however often it changes, and builds
each UPDATE from the table when it is sent.

### Decision

1. **Per subscriber and family, a set of prefixes owed and the set the client holds**
   (`daemon/route_watch.rs`). Every Loc-RIB change marks its prefixes for every
   subscriber under the write lock, in place of the broadcast; the outbound queue's
   `DirtySet` keeps the owed prefixes, once each, in the order first marked. The stream
   sends each one as the Loc-RIB has it when it gets there, under a read lock, a chunk
   (`LIST_CHUNK`, 2,048) per hold: `ANNOUNCED` with the route, or `WITHDRAWN` if the
   client holds the prefix, or nothing. A prefix that is neither in the table nor held by
   the client is dropped when marked: what came and went unseen costs nothing.
2. **The snapshot is a walk with a cursor**, a chunk per read hold, each chunk sent
   before the next is read: no copy of the table (the flow principle's "stream, don't
   materialise"). The subscription is made, and the walk's end fixed at the last prefix
   of each family, in one read hold before it starts. The walk sends as `CURRENT` only
   prefixes not owed, that is unchanged since the subscription; changed ones are sent
   after `END_INITIAL`. It never passes the end, so prefixes added ahead of it cannot keep
   it going.
3. **No lag, so no `DATA_LOSS`, for `WatchRoutes`.** A slow client slows only its own
   stream; the event loop's cost per change and subscriber is a hash lookup and an
   insert, with no proto built under the write lock (the old broadcast built one event
   per prefix whenever anyone subscribed). A stream ends when the client goes or the
   daemon's state is dropped (its waiting stream is woken).
4. **Memory is bounded by the table, not by the churn.** Per family the client holds at
   most the largest the Loc-RIB has been since the subscription, and the owed set at
   most the table plus what the client holds: at most twice that size. The argument is in
   the module documentation; in brief, the walk sends only prefixes in the table at the
   subscription, and a prefix first marked at time *t* is sent after everything marked
   before *t*, so every prefix the client then holds was in the table at *t*.
5. **Observable.** `ironbgpd_watch_routes_pending_prefixes`: prefixes owed, over all
   route subscribers. `WatchPeers` keeps its 1,024-event broadcast (a peer change is a few
   events per session event, and its snapshot is one event per peer, so a reconnect is
   cheap); its `DATA_LOSS` endings are now counted in
   `ironbgpd_watch_lagged_total{stream="peers"}`.

### The wire contract

The messages and their types are unchanged; what a client may assume about the deltas
changes, and the API documentation (`WatchRoutes` in `management.proto`, the
`ironbgp-client` README and `watch_routes`) says so:

- **Coalesced.** Several changes to a prefix while the client is behind arrive as one
  event with the latest state. A prefix announced and withdrawn while the client was
  behind is not reported. Before, every change was an event, until the stream was cut
  off.
- **Order.** Per prefix, events follow the changes, and the last is the state now.
  Between prefixes, the order the prefixes were first changed since last sent, the
  families taking turns. Before, the order of the changes.
- **`WITHDRAWN` only for a prefix the stream gave the client.** Before, every
  withdrawal was reported.
- **A prefix changed during the snapshot** comes after `END_INITIAL` as `ANNOUNCED` (or
  not at all), not as `CURRENT`. Before, it could come as both.
- **The peer filter** still applies to the snapshot only, as documented.

A client that builds a table from the stream, the use the API documents, is unaffected
except that it now converges. A client that wanted each change as a log record was
never served (the stream ended on lag) and is not now; `TODO.md` records what resuming
would need.

### Consequences

- Tests (`grpc_watch_tests.rs`), each against a model of the table the test keeps from
  its own writes, never read from the daemon, and a sentinel write per family that
  marks when the client has caught up:
  - `a_watcher_converges_after_churn_past_the_old_buffer_during_its_snapshot`: 8,192
    changes (eight times the old buffer) while the snapshot of 7,000 routes is mostly
    unread. On `main` before this change it fails: `DATA_LOSS` after the 7,001st event.
  - `a_slow_watcher_converges_after_sustained_churn`: 40,000 changes, the client
    reading one event per four, behind through the snapshot and after it. Also fails on
    `main` with `DATA_LOSS`.
  - `a_watcher_behind_holds_memory_bounded_by_the_table`: after every write hold, the
    held and owed sets against the bound above, while the table turns over the worst way
    for the walk (withdrawals behind its cursor, additions ahead of it) and a thousand
    prefixes a round come and go unseen.
  - `a_waiting_stream_ends_when_the_daemon_stops`, `a_dropped_stream_leaves_no_subscriber`.
  - Negative controls (`Mutant::…`): `WatchSkipsReplay` (owed prefixes dropped
    unsent; the client never catches up), `WatchKeepsUnseen` (a prefix that came and went
    is kept; owed grows past table plus held), `WatchWalkSendsPending` (the walk sends
    changed prefixes; the client holds more than the table ever did),
    `WatchNotWokenAtShutdown` (the stream waits forever).
- The existing tests that observed route events through the broadcast now read them
  from a subscriber that has read its snapshot (`subscribe_synced`), so they go through
  the same code a stream does.
- Cost, measured with `measure_*` in `grpc_watch_tests.rs` (`#[ignore]`; release
  build; one i9-13900K host, the test pinned to 8 cores at idle priority; in process, no
  gRPC transport; IPv4 /32s originated locally; two runs each, which agreed within a few
  per cent):

  | | 100k routes | 1M routes |
  |---|---|---|
  | Before: the snapshot built per subscriber before its first event | 69–70 ms, +60 MiB resident | 746–759 ms, +459–463 MiB |
  | Now: the snapshot streamed to a reader that keeps up | 47 ms | 671–704 ms (1.4M events/s) |
  | Now: a subscriber at rest (the prefixes its client holds) | +2.4–2.5 MiB | +12.6 MiB |
  | Now: every route owed to a subscriber that stopped reading | +5.9 MiB more | +66.4–66.6 MiB more |
  | Now: sending those owed routes | 54 ms | 0.90–0.92 s |
  | One hold changing every route: no subscriber / one subscriber | 38 / 48 ms | 542–567 / 733 ms |
  | Before: building and broadcasting an event for every route, as the writer paid it | | 472–474 ms |
  | One change to a subscriber that keeps up, write to event | p50 2.0 µs, p99 4.3 µs | p50 2.3 µs, p99 5.4–6.1 µs |

  So a subscriber's memory is at most about 80 B per prefix (held plus owed) where the
  old snapshot took about 480 B per route until it was sent, and it is bounded. The
  writer pays about 0.19 µs per changed prefix per subscriber, under the write lock,
  where it paid about 0.47 µs per prefix once whatever the number of subscribers: less
  with one or two subscribers, more with three or more. Management batches are applied in
  holds of at most 4,096 entries or 2 ms (ADR-064), and the marks are made inside the
  timed part, so a subscriber makes such a hold apply fewer entries, not last longer: up
  to about 0.8 ms of a full hold's 4,096 entries. Many subscribers would need a cheaper
  mark (one shared change log the subscribers read from); none is planned until a
  deployment has them.

---

## ADR-084 — An Adj-RIB-Out stores each prefix as its NLRI and a pointer to a shared attribute set

**Date:** 2026-12-11
**Status:** Accepted (issue #506, step 1). Step 2, the Loc-RIB, is separate.

### Context

A heap profile at 2.9M originated routes with one eBGP peer (#281) found the peer's
Adj-RIB-Out the largest single cost: 356 MiB, 129 bytes a route. It stored every route by
value, 88 bytes for IPv4 (96 for IPv6), in a table with spare capacity. Every route in
that deployment carries one attribute set; the `AS_PATH` and the rare attributes were
already shared (`Arc`), but the rest of the route was copied into every entry, and every
further peer costs the same again.

RFC 4271 §3.2 leaves the storage open:

> c) Adj-RIBs-Out: The Adj-RIBs-Out stores information the local BGP speaker selected
> for advertisement to its peers. The routing information stored in the Adj-RIBs-Out
> will be carried in the local BGP speaker's UPDATE messages and advertised to its peers.
>
> Although the conceptual model distinguishes between Adj-RIBs-In, Loc-RIB, and
> Adj-RIBs-Out, this neither implies nor requires that an implementation must maintain
> three separate copies of the routing information. The choice of implementation (for
> example, 3 copies of the information vs 1 copy with pointers) is not constrained by the
> protocol.

### Decision

1. **What is stored.** Each entry of `AdjRibOut`'s table is the prefix's canonical NLRI
   and an `Arc` to an attribute set: 16 bytes for IPv4, 32 for IPv6. A set is every field
   of `Route` except the NLRI, attributes and local bookkeeping alike (`received_at`,
   `peer_bgp_id`, `peer_type`, `staleness`), so a route read back equals, field for field,
   the route stored. The split destructures `Route`, so a new field must be placed before
   the crate compiles.
2. **Sharing.** Each `AdjRibOut` interns its sets in a hash table of its own, a
   `GrowingTable` like the routes' own table (ADR-071), so that no insert moves more than
   a segment of sets when it grows: with as many distinct sets as routes, a plain
   `hashbrown` table would rehash every set inside one insert, and the walk, which checks
   its hold budget only between prefixes, could not yield during it. Two routes
   share a set only when their sets are equal in every field (derived `Eq` and `Hash`;
   `AsPath` gains `Hash`). A full table exported with one attribute set holds one set;
   `received_at` is in the set, so originations spread over a few seconds hold one set per
   second, still a handful.
3. **Ownership and freeing.** The table counts the stored routes that use each set: one
   more when a route is stored, one fewer when a route leaves by withdrawal, replacement or
   iBGP split-horizon eviction. A set whose count reaches zero is removed at once. So the
   sets held are exactly those some stored route uses, never more than the routes stored,
   and nothing a peer sends can grow the table past its own Adj-RIB-Out. The counts are the
   table's own, not the `Arc`'s strong count: a set's `Arc` never leaves the table (every
   read returns a copy), and a cloned table keeps counts of its own. A replacement interns
   the new set before releasing the old, so storing a route again over itself (the MRAI
   hold-down restores what was sent, `daemon/route.rs`) keeps its set.
4. **API.** `get` returns an owned `Route` (a copy of the set's fields and two reference
   counts), `routes` yields `(&Nlri, Route)`, and `contains` answers presence without a
   copy. `insert` and `withdraw` return the replaced or removed route as before.
   `attribute_sets` reports how many sets are held.

### What does not change

- **Adj-RIB-Out semantics (RFC 4271 §3.2).** What is stored for a prefix, and read back,
  is the route the export selected, every field equal. Only the storage changes.
- **Phase 3 (§9.1.3).** "All routes in the Loc-RIB are processed into Adj-RIBs-Out
  according to configured policy. This policy MAY exclude a route in the Loc-RIB from being
  installed in a particular Adj-RIB-Out. [...] If a route in Loc-RIB is excluded from a
  particular Adj-RIB-Out, the previously advertised route in that Adj-RIB-Out MUST be
  withdrawn from service by means of an UPDATE message (see 9.2)." Export policy, the
  verdict and the withdrawal of an excluded route are decided before `insert`, as before.
  RFC 8212 adds to this section ("Routes SHALL NOT be added to an Adj-RIB-Out associated
  with an EBGP peer if no explicit Export Policy has been applied"), which is also decided
  before `insert`.
- **Not resending the same route (§9.2).** "A BGP speaker SHOULD NOT advertise a given
  feasible BGP route from its Adj-RIB-Out if it would produce an UPDATE message containing
  the same BGP route as was previously advertised." The route `insert` returns as replaced
  is the stored route exactly, and `Route::advertises_same` compares it as before.
- **UPDATE packing.** The pump builds each UPDATE from route copies and groups prefixes by
  their encoded attribute bytes (`GroupingV4`, `GroupingV6`), never by pointer, so which
  routes share a set cannot change what is sent or how it is packed.
- **MRAI (§9.2.1.1).** "Two UPDATE messages sent by a BGP speaker to a peer that advertise
  feasible routes and/or withdrawal of unfeasible routes to some common set of
  destinations MUST be separated by at least MinRouteAdvertisementIntervalTimer." The
  per-prefix timestamps and the hold-down are outside the Adj-RIB-Out; the hold-down's
  snapshot of what was sent is an owned copy, as `cloned()` gave before, and stored back
  unchanged.

RFC 4271's amendments were checked for these clauses: of the RFCs that update it, only
RFC 8212 changes §9.1.3 (above); none changes §3.2 or §9.2's resend and MRAI rules.

### Options considered

- **Share sets across peers** (one interner for every Adj-RIB-Out, or with the Loc-RIB).
  Saves one set per peer, a few hundred bytes; the per-peer table keeps ownership and
  freeing local to one structure. Sharing with the Loc-RIB is step 2 of #506.
- **Leave the never-encoded bookkeeping out of the set.** More sharing when routes differ
  only in `received_at`, but `get` would no longer return the route stored, and tests and
  readers (the export read-back, the GR tests) compare whole routes. Not worth it while
  sets are few.
- **Free by `Arc::strong_count`, or by a periodic sweep** (as ADR-025's interner). The
  explicit count frees at the moment the last user goes, costs no sweep, and is not misled
  by a clone of the table.

### Consequences

- At 2.9M routes with one attribute set, an Adj-RIB-Out costs about 24 bytes a route
  (the entry and the table's spare capacity) instead of about 129: some 290 MiB less with
  one peer, and the same for each further peer. `memory_per_prefix` holds it to 40 bytes
  (IPv4) and 76 (IPv6) a prefix at one attribute set.
- Every route distinct costs more than before: an entry, a set of 104 bytes with its
  reference counts, and an entry in the interning table, about 150 bytes a route against
  129. Exported tables are rarely like that: routes from one UPDATE share their
  attributes and arrive in the same second.
- `insert` hashes the set once and looks it up; `get` copies the set's fields. Both are
  constant time. Measured at 2.9M originated routes and one FRR peer (#506): steady RSS
  1,126 → 834 MiB, the Adj-RIB-Out 356 → 68 MiB in a heap profile, a second peer 380 →
  96 MiB, and CPU time to send the table unchanged within the noise.
- Tests: `routes_with_differing_attributes_stay_distinct` (one variant per field of
  `Route`; control: a key that ignores the MED), `the_attribute_sets_shrink_with_the_routes`
  (a model of inserts, replacements, withdrawals and split-horizon evictions; control: sets
  never freed), `no_insert_moves_more_than_a_segment_of_sets` (16 segments of distinct
  sets; control: the sets in one `hashbrown` table), `every_way_out_frees_the_set`, `storing_a_route_over_itself_keeps_its_set`,
  `a_cloned_table_counts_its_own_routes`, and the budget in `memory_per_prefix`.

---

## ADR-085 — Dependencies are checked by cargo-deny, and published APIs by cargo-semver-checks, on every pull request

**Date:** 2026-12-11
**Status:** Accepted

### Context

The repository is public, two of its crates are on crates.io (`ironbgp-client` 0.2.0,
`ironbgp-credentials` 0.1.0), and the daemon links some 300 third-party crates. Nothing
checked them: the first `cargo deny check` found nine RustSec advisories and a yanked
version in the workspace lockfile, among them an `h2` denial of service reachable through
the daemon's gRPC server (RUSTSEC-2026-0258) and an unsound `tokio` constructor
(RUSTSEC-2026-0386). A break in a published crate's API was found only if someone ran
`cargo semver-checks` by hand at release (`crates/ironbgp-client/RELEASING.md`).

`unsafe_code = "forbid"` was set in the manifests, but `ironbgp-sys` shows that a manifest
can opt out, and the sizes `ironbgp-sys` passes to `setsockopt` and `ioctl` were asserted
for `TCP_MD5SIG` only.

### Decision

- **`cargo-deny`** runs in CI's Supply chain job against `deny.toml`, for the workspace
  and for the fuzz crate's own lockfile, with every feature and target:
  - *Advisories.* Vulnerable, unsound, yanked and unmaintained crates fail. An advisory is
    ignored only in `deny.toml`, with a reason and a condition for removing it. Two are
    ignored: `paste` (RUSTSEC-2024-0436, a build-time proc-macro under
    `netlink-packet-core`) and `astral-tokio-tar` (RUSTSEC-2026-0440, under
    `testcontainers`, test harness only). Both are "unmaintained" notices with no fixed
    release and no vulnerability.
  - *Licences.* The allow-list is what the tree used on 2026-12-11, all permissive. A new
    licence fails, and allowing it is an owner decision. NCSA is allowed for
    `libfuzzer-sys` alone (the fuzz crate, which ships nowhere).
  - *Sources.* crates.io only.
  - *Bans.* Duplicate versions warn; wildcard requirements fail.

  It reads the advisory database when it runs, so a new advisory fails every branch until
  it is dealt with. That is the intent: an advisory is about code already on `main`.
  cargo-deny covers cargo-audit's checks, so cargo-audit is not added.
- **`cargo-semver-checks`** runs in CI's Semver job on every pull request, for the crates
  on crates.io against their latest published versions. Without `--release-type`, it
  reads the release type from the crate's version: unchanged or a patch bump must not
  break anything, so a break fails until the same pull request bumps the crate to the
  next breaking version (0.2 → 0.3). A crate joins the list when it is first published.
- **Tool versions are pinned** (cargo-deny 0.22.3, cargo-semver-checks 0.52.0) and
  installed as prebuilt binaries by `taiki-e/install-action`, which verifies checksums.
  Bump them deliberately, as the toolchain is bumped.
- **`unsafe`** is forbidden in source as well as in the manifests: every crate root,
  binary, example, bench, fuzz target and build script outside `ironbgp-sys` starts with
  `#![forbid(unsafe_code)]` (test files rely on the manifest lint). `ironbgp-sys` denies
  `unsafe_op_in_unsafe_fn` and `clippy::undocumented_unsafe_blocks`, and every size it
  passes to the kernel is a compile-time assertion: `TCP_MD5SIG`'s 216 bytes and the
  `sockaddr_in` copied into it, and the 4-byte `int` that `IP_MINTTL`,
  `IPV6_MINHOPCOUNT` and `SIOCOUTQ` read or write. `IP_MINTTL` is the reason the last
  matters: `do_ip_setsockopt` accepts a shorter length and reads one byte, so a wrong
  length would set a different minimum instead of failing.

### Options considered

- **Semver checks only on release paths** (a label, or the publish step). Cheaper, but a
  break would be found at release, after the pull request that made it, by whoever
  releases. The job takes about a minute; two small crates.
- **cargo-audit as well, or instead.** It checks advisories only; cargo-deny reads the
  same database and adds licences and sources.
- **Advisories as a warning on pull requests.** Keeps unrelated pull requests green when
  an advisory is published, but a warning on every run is soon ignored.

### Consequences

- A new RustSec advisory, a yanked crate or a new licence in the tree turns CI red on
  every open branch until a pull request updates the lockfile or `deny.toml`.
- A pull request that breaks `ironbgp-client`'s or `ironbgp-credentials`' public API
  must bump that crate's version, which then is unreleased until the next release.
- `cargo-semver-checks` sees removed and renamed items and changed signatures; it does not
  see changed behaviour or every changed type. The crate's `RELEASING.md` still asks for a
  review by hand.
- Negative controls (PR description): removing `Prefix::address` from `ironbgp-client`
  fails the Semver job; removing an `ignore` entry, a licence from the allow-list, or
  updating nothing fails cargo-deny; changing an asserted size, an assertion's value or a
  `// SAFETY:` comment in `ironbgp-sys` fails the build or clippy; an `unsafe` block in
  `ironbgp-types` with its manifest lint set to `allow` still fails on the crate-root
  `forbid`.

---

## ADR-086 — Small wire encodings and prefix arithmetic are proved with Kani

**Date:** 2026-12-11
**Status:** Accepted

### Context

Proptest and fuzzing try many inputs from a large space and pass if none of them fails.
Some functions here have a space small enough to cover completely, where one wrong case
is a real defect: a prefix length, a value length on one side of the one-octet limit, an
AS number on one side of 65535. A sample can miss such a case: a mutant of
`Nlri::contains` that is wrong only for `/1` prefixes passes all 1,365 tests of
`ironbgp-types`, `ironbgp-session` and `ironbgp-rib`. Mutants that keep an NLRI's
trailing bits on decode, or use the Extended Length bit only above 256 octets, pass all
876 tests of `ironbgp-session`.

### Decision

Six [Kani](https://model-checking.github.io/kani/) harnesses, behind `#[cfg(kani)]`, prove
these properties for every input in their bounds:

- `ironbgp-types` (`src/kani_proofs.rs`): prefix length validation, masking, containment
  and the default and host routes, for IPv4 and IPv6. Overlap for IPv4.
- `ironbgp-session` (`src/message/update_proofs.rs`): IPv4 NLRI decoding and encoding
  (RFC 4271 §4.3) over every buffer of up to six octets; AS numbers at both session widths,
  `AS_TRANS` included (RFC 6793 §4.2.2); the attribute header's flags and length field
  (RFC 4271 §4.3, §5) for every flags octet, at value lengths 0, 1, 255 and 256.

Expected values are written in each harness from the RFC text or a plain integer netmask,
never from the code under test. Each harness has `kani::cover!` checks that its
interesting cases are reachable. Each harness also has a negative control: a mutant it
fails on (TESTING.md, "Kani proofs").

`just kani` and CI's Kani job run `cargo kani -p ironbgp-types -p ironbgp-session` with
Kani pinned to 0.68.0. That takes about 2 minutes of build and verification, so the job
runs on every pull request. `cfg(kani)` is declared in the workspace's `check-cfg`, so
other builds don't warn about it.

### Options considered

- **More harnesses** (AS path reconstruction, RFC 7606 attribute classification, the
  whole UPDATE decoder). Their inputs are sequences, so a proof would bound their length
  and become a large sample, which is what proptest and fuzzing already do, but slower.
- **IPv6 NLRI decoding and IPv6 overlap.** These are the same code as IPv4 at width 16.
  The IPv6 masking proof covers the arithmetic the two share.
- **Larger value lengths for the attribute header.** Lengths 0, 1, 255 and 256 are
  either side of the only boundary the encoder has. Every length up to 65535 would make
  the proof build a 64 KiB vector for no new branch.

### Consequences

- A change to these functions that breaks the property fails CI with the failing
  assertion. `cargo kani -Z concrete-playback --concrete-playback=print --harness <name>` gives an input
  that breaks it.
- The proofs depend on `ipnetx`'s implementation as well as this project's. An
  `ipnetx` update that changed its masking would fail them.
- Kani builds with its own pinned nightly. Bumping Kani is a deliberate change, like
  bumping the clippy toolchain.

---

## ADR-087 — A panic in a management handler ends the daemon as a lost required task

**Date:** 2026-12-12
**Status:** Accepted

### Context

The gRPC handlers change `DaemonState` under its tokio `RwLock`: the origination
handlers, a batch's holds (`grpc_batch.rs`, `apply_in_holds` and
`apply_journalled`), `AddPeer`'s checks, and policy changes
(`daemon/policy_store.rs`). A tokio lock is not poisoned by a panic. A handler that
panicked released its guard with the change half made (a batch run applied to the
Loc-RIB but not yet sent to peers, or a policy stored in the ledger but not in the
peer's defaults), and the panic unwound only that connection's task. The management
server, which the supervisor watches, kept running, so nothing reacted: no exit, no
metric, no `/readyz` change (issue #528). A policy change runs in a task of its own,
so that a call its client abandons still finishes; its panic came back as a
`JoinError`, turned into an `INTERNAL` answer, or was lost with no one waiting.

### Decision

The management server's outermost layer, `management::CatchPanic`, catches a panic
of any request's future (and of the service's `call`), answers the request
`INTERNAL`, and reports `"<method> panicked: <message>"` to `HandlerPanics`, held in
`DaemonState`. A policy change catches a panic inside its own task and reports it
the same way, so a change whose caller has gone is reported too; a `JoinError`
that is a panic is reported as well. The supervisor watches `HandlerPanics` as
`Task::ManagementHandler`, a required task: the first report is logged at ERROR,
counted in `ironbgpd_task_failures_total{task="management_handler"}`, recorded as
`management_handler_panicked`, and the process exits with status 1.

The panic strategy stays `unwind`. `panic = "abort"` would also end the process
on a session task's panic, which ADR-032 recovers from.

### Options considered

- **Recover in place**: roll the state back or forward after the panic. No code
  knows how far the handler got, so neither direction is safe.
- **`panic = "abort"`**: simpler, but ends ADR-032's recovery of a session task and
  gives no ERROR line naming the handler.
- **`catch_unwind` around each handler that changes state**: the same effect,
  but every new handler would have to remember it. The layer covers every RPC.

### Consequences

- A defect in a handler ends the daemon, as one in the event loop does, rather
  than leaving the RIB and Adj-RIB-Out in disagreement until a restart. The exit
  is abrupt, as for any required task (no NOTIFICATION).
- Not covered: a panic while a `WatchRoutes` or `WatchPeers` stream is polled for
  its next message, which happens outside the request's future. Those streams
  read state.
- A panic while a batch is judged on the blocking pool (`off_the_runtime`) is
  still answered `INTERNAL` without ending the daemon: judging changes nothing.
- Tests: `daemon/supervision_tests.rs` (a batch that panics after one run is fatal,
  named and counted; without the layer it goes unnoticed; a child process exits 1
  with the ERROR line), `daemon/policy_cancel_tests.rs` (a policy change's panic is
  reported, also after its caller has gone), and `management/catch_panic.rs`.
