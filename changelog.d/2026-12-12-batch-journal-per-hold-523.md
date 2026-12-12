## 2026-12-12 (ironbgpd: with the originated-route store on, a single change waits for one hold of a batch, not the batch — issue #523)

With `forwarding_state_after_crash` on, `OriginateRoutes` and `WithdrawOriginatedRoutes`
held the originated-route store's journal from before their first hold of the state lock
until after their last, and a single `OriginateRoute` or `WithdrawOriginatedRoute` takes
that journal first. So a single change waited for the whole batch and its store write,
which broke ADR-064's bound (386 ms against 3 ms behind a quarter-size batch, debug build).

A batch now takes the journal for one hold at a time and writes only what that hold
applies: originations written and flushed before the hold, withdrawals after it. The
store's order stays the RIB's, prefix by prefix, and the store is never short of the RIB
(ADR-073). Writing the whole batch first and releasing the journal between holds was
rejected: a single change between two holds could then be written in a different order
from the one it is applied in. With the store, an origination hold applies the whole run
it wrote, and the time limit sizes the next run. One `fdatasync` per hold instead of per
batch; not yet measured on the target disk.

New metrics: `ironbgpd_originated_store_journal_wait_seconds{kind}` and
`ironbgpd_single_change_waited_past_one_hold_total{kind}` (also logged at WARN).

Tests in `grpc_batch_tests.rs`: the single change between two paused holds (fails before
the fix), at most one batch hold waited, counted from the lock trace (negative control:
`Mutant::BatchHoldsJournal`), a proptest that the store replays to the RIB after every hold
whatever the interleaving (negative control: `Mutant::BatchWrittenWhole`), and the shutdown,
cut-off and observability paths. ADR-064 amended; ADR-073 and ADR-082 updated.
