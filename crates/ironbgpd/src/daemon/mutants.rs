//! Deliberate defects, for negative controls (#281): a test switches one on
//! for its own thread and shows that the checks it relies on then fail.
//! Compiled into test builds only; a daemon never has one on.

use std::cell::Cell;

/// A defect a negative control can switch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mutant {
    /// A change during the initial walk to a prefix the walk has already
    /// passed is left to the walk, as one ahead of it would be once: never
    /// marked, so never sent.
    NothingBehindTheCursor,
    /// A ROUTE-REFRESH during a walk joins it at its cursor instead of being
    /// a follow-up pass from the start: the rest of the walk answers it (a
    /// re-evaluation becomes a refresh from there on).
    RefreshJoinsTheWalk,
    /// A change ahead of the initial walk's cursor is left to the walk, which
    /// sends it when it gets there: a block made during a dump waits for it.
    ChangesAheadWaitForTheWalk,
    /// An event batch's flush gives each session it pumps a hold's budget of
    /// its own, as before ADR-071: eight sessions, eight budgets.
    FlushBudgetPerPeer,
    /// A walk step visits the whole table in one hold, as the one-pass mark
    /// before #281 part 3 did.
    WholeTableInOneStep,
    /// A pump builds every decision of its window before it reads the clock
    /// again, as part 3 first did: a hold can outlast its time by a whole
    /// window of Adj-RIB-Out lookups.
    DecisionsUntimed,
    /// A peer's old Adj-RIB-Out is dropped where it is replaced, under the
    /// state lock, as before #281 part 4: half a second at 3M routes.
    RetiredInline,
    /// A walk step may spend the whole hold, and is taken before a
    /// later-change turn that is owed: a step that visits only prefixes it
    /// need not send (export-rejected, unchanged) leaves nothing for sending,
    /// so what is pending waits for the rest of the walk.
    WalkStepsStarveSending,
    /// A kernel routing-table change re-runs selection for every Loc-RIB
    /// prefix in one hold, as before #421.
    FibChangeRecomputesAll,
    /// A kernel routing-table change re-runs selection for no prefix.
    FibChangeRecomputesNothing,
    /// The re-runs a kernel routing-table change owes all run in its first
    /// hold.
    FibRecomputeInOneHold,
    /// A Graceful Restart Restart Time expiry re-propagates, and reports to
    /// `WatchRoutes`, every prefix of the Loc-RIB, as it did before #107,
    /// instead of only those whose best route it changed.
    WholeTableOnExpiry,
    /// A `WatchRoutes` subscriber's pending prefixes are taken out unsent
    /// (#462): what changed during or after the snapshot never reaches the
    /// client.
    WatchSkipsReplay,
    /// A `WatchRoutes` subscriber keeps a prefix that was announced and
    /// withdrawn without the client being told, until its turn comes:
    /// memory grows with the churn instead of the table.
    WatchKeepsUnseen,
    /// A `WatchRoutes` subscriber waiting for a change is not woken when the
    /// daemon's state goes: its stream never ends.
    WatchNotWokenAtShutdown,
    /// A `WatchRoutes` snapshot walk sends a prefix changed since the
    /// subscription too, instead of leaving it to the pending prefixes.
    WatchWalkSendsPending,
    /// A whole-table gRPC listing holds a clone of the RIB snapshot from its
    /// start to its end, as before #107: a write meanwhile copies the RIB.
    ListingHoldsSnapshot,
    /// A page of a paginated listing is read in one hold of the read lock,
    /// however large the requested `page_size`, as before #424's review.
    PageInOneHold,
    /// The command processor drops `AddPeer` and `RemovePeer` without
    /// applying them, and still answers the commands queued behind them: a
    /// test that waits for a peer change by such an answer must then fail.
    PeerChangesIgnored,
    /// An inbound connection whose TCP MD5 key changed while it was being
    /// accepted is routed to the session anyway (no `is_current` re-check).
    StaleInboundRouted,
    /// A management batch panics in its first hold, after its first run is
    /// applied (#528): the state is left half-changed.
    BatchPanicsAfterARun,
    /// A policy change panics after the policy ledger has changed, before
    /// the peer's defaults follow (#528).
    PolicyChangePanics,
    /// The management server's catch-panic layer lets a panic through, as
    /// before #528: a panicking handler unwinds only its connection's task.
    PanicsUncaught,
    /// Routes of IPv4 unicast are applied whether or not the session
    /// negotiated it (ADR-057), as before.
    Ipv4GateOff,
    /// Likewise IPv6 unicast.
    Ipv6GateOff,
    /// An End-of-RIB is acted on whether or not its family was negotiated.
    EndOfRibGateOff,
    /// An UPDATE with any part of a family that was not negotiated is dropped
    /// whole, its permitted parts included.
    MixedUpdateDropped,
    /// A discarded part is not counted in the metric.
    DiscardUncounted,
    /// An UPDATE holding only an empty `MP_UNREACH_NLRI` for <1, 1> is taken
    /// for the IPv4 End-of-RIB, which RFC 4724 §2 defines as the
    /// minimum-length UPDATE only.
    MpIpv4EndOfRib,
    /// The export readback reports a peer with no session from its
    /// Adj-RIB-Out, as if it had one (ADR-066).
    ReadbackIgnoresSession,
    /// The export readback reports every route as eligible, whatever the
    /// send path's verdict.
    ReadbackIgnoresSuppression,
    /// The export readback gives every suppression the reason "export
    /// policy".
    ReadbackReasonIsPolicy,
    /// The export readback ignores the outbound queue: a prefix the
    /// Adj-RIB-Out holds is "sent" as soon as it is decided.
    ReadbackIgnoresQueue,
    /// A readback read over several holds does not check that its scope
    /// stayed the same.
    ReadbackIgnoresScopeChange,
    /// End-of-RIB ignores the replay barrier (ADR-062) once
    /// `CompleteReplay` is called.
    EndOfRibIgnoresBarrier,
    /// A hold reads the clock every 64 units of work, as before ADR-068.
    HoldCheckEvery64,
    /// A reading of the clock ends the hold only once its time is past, as
    /// before ADR-068, not once the next stretch is expected to pass it.
    HoldCheckUnpredicted,
    /// A pump groups a window's decisions only after it has built them all,
    /// past its last reading of the clock, as `UpdatePacker::new` did before
    /// ADR-068.
    GroupingUnpaced,
    /// Every UPDATE goes as soon as it is built: no open UPDATE of walked
    /// prefixes is held back for the prefixes the walk marks next, and a
    /// window too small to fill one is started anyway, as before ADR-068.
    OpenUpdatesFlushed,
    /// The prefixes of an UPDATE the flush rule holds back are taken out of
    /// the pending set as if sent: lost.
    HeldBackLost,
    /// An UPDATE its group filled exactly counts as open, as if more of the
    /// group could have joined it: the flush rule holds back full UPDATEs.
    ExactlyFullIsOpen,
    /// The walk marks up to its usual share of the room, past what the hold
    /// can send in whole UPDATEs: the rest waits for a later hold.
    WalkPastWholeUpdates,
    /// A single change through the management API is not put ahead of the
    /// later changes already pending: it waits behind a batch's backlog, as
    /// before ADR-082.
    SingleChangesNotAhead,
    /// End-of-RIB removes every route held stale at re-establishment, as
    /// before the fix for MP_REACH_NLRI refreshes: a refreshed route goes too.
    EndOfRibIgnoresRefresh,
    /// Stale routes removed at End-of-RIB or by the stale timer are not
    /// counted in `ironbgpd_bgp_gr_stale_routes_removed_total`.
    StaleRemovalUncounted,
    /// A management batch holds the originated-route store's journal from
    /// before its first hold until after its last, as before #523: a single
    /// change waits for the whole batch.
    BatchHoldsJournal,
    /// A management batch takes the journal per hold but writes all of its
    /// records at once: its originations before its first hold, its
    /// withdrawals after its last (#523's rejected alternative). A single
    /// change between two holds can then be written in another order than
    /// it is applied.
    BatchWrittenWhole,
    /// A removed peer's Adj-RIB gauge handles are kept (#522): a peer added
    /// again writes through the handles of the peer it replaced.
    RibGaugesKeptOnRemoval,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutant>> = const { Cell::new(None) };
}

/// Whether `mutant` is on for this thread.
pub(crate) fn active(mutant: Mutant) -> bool {
    ACTIVE.with(|a| a.get() == Some(mutant))
}

/// Switches `mutant` on for this thread until the guard is dropped.
pub(crate) fn activate(mutant: Mutant) -> Guard {
    ACTIVE.with(|a| a.set(Some(mutant)));
    Guard
}

/// See [`activate`].
pub(crate) struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.with(|a| a.set(None));
    }
}
