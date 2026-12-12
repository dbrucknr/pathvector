//! What each Established session still owes its peer, per address family.
//!
//! # State contract (#281)
//!
//! - **Desired state.** A peer's Adj-RIB-Out (`adj_ribs_out*`) is what the
//!   peer is to hold, for every prefix a walk has visited (below): every
//!   producer (UPDATE processing, origination, import policy changes,
//!   Graceful Restart, a walk's visit) changes it at once, under the state
//!   lock.
//! - **Pending work.** Two [`DirtySet`]s list the prefixes whose state at the
//!   peer may differ from the Adj-RIB-Out, each in the order they were first
//!   marked, each with whether the peer held the prefix when it was marked
//!   ([`Entry::was_advertised`]): [`FamilyQueue::walked`], what a walk found
//!   owed, and [`FamilyQueue::changes`], what changed outside a walk. A
//!   prefix is in at most one of them, once, however often it changes before
//!   it is sent.
//! - **Built at send time.** The UPDATE for a prefix is built from the
//!   Adj-RIB-Out as it is when the UPDATE is handed to the session, never from
//!   a copy taken when the prefix was marked: announce what the Adj-RIB-Out
//!   holds; else withdraw, if the peer held the prefix; else send nothing. So a
//!   change that comes while the prefix is waiting is not overwritten by an
//!   older version of it (RFC 4271 §3.1: a peer keeps the route it was sent
//!   last).
//! - **Removed only once accepted.** A prefix leaves its set only when the
//!   session's queue has accepted the UPDATE that carries it. A full queue
//!   (`TrySendError::Full`) means wait, with everything still pending. A
//!   closed one (`TrySendError::Closed`) means that session is over: its work
//!   is dropped, walks included, as the session's own routes are (RFC 4271
//!   §3.1), and the next session starts from a fresh initial walk.
//! - **One session.** A [`PeerQueue`] belongs to one Established session
//!   ([`PeerQueue::generation`]) and to that session's UPDATE queue
//!   (`ironbgp_session::transport::UpdateSender`): it is made when the
//!   session is Established and dropped when it ends. Nothing marked for one
//!   session, no walk, no End-of-RIB state and no wake-up, outlives it.
//! - **Both families get their turns.** Each kind of work (walked prefixes,
//!   later changes) keeps its own rotation between the families
//!   ([`PeerQueue::next_first`]): a turn starts with the family that was not
//!   served last in a turn of that kind. A later turn sends one UPDATE, so
//!   while both families have later changes pending they get every other
//!   later-change UPDATE, whichever family is walking: a family's later
//!   changes wait at most one later-change UPDATE of the other's, so at most
//!   2 × 4 UPDATEs. Nothing else steers the rotation: it moves only when a
//!   family is served, never by turn or pump, so neither the room each pump
//!   finds nor the order of the turns can lock one family out. The rotation
//!   and the share are per session.
//!
//! # Table walks
//!
//! The whole-table producers (the initial update, at Established or when
//! selection deferral releases the family; an export policy change; a
//! ROUTE-REFRESH) do not evaluate the table in one pass under the lock. Each
//! starts a [`TableWalk`]: a mode ([`WalkMode`]) and a cursor, the last
//! prefix visited. Nothing else: no copy of the table or of its prefixes.
//!
//! - **Order.** Ascending network address, then prefix length (the `Ord` of
//!   `Nlri`): the order of the Loc-RIB's sorted index of prefixes with a best
//!   route (`LocRib::best_prefixes_after`), which resumes after any prefix in
//!   O(log n) whatever was added or removed meanwhile. The prefix tree's own
//!   order cannot be resumed without walking it again from the start.
//! - **A step** visits the next prefixes after the cursor, in that order: it
//!   evaluates export policy for each as the table is now, updates the
//!   Adj-RIB-Out, marks the prefix in `walked` if anything is owed (below),
//!   and moves the cursor past it. Steps run from the pump (`pump.rs`), only
//!   when `walked` holds less than the walk's next share of the session's
//!   room ([`WALK_RUN`] UPDATEs) can carry, so `walked` stays a few UPDATEs'
//!   worth instead of the whole table.
//! - **What a visit owes.** Initial: the route, if export policy accepts it
//!   (the peer holds nothing yet). Refresh: the route the Adj-RIB-Out then
//!   holds, changed or not, or a withdrawal if the peer held the prefix and
//!   no longer may (RFC 2918 §4: "re-advertise to that peer the Adj-RIB-Out
//!   ..., based on its outbound route filtering policy"). Re-evaluate: what
//!   re-evaluation changed, announcement or withdrawal.
//! - **Changes during an initial walk.** Every change is marked, ahead of
//!   the cursor or behind it, so it does not wait for the walk: a block made
//!   during a dump sorts anywhere in the table, and would otherwise wait for
//!   the walk to reach it, most of a dump (measured: 2.6 s at 1M routes).
//!   A change ahead of the cursor is also recorded (`changed_ahead`), so the
//!   walk does not send the prefix again when it gets there: if the change's
//!   UPDATE is still pending it moves to `walked`, to go before End-of-RIB;
//!   if it has gone, the walk skips the prefix
//!   ([`FamilyQueue::reach_changed_ahead`]). Each prefix is sent once per
//!   change, and every prefix of the initial update before End-of-RIB.
//!   Ahead of the cursor the peer holds only what a change sent, so such a
//!   change's withdrawal is sent only if one was.
//! - **Changes during a re-evaluation or refresh.** These start only after
//!   the initial walk, when the Adj-RIB-Out is what the peer holds (or has
//!   pending), everywhere. Every change is marked as usual, ahead of the
//!   cursor or behind it. A withdrawal of a prefix the peer holds is marked
//!   by the change that removes it from the Loc-RIB, so the walk need not
//!   look for Adj-RIB-Out entries outside the Loc-RIB: there are none at a
//!   lock release, because every Loc-RIB change is propagated to every
//!   Adj-RIB-Out in the same hold (the outbound model test checks this after
//!   every step).
//! - **Follow-ups.** One pass at a time per family. A ROUTE-REFRESH or export
//!   policy change during a pass is a follow-up pass over the whole table
//!   once it ends ([`FamilyQueue::request_walk`]), never the rest of the
//!   current one: RFC 2918 §4 asks for everything again, including what this
//!   pass already sent. Several coalesce into one; a refresh covers a
//!   re-evaluation.
//!
//! # End-of-RIB
//!
//! RFC 4724 §2: End-of-RIB indicates "the completion of the initial routing
//! update after the session is established"; §4: it "MUST be sent by a BGP
//! speaker to its peer once it completes the initial routing update
//! (including the case when there is no update to send) for an address
//! family after the BGP session is established".
//!
//! Here the initial routing update is the initial walk: for each prefix in the
//! Loc-RIB when the cursor reaches it, the route export policy then gives.
//! It is complete once the walk has visited the last prefix and the session's
//! queue has accepted the UPDATE of every prefix it marked. So End-of-RIB is
//! owed once per session and family ([`EndOfRib::Due`]), when the initial walk
//! finishes, after what the walk marked; and then it goes at once: it is the
//! family's next UPDATE, ahead of any later change still pending, or the
//! session's next once there is room. A follow-up pass does not delay it.
//!
//! The originated part of the table is complete only when the controller says
//! so (`CompleteReplay`, ADR-062). Until then a session's End-of-RIB is
//! withheld ([`FamilyQueue::awaiting_replay`]): owed, but not sent, and not
//! counted as work, so nothing spins on it. Whatever the controller sends
//! meanwhile goes out as later changes, and so does a follow-up pass.
//!
//! The replay so sent is part of the initial update, so `CompleteReplay` sets
//! a barrier on each session's queue ([`ReplayBarrier`]): End-of-RIB goes once
//! every prefix whose latest change was accepted before the call has been
//! sent, whichever part of the queue holds it, however far behind the peer
//! is, and not before. A change marked after the
//! call does not hold it back: it is not part of the table the controller
//! declared complete, and is an ordinary later update (RFC 4724 §4: the marker
//! follows "the initial routing update"); a steady stream of changes would
//! otherwise put End-of-RIB off for good.
//!
//! # Walks and later changes share the session
//!
//! A later change does not wait for a whole walk (some 11 s for 3M routes):
//! walked prefixes and later changes share the session's queue ([`Work`]).
//! While both are pending, every [`WALK_RUN`] (3) UPDATEs of walked prefixes,
//! of either family, are followed by one of later changes
//! ([`PeerQueue::walk_run`]); while only one is pending it gets all the room,
//! and the first later change after a quiet spell goes next. So a later
//! change reaches the session's queue behind at most 3 walk UPDATEs per
//! later-change UPDATE ahead of it, while the walk keeps at least three
//! quarters of the room. The share is counted in UPDATEs, across pumps, so it
//! holds however little room each pump finds. A prefix has one entry: a
//! prefix the walk marked and changed before it is sent is sent once, as the
//! Adj-RIB-Out then holds it; one changed after it is sent is a later change.
//! No prefix is sent twice for one change, or out of order.
//!
//! # Bounded holds
//!
//! Every pump, and the walk steps in it, stops after
//! [`HoldLimits::prefixes`] prefixes (visited by the walk plus put in UPDATEs)
//! or [`HoldLimits::time`] under the lock, whichever comes first, and asks the
//! event loop for another turn (`pump.rs`). The event loop takes the lock
//! again for it, behind anyone already queued for the lock: tokio's
//! `RwLock` is fair ("a first-in, first-out queue for the tasks awaiting the
//! lock; a read lock will not be given out until all write lock requests that
//! were queued before it have been acquired and released"). So a management
//! request waits for at most one such hold, not for a whole table.
//!
//! - **T = [`HOLD_TIME`] (2 ms).** A blocking controller's change waits for at
//!   most one hold, so a hold is a small part of its latency budget, and a
//!   lock wait of a few ms is invisible to a gRPC caller. Shorter holds would
//!   spend more of each on the event loop's own turn (taking the lock, the
//!   `select!`), for no gain a caller would see.
//! - **K = [`HOLD_PREFIXES`] (4,096).** A backstop for the clock: time is read
//!   every [`TIME_CHECK`] prefixes, and K bounds what one hold can do even if
//!   a step is unexpectedly slow per prefix. Measured in a release build
//!   (200,000 routes of 200 communities each, 10 per UPDATE, to a loopback
//!   peer), a prefix walked and sent costs about 1.1 µs, so 4,096 take some
//!   4 ms and T is the bound that applies; the longest hold was 2.05 ms. For
//!   lighter routes the two meet.
//!
//! Both are internal constants: nothing yet shows a deployment needs others.
//!
//! **How far past T a hold can run (ADR-068).** Every kind of work under the
//! lock is paced by the clock: a walk visit, a decision built from the
//! Adj-RIB-Out and grouped with its UPDATE's attributes (one unit, so the
//! attribute encoding is paced too), and each UPDATE handed to the session.
//! The clock is read at least every [`TIME_CHECK`] (16) units, and each
//! reading predicts the next: the hold ends once the time left is less than
//! the last stretch between readings took ([`HoldBudget::check`]). So a hold
//! runs past T only by as much as one stretch takes longer than the one
//! before it: at most the work between two readings, which is 16 units of
//! the costliest kind (a walk visit, 0.5 µs on average and up to 1.9 µs in
//! the slowest steps measured at 3M routes: some 30 µs), or one UPDATE handed
//! over (removing its prefixes from the pending set, about 25 ns each: some
//! 20 µs for 810 prefixes). The pump's own end (publishing metrics, the
//! Adj-RIB-Out gauge) comes after the last reading and is a few lookups.
//! Before ADR-068 the stride was 64 units, a reading ended the hold only
//! once T had passed, and a window's attribute encoding ran unpaced after
//! the last reading: 0.15–0.42 ms; release holds reached 2.42 ms.
//!
//! One cost is not per prefix: a hash table that grows moves every entry in
//! one hold. The Adj-RIB-Out is therefore sized for the table when the
//! initial walk starts, while it is still empty (`deferral.rs`); a
//! re-evaluation that grows a non-empty one still pays for that once.
//!
//! # Bounded memory
//!
//! `walked` holds at most what one hold marks plus a few UPDATEs' worth (it
//! is refilled only below [`WALK_RUN`] UPDATEs at the last packing density),
//! not the table;
//! `changes` at most one entry per prefix of the table and of the Adj-RIB-Out.
//! Each order list is at most a constant factor more ([`DirtySet::compact`]),
//! and a set that empties gives back what a burst made it take.
//! A walk is a few words. The Loc-RIB's sorted index is shared by every
//! session (one entry per prefix with a best route).
//!
//! The pump that sends this work is in `pump.rs`; walk steps are in `walk.rs`.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ironbgp_types::{IpAddress, Nlri};

/// T: the longest a pump, walk steps included, keeps the state lock. See the
/// module documentation.
pub(crate) const HOLD_TIME: Duration = Duration::from_millis(2);

/// K: the most prefixes a pump visits (walk steps) and puts in UPDATEs, in
/// all, in one hold. See the module documentation.
pub(crate) const HOLD_PREFIXES: usize = 4_096;

/// How many units of work (prefixes visited by a walk, decisions built and
/// grouped, prefixes put in UPDATEs) pass between readings of the clock.
///
/// A hold can run past its time by at most the work between two readings
/// (see [`HoldBudget::check`]), so this bounds that overrun: at most
/// `TIME_CHECK` units of the costliest kind. Measured in a release build
/// (ADR-068): a walk visit costs 0.5 µs on average and 1.3–1.9 µs in the
/// slowest steps of a 3M-route table (cache misses), a decision with its
/// grouping 0.23 µs, a reading of the clock about 20 ns. At 16 the work
/// between readings is at most some 30 µs (1.5 % of [`HOLD_TIME`]) and the
/// readings cost under 0.5 % of the cheapest unit's time. At 64, as before
/// ADR-068, it was some 120 µs. A size, not a correctness bound: any value of
/// at least 1 keeps every hold finite and every pump progressing.
pub(crate) const TIME_CHECK: usize = 16;

/// [`TIME_CHECK`]; or 64, the stride before ADR-068, under
/// `Mutant::HoldCheckEvery64` (test builds only).
fn stride() -> usize {
    #[cfg(test)]
    if super::mutants::active(super::mutants::Mutant::HoldCheckEvery64) {
        return 64;
    }
    TIME_CHECK
}

/// What one hold of the state lock may do: [`HOLD_TIME`] and
/// [`HOLD_PREFIXES`] in the daemon. Tests set others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HoldLimits {
    pub(crate) prefixes: usize,
    pub(crate) time: Duration,
}

impl HoldLimits {
    /// The daemon's: [`HOLD_PREFIXES`] and [`HOLD_TIME`].
    pub(crate) const DAEMON: Self = Self {
        prefixes: HOLD_PREFIXES,
        time: HOLD_TIME,
    };
}

impl Default for HoldLimits {
    /// [`HoldLimits::DAEMON`]. In unit tests, which call the daemon's state
    /// directly with no event loop to give a pump its next turn, by count
    /// only: an unoptimised build can take more than [`HOLD_TIME`] for what
    /// a test expects one flush to send. Tests of the bound set
    /// [`HoldLimits::DAEMON`] themselves.
    fn default() -> Self {
        #[cfg(test)]
        return Self {
            time: Duration::from_secs(3600),
            ..Self::DAEMON
        };
        #[cfg(not(test))]
        Self::DAEMON
    }
}

/// A kind of work a hold does between readings of the clock (see
/// [`hold_work`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldUnit {
    /// A prefix visited by a walk step.
    Visited = 0,
    /// A pending prefix whose decision was built from the Adj-RIB-Out.
    Decided = 1,
    /// A decision added to its UPDATE's attribute group (encoding its
    /// attributes).
    Grouped = 2,
    /// An UPDATE handed to the session.
    Sent = 3,
}

/// Notes `n` units of `unit` work done under the state lock. Nothing outside
/// test builds, where `hold_trace` records the most of each kind done
/// between two readings of the clock: the work a hold can do past its time.
#[inline]
pub(crate) fn hold_work(unit: HoldUnit, n: usize) {
    #[cfg(test)]
    hold_trace::work(unit, n);
    #[cfg(not(test))]
    let _ = (unit, n);
}

/// The clock a hold reads.
fn hold_now() -> Instant {
    #[cfg(test)]
    return hold_trace::now();
    #[cfg(not(test))]
    Instant::now()
}

/// Test builds' record of the work between readings of the clock, on this
/// thread, and a clock tests can move forward.
#[cfg(test)]
pub(crate) mod hold_trace {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use super::HoldUnit;

    thread_local! {
        static SINCE_READ: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
        static MOST: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
        static AHEAD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
        static FROZEN: Cell<Option<Instant>> = const { Cell::new(None) };
        static HELD_BACK: Cell<usize> = const { Cell::new(0) };
    }

    /// The pump's flush rule held back an UPDATE of `n` prefixes: built,
    /// then left pending, so the work of building it is done again.
    pub(crate) fn held_back(n: usize) {
        HELD_BACK.set(HELD_BACK.get() + n);
    }

    /// The prefixes held back since the last call; starts counting again.
    pub(crate) fn take_held_back() -> usize {
        HELD_BACK.replace(0)
    }

    pub(super) fn work(unit: HoldUnit, n: usize) {
        let mut since = SINCE_READ.get();
        since[unit as usize] += n;
        SINCE_READ.set(since);
        let mut most = MOST.get();
        most[unit as usize] = most[unit as usize].max(since[unit as usize]);
        MOST.set(most);
    }

    /// The clock, plus however far [`advance`] has moved it; while
    /// [`freeze`] holds, only that. Each reading starts a new count of the
    /// work between readings.
    pub(super) fn now() -> Instant {
        SINCE_READ.set([0; 4]);
        FROZEN.get().unwrap_or_else(Instant::now) + AHEAD.get()
    }

    /// Stops this thread's hold clock until the guard drops: it then moves
    /// only by [`advance`], so a verdict on time sees the work a test
    /// injects, never how long the test thread ran or waited for a CPU.
    pub(crate) fn freeze() -> Frozen {
        FROZEN.set(Some(Instant::now()));
        Frozen
    }

    /// Restarts the clock [`freeze`] stopped.
    pub(crate) struct Frozen;

    impl Drop for Frozen {
        fn drop(&mut self) {
            FROZEN.set(None);
        }
    }

    /// Moves this thread's hold clock forward by `by`.
    pub(crate) fn advance(by: Duration) {
        AHEAD.set(AHEAD.get() + by);
    }

    /// The most units of each kind ([`HoldUnit`] as index) done between two
    /// readings of the clock since the last call; starts counting again.
    pub(crate) fn take_most() -> [usize; 4] {
        SINCE_READ.set([0; 4]);
        MOST.replace([0; 4])
    }
}

/// What is left of one hold's [`HoldLimits`].
///
/// The clock is read every [`TIME_CHECK`] units of work, and at a few fixed
/// points. Each reading also predicts the next: the hold is over once the
/// time left is less than the last stretch between readings took
/// ([`check`](Self::check)). So with work of steady cost a hold ends before
/// its time, not one stretch after it; it runs past its time only by as much
/// as a stretch takes longer than the one before it, at most [`TIME_CHECK`]
/// units of the costliest work or one UPDATE handed to the session.
#[derive(Debug)]
pub(crate) struct HoldBudget {
    deadline: Instant,
    left: usize,
    since_check: usize,
    spent: bool,
    /// When the clock was last read.
    read_at: Instant,
    /// How long the last stretch between two readings took.
    stretch: Duration,
    /// When the hold began.
    began: Instant,
}

impl HoldBudget {
    pub(crate) fn new(limits: HoldLimits) -> Self {
        let now = hold_now();
        Self {
            deadline: now
                .checked_add(limits.time)
                .unwrap_or(now + Duration::from_secs(86_400)),
            left: limits.prefixes,
            since_check: 0,
            spent: limits.prefixes == 0,
            read_at: now,
            stretch: Duration::ZERO,
            began: now,
        }
    }

    /// Time from the hold's start to the last reading of the clock.
    pub(crate) fn elapsed(&self) -> Duration {
        self.read_at.saturating_duration_since(self.began)
    }

    /// Prefixes this hold may still handle: 0 once it is spent.
    pub(crate) fn left(&self) -> usize {
        if self.spent { 0 } else { self.left }
    }

    /// Whether the hold is over: it has handled its prefixes, or its time is
    /// up (read every [`TIME_CHECK`] prefixes, and by [`check`](Self::check)).
    pub(crate) fn spent(&self) -> bool {
        self.spent
    }

    /// Counts `n` prefixes handled.
    pub(crate) fn spend(&mut self, n: usize) {
        self.left = self.left.saturating_sub(n);
        self.since_check += n;
        if self.left == 0 {
            self.spent = true;
        } else if self.since_check >= stride() {
            self.check();
        }
    }

    /// Counts `n` units of work that are not prefixes handled (building an
    /// UPDATE's decisions), so that the clock is still read every
    /// [`TIME_CHECK`] of them. Returns whether the hold is over.
    pub(crate) fn pace(&mut self, n: usize) -> bool {
        self.since_check += n;
        if self.since_check >= stride() {
            self.check();
        }
        self.spent
    }

    /// Half of what is left of this hold, prefixes and time, for a walk step
    /// that must leave the rest for sending: a step can visit nothing it need
    /// send and would otherwise spend the whole hold. Hand it back with
    /// [`absorb`](Self::absorb).
    pub(crate) fn half(&self) -> Self {
        let now = hold_now();
        let left = self.left();
        let deadline = now + self.deadline.saturating_duration_since(now) / 2;
        Self {
            deadline,
            left: left / 2,
            since_check: 0,
            spent: left / 2 == 0 || now + self.stretch >= deadline,
            read_at: now,
            stretch: self.stretch,
            began: now,
        }
    }

    /// Counts what `part`, taken by [`half`](Self::half), handled.
    pub(crate) fn absorb(&mut self, part: &Self, taken: usize) {
        self.read_at = part.read_at;
        self.stretch = part.stretch;
        self.spend(taken.saturating_sub(part.left()));
        self.check();
    }

    /// Reads the clock now: the hold is over if the time left is less than
    /// the last stretch between readings took, so that the next stretch is
    /// not expected to end past the deadline.
    pub(crate) fn check(&mut self) {
        self.since_check = 0;
        let now = hold_now();
        #[cfg(test)]
        let predicted = !super::mutants::active(super::mutants::Mutant::HoldCheckUnpredicted);
        #[cfg(not(test))]
        let predicted = true;
        if predicted {
            self.stretch = now.saturating_duration_since(self.read_at);
        }
        self.read_at = now;
        if now + self.stretch >= self.deadline {
            self.spent = true;
        }
    }
}

/// One pending prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Its place in the order of first marks.
    seq: u64,
    /// Whether the peer held the prefix when it was first marked: if the
    /// Adj-RIB-Out no longer does when the UPDATE is built, a withdrawal is
    /// owed only then.
    ///
    /// Exact for the initial dump, whose peer holds nothing. Elsewhere it may
    /// be `true` when unknown (a prefix announced for what may be the first
    /// time): withdrawing a prefix the peer does not hold changes nothing at
    /// the peer (RFC 4271 §3.1), whereas failing to withdraw one it holds
    /// leaves a stale route.
    pub(crate) was_advertised: bool,
    /// Put ahead of the rest ([`DirtySet::put_ahead`]): it is offered from
    /// `ahead`, and skipped in `order`.
    ahead: bool,
}

/// The prefixes of one family whose state at the peer may differ from the
/// Adj-RIB-Out. See the module documentation.
#[derive(Debug)]
pub(crate) struct DirtySet<A: IpAddress> {
    /// Prefixes in the order first marked. An item whose entry is gone, or has
    /// another `seq`, is stale and skipped.
    order: VecDeque<(u64, Nlri<A>)>,
    /// Prefixes put ahead of the order ([`put_ahead`](Self::put_ahead)), in
    /// the order they were put there: offered before anything in `order`.
    /// An item whose entry is gone, has another `seq` or is not `ahead` is
    /// stale and skipped. Each keeps its `seq`, and its item in `order`, so
    /// what reads the age of the set (`oldest_seq`, the replay barrier) sees
    /// it where it was first marked.
    ahead: VecDeque<(u64, Nlri<A>)>,
    entries: ironbgp_rib::growing::GrowingMap<Nlri<A>, Entry>,
    next_seq: u64,
    /// When marks were made: the first `seq` of each batch, and its time. For
    /// the age of the oldest pending prefix without a time per prefix.
    marked_at: VecDeque<(u64, Instant)>,
    /// The longest the order list has been: what one window search may have
    /// to look through (tests' measure of the work per pump).
    #[cfg(test)]
    pub(crate) peak_order: usize,
}

impl<A: IpAddress> Default for DirtySet<A> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            ahead: VecDeque::new(),
            entries: ironbgp_rib::growing::GrowingMap::new(),
            next_seq: 0,
            marked_at: VecDeque::new(),
            #[cfg(test)]
            peak_order: 0,
        }
    }
}

impl<A: IpAddress> DirtySet<A> {
    /// Notes that the marks that follow were made at `now`.
    pub(crate) fn begin_batch(&mut self, now: Instant) {
        if self
            .marked_at
            .back()
            .is_none_or(|&(seq, _)| seq != self.next_seq)
        {
            self.marked_at.push_back((self.next_seq, now));
        }
    }

    /// Marks `nlri` as pending. A prefix already pending keeps its place and
    /// its `was_advertised`: the peer has been sent nothing for it since.
    pub(crate) fn mark(&mut self, nlri: Nlri<A>, was_advertised: bool) {
        if self.entries.contains_key(&nlri) {
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.marked_at.is_empty() {
            // A caller that did not begin a batch; rare, so `now` is cheap.
            self.marked_at.push_back((seq, Instant::now()));
        }
        self.entries.insert(
            nlri,
            Entry {
                seq,
                was_advertised,
                ahead: false,
            },
        );
        self.order.push_back((seq, nlri));
        self.compact();
        #[cfg(test)]
        {
            self.peak_order = self.peak_order.max(self.order.len());
        }
    }

    /// Moves `nlri`, if it is pending, ahead of every prefix not put ahead:
    /// it is offered next, after only what was put ahead before it. Its
    /// `seq` and `was_advertised` do not change. A prefix not pending is left
    /// alone: it has been sent, or none is owed.
    ///
    /// Each prefix is pending once, and its UPDATE is built from the
    /// Adj-RIB-Out when it is sent, so sending it earlier sends the same
    /// state, the latest; what changes is only the order between prefixes.
    /// RFC 4271 §9.2 requires that "All newly installed routes and all newly
    /// unfeasible routes for which there is no replacement route SHALL be
    /// advertised to its peers by means of an UPDATE message", and nothing in
    /// it orders the UPDATEs of different prefixes; §3.1's replacement rule
    /// is per prefix. MRAI (§9.2.1.1) is applied before a prefix is marked,
    /// so going ahead does not bypass it.
    pub(crate) fn put_ahead(&mut self, nlri: &Nlri<A>) {
        let Some(entry) = self.entries.get_mut(nlri) else {
            return;
        };
        if entry.ahead {
            return;
        }
        entry.ahead = true;
        self.ahead.push_back((entry.seq, *nlri));
    }

    /// Takes `nlri` out: its UPDATE was accepted, or none is owed.
    pub(crate) fn remove(&mut self, nlri: &Nlri<A>) -> Option<Entry> {
        let removed = self.entries.remove(nlri);
        if removed.is_some() && self.entries.is_empty() {
            self.release();
        } else {
            self.compact();
        }
        removed
    }

    /// Nothing is pending: every item of the order is stale. Drops them, and
    /// gives back the memory a large burst left behind (a hash map keeps its
    /// capacity when emptied: 61 B per prefix of a 3M-route table, kept for
    /// the session's life, before the walk).
    fn release(&mut self) {
        const KEEP: usize = 1024;
        self.order.clear();
        self.ahead.clear();
        self.marked_at.clear();
        if self.entries.capacity() > KEEP {
            self.entries = ironbgp_rib::growing::GrowingMap::new();
        }
        if self.order.capacity() > KEEP {
            self.order = VecDeque::new();
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn contains(&self, nlri: &Nlri<A>) -> bool {
        self.entries.contains_key(nlri)
    }

    /// The `seq` `nlri` was marked with, if it is pending.
    pub(crate) fn seq_of(&self, nlri: &Nlri<A>) -> Option<u64> {
        self.entries.get(nlri).map(|e| e.seq)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The `seq` the next new mark gets: every prefix marked so far has a
    /// lower one.
    pub(crate) fn next_seq(&self) -> u64 {
        self.next_seq
    }

    fn is_live(&self, seq: u64, nlri: &Nlri<A>) -> bool {
        self.entries.get(nlri).is_some_and(|e| e.seq == seq)
    }

    /// Whether `(seq, nlri)` is a live item of `ahead`.
    fn is_ahead(&self, seq: u64, nlri: &Nlri<A>) -> bool {
        self.entries
            .get(nlri)
            .is_some_and(|e| e.seq == seq && e.ahead)
    }

    /// Drops stale items from the front of the order.
    fn trim_front(&mut self) {
        while let Some(&(seq, nlri)) = self.ahead.front() {
            if self.is_ahead(seq, &nlri) {
                break;
            }
            self.ahead.pop_front();
        }
        while let Some(&(seq, nlri)) = self.order.front() {
            if self.is_live(seq, &nlri) {
                break;
            }
            self.order.pop_front();
        }
        let front = self.order.front().map_or(self.next_seq, |&(seq, _)| seq);
        // Keep the checkpoint that covers `front`.
        while self.marked_at.len() > 1 && self.marked_at[1].0 <= front {
            self.marked_at.pop_front();
        }
        if self.entries.is_empty() {
            self.marked_at.clear();
        }
    }

    /// The lowest `seq` still pending.
    pub(crate) fn oldest_seq(&mut self) -> Option<u64> {
        self.trim_front();
        self.peek_oldest_seq()
    }

    /// [`oldest_seq`](Self::oldest_seq) without dropping stale items, for a
    /// reader that holds the state lock shared. The stale items it passes are
    /// those removed since the last trim: every pump trims (each window and
    /// End-of-RIB check does), and a pump removes at most one hold's
    /// prefixes ([`HoldLimits::prefixes`]), so it passes at most that many
    /// once a pump has run.
    pub(crate) fn peek_oldest_seq(&self) -> Option<u64> {
        self.order
            .iter()
            .find(|&&(seq, nlri)| self.is_live(seq, &nlri))
            .map(|&(seq, _)| seq)
    }

    /// `nlri`'s entry, if it is pending.
    pub(crate) fn entry(&self, nlri: &Nlri<A>) -> Option<Entry> {
        self.entries.get(nlri).copied()
    }

    /// When the oldest pending prefix was marked.
    pub(crate) fn oldest_marked_at(&mut self) -> Option<Instant> {
        self.trim_front();
        if self.entries.is_empty() {
            return None;
        }
        self.marked_at.front().map(|&(_, at)| at)
    }

    /// Up to `n` pending prefixes, oldest first, with their entries. They stay
    /// pending.
    #[cfg(test)]
    pub(crate) fn window(&mut self, n: usize) -> Vec<(Nlri<A>, Entry)> {
        self.window_before(n, None)
    }

    /// The pending prefixes, oldest first, with their entries, of those
    /// marked before `before` if it is given, as an iterator: a caller that
    /// reads them in paced steps pays for each lookup in its step, not for a
    /// whole window before its first (ADR-068).
    pub(crate) fn pending_before(
        &mut self,
        before: Option<u64>,
    ) -> impl Iterator<Item = (Nlri<A>, Entry)> + '_ {
        self.trim_front();
        let entries = &self.entries;
        let before_horizon = move |&&(seq, _): &&(u64, Nlri<A>)| before.is_none_or(|b| seq < b);
        let ahead = self
            .ahead
            .iter()
            .filter(before_horizon)
            .filter_map(move |&(seq, nlri)| {
                entries
                    .get(&nlri)
                    .filter(|e| e.seq == seq && e.ahead)
                    .map(|&e| (nlri, e))
            });
        let rest = self
            .order
            .iter()
            .take_while(before_horizon)
            .filter_map(move |&(seq, nlri)| {
                entries
                    .get(&nlri)
                    .filter(|e| e.seq == seq && !e.ahead)
                    .map(|&e| (nlri, e))
            });
        ahead.chain(rest)
    }

    /// Up to `n` pending prefixes, oldest first, with their entries, of those
    /// marked before `before` if it is given. They stay pending.
    #[cfg(test)]
    pub(crate) fn window_before(&mut self, n: usize, before: Option<u64>) -> Vec<(Nlri<A>, Entry)> {
        self.pending_before(before).take(n).collect()
    }

    /// Rebuilds the order without stale items once they outnumber live ones, so
    /// it stays within a constant factor of the number pending.
    fn compact(&mut self) {
        if self.order.len() > 2 * self.entries.len() + 64 {
            let entries = &self.entries;
            self.order
                .retain(|&(seq, nlri)| entries.get(&nlri).is_some_and(|e| e.seq == seq));
        }
        if self.ahead.len() > 2 * self.entries.len() + 64 {
            let entries = &self.entries;
            self.ahead
                .retain(|&(seq, nlri)| entries.get(&nlri).is_some_and(|e| e.seq == seq && e.ahead));
        }
    }

    /// The length of the order list, stale items included.
    #[cfg(test)]
    pub(crate) fn order_len(&self) -> usize {
        self.order.len()
    }
}

/// Where a session is with one family's End-of-RIB (RFC 4724 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndOfRib {
    /// The initial walk has not finished yet, or never started (the family
    /// may be deferred, RFC 4724 §4.1, or not negotiated).
    NotDue,
    /// Owed once no prefix the walk marked before `seq` is pending: the
    /// initial walk finished, having marked every prefix with a lower one.
    Due {
        after: u64,
    },
    Sent,
}

/// Where a session is with one family's End-of-RIB, as a reader sees it:
/// [`EndOfRib`] and what holds it back ([`FamilyQueue::end_of_rib_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndOfRibStatus {
    /// The initial walk has not finished, or not started (the family is
    /// deferred, RFC 4724 §4.1).
    NotDue,
    /// The initial walk has finished; End-of-RIB waits for `CompleteReplay`
    /// (ADR-062).
    AwaitingReplay,
    /// `CompleteReplay` was called; End-of-RIB waits for what was owed
    /// before it ([`ReplayBarrier`]).
    ReplayBarrier,
    /// What the initial walk marked is not all sent yet.
    InitialUpdate,
    /// It goes with the next pump.
    Ready,
    Sent,
}

/// A pass over the table that will visit a prefix
/// ([`FamilyQueue::revisits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Revisit {
    /// The walk under way has yet to reach it.
    Walk(WalkMode),
    /// The walk under way will not reach it, or has passed it, and a
    /// follow-up pass over the whole table is queued behind it.
    FollowUp(WalkMode),
}

/// Which of a family's pending prefixes: while both are pending, those a
/// walk marked and later changes are served in turn
/// ([`PeerQueue::walk_run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Work {
    /// What a walk marked ([`FamilyQueue::walked`]): the initial update, or a
    /// refresh or re-evaluation pass.
    Walk,
    /// Changes made outside a walk ([`FamilyQueue::changes`]).
    Later,
}

/// What a pass over the table is for. A follow-up pass is the larger of
/// those asked for: a refresh re-evaluates as it goes, so it covers a
/// re-evaluation too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WalkMode {
    /// The initial update (RFC 4724 §2; RFC 4271 §9.1.3): every route export
    /// policy accepts, to a peer that holds nothing. Its End-of-RIB follows
    /// it.
    Initial,
    /// The export policy changed: re-evaluates every prefix and sends what
    /// changed.
    Reevaluate,
    /// ROUTE-REFRESH (RFC 2918 §4): re-evaluates every prefix and re-sends
    /// what the Adj-RIB-Out then holds, changed or not, and the withdrawal of
    /// anything the peer held that it no longer does.
    Refresh,
}

/// A pass over one family's Loc-RIB, resumed where it stopped. See the
/// module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TableWalk<A: IpAddress> {
    pub(crate) mode: WalkMode,
    /// The last prefix visited, in canonical form; `None` before the first.
    /// The walk resumes with the first prefix of the table after it.
    pub(crate) cursor: Option<Nlri<A>>,
    /// The last prefix of the table when the walk began (`None` if it was
    /// empty): the walk ends after it. A prefix that sorts after it is not
    /// the walk's, whenever it is added: it is a later change.
    pub(crate) end: Option<Nlri<A>>,
    /// Prefixes visited so far, for the progress metrics.
    pub(crate) walked: usize,
}

impl<A: IpAddress> TableWalk<A> {
    /// A walk over the table whose last prefix is now `end`.
    pub(crate) fn new(mode: WalkMode, end: Option<Nlri<A>>) -> Self {
        Self {
            mode,
            cursor: None,
            end: end.map(Nlri::masked),
            walked: 0,
        }
    }

    /// Whether the walk has yet to visit `nlri` (any spelling of it): it sorts
    /// after the cursor, and not after the end.
    pub(crate) fn is_ahead(&self, nlri: Nlri<A>) -> bool {
        let nlri = nlri.masked();
        self.cursor.is_none_or(|cursor| nlri > cursor) && self.end.is_some_and(|end| nlri <= end)
    }

    /// Whether `nlri` is in the walk's range, visited or not.
    pub(crate) fn covers(&self, nlri: Nlri<A>) -> bool {
        self.end.is_some_and(|end| nlri.masked() <= end)
    }
}

/// What a [`FamilyQueue`] owed when `CompleteReplay` released its
/// End-of-RIB (ADR-062). The invariant: End-of-RIB is never sent while a
/// prefix whose latest change was accepted before the call is unsent,
/// through any path. [`FamilyQueue::owes_before_replay_barrier`] is its one
/// check.
///
/// These are every place in a session's queue where an unsent prefix can
/// wait, and how the barrier covers each. A new one must be added here, or
/// End-of-RIB can overtake what it holds.
/// - `changes`, changes from outside a walk: those marked before the call
///   (`seq` below `changes`).
/// - A walk under way or queued (`walk`, `follow_up`), the initial walk or a
///   follow-up (export policy re-evaluation, ROUTE-REFRESH): a pass asked for
///   before the call owes every prefix of its range it has yet to visit, so
///   End-of-RIB waits until those passes (`walks`) have ended. A prefix such
///   a pass reaches while it is pending as a later change is moved into
///   `walked` ([`FamilyQueue::mark_walked`]), so it is covered too.
/// - `walked`, what those walks found owed: those marked before the last of
///   them ended (`seq` below `walked`, taken then). A change to a prefix
///   already here is absorbed into its entry (`mark_change`), which keeps
///   its `seq`, so it is covered.
///
/// `changed_ahead` holds no unsent prefix of its own: it indexes `changes`.
/// Outside the queue, the coalescing buffers are marked into `changes` before
/// the barrier is taken (`DaemonState::release_end_of_rib`), and a route held
/// back by MRAI is one the peer already has from this session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReplayBarrier {
    /// Passes asked for before the call that have yet to end.
    walks: u8,
    /// `walked.next_seq()` when the last of them ended (or at the call, if
    /// none was under way). Meaningless while `walks > 0`.
    walked: u64,
    /// `changes.next_seq()` at the call.
    changes: u64,
}

/// Negative control: `Mutant::EndOfRibIgnoresBarrier` (test builds only).
fn barrier_ignored() -> bool {
    #[cfg(test)]
    return super::mutants::active(super::mutants::Mutant::EndOfRibIgnoresBarrier);
    #[cfg(not(test))]
    false
}

/// One family's share of a [`PeerQueue`].
#[derive(Debug)]
pub(crate) struct FamilyQueue<A: IpAddress> {
    /// Prefixes a walk found owed, not yet sent.
    pub(crate) walked: DirtySet<A>,
    /// Prefixes changed outside a walk, not yet sent.
    pub(crate) changes: DirtySet<A>,
    /// The pass under way, if any.
    pub(crate) walk: Option<TableWalk<A>>,
    /// The pass to start once this one ends: a ROUTE-REFRESH or an export
    /// policy change that came during it.
    pub(crate) follow_up: Option<WalkMode>,
    /// Prefixes changed, and so marked as changes, while the initial walk had
    /// yet to reach them. When it does, it does not send them again: one
    /// still pending moves to `walked`, so it goes before End-of-RIB; one
    /// already sent is skipped. Only during the initial walk; at most one
    /// entry per prefix of its range.
    pub(crate) changed_ahead: ironbgp_rib::growing::GrowingMap<Nlri<A>, ()>,
    pub(crate) end_of_rib: EndOfRib,
    /// End-of-RIB must wait for the controller's `CompleteReplay` (ADR-062).
    /// A copy of the daemon's [`StartupGate`](super::startup_gate::StartupGate)
    /// for this session, written only by `DaemonState::start_peer_queue` and
    /// `DaemonState::release_end_of_rib`.
    pub(crate) awaiting_replay: bool,
    /// Set when `CompleteReplay` releases End-of-RIB on this session; see
    /// [`ReplayBarrier`].
    pub(crate) replay_barrier: Option<ReplayBarrier>,
    /// The most prefixes a full UPDATE (one the next prefix would not have
    /// fitted) carried in the last pump that sent one, or, if a pump of
    /// walked prefixes sent none full, the average it sent: what the next
    /// window is sized and rounded by (the pump's flush rule). 0 until the
    /// first pump guesses it from the message size. A guess, for performance
    /// only: a window that is too large leaves an open UPDATE to hold back,
    /// one too small sends fewer prefixes per hold.
    pub(crate) prefixes_per_update: usize,
    /// An UPDATE other than End-of-RIB went while End-of-RIB was ready
    /// (tests' oracle for RFC 4724 §4's "once it completes").
    #[cfg(test)]
    pub(crate) end_of_rib_overtaken: bool,
}

impl<A: IpAddress> Default for FamilyQueue<A> {
    fn default() -> Self {
        Self {
            walked: DirtySet::default(),
            changes: DirtySet::default(),
            walk: None,
            follow_up: None,
            changed_ahead: ironbgp_rib::growing::GrowingMap::new(),
            end_of_rib: EndOfRib::NotDue,
            awaiting_replay: false,
            replay_barrier: None,
            prefixes_per_update: 0,
            #[cfg(test)]
            end_of_rib_overtaken: false,
        }
    }
}

impl<A: IpAddress> FamilyQueue<A> {
    /// Starts the initial walk over a table whose last prefix is `end`, if
    /// this session has had none. Only the first call per session counts.
    pub(crate) fn start_initial_walk(&mut self, end: Option<Nlri<A>>) {
        if self.end_of_rib == EndOfRib::NotDue
            && self.walk.is_none_or(|w| w.mode != WalkMode::Initial)
        {
            // A pass already under way (none can be, before the initial
            // update, but if so) is redone after it.
            if let Some(walk) = self.walk.take() {
                self.queue_follow_up(walk.mode);
            }
            self.walk = Some(TableWalk::new(WalkMode::Initial, end));
        }
    }

    /// Asks for a pass over the whole table: at once if none is under way,
    /// else as a follow-up once it ends (RFC 2918 §4: a refresh during a pass
    /// re-sends what that pass has already sent too, so it cannot just join
    /// it at its cursor).
    /// `end` is the last prefix of the table now.
    pub(crate) fn request_walk(&mut self, mode: WalkMode, end: Option<Nlri<A>>) {
        debug_assert_ne!(mode, WalkMode::Initial, "use start_initial_walk");
        match self.walk.as_mut() {
            None => self.walk = Some(TableWalk::new(mode, end)),
            #[cfg(test)]
            // The defect: the rest of the current pass answers the refresh.
            Some(walk)
                if mode == WalkMode::Refresh
                    && super::mutants::active(super::mutants::Mutant::RefreshJoinsTheWalk) =>
            {
                if walk.mode == WalkMode::Reevaluate {
                    walk.mode = WalkMode::Refresh;
                }
            }
            Some(_) => self.queue_follow_up(mode),
        }
    }

    fn queue_follow_up(&mut self, mode: WalkMode) {
        let mode = mode.max(WalkMode::Reevaluate);
        self.follow_up = Some(self.follow_up.map_or(mode, |f| f.max(mode)));
    }

    /// Marks `nlri`, changed outside a walk, as owed, unless a walk already
    /// has it pending. A change ahead of the initial walk's cursor is marked
    /// too, so that it does not wait for the walk (a block made during a
    /// dump), and recorded in `changed_ahead`, so that the walk does not
    /// send it a second time.
    pub(crate) fn mark_change(&mut self, nlri: Nlri<A>) {
        let nlri = nlri.masked();
        if self.walked.contains(&nlri) {
            return;
        }
        // Whether the peer held the prefix is not known from a change, so
        // `true` (see `Entry::was_advertised`); except ahead of the initial
        // walk, where it holds only what an earlier change sent.
        let mut was_advertised = true;
        if let Some(walk) = self.walk.filter(|w| w.mode == WalkMode::Initial) {
            if walk.is_ahead(nlri) {
                #[cfg(test)]
                if super::mutants::active(super::mutants::Mutant::ChangesAheadWaitForTheWalk) {
                    return;
                }
                was_advertised = self.changed_ahead.insert(nlri, ()).is_some();
            } else {
                #[cfg(test)]
                // The defect: a change the walk has passed is left to it.
                if walk.covers(nlri)
                    && super::mutants::active(super::mutants::Mutant::NothingBehindTheCursor)
                {
                    return;
                }
            }
        }
        self.changes.mark(nlri, was_advertised);
    }

    /// Puts `nlri`, if it is pending as a later change, ahead of the other
    /// later changes ([`DirtySet::put_ahead`]): a single change made through
    /// the management API, which should not wait behind a batch's backlog
    /// (ADR-082). One a walk has pending stays there: walked prefixes are
    /// served in their own turns.
    pub(crate) fn put_change_ahead(&mut self, nlri: Nlri<A>) {
        #[cfg(test)]
        if super::mutants::active(super::mutants::Mutant::SingleChangesNotAhead) {
            return;
        }
        self.changes.put_ahead(&nlri.masked());
    }

    /// The initial walk has reached `nlri`, which was changed while it was
    /// ahead (see `changed_ahead`): whether the change has dealt with it.
    /// If its UPDATE is still pending it moves to `walked`, to go before
    /// End-of-RIB; if it has gone, there is nothing more to send.
    pub(crate) fn reach_changed_ahead(&mut self, nlri: Nlri<A>) -> bool {
        let nlri = nlri.masked();
        if self.changed_ahead.remove(&nlri).is_none() {
            return false;
        }
        if let Some(entry) = self.changes.remove(&nlri) {
            self.walked.mark(nlri, entry.was_advertised);
        }
        true
    }

    /// Marks `nlri`, visited by the walk, as owed; `held` says whether the
    /// peer held it before the visit. A prefix already pending as a change
    /// stays there: one UPDATE, built when it goes, serves both. Except one
    /// changed after `CompleteReplay` that a pass asked for before it reaches:
    /// the pass owes it before End-of-RIB, so it moves to `walked`
    /// ([`ReplayBarrier`]).
    pub(crate) fn mark_walked(&mut self, nlri: Nlri<A>, held: bool) {
        let nlri = nlri.masked();
        if let Some(barrier) = self.replay_barrier
            && barrier.walks > 0
            && self
                .changes
                .seq_of(&nlri)
                .is_some_and(|seq| seq >= barrier.changes)
            && let Some(entry) = self.changes.remove(&nlri)
        {
            self.walked.mark(nlri, entry.was_advertised);
            return;
        }
        if !self.changes.contains(&nlri) {
            self.walked.mark(nlri, held);
        }
    }

    /// The walk has visited every prefix of its range: End-of-RIB is owed
    /// after what it marked if it was the initial walk, and the follow-up, if
    /// any, starts, over a table whose last prefix is now `end`.
    pub(crate) fn finish_walk(&mut self, end: Option<Nlri<A>>) {
        let ended = self.walk.take();
        if let Some(walk) = ended
            && walk.mode == WalkMode::Initial
            && self.end_of_rib == EndOfRib::NotDue
        {
            // Withdrawn from the Loc-RIB before the walk reached them.
            self.changed_ahead.clear();
            self.end_of_rib = EndOfRib::Due {
                after: self.walked.next_seq(),
            };
        }
        if ended.is_some()
            && let Some(barrier) = self.replay_barrier.as_mut()
            && barrier.walks > 0
        {
            barrier.walks -= 1;
            barrier.walked = self.walked.next_seq();
        }
        self.walk = self.follow_up.take().map(|mode| TableWalk::new(mode, end));
    }

    /// Whether End-of-RIB may go now: it is owed, nothing the initial walk
    /// marked is still pending, and the replay is not awaited.
    pub(crate) fn end_of_rib_ready(&mut self) -> bool {
        // Drop stale items first, so that the check below finds the oldest
        // pending prefix of each set at once.
        self.walked.oldest_seq();
        self.changes.oldest_seq();
        self.end_of_rib_status() == EndOfRibStatus::Ready
    }

    /// Where End-of-RIB is, and what holds it back. The one decision of when
    /// it may go: [`end_of_rib_ready`](Self::end_of_rib_ready) is this
    /// being [`EndOfRibStatus::Ready`], and the export readback reports it.
    pub(crate) fn end_of_rib_status(&self) -> EndOfRibStatus {
        match self.end_of_rib {
            EndOfRib::Sent => EndOfRibStatus::Sent,
            EndOfRib::NotDue => EndOfRibStatus::NotDue,
            EndOfRib::Due { .. } if self.awaiting_replay => EndOfRibStatus::AwaitingReplay,
            EndOfRib::Due { .. } if self.owes_before_replay_barrier() && !barrier_ignored() => {
                EndOfRibStatus::ReplayBarrier
            }
            EndOfRib::Due { after } => {
                if self.walked.peek_oldest_seq().is_none_or(|seq| seq >= after) {
                    EndOfRibStatus::Ready
                } else {
                    EndOfRibStatus::InitialUpdate
                }
            }
        }
    }

    /// `nlri`'s entry in `walked` or `changes`, if it is pending in either:
    /// the pump will build its UPDATE from the Adj-RIB-Out when it sends.
    pub(crate) fn pending_entry(&self, nlri: &Nlri<A>) -> Option<(Work, Entry)> {
        let nlri = nlri.masked();
        self.walked
            .entry(&nlri)
            .map(|e| (Work::Walk, e))
            .or_else(|| self.changes.entry(&nlri).map(|e| (Work::Later, e)))
    }

    /// Every pass that will visit `nlri`, in the order they will: the walk
    /// under way, if it has yet to reach it, then a queued follow-up over
    /// the whole table. Whether a visit owes the peer anything is the walk's
    /// rule (`walk::visit_owes`), applied by the reader to each: one that
    /// owes nothing does not excuse the next.
    pub(crate) fn revisits(&self, nlri: &Nlri<A>) -> impl Iterator<Item = Revisit> {
        let nlri = nlri.masked();
        let walk = self.walk.filter(|walk| {
            walk.is_ahead(nlri)
                // A change ahead of the initial walk has sent it, or is
                // pending: the walk skips it (`reach_changed_ahead`).
                && !(walk.mode == WalkMode::Initial && self.changed_ahead.contains_key(&nlri))
        });
        walk.map(|walk| Revisit::Walk(walk.mode))
            .into_iter()
            .chain(self.follow_up.map(Revisit::FollowUp))
    }

    /// `CompleteReplay`: End-of-RIB no longer awaits the replay, but goes only
    /// after every change marked until now (see the module documentation).
    pub(crate) fn release_end_of_rib(&mut self) {
        if self.awaiting_replay {
            self.replay_barrier = Some(ReplayBarrier {
                walks: u8::from(self.walk.is_some()) + u8::from(self.follow_up.is_some()),
                walked: self.walked.next_seq(),
                changes: self.changes.next_seq(),
            });
        }
        self.awaiting_replay = false;
    }

    /// Whether anything [`ReplayBarrier`] covers is still owed: a pass asked
    /// for before `CompleteReplay`, or a prefix marked before the barrier in
    /// `walked` or `changes`. The one check of the barrier: End-of-RIB waits
    /// while this is `true`.
    fn owes_before_replay_barrier(&self) -> bool {
        let Some(barrier) = self.replay_barrier else {
            return false;
        };
        let ReplayBarrier {
            walks,
            walked,
            changes,
        } = barrier;
        walks > 0
            || self
                .walked
                .peek_oldest_seq()
                .is_some_and(|seq| seq < walked)
            || self
                .changes
                .peek_oldest_seq()
                .is_some_and(|seq| seq < changes)
    }

    /// While End-of-RIB is owed, the `seq` before which walked prefixes go
    /// ahead of it: what the initial walk marked, and what the passes asked
    /// for before `CompleteReplay` mark (all of `walked`, while they run).
    fn end_of_rib_horizon(&self, after: u64) -> Option<u64> {
        match self.replay_barrier {
            Some(barrier) if barrier.walks > 0 => None,
            Some(barrier) => Some(after.max(barrier.walked)),
            None => Some(after),
        }
    }

    /// Up to `n` pending prefixes of `work`, oldest first. They stay pending.
    ///
    /// While End-of-RIB is owed, only what the initial walk marked, and what
    /// any walk marked before `CompleteReplay` ([`ReplayBarrier`]): a later
    /// pass's prefixes wait for it, so none can share an UPDATE with the
    /// last of the initial update and go out ahead of End-of-RIB.
    /// Not while End-of-RIB awaits the replay, which may be for good: then
    /// the initial update is not over, and they go as they come.
    #[cfg(test)]
    pub(crate) fn window(&mut self, work: Work, n: usize) -> Vec<(Nlri<A>, Entry)> {
        self.pending_of(work).take(n).collect()
    }

    /// The pending prefixes of `work` that can be sent now, oldest first, as an
    /// iterator: what the pump reads, one paced step at a time.
    pub(crate) fn pending_of(&mut self, work: Work) -> impl Iterator<Item = (Nlri<A>, Entry)> + '_ {
        match (work, self.end_of_rib) {
            (Work::Walk, EndOfRib::Due { after }) if !self.awaiting_replay => {
                let horizon = self.end_of_rib_horizon(after);
                self.walked.pending_before(horizon)
            }
            (Work::Walk, _) => self.walked.pending_before(None),
            (Work::Later, _) => self.changes.pending_before(None),
        }
    }

    /// Whether [`pending_of`](Self::pending_of) would offer anything of `work` now:
    /// [`has`](Self::has), less walked prefixes that must wait for
    /// End-of-RIB. What the pump chooses to send by, so that it never
    /// chooses work it cannot send.
    pub(crate) fn can_send(&mut self, work: Work) -> bool {
        match (work, self.end_of_rib) {
            (Work::Walk, EndOfRib::Due { after }) if !self.awaiting_replay => {
                match self.end_of_rib_horizon(after) {
                    Some(horizon) => self.walked.oldest_seq().is_some_and(|seq| seq < horizon),
                    None => !self.walked.is_empty(),
                }
            }
            _ => self.has(work),
        }
    }

    /// Whether what the walk marks next can join a window of walked prefixes:
    /// a walk is under way, and End-of-RIB holds none of `walked` back
    /// ([`pending_of`](Self::pending_of)'s horizon). The pump's flush rule holds an
    /// open UPDATE of walked prefixes back only then: otherwise nothing more
    /// can join it, and it goes (`pump.rs`).
    pub(crate) fn walk_feeds_window(&self) -> bool {
        self.walk.is_some()
            && match self.end_of_rib {
                EndOfRib::Due { after } if !self.awaiting_replay => {
                    self.end_of_rib_horizon(after).is_none()
                }
                _ => true,
            }
    }

    /// Takes `nlri` out of whichever set has it: its UPDATE was accepted, or
    /// none is owed.
    pub(crate) fn remove(&mut self, nlri: &Nlri<A>) {
        if self.walked.remove(nlri).is_none() {
            self.changes.remove(nlri);
        }
    }

    /// Whether any prefix of `work` is pending.
    pub(crate) fn has(&self, work: Work) -> bool {
        match work {
            Work::Walk => !self.walked.is_empty(),
            Work::Later => !self.changes.is_empty(),
        }
    }

    /// Prefixes pending, of either kind.
    pub(crate) fn pending(&self) -> usize {
        self.walked.len() + self.changes.len()
    }

    /// Whether anything can be sent: a prefix, a walk, or an End-of-RIB that
    /// does not await the replay.
    pub(crate) fn has_work(&self) -> bool {
        self.pending() > 0
            || self.walk.is_some()
            || (matches!(self.end_of_rib, EndOfRib::Due { .. }) && !self.awaiting_replay)
    }

    /// Whether `nlri` is pending, or ahead of the walk (owed if the walk finds
    /// it in the table).
    #[cfg(test)]
    pub(crate) fn owes(&self, nlri: &Nlri<A>) -> bool {
        self.walked.contains(nlri)
            || self.changes.contains(nlri)
            || self.walk.is_some_and(|w| w.is_ahead(*nlri))
    }
}

/// While both are pending, how many UPDATEs of a walk's prefixes a session is
/// sent for each UPDATE of later changes. See [`PeerQueue::walk_run`].
pub(crate) const WALK_RUN: usize = 3;

/// What one Established session still owes its peer. See the module
/// documentation.
#[derive(Debug)]
pub(crate) struct PeerQueue {
    /// Which session this is: a number no earlier session of any peer had.
    pub(crate) generation: u64,
    /// When the session was Established, for the time to each End-of-RIB.
    pub(crate) established_at: Instant,
    pub(crate) v4: FamilyQueue<Ipv4Addr>,
    pub(crate) v6: FamilyQueue<Ipv6Addr>,
    /// A wait for room in the session's queue, or for the next turn after a
    /// hold's budget ran out, is registered with the event loop and has not
    /// fired yet.
    pub(crate) waiting: bool,
    /// Per [`Work`] kind, whether its next turn serves IPv6 first: the
    /// family that was not served last in a turn of that kind. See
    /// [`PeerQueue::next_first`].
    v6_first: [bool; 2],
    /// UPDATEs of walked prefixes sent, across both families, since the last
    /// UPDATE of later changes. While both are pending, later changes get the
    /// next UPDATE once this reaches [`WALK_RUN`]; while none are pending it
    /// stays there, so the first change after a quiet spell goes next.
    pub(crate) walk_run: usize,
    /// The session's queue was found closed: the session is over, and what it
    /// was owed has been dropped.
    pub(crate) closed: bool,
}

impl PeerQueue {
    pub(crate) fn new(generation: u64, established_at: Instant) -> Self {
        Self {
            generation,
            established_at,
            v4: FamilyQueue::default(),
            v6: FamilyQueue::default(),
            waiting: false,
            v6_first: [false; 2],
            walk_run: WALK_RUN,
            closed: false,
        }
    }

    /// Whether a turn of `work` serves IPv6 first.
    pub(crate) fn v6_first(&self, work: Work) -> bool {
        self.v6_first[work as usize]
    }

    /// A turn of `work` ended; `last_v6` is the family it sent an UPDATE of
    /// last, if any. The next turn of that kind serves the other family
    /// first, so while both have work of that kind pending they take turns.
    /// Each kind keeps its own rotation: with one rotation for both, turns
    /// of the two kinds alternate it in step, and one family could be first
    /// in every turn of one kind, and so, with one UPDATE per later turn,
    /// take every later slot.
    pub(crate) fn next_first(&mut self, work: Work, last_v6: Option<bool>) {
        if let Some(last_v6) = last_v6 {
            self.v6_first[work as usize] = !last_v6;
        }
    }

    pub(crate) fn has_work(&self) -> bool {
        !self.closed && (self.v4.has_work() || self.v6.has_work())
    }

    /// The session is over: drop what it was owed, walks included.
    pub(crate) fn close(&mut self) {
        self.closed = true;
        self.v4 = FamilyQueue::default();
        self.v6 = FamilyQueue::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long, on the hold's clock, a hold of `limits` lasts when every
    /// unit of work takes `unit`: the clock is moved forward by `unit` per
    /// prefix spent until the budget says the hold is over.
    fn hold_length(limits: HoldLimits, unit: Duration) -> Duration {
        let start = hold_now();
        let mut budget = HoldBudget::new(limits);
        let mut units = 0;
        while !budget.spent() {
            assert!(units < 1_000_000, "the hold never ended");
            hold_trace::advance(unit);
            budget.spend(1);
            units += 1;
        }
        hold_now() - start
    }

    /// ADR-068: a reading of the clock ends the hold once the next stretch
    /// would pass its time, so with work of steady cost a hold ends within
    /// its time, not one stretch after it, and not more than two stretches
    /// before. 10 µs a unit, so 160 µs a stretch, against 1 ms, on a frozen
    /// clock: the time is only the work, so preemption cannot decide it.
    #[test]
    fn a_hold_of_steady_work_ends_within_its_time() {
        let _frozen = hold_trace::freeze();
        let limits = HoldLimits {
            prefixes: usize::MAX,
            time: Duration::from_millis(1),
        };
        let stretch = Duration::from_micros(10) * u32::try_from(TIME_CHECK).unwrap();
        let held = hold_length(limits, Duration::from_micros(10));
        assert!(held <= limits.time, "held {held:?}, over {:?}", limits.time);
        assert!(
            held + 2 * stretch > limits.time,
            "held {held:?}: ended early"
        );
    }

    /// Negative control: when a reading ends the hold only once its time is
    /// past, the hold ends a stretch after it, and the check fails.
    #[test]
    fn the_steady_work_check_fails_when_the_check_is_unpredicted() {
        let _on =
            super::super::mutants::activate(super::super::mutants::Mutant::HoldCheckUnpredicted);
        let failed = std::panic::catch_unwind(a_hold_of_steady_work_ends_within_its_time).is_err();
        assert!(
            failed,
            "the check passed with readings that predict nothing"
        );
    }

    fn p(i: u8) -> Nlri<Ipv4Addr> {
        Nlri::new(Ipv4Addr::new(10, i, 0, 0), 16).unwrap()
    }

    fn names<A: IpAddress>(window: Vec<(Nlri<A>, Entry)>) -> Vec<Nlri<A>> {
        window.into_iter().map(|(n, _)| n).collect()
    }

    /// ADR-082: a prefix put ahead is offered before every prefix not put
    /// ahead, in the order the prefixes were put ahead, each once; its `seq`
    /// and `was_advertised` stay as they were, so the age of the set
    /// (`oldest_seq`, which the replay barrier reads) is unchanged.
    #[test]
    fn a_prefix_put_ahead_goes_first_and_keeps_its_place_in_age() {
        let mut set = DirtySet::default();
        for i in 1..=5 {
            set.mark(p(i), i % 2 == 0);
        }
        let seq4 = set.seq_of(&p(4));
        set.put_ahead(&p(4));
        set.put_ahead(&p(2));
        set.put_ahead(&p(4)); // again: no second place
        set.put_ahead(&p(9)); // not pending: nothing
        assert_eq!(
            names(set.window(10)),
            vec![p(4), p(2), p(1), p(3), p(5)],
            "ahead first, in the order put ahead; then the rest in mark order"
        );
        assert_eq!(set.len(), 5);
        assert_eq!(set.seq_of(&p(4)), seq4);
        assert_eq!(set.entry(&p(4)).map(|e| e.was_advertised), Some(true));
        assert_eq!(set.oldest_seq(), set.seq_of(&p(1)));
        // Marked again while ahead: it stays where it is.
        set.mark(p(2), false);
        assert_eq!(names(set.window(2)), vec![p(4), p(2)]);
    }

    /// A prefix put ahead and sent, then marked again, is an ordinary later
    /// change: it goes to the back. Sending the rest leaves nothing behind.
    #[test]
    fn a_prefix_put_ahead_and_sent_is_ordinary_when_marked_again() {
        let mut set = DirtySet::default();
        for i in 1..=3 {
            set.mark(p(i), true);
        }
        set.put_ahead(&p(3));
        assert_eq!(set.remove(&p(3)).map(|e| e.was_advertised), Some(true));
        assert_eq!(names(set.window(10)), vec![p(1), p(2)]);
        set.mark(p(3), false);
        assert_eq!(names(set.window(10)), vec![p(1), p(2), p(3)]);
        for i in 1..=3 {
            set.remove(&p(i));
        }
        assert!(set.is_empty());
        assert_eq!(set.window(10), vec![]);
        assert_eq!(set.oldest_seq(), None);
    }

    /// A horizon (`pending_before`) bounds what is put ahead too: nothing
    /// marked after it is offered, wherever it stands.
    #[test]
    fn a_horizon_holds_back_a_prefix_put_ahead_after_it() {
        let mut set = DirtySet::default();
        set.mark(p(1), true);
        let horizon = set.next_seq();
        set.mark(p(2), true);
        set.put_ahead(&p(2));
        assert_eq!(names(set.window_before(10, Some(horizon))), vec![p(1)]);
        assert_eq!(names(set.window(10)), vec![p(2), p(1)]);
    }

    /// Many puts ahead of prefixes then sent leave the lane within a constant
    /// factor of what is pending.
    #[test]
    fn the_ahead_lane_stays_bounded_by_what_is_pending() {
        let mut set = DirtySet::default();
        set.mark(p(0), true);
        for round in 0..10_000_u32 {
            let n = p(u8::try_from(round % 200).unwrap() + 1);
            set.mark(n, true);
            set.put_ahead(&n);
            set.remove(&n);
        }
        assert!(set.ahead.len() <= 2 * set.len() + 64, "{}", set.ahead.len());
        assert_eq!(names(set.window(10)), vec![p(0)]);
    }

    #[test]
    fn a_prefix_marked_twice_keeps_its_place_and_first_flag() {
        let mut set = DirtySet::default();
        set.mark(p(1), false);
        set.mark(p(2), true);
        set.mark(p(1), true);
        let window: Vec<_> = set
            .window(10)
            .into_iter()
            .map(|(n, e)| (n, e.was_advertised))
            .collect();
        assert_eq!(window, vec![(p(1), false), (p(2), true)]);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn a_prefix_sent_and_marked_again_goes_to_the_back() {
        let mut set = DirtySet::default();
        set.mark(p(1), false);
        set.mark(p(2), false);
        set.remove(&p(1));
        set.mark(p(1), true);
        let window: Vec<_> = set.window(10).into_iter().map(|(n, _)| n).collect();
        assert_eq!(window, vec![p(2), p(1)]);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn the_order_list_stays_bounded_by_what_is_pending() {
        let mut set = DirtySet::default();
        for round in 0..1_000_u32 {
            let i = u8::try_from(round % 7).unwrap();
            set.mark(p(i), false);
            set.remove(&p(i));
            assert!(set.order_len() <= 2 * set.len() + 65, "{}", set.order_len());
        }
        assert!(set.is_empty());
        assert!(set.window(10).is_empty());
    }

    /// RFC 4724 §2: after the initial update, not before, and once.
    #[test]
    fn end_of_rib_waits_for_the_initial_walk_only() {
        let mut family = FamilyQueue::<Ipv4Addr>::default();
        assert!(!family.end_of_rib_ready(), "no walk yet");
        family.start_initial_walk(Some(p(9)));
        family.mark_walked(p(1), false);
        family.mark_walked(p(2), false);
        assert!(!family.end_of_rib_ready(), "the walk is not over");
        family.walk.as_mut().unwrap().cursor = Some(p(2));
        family.finish_walk(Some(p(9)));
        assert!(family.walk.is_none());
        family.mark_change(p(3)); // a change after the walk
        assert!(!family.end_of_rib_ready());
        family.remove(&p(2));
        assert!(!family.end_of_rib_ready());
        family.remove(&p(1));
        assert!(family.end_of_rib_ready(), "p(3) came after the walk");
        // A prefix of the walk changed again after it was sent comes after
        // the walk too.
        family.mark_change(p(1));
        assert!(family.end_of_rib_ready());
        family.end_of_rib = EndOfRib::Sent;
        family.start_initial_walk(Some(p(9)));
        assert_eq!(family.end_of_rib, EndOfRib::Sent, "only once per session");
        assert!(family.walk.is_none(), "one initial walk per session");
        assert!(!family.end_of_rib_ready());
    }

    /// A queue whose initial walk is over and whose End-of-RIB awaits the
    /// replay.
    fn awaiting_replay() -> FamilyQueue<Ipv4Addr> {
        let mut family = FamilyQueue::<Ipv4Addr> {
            awaiting_replay: true,
            ..FamilyQueue::default()
        };
        family.start_initial_walk(None);
        family.finish_walk(None);
        family
    }

    /// ADR-062, the Codex finding on PR #467: a controller update to a prefix
    /// an export policy re-evaluation has queued joins that entry; End-of-RIB
    /// after `CompleteReplay` must still wait for it.
    #[test]
    fn a_change_absorbed_by_a_walked_entry_holds_end_of_rib() {
        let mut family = awaiting_replay();
        family.request_walk(WalkMode::Reevaluate, Some(p(9)));
        family.mark_walked(p(1), false);
        family.finish_walk(Some(p(9)));
        family.mark_change(p(1));
        assert!(!family.changes.contains(&p(1)), "absorbed");
        family.release_end_of_rib();
        assert!(!family.end_of_rib_ready(), "p(1) is unsent");
        assert_eq!(family.window(Work::Walk, 8).len(), 1, "and may go first");
        family.remove(&p(1));
        assert!(family.end_of_rib_ready());
    }

    /// ADR-062: a pass asked for before `CompleteReplay` owes what it has yet
    /// to visit, so End-of-RIB waits for it to end and for what it marks,
    /// even after the call, including a prefix it reaches while that is
    /// pending as a change made after the call. A pass asked for after the
    /// call does not hold End-of-RIB back.
    #[test]
    fn a_pass_asked_for_before_complete_replay_holds_end_of_rib() {
        let mut family = awaiting_replay();
        family.request_walk(WalkMode::Reevaluate, Some(p(9)));
        family.release_end_of_rib();
        assert!(!family.end_of_rib_ready(), "the pass has yet to visit");
        family.mark_change(p(2)); // after the call
        family.mark_walked(p(1), false);
        family.mark_walked(p(2), false);
        assert!(family.walked.contains(&p(2)), "the pass owes it");
        family.finish_walk(Some(p(9)));
        // A pass after the call, which marks p(3).
        family.request_walk(WalkMode::Reevaluate, Some(p(9)));
        family.mark_walked(p(3), false);
        assert!(!family.end_of_rib_ready(), "p(1) and p(2) are unsent");
        let window: Vec<_> = family
            .window(Work::Walk, 8)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(window, [p(1), p(2)], "not the later pass's p(3)");
        family.remove(&p(1));
        family.remove(&p(2));
        assert!(family.end_of_rib_ready(), "p(3) does not hold it back");
    }

    /// ADR-062: while the controller has not declared the replay complete,
    /// End-of-RIB is owed but neither sent nor counted as work (a session
    /// with nothing else to send must not be pumped for it forever), and a
    /// follow-up pass's prefixes are not held behind it.
    #[test]
    fn end_of_rib_awaiting_the_replay_is_not_ready_and_not_work() {
        let mut family = FamilyQueue::<Ipv4Addr> {
            awaiting_replay: true,
            ..FamilyQueue::default()
        };
        family.start_initial_walk(Some(p(9)));
        family.mark_walked(p(1), false);
        family.walk.as_mut().unwrap().cursor = Some(p(9));
        family.finish_walk(Some(p(9)));
        family.request_walk(WalkMode::Refresh, Some(p(9)));
        family.walk.as_mut().unwrap().cursor = Some(p(9));
        family.mark_walked(p(2), false);
        family.finish_walk(Some(p(9)));
        assert!(matches!(family.end_of_rib, EndOfRib::Due { .. }));

        let window: Vec<_> = family
            .window(Work::Walk, 10)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(window, vec![p(1), p(2)], "the refresh is not held back");
        family.remove(&p(1));
        family.remove(&p(2));
        assert!(!family.end_of_rib_ready(), "the replay is not complete");
        assert!(!family.has_work(), "nothing to send until it is");

        family.release_end_of_rib();
        assert!(family.has_work());
        assert!(family.end_of_rib_ready(), "then End-of-RIB goes at once");
    }

    /// ADR-062's ordering invariant: End-of-RIB is never ready while a prefix
    /// whose latest change was accepted before `CompleteReplay` is unsent, or
    /// a pass asked for before the call (an export policy re-evaluation) has
    /// yet to visit its range, whichever path holds the prefix: a later
    /// change, a walk, or a change absorbed into a walk's entry. And
    /// End-of-RIB is held back by nothing else: once nothing owed since
    /// before the call is unsent it is ready, and while it waits on walked
    /// prefixes the walk's window offers them (no stall).
    ///
    /// The oracle is the test's own model: per pending prefix, whether it
    /// must go before End-of-RIB (its latest change was before the call, or a
    /// pass asked for before the call found it owed) and whether it has been
    /// owed since before the call (or by such a pass); and the phase each
    /// pass was asked for in. Rounds mix changes, passes over several steps,
    /// sends in random order and the call at a random point.
    #[test]
    fn end_of_rib_follows_every_change_accepted_before_complete_replay() {
        #[derive(Default)]
        struct Pending {
            required: bool,
            covered: bool,
        }
        // A small linear congruential generator: deterministic, no crate.
        let mut state = 0x2545_f491_u64;
        let mut next = |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap() % bound
        };
        let end = Some(p(31));
        for round in 0..3_000 {
            let mut family = FamilyQueue::<Ipv4Addr> {
                awaiting_replay: true,
                ..FamilyQueue::default()
            };
            family.start_initial_walk(None);
            family.finish_walk(None);
            let mut model: std::collections::HashMap<Nlri<Ipv4Addr>, Pending> =
                std::collections::HashMap::new();
            // Per pass under way and queued: asked for before the call?
            let (mut running, mut queued): (Option<bool>, Option<bool>) = (None, None);
            let mut before = true;
            let call_at = next(60);
            for step in 0..80 {
                if step == call_at {
                    family.release_end_of_rib();
                    before = false;
                }
                match next(7) {
                    // A change from the controller.
                    0 | 1 => {
                        let nlri = p(u8::try_from(next(32)).unwrap());
                        family.mark_change(nlri);
                        let e = model.entry(nlri).or_default();
                        e.required = before;
                        e.covered |= before;
                    }
                    // A pass (export policy re-evaluation) is asked for.
                    2 => {
                        family.request_walk(WalkMode::Reevaluate, end);
                        if running.is_none() {
                            running = Some(before);
                        } else {
                            queued = Some(queued.unwrap_or(false) || before);
                        }
                    }
                    // The pass under way finds prefixes owed, and may end.
                    3 => {
                        if let Some(covered) = running {
                            for _ in 0..next(4) {
                                let nlri = p(u8::try_from(next(32)).unwrap());
                                family.mark_walked(nlri, true);
                                let e = model.entry(nlri).or_default();
                                e.required |= covered;
                                e.covered |= covered;
                            }
                            if next(2) == 0 {
                                family.finish_walk(end);
                                running = queued.take();
                            }
                        }
                    }
                    // The pump sends a pending prefix.
                    _ => {
                        let mut keys: Vec<_> = model.keys().copied().collect();
                        keys.sort_unstable();
                        if !keys.is_empty() {
                            let nlri = keys[next(keys.len())];
                            family.remove(&nlri);
                            model.remove(&nlri);
                        }
                    }
                }
                if before {
                    assert!(!family.end_of_rib_ready(), "round {round}: awaiting");
                    continue;
                }
                let ready = family.end_of_rib_ready();
                let required = model.values().filter(|e| e.required).count();
                let passes = [running, queued]
                    .into_iter()
                    .flatten()
                    .filter(|&c| c)
                    .count();
                assert!(
                    !ready || (required == 0 && passes == 0),
                    "round {round} step {step}: End-of-RIB ready with {required} prefixes \
                     owed from before the call unsent and {passes} passes asked for \
                     before it open"
                );
                let covered = model.values().filter(|e| e.covered).count();
                assert!(
                    ready || covered > 0 || passes > 0,
                    "round {round} step {step}: End-of-RIB held back by nothing"
                );
                // The pump chooses by `can_send`, and sends from `window`:
                // they must agree, or it chooses work it cannot send.
                for work in [Work::Walk, Work::Later] {
                    assert_eq!(
                        family.can_send(work),
                        !family.window(work, 64).is_empty(),
                        "round {round} step {step}: {work:?}"
                    );
                }
                // While End-of-RIB waits, the pump can always go on: send
                // something, or step a pass that is under way.
                assert!(
                    ready
                        || family.can_send(Work::Walk)
                        || family.can_send(Work::Later)
                        || family.walk.is_some(),
                    "round {round} step {step}: End-of-RIB waits on prefixes \
                     the pump cannot send"
                );
            }
        }
    }

    /// A change the initial walk has yet to reach is a change like any
    /// other: marked at once, so a block made during a dump does not wait
    /// for the walk. When the walk reaches it, it does not send it again: if
    /// the change's UPDATE is still pending it moves to the walk's set, to go
    /// before End-of-RIB; if it has gone, the walk skips it. A change the
    /// walk has passed is a later change; one it has marked and not yet sent
    /// stays where it is.
    #[test]
    fn a_change_ahead_of_the_initial_walk_is_sent_once_and_does_not_wait() {
        let names =
            |w: Vec<(Nlri<Ipv4Addr>, Entry)>| w.into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        let mut family = FamilyQueue::<Ipv4Addr>::default();
        family.start_initial_walk(Some(p(9)));
        for i in 1..=3 {
            family.mark_walked(p(i), false);
        }
        family.walk.as_mut().unwrap().cursor = Some(p(3));
        family.mark_change(p(7)); // ahead
        family.mark_change(p(8)); // ahead
        family.mark_change(p(200)); // beyond the walk's end: added since it began
        family.mark_change(Nlri::new(Ipv4Addr::new(10, 3, 9, 9), 16).unwrap()); // p(3), spelled otherwise
        family.mark_change(p(2)); // marked by the walk, not yet sent
        assert_eq!(
            names(family.window(Work::Later, 10)),
            vec![p(7), p(8), p(200)]
        );
        let ahead = family.window(Work::Later, 10);
        assert!(
            !ahead[0].1.was_advertised,
            "the peer was sent nothing for a prefix ahead of the initial walk"
        );
        family.remove(&p(7)); // sent
        family.mark_change(p(7)); // and changed again
        assert!(
            family
                .changes
                .window(10)
                .iter()
                .any(|(n, e)| *n == p(7) && e.was_advertised),
            "now it holds it"
        );
        family.remove(&p(7)); // sent again
        family.remove(&p(1)); // sent
        family.mark_change(p(1)); // and changed again
        assert_eq!(names(family.window(Work::Walk, 10)), vec![p(2), p(3)]);
        // The walk reaches p(7), sent: nothing more; and p(8), still pending:
        // it joins the walk's set, ahead of End-of-RIB.
        assert!(family.reach_changed_ahead(p(7)));
        assert!(family.reach_changed_ahead(p(8)));
        assert!(
            !family.reach_changed_ahead(p(5)),
            "unchanged: the walk evaluates it"
        );
        assert_eq!(names(family.window(Work::Walk, 10)), vec![p(2), p(3), p(8)]);
        assert_eq!(names(family.window(Work::Later, 10)), vec![p(200), p(1)]);
        family.finish_walk(Some(p(9)));
        assert!(family.changed_ahead.is_empty());
        family.mark_change(p(7));
        assert_eq!(
            names(family.window(Work::Later, 10)),
            vec![p(200), p(1), p(7)]
        );
    }

    /// RFC 2918 §4 (#281 amendment 5): a refresh during a pass is a follow-up
    /// pass from the start, not the rest of this one. Several coalesce into
    /// one, and a refresh covers a re-evaluation.
    #[test]
    fn a_refresh_during_a_walk_is_a_follow_up_pass_from_the_start() {
        let mut family = FamilyQueue::<Ipv4Addr>::default();
        family.start_initial_walk(Some(p(9)));
        family.walk.as_mut().unwrap().cursor = Some(p(4));
        family.request_walk(WalkMode::Reevaluate, Some(p(9)));
        assert_eq!(family.follow_up, Some(WalkMode::Reevaluate));
        family.request_walk(WalkMode::Refresh, Some(p(9)));
        family.request_walk(WalkMode::Reevaluate, Some(p(9)));
        assert_eq!(family.follow_up, Some(WalkMode::Refresh));
        assert_eq!(family.walk.unwrap().cursor, Some(p(4)), "the walk goes on");
        family.finish_walk(Some(p(9)));
        assert!(matches!(family.end_of_rib, EndOfRib::Due { .. }));
        let walk = family.walk.unwrap();
        assert_eq!((walk.mode, walk.cursor), (WalkMode::Refresh, None));
        assert_eq!(family.follow_up, None);
        family.finish_walk(Some(p(9)));
        assert!(family.walk.is_none());
        family.request_walk(WalkMode::Refresh, Some(p(9)));
        assert_eq!(
            family.walk.unwrap().mode,
            WalkMode::Refresh,
            "none under way: at once"
        );
    }

    /// Bounded memory: once a burst has been sent, the set gives back what
    /// it took for it.
    #[test]
    fn an_emptied_set_gives_its_memory_back() {
        let mut set = DirtySet::<Ipv4Addr>::default();
        let burst: Vec<_> = (0..100_000_u32)
            .map(|i| Nlri::new(Ipv4Addr::from(0x0a00_0000 + i), 32).unwrap())
            .collect();
        for &nlri in &burst {
            set.mark(nlri, false);
        }
        assert!(set.entries.capacity() >= 100_000);
        for nlri in &burst {
            set.remove(nlri);
        }
        assert!(set.is_empty());
        assert!(
            set.entries.capacity() <= 1024 && set.order.capacity() <= 1024,
            "kept {} entries' and {} order items' room",
            set.entries.capacity(),
            set.order.capacity()
        );
        // And it still works, in order, after.
        set.mark(burst[1], false);
        set.mark(burst[0], false);
        assert_eq!(set.window(10).len(), 2);
        assert_eq!(set.oldest_seq(), Some(100_000));
    }

    #[test]
    fn the_oldest_mark_time_follows_the_front() {
        let mut set = DirtySet::default();
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        set.begin_batch(t0);
        set.mark(p(1), false);
        set.begin_batch(t1);
        set.mark(p(2), false);
        assert_eq!(set.oldest_marked_at(), Some(t0));
        set.remove(&p(1));
        assert_eq!(set.oldest_marked_at(), Some(t1));
        set.remove(&p(2));
        assert_eq!(set.oldest_marked_at(), None);
    }
}
