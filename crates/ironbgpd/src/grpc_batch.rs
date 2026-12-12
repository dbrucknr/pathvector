//! A management batch applied in bounded holds of the state lock (#281,
//! ADR-064).
//!
//! `OriginateRoutes` and `WithdrawOriginatedRoutes` take up to 4 MiB of
//! entries (`MAX_REQUEST_BYTES`), some 144,000 routes. Applied in one hold of
//! the write lock, a single change (a block) waited for all of them: its
//! latency grew with whatever batch happened to be in front of it. Here a
//! batch is applied as consecutive runs of its entries, in request order, each
//! in its own hold, and each hold stops after the outbound walk's limits
//! ([`HoldLimits::DAEMON`]: 4,096 entries or 2 ms, whichever comes first;
//! ADR-022). tokio's `RwLock` is first in, first out, so a writer that queued
//! while the batch held the lock gets it before the batch's next hold: a single
//! change waits through at most one hold of a batch, whatever its size.
//!
//! # What a caller and a reader can see
//!
//! - **Validation comes first.** Everything that can refuse a request is
//!   checked before its first entry is applied, so a refused request still
//!   changes nothing.
//! - **A batch is not atomic to readers.** A listing, a `WatchRoutes`
//!   subscriber and every peer can see the first runs of a batch before the
//!   rest. Each entry is applied whole, in one hold, together with what it
//!   changes for peers, exactly as a single `OriginateRoute` of it would be.
//! - **Per-prefix order is the lock's order.** A single change to a prefix the
//!   batch also names lands before or after the batch's entry for it, and the
//!   later of the two is what stays. Which one is later is decided by which
//!   took the lock first; a change made after the batch was answered is
//!   always later.
//! - **Stopping part way.** A batch applied in full is answered with its
//!   count. If the daemon starts to shut down, no further hold is taken and
//!   the call fails with `UNAVAILABLE`, naming how many entries, from the
//!   first in request order, were applied. If the caller goes away (a
//!   cancelled call, a deadline, a lost connection) the handler is dropped
//!   between two holds: the entries applied so far stay, the rest are not
//!   applied, and the caller has no answer. Both are an unknown outcome, which
//!   a controller resolves the way it resolves any other: by reading
//!   `ListOriginatedRoutes` or sending its desired state again.

use std::fmt::Write as _;

use tokio::sync::RwLock;

use crate::DaemonState;
use crate::daemon::{HoldBudget, HoldLimits, TIME_CHECK};
use crate::management::Lifecycle;

/// How a batch is applied: the limits of each hold, and whether the daemon is
/// stopping.
#[derive(Clone)]
pub(crate) struct Holds {
    pub(crate) limits: HoldLimits,
    pub(crate) lifecycle: Lifecycle,
    /// Test only: told after every hold that leaves work, with how many
    /// entries have been applied; the batch waits for the reply before it asks
    /// for the lock again. Lets a test put other changes between two holds.
    #[cfg(test)]
    pub(crate) between: Option<tokio::sync::mpsc::Sender<Between>>,
    /// Test only: told, with the end of the run, once a hold's originations
    /// are written and flushed and before the batch asks for the state lock
    /// ([`apply_journalled`] with [`Write::Before`]). The batch waits for room
    /// in the channel. Lets a test observe that a run is on disk and not yet
    /// applied.
    #[cfg(test)]
    pub(crate) written: Option<tokio::sync::mpsc::Sender<usize>>,
}

impl Holds {
    /// The daemon's own: [`HoldLimits::DAEMON`].
    pub(crate) fn daemon(lifecycle: Lifecycle) -> Self {
        Self {
            limits: HoldLimits::DAEMON,
            lifecycle,
            #[cfg(test)]
            between: None,
            #[cfg(test)]
            written: None,
        }
    }
}

impl Default for Holds {
    /// [`HoldLimits::default`] (count only in unit tests, which are slow
    /// unoptimised), and a daemon that is not stopping.
    fn default() -> Self {
        Self {
            limits: HoldLimits::default(),
            lifecycle: Lifecycle::default(),
            #[cfg(test)]
            between: None,
            #[cfg(test)]
            written: None,
        }
    }
}

/// Test only: a batch paused between two holds; see [`Holds::between`].
#[cfg(test)]
pub(crate) struct Between {
    /// Entries applied so far, from the first in request order.
    pub(crate) applied: usize,
    /// Send (or drop) to let the batch go on.
    pub(crate) resume: tokio::sync::oneshot::Sender<()>,
}

/// The daemon began to shut down part way through a batch; see
/// [`apply_in_holds`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stopped {
    /// Entries applied, from the first in request order.
    pub(crate) applied: usize,
}

impl Stopped {
    /// The status a stopped batch of `total` entries is answered with.
    pub(crate) fn status(self, total: usize) -> tonic::Status {
        let applied = self.applied;
        tonic::Status::unavailable(if applied == 0 {
            format!("ironbgpd is shutting down; none of the {total} entries was applied")
        } else {
            format!(
                "ironbgpd is shutting down; the first {applied} of the {total} entries, in \
                 request order, were applied and the rest were not"
            )
        })
    }
}

/// The most bytes of a status message an origination RPC answers with.
///
/// A status message travels in the `grpc-message` trailer, which is one
/// header of the response's last HTTP/2 header block. A receiver refuses a
/// header block over its `SETTINGS_MAX_HEADER_LIST_SIZE`, and then the caller
/// sees a transport error in place of the status: the reason a request was
/// refused is lost, and so is the fact that nothing was applied. hyper's
/// default, which tonic clients use, is 16 KiB; gRPC's C core (Python, C++,
/// Ruby clients) takes 8 KiB by default. The message is percent-encoded on the
/// wire, at most three bytes for each byte of it, so 1 KiB of message is at
/// most 3 KiB of trailer, which leaves room for the other trailers under the
/// smaller of the two. A request that is refused for many entries is
/// described by a count and the first few ([`bounded_list`]); any other
/// message is cut at this length ([`bounded`]).
pub(crate) const MESSAGE_BYTES: usize = 1024;

/// A message for a request refused because of `problems` (one line each, in
/// request order), at most [`MESSAGE_BYTES`] long: how many problems there
/// are, then as many of the first as fit, then how many are not shown. `what`
/// says what follows from them ("nothing was originated").
pub(crate) fn bounded_list(problems: &[String], what: &str) -> String {
    const MORE: usize = 48; // "; and 4294967295 more not shown", with room.
    let mut message = format!("{} problem(s), {what}: ", problems.len());
    for (shown, problem) in problems.iter().enumerate() {
        let separator = if shown == 0 { "" } else { "; " };
        let room = MESSAGE_BYTES.saturating_sub(message.len() + separator.len() + MORE);
        if problem.len() <= room {
            message.push_str(separator);
            message.push_str(problem);
            continue;
        }
        // Even the first does not fit whole: show its start, and count it as
        // shown.
        let partly = usize::from(shown == 0);
        if partly == 1 {
            message.push_str(truncated(problem, room));
            message.push('…');
        }
        let rest = problems.len() - shown - partly;
        if rest > 0 {
            let _ = write!(message, "; and {rest} more not shown");
        }
        break;
    }
    truncated(&message, MESSAGE_BYTES).to_owned()
}

/// `status` with its message cut to [`MESSAGE_BYTES`] (a message that echoes a
/// request's field can be as long as the request).
pub(crate) fn bounded(status: tonic::Status) -> tonic::Status {
    if status.message().len() <= MESSAGE_BYTES {
        return status;
    }
    let cut = format!(
        "{}… ({} bytes, cut)",
        truncated(status.message(), MESSAGE_BYTES - 32),
        status.message().len()
    );
    tonic::Status::new(status.code(), cut)
}

/// The longest prefix of `s` of at most `bytes` bytes that ends on a character
/// boundary.
fn truncated(s: &str, bytes: usize) -> &str {
    let mut end = bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Runs `judge`, the parsing and checking of a whole batch before any of it
/// is applied, on the blocking pool rather than on an async worker.
///
/// It takes no lock, but it is CPU proportional to the batch: some 600 ms for
/// a batch of the largest size in a debug build on a loaded 2-CPU host. On an
/// async worker it would run nothing else for that long, so a single change
/// whose connection was queued on that worker waited for it before it even
/// asked for the lock (the 580 ms seen in CI; ADR-064). If the caller goes
/// away meanwhile, `judge` still runs to the end; it changes nothing.
pub(crate) async fn off_the_runtime<T: Send + 'static>(
    judge: impl FnOnce() -> Result<T, tonic::Status> + Send + 'static,
) -> Result<T, tonic::Status> {
    tokio::task::spawn_blocking(judge)
        .await
        .map_err(|e| tonic::Status::internal(format!("judging the batch failed: {e}")))?
}

/// Runs `log` on the blocking pool, as [`off_the_runtime`] does, in the
/// caller's log dispatcher and span: a thread of the pool has neither of its
/// own, and a test that captures the log sets them on its own thread only.
/// A failure to run it loses only log lines, so it is not an error.
pub(crate) async fn off_the_runtime_logging(log: impl FnOnce() + Send + 'static) {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    let _ = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || span.in_scope(log));
    })
    .await;
}

/// `Mutant::BatchPanicsAfterARun`: panics with a run applied and the hold's
/// write guard held, as a defect in `apply` would.
#[cfg(test)]
fn panic_after_a_run() {
    use crate::daemon::mutants::{Mutant, active};
    assert!(
        !active(Mutant::BatchPanicsAfterARun),
        "injected panic in a batch hold after one run (#528)"
    );
}

/// Entries put through `apply` at a time within a hold, between readings of
/// the clock. A hold can run over its time by at most one such run.
const STEP: usize = TIME_CHECK;

/// Applies `total` entries in holds of `state`'s write lock, recorded as
/// `kind` (`ironbgpd_state_lock_hold_seconds{kind}`, one sample per hold).
/// `apply(state, n)` applies the next `n` entries, in request order; it is
/// called with runs of at most [`STEP`], at least one per hold, so a batch
/// always progresses.
///
/// Before each hold does anything it checks whether the daemon is stopping;
/// if so it returns how many entries were applied. Dropping the returned
/// future between two holds leaves the entries applied so far.
pub(crate) async fn apply_in_holds(
    state: &RwLock<DaemonState>,
    kind: &'static str,
    holds: &Holds,
    total: usize,
    mut apply: impl FnMut(&mut DaemonState, usize),
) -> Result<(), Stopped> {
    let mut applied = 0;
    while applied < total {
        let mut guard = crate::lock_timing::write_timed(state, kind).await;
        // Under the lock: a shutdown that began before this hold took it
        // (`refuse_mutations` comes first in the shutdown sequence) stops the
        // batch here, and one that begins during the hold waits for it, as it
        // would for any single change already applying.
        if holds.lifecycle.refuses_changes() {
            return Err(Stopped { applied });
        }
        let mut budget = HoldBudget::new(holds.limits);
        loop {
            let n = budget.left().min(STEP).min(total - applied).max(1);
            apply(&mut guard, n);
            applied += n;
            #[cfg(test)]
            panic_after_a_run();
            budget.spend(n);
            budget.check();
            if applied == total || budget.spent() {
                break;
            }
        }
        drop(guard);
        if applied == total {
            break;
        }
        #[cfg(test)]
        if let Some(between) = &holds.between {
            let (resume, resumed) = tokio::sync::oneshot::channel();
            if between.send(Between { applied, resume }).await.is_ok() {
                let _ = resumed.await;
            }
        }
        // Writers queued meanwhile are ahead in the lock's queue already;
        // this lets tasks that are ready but have not queued yet ask too.
        tokio::task::yield_now().await;
    }
    Ok(())
}

/// When a batch writes an entry to the originated-route store, relative to
/// applying it (ADR-073): an origination before, so the store is never short
/// of the RIB; a withdrawal after, for the same reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Write {
    Before,
    After,
}

/// The first run of a batch that writes before it applies: small, since
/// nothing is known yet of what an entry costs. Each later run is sized from
/// the hold before it ([`next_run`]).
const FIRST_RUN: usize = STEP;

/// [`apply_in_holds`], with each entry also written to the originated-route
/// `store` (`None`: written nowhere, and exactly [`apply_in_holds`]).
/// `records(range)` encodes the store's records for the entries in `range`,
/// in request order.
///
/// The store's journal is taken for **one hold at a time**: written, applied,
/// released (ADR-064, ADR-073). Within that, an origination's records are
/// written and flushed before the hold that applies them, a withdrawal's after
/// it. So:
///
/// - **The store's order is the RIB's.** Every change, single or a batch's
///   run, is written and applied inside one turn at the journal, a first in,
///   first out mutex, and the state lock is only taken inside such a turn.
///   Two changes to one prefix are applied in the order of their turns and
///   written in that order too.
/// - **A single change waits for one hold of a batch.** It queues for the
///   journal, and gets it before the batch's next turn: it waits for what is
///   left of the turn under way, which is one hold and one write.
/// - **The store is never short of the RIB**, however a batch stops (a
///   shutdown, a caller that goes away, a failed write): what a turn writes
///   before it applies is an origination, and what it writes after is a
///   withdrawal, so a turn cut off leaves only extra routes in the store.
///
/// Writing a whole batch first and then releasing the journal is not
/// equivalent: a single change to a prefix the batch had written but not yet
/// applied would be written after the batch's entry and applied before it, so
/// the store and the RIB would end in different states (a single withdrawal
/// would leave the store without a route the RIB holds).
///
/// With [`Write::Before`] the run of a hold is written before the hold, so it
/// is fixed before the hold begins and the hold applies all of it: it does not
/// stop at the clock. The time limit sizes the next run instead: the entries
/// this hold applied before the clock said it was over, or, if it never did,
/// the run grown by what the time used says would fit, at most doubled
/// ([`next_run`]). The count limit still bounds each run. With
/// [`Write::After`] the hold stops at the clock as [`apply_in_holds`] does,
/// and what it applied is written after it.
#[allow(clippy::too_many_arguments, reason = "one per part of a hold")]
pub(crate) async fn apply_journalled(
    state: &RwLock<DaemonState>,
    kind: &'static str,
    holds: &Holds,
    total: usize,
    store: Option<&crate::originated_store::OriginatedStore>,
    write: Write,
    mut records: impl FnMut(std::ops::Range<usize>) -> crate::originated_store::Changes,
    mut apply: impl FnMut(&mut DaemonState, usize),
) -> Result<(), Stopped> {
    let Some(store) = store else {
        return apply_in_holds(state, kind, holds, total, apply).await;
    };
    #[cfg(test)]
    {
        use crate::daemon::mutants::{Mutant, active};
        if active(Mutant::BatchHoldsJournal) {
            let mut journal = store.journal().await;
            if write == Write::Before {
                journal.persist(records(0..total)).await;
            }
            apply_in_holds(state, kind, holds, total, |s, n| {
                apply(s, n);
            })
            .await?;
            if write == Write::After {
                journal.persist(records(0..total)).await;
            }
            return Ok(());
        }
    }
    #[cfg(test)]
    let whole = crate::daemon::mutants::active(crate::daemon::mutants::Mutant::BatchWrittenWhole);
    #[cfg(not(test))]
    let whole = false;
    let turns = store.batch_turns();
    let limits = holds.limits;
    let mut run = FIRST_RUN.min(limits.prefixes).max(1);
    let mut applied = 0;
    while applied < total {
        let mut journal = store.journal().await;
        // Nothing more is written once the daemon is stopping. The check
        // under the state lock below is the one that decides: a stop that
        // begins after this one leaves this hold's originations written and
        // not applied, which the store allows.
        if holds.lifecycle.refuses_changes() {
            return Err(Stopped { applied });
        }
        let start = applied;
        let planned = match write {
            Write::Before => {
                let end = start + run.min(total - start);
                if !whole {
                    journal.persist(records(start..end)).await;
                } else if start == 0 {
                    journal.persist(records(0..total)).await;
                }
                #[cfg(test)]
                if let Some(written) = &holds.written {
                    let _ = written.send(end).await;
                }
                Some(end)
            }
            Write::After => None,
        };
        let mut guard = crate::lock_timing::write_timed(state, kind).await;
        if holds.lifecycle.refuses_changes() {
            return Err(Stopped { applied });
        }
        let mut budget = HoldBudget::new(limits);
        // Entries applied when the clock said the hold was over.
        let mut in_time = None;
        loop {
            let n = match planned {
                Some(end) => STEP.min(end - applied),
                None => budget.left().min(STEP).min(total - applied).max(1),
            };
            apply(&mut guard, n);
            applied += n;
            #[cfg(test)]
            panic_after_a_run();
            budget.spend(n);
            budget.check();
            if budget.spent() && in_time.is_none() {
                in_time = Some(applied - start);
            }
            let done = match planned {
                Some(end) => applied == end,
                None => applied == total || budget.spent(),
            };
            if done {
                break;
            }
        }
        drop(guard);
        turns.hold_applied();
        if write == Write::After && !whole {
            journal.persist(records(start..applied)).await;
        } else if write == Write::After && applied == total {
            journal.persist(records(0..total)).await;
        }
        drop(journal);
        if planned.is_some() {
            run = next_run(applied - start, in_time, budget.elapsed(), limits);
        }
        if applied == total {
            break;
        }
        #[cfg(test)]
        if let Some(between) = &holds.between {
            let (resume, resumed) = tokio::sync::oneshot::channel();
            if between.send(Between { applied, resume }).await.is_ok() {
                let _ = resumed.await;
            }
        }
        // A single change queued for the journal meanwhile is ahead of the
        // batch's next turn already; this lets tasks that are ready but have
        // not queued yet ask too.
        tokio::task::yield_now().await;
    }
    Ok(())
}

/// The run for the next hold, after one that applied `ran` entries in
/// `elapsed`, of which `in_time` came before the clock said the hold was over
/// (`None`: it never did). At least 1 and at most `limits.prefixes`.
///
/// Over time: the next run is what this hold managed in time. Under it: what
/// the rate so far says fits in the time, at most twice this run, so that a
/// short, noisy first reading cannot make the next hold much longer than the
/// limit. A run of steady cost so takes about the time limit, as a hold of
/// [`apply_in_holds`] does; one whose cost rises between two holds runs over
/// by that rise, once, and the run after it is smaller.
pub(crate) fn next_run(
    ran: usize,
    in_time: Option<usize>,
    elapsed: std::time::Duration,
    limits: HoldLimits,
) -> usize {
    let next = if let Some(n) = in_time {
        n
    } else {
        let doubled = ran.saturating_mul(2);
        // In integers: entries that fit in the time at this hold's rate; no
        // time read at all, doubled.
        let fits = (ran as u128)
            .saturating_mul(limits.time.as_nanos())
            .checked_div(elapsed.as_nanos())
            .map_or(doubled, |fits| usize::try_from(fits).unwrap_or(usize::MAX));
        fits.min(doubled).max(ran)
    };
    next.clamp(1, limits.prefixes.max(1))
}

/// Reads `total` entries in holds of `state`'s read lock, recorded as `kind`,
/// with the same limits as [`apply_in_holds`]: `check(state, n)` checks the
/// next `n` entries. For validation that must see a whole request before any
/// of it is applied, without holding off writers for the whole request.
pub(crate) async fn read_in_holds(
    state: &RwLock<DaemonState>,
    kind: &'static str,
    limits: HoldLimits,
    total: usize,
    mut check: impl FnMut(&DaemonState, usize),
) {
    let mut checked = 0;
    while checked < total {
        let guard = crate::lock_timing::read_timed(state, kind).await;
        let mut budget = HoldBudget::new(limits);
        loop {
            let n = budget.left().min(STEP).min(total - checked).max(1);
            check(&guard, n);
            checked += n;
            budget.spend(n);
            budget.check();
            if checked == total || budget.spent() {
                break;
            }
        }
        drop(guard);
        tokio::task::yield_now().await;
    }
}
