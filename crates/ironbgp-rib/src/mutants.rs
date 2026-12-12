//! Deliberate defects, for negative controls: a test switches one on for its
//! own thread and shows that the checks it relies on then fail. Only test
//! builds of this crate can switch one on.

/// A defect a negative control can switch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Mutant {
    /// An evaluation made while the oracle is out of sync with the cached
    /// tokens is not recorded, so a change undone before the next
    /// `reresolve` leaves the prefix as it was evaluated.
    NoDirtyMarking,
    /// A next hop that changes again while its dependents are being walked
    /// keeps its cursor: the prefixes already walked are not run again.
    ChangeDuringWalkKeepsCursor,
    /// A next hop's first token is read without the generation check, and
    /// cached as if read at the generation the cache describes.
    TokenReadOutsideGenerationCheck,
    /// A growing table never splits a segment, so it grows as one `hashbrown`
    /// table, moving every entry in the insert that finds it full (ADR-071).
    GrowAllAtOnce,
    /// A growing table's split leaves the directory naming the old segment
    /// for the entries it moved to the new one (ADR-071).
    SplitLeavesDirectory,
    /// `LocRib::withdraw_peer_from` looks only at the prefixes it is told,
    /// and never at every prefix (ADR-071).
    WithdrawPeerTrustsLikely,
    /// `LocRib::insert` asks whether the prefix is already linked to the new
    /// candidate's next hop after storing the candidate, so the candidate
    /// finds itself and a next hop new to the prefix is never linked (#522).
    LinkCheckSeesNewCandidate,
    /// `LocRib::insert` replacing a candidate through another next hop
    /// leaves the prefix linked to the old one (#522).
    ReplaceKeepsOldNextHopLink,
    /// An Adj-RIB-Out's attribute sets are matched ignoring the MED, so
    /// routes that differ only in MED share one set (ADR-084).
    InternKeyIgnoresMed,
    /// An Adj-RIB-Out keeps an attribute set once no stored route uses it
    /// (ADR-084).
    AttrSetsNeverFreed,
    /// An Adj-RIB-Out's attribute sets are kept in one `hashbrown` table,
    /// which moves every set when it grows (ADR-084, ADR-071).
    AttrSetsInOneTable,
}

#[cfg(test)]
thread_local! {
    static ACTIVE: std::cell::Cell<Option<Mutant>> = const { std::cell::Cell::new(None) };
}

/// Whether `mutant` is on for this thread.
#[cfg(test)]
pub(crate) fn active(mutant: Mutant) -> bool {
    ACTIVE.with(|a| a.get() == Some(mutant))
}

/// Whether `mutant` is on: never, outside this crate's tests.
#[cfg(not(test))]
#[inline]
pub(crate) fn active(_: Mutant) -> bool {
    false
}

/// Switches `mutant` on for this thread until the guard is dropped.
#[cfg(test)]
pub(crate) fn activate(mutant: Mutant) -> Guard {
    ACTIVE.with(|a| a.set(Some(mutant)));
    Guard
}

/// See [`activate`].
#[cfg(test)]
pub(crate) struct Guard;

#[cfg(test)]
impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.with(|a| a.set(None));
    }
}
