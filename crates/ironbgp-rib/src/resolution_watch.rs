//! Which Loc-RIB prefixes a change in next-hop resolution can affect (#421).
//!
//! RFC 4271 §9.1.2: "If either the immediate next-hop or the IGP cost to the
//! `NEXT_HOP` (where the `NEXT_HOP` is resolved through an IGP route) changes,
//! Phase 2 Route Selection MUST be performed again." Selection for a prefix
//! reads the oracle only about its candidates' next hops, so it needs running
//! again only for the prefixes with a candidate whose next hop's answers
//! changed. [`ResolutionWatch`] keeps the index from next hop to those
//! prefixes, the oracle's [`ResolutionToken`] for each next hop as of the last
//! [`reresolve`](crate::LocRib::reresolve), and the work owed.
//!
//! # Contract
//!
//! At every lock release, each prefix's selection agrees with the cached
//! tokens, except for the prefixes in the owed work and in `dirty`.
//!
//! - A next hop whose token changed is queued, and the walk re-runs every
//!   prefix that depends on it, from the first, against the live oracle. A
//!   further change to it during the walk restarts its walk.
//! - The tokens are read at one [`generation`](NextHopOracle::generation),
//!   `synced`. An evaluation made at another generation (between a change and
//!   the `reresolve` that follows it) can disagree with the cache in a way the
//!   tokens will not show: the change may be undone before the next
//!   `reresolve`, which then finds every token as it was. Such an evaluation
//!   marks its prefix `dirty`, and the next `reresolve` owes it a re-run.
//! - A token is cached only if it was read, with no change in between, at
//!   the generation `synced` names; otherwise it is cached as unknown, and
//!   the next `reresolve` queues its next hop. A change that makes the
//!   generation differ is one the oracle has signalled, so that `reresolve`
//!   follows.
//! - An oracle without a generation is not tracked: every `reresolve` re-runs
//!   every prefix with a next hop, as `recompute_all` did before.

use std::{collections::BTreeSet, ops::Bound};

use ahash::AHashMap;
use ipnetx::interfaces::IpAddress;
use ironbgp_types::NextHop;

use crate::{
    canonical::CanonicalNlri,
    oracle::{NextHopOracle, ResolutionToken},
};

/// Whether the cached tokens describe the oracle at a known generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Synced {
    /// No evaluation yet: the first one sets it.
    Never,
    /// The oracle keeps no generation.
    Untracked,
    /// The tokens were read with nothing changing, at this generation.
    At(u64),
    /// The oracle changed while the tokens were read: every evaluation until
    /// the next `reresolve` is dirty.
    Unsettled,
}

#[derive(Clone)]
pub(crate) struct ResolutionWatch<A: IpAddress> {
    /// For each next hop, the prefixes with a candidate that uses it.
    dependents: AHashMap<NextHop, BTreeSet<CanonicalNlri<A>>>,
    /// Each next hop's token, as of `synced` (see the module contract).
    tokens: AHashMap<NextHop, Option<ResolutionToken>>,
    synced: Synced,
    /// Evaluated out of sync since the last `reresolve`.
    dirty: BTreeSet<CanonicalNlri<A>>,
    /// Next hops whose dependents are owed a re-run, each with the last
    /// prefix re-run so far.
    queued: AHashMap<NextHop, Option<CanonicalNlri<A>>>,
    /// Prefixes owed a re-run: last round's `dirty`.
    owed: BTreeSet<CanonicalNlri<A>>,
    /// How many times [`link`](Self::link) has been called.
    #[cfg(test)]
    links: usize,
}

impl<A: IpAddress> ResolutionWatch<A> {
    pub(crate) fn new() -> Self {
        Self {
            dependents: AHashMap::new(),
            tokens: AHashMap::new(),
            synced: Synced::Never,
            dirty: BTreeSet::new(),
            queued: AHashMap::new(),
            owed: BTreeSet::new(),
            #[cfg(test)]
            links: 0,
        }
    }

    /// `key` has a candidate through `next_hop`. A next hop seen for the
    /// first time has its token read now, before the evaluation that follows
    /// brackets it with the generation (see [`evaluated`](Self::evaluated)).
    pub(crate) fn link(
        &mut self,
        key: CanonicalNlri<A>,
        next_hop: NextHop,
        oracle: &dyn NextHopOracle,
    ) {
        #[cfg(test)]
        {
            self.links += 1;
        }
        if let Some(keys) = self.dependents.get_mut(&next_hop) {
            keys.insert(key);
            return;
        }
        let token = self.read_token(&next_hop, oracle);
        self.tokens.insert(next_hop, token);
        self.dependents.insert(next_hop, BTreeSet::from([key]));
    }

    /// `next_hop`'s token, if it was read at the generation the cache
    /// describes (`synced`, which a first read sets); otherwise `None`, which
    /// the next [`reresolve`](Self::reresolve) treats as changed.
    ///
    /// A token read at another generation would be cached as if the cache
    /// described it. A first evaluation then sets `synced` at its own
    /// generation and counts as in sync with that token, so a change between
    /// the read and the evaluation, undone before the next `reresolve`, would
    /// leave the prefix as it was evaluated with no token showing it. Every
    /// read that can generation-mismatch goes through here; the reads in
    /// `reresolve` are bracketed by its own generation check.
    fn read_token(
        &mut self,
        next_hop: &NextHop,
        oracle: &dyn NextHopOracle,
    ) -> Option<ResolutionToken> {
        if crate::mutants::active(crate::mutants::Mutant::TokenReadOutsideGenerationCheck) {
            return oracle.resolution_token(next_hop);
        }
        let before = oracle.generation()?;
        let token = oracle.resolution_token(next_hop);
        if oracle.generation() != Some(before) {
            return None;
        }
        match self.synced {
            Synced::Never => {
                self.synced = Synced::At(before);
                token
            }
            Synced::At(g) if g == before => token,
            Synced::At(_) | Synced::Untracked | Synced::Unsettled => None,
        }
    }

    /// `key` no longer has a candidate through `next_hop`.
    pub(crate) fn unlink(&mut self, key: CanonicalNlri<A>, next_hop: NextHop) {
        let Some(keys) = self.dependents.get_mut(&next_hop) else {
            return;
        };
        keys.remove(&key);
        if keys.is_empty() {
            self.dependents.remove(&next_hop);
            self.tokens.remove(&next_hop);
            self.queued.remove(&next_hop);
        }
    }

    /// `key`'s selection was just run, reading the oracle between generations
    /// `before` and `after`.
    pub(crate) fn evaluated(
        &mut self,
        key: CanonicalNlri<A>,
        before: Option<u64>,
        after: Option<u64>,
    ) {
        let steady = before == after;
        let in_sync = match self.synced {
            Synced::Never => {
                if steady {
                    self.synced = before.map_or(Synced::Untracked, Synced::At);
                }
                steady
            }
            Synced::Untracked => steady && before.is_none(),
            Synced::At(g) => steady && before == Some(g),
            Synced::Unsettled => false,
        };
        if in_sync {
            if !self.dirty.is_empty() {
                self.dirty.remove(&key);
            }
            if !self.owed.is_empty() {
                self.owed.remove(&key);
            }
        } else if !crate::mutants::active(crate::mutants::Mutant::NoDirtyMarking) {
            self.dirty.insert(key);
        }
    }

    /// The oracle has changed, or may have: queue every next hop whose token
    /// differs from the cached one, and owe a re-run to every prefix
    /// evaluated out of sync.
    pub(crate) fn reresolve(&mut self, oracle: &dyn NextHopOracle) {
        self.owed.append(&mut self.dirty);
        let before = oracle.generation();
        let Some(before) = before else {
            for next_hop in self.dependents.keys() {
                self.tokens.insert(*next_hop, None);
                self.queued.insert(*next_hop, None);
            }
            self.synced = Synced::Untracked;
            return;
        };
        let restart = !crate::mutants::active(crate::mutants::Mutant::ChangeDuringWalkKeepsCursor);
        for next_hop in self.dependents.keys() {
            let token = oracle.resolution_token(next_hop);
            let cached = self.tokens.insert(*next_hop, token.clone());
            if token.is_none() || cached.flatten() != token {
                // Already queued: what it has walked was run before this
                // change, so it starts again.
                if restart || !self.queued.contains_key(next_hop) {
                    self.queued.insert(*next_hop, None);
                }
            }
        }
        self.synced = if oracle.generation() == Some(before) {
            Synced::At(before)
        } else {
            Synced::Unsettled
        };
    }

    /// The next prefix owed a re-run, if any. Advances the walk.
    pub(crate) fn next_owed(&mut self) -> Option<CanonicalNlri<A>> {
        if let Some(key) = self.owed.pop_first() {
            return Some(key);
        }
        loop {
            let (next_hop, cursor) = self.queued.iter_mut().next()?;
            let after = cursor.map_or(Bound::Unbounded, Bound::Excluded);
            let next = self
                .dependents
                .get(next_hop)
                .and_then(|keys| keys.range((after, Bound::Unbounded)).next().copied());
            if let Some(key) = next {
                *cursor = Some(key);
                return Some(key);
            }
            let next_hop = *next_hop;
            self.queued.remove(&next_hop);
        }
    }

    /// Whether a re-run is owed.
    pub(crate) fn owes(&self) -> bool {
        !self.owed.is_empty() || !self.queued.is_empty()
    }

    /// Every next hop with the prefixes linked to it, keyed by the next
    /// hop's text so the map orders.
    #[cfg(test)]
    pub(crate) fn watched(
        &self,
    ) -> std::collections::BTreeMap<String, BTreeSet<ironbgp_types::Nlri<A>>> {
        self.dependents
            .iter()
            .map(|(nh, keys)| (nh.to_string(), keys.iter().map(|k| k.nlri()).collect()))
            .collect()
    }

    /// How many times [`link`](Self::link) has been called.
    #[cfg(test)]
    pub(crate) fn links(&self) -> usize {
        self.links
    }

    /// How many prefixes depend on `next_hop`.
    pub(crate) fn dependents_of(&self, next_hop: &NextHop) -> usize {
        self.dependents.get(next_hop).map_or(0, BTreeSet::len)
    }
}
