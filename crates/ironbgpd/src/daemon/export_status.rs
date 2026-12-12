//! Per-peer export readback (#359, ADR-066): for one peer and a few prefixes,
//! whether the peer is to hold each prefix's selected route, and how far the
//! daemon has got with it.
//!
//! # Derived, not recorded
//!
//! Nothing here is bookkeeping of its own. Every answer is read from the
//! structures that decide what is sent, under the same shared lock hold:
//!
//! - **Eligibility** is the send path's own [`Verdict`]
//!   (`outbound::export_verdict_v4`/`_v6`), the function `propagate_prefix`
//!   applies, with the peer's settings read where the send path reads them.
//! - **Delivery** is where the prefix is in the session's outbound queue
//!   ([`FamilyQueue::pending_entry`], [`FamilyQueue::revisits`]), the MRAI hold ([`MraiTracker::is_pending`]),
//!   the coalescing buffer, and the Adj-RIB-Out. A prefix a walk will
//!   visit is owed if the walk's own rule says so
//!   ([`super::walk::visit_owes`]), judged on the same verdict.
//! - **End-of-RIB** is [`FamilyQueue::end_of_rib_status`], the one decision
//!   the pump sends End-of-RIB by.
//!
//! So a status cannot drift from what is sent: there is no second copy to
//! keep in step.
//!
//! # What "sent" means
//!
//! The furthest this daemon can see is that the session's outgoing queue
//! accepted the UPDATE (a prefix leaves `walked` / `changes` only then,
//! `outbound_queue`). The session writes that queue to the socket in order.
//! BGP has no acknowledgement of an UPDATE. RFC 4271 §3.2: "The
//! Adj-RIBs-Out stores information the local BGP speaker selected for
//! advertisement to its peers. The routing information stored in the
//! Adj-RIBs-Out will be carried in the local BGP speaker's UPDATE messages
//! and advertised to its peers." §9.2.1.1 adds only when: "the minimum
//! amount of time that must elapse between an advertisement and/or
//! withdrawal of routes to a particular destination by a BGP speaker to a
//! peer". §2 leaves delivery to TCP, which "eliminates the need to implement
//! explicit update fragmentation, retransmission, acknowledgement, and
//! sequencing". Nothing gives the speaker word that a peer received, let
//! alone installed, a route. So `SENT` is a local handoff, and nothing here
//! is named or described as remote installation.
//!
//! # Scope
//!
//! Each answer carries the peer's export configuration generation and its
//! session generation ([`ExportKey`]). The gRPC handler reads a request in
//! chunks, each in its own hold, and refuses the answer if the key changes
//! between them, so one response never mixes two sessions or two
//! configurations.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironbgp_rib::{AdjRibOut, LocRib, PeerId, oracle::NextHopOracle};
use ironbgp_types::{IpAddress, NextHop, Nlri, PeerType};

use super::DaemonState;
use super::outbound_queue::{
    EndOfRibStatus, FamilyQueue, HOLD_TIME, HoldBudget, HoldLimits, Revisit, WalkMode, Work,
};
use super::route::MraiTracker;
use super::walk::visit_owes;
use crate::outbound::{
    NotSent, OutboundDecision, Verdict, WithheldBy, export_verdict_v4, export_verdict_v6,
    verdict_kind,
};
use crate::proto;

#[cfg(test)]
use super::mutants::{Mutant, active as mutant};

/// The most prefixes one `GetExportStatus` request may name. Bounds the
/// response: each status is at most [`MAX_STATUS_BYTES`] encoded, so a
/// response is under 512 KiB, well inside any client's 4 MiB default, and
/// the request is under 64 KiB. A size, not a correctness bound: a caller
/// with more prefixes asks again, and pins the scope
/// (`expect_*_generation`) so the answers are of one state.
pub(crate) const MAX_PREFIXES: usize = 1024;

/// What one hold of the shared lock reads at most: [`CHUNK`] prefixes, or
/// the pump's [`HOLD_TIME`] (2 ms), whichever comes first, so a reader keeps
/// the lock from a writer no longer than one pump does. The time is read
/// every [`TIME_CHECK`](super::outbound_queue::TIME_CHECK) prefixes.
/// Measured in ADR-066: a chunk of 256 takes far less than 2 ms in a
/// release build, so the count is the bound that applies there.
pub(crate) const CHUNK: usize = 256;

/// [`CHUNK`] prefixes or [`HOLD_TIME`] per hold.
pub(crate) const HOLD: HoldLimits = HoldLimits {
    prefixes: CHUNK,
    time: HOLD_TIME,
};

/// The largest one encoded `ExportStatus` can be: every string at its
/// longest textual form (an IPv6 prefix of 43 characters, an address of
/// 45), every enum at its largest value. Checked by
/// `the_largest_status_is_within_its_bound`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const MAX_STATUS_BYTES: usize = 400;

/// What a readback is scoped to: equal keys, same session and export
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportKey {
    pub(crate) config_generation: u64,
    /// 0: no Established session.
    pub(crate) session_generation: u64,
}

/// A prefix of either family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnyPrefix {
    V4(Nlri<Ipv4Addr>),
    V6(Nlri<Ipv6Addr>),
}

/// The text a next hop is reported as: the global address for an IPv6 one
/// with a link-local address too.
pub(crate) fn next_hop_text(next_hop: NextHop) -> String {
    match next_hop {
        NextHop::V4(address) => address.to_string(),
        NextHop::V6(address)
        | NextHop::V6WithLinkLocal {
            global: address, ..
        } => address.to_string(),
    }
}

fn opt_next_hop_text(next_hop: Option<NextHop>) -> String {
    next_hop.map(next_hop_text).unwrap_or_default()
}

/// The send path's export verdict for one family (`outbound::export_verdict_v4`/`_v6`).
type VerdictFn<'a, A> = dyn Fn(Nlri<A>, &AdjRibOut<A>, bool) -> Verdict<A> + 'a;

/// One family's view of one peer's session, for [`status`].
struct FamilyView<'a, A: IpAddress> {
    loc_rib: &'a LocRib<A>,
    oracle: &'a dyn NextHopOracle,
    /// The peer's Adj-RIB-Out, if it is configured.
    adj: Option<&'a AdjRibOut<A>>,
    /// The session's share of the outbound queue: `None` with no session.
    queue: Option<&'a FamilyQueue<A>>,
    mrai: &'a MraiTracker<A>,
    /// Whether the coalescing buffer holds a decision for the prefix.
    buffered: &'a dyn Fn(&Nlri<A>) -> bool,
    /// The session negotiated the family (judged only with a session).
    negotiated: bool,
    deferred: bool,
    /// The send path's verdict, with deferral as given.
    verdict: &'a VerdictFn<'a, A>,
}

impl DaemonState {
    /// Gives `peer` a new export configuration generation: it was defined,
    /// or its export policy changed.
    pub(super) fn bump_export_config(&mut self, peer: IpAddr) {
        self.export_config_generation += 1;
        self.export_config_generations
            .insert(peer, self.export_config_generation);
    }

    /// The scope a readback of `peer` is read under, or `None` if `peer` is
    /// not configured.
    pub(crate) fn export_key(&self, peer: IpAddr) -> Option<ExportKey> {
        let config_generation = *self.export_config_generations.get(&peer)?;
        Some(ExportKey {
            config_generation,
            session_generation: self.export_session(peer).map_or(0, |q| q.generation),
        })
    }

    /// `peer`'s Established session's outbound queue, if it has one.
    fn export_session(&self, peer: IpAddr) -> Option<&super::outbound_queue::PeerQueue> {
        self.outbound
            .get(&peer)
            .filter(|q| !q.closed && self.rib.peer_types.contains_key(&peer))
    }

    /// The scope message for `peer`, or `None` if it is not configured.
    pub(crate) fn export_scope(&self, peer: IpAddr) -> Option<proto::ExportScope> {
        let key = self.export_key(peer)?;
        let session = self.export_session(peer);
        let family = |negotiated: bool, deferred: bool, status: Option<EndOfRibStatus>| {
            proto::ExportFamilyScope {
                negotiated,
                selection_deferred: deferred,
                end_of_rib: end_of_rib_to_proto(status.unwrap_or(EndOfRibStatus::NotDue)) as i32,
            }
        };
        let depth = session
            .and_then(|_| self.update_senders.get(&peer))
            .map_or(0, |s| s.max_capacity() - s.capacity());
        Some(proto::ExportScope {
            peer_address: peer.to_string(),
            daemon_instance_id: self.instance_id.to_string(),
            config_generation: key.config_generation,
            established: session.is_some(),
            session_generation: key.session_generation,
            ipv4: Some(family(
                session.is_some() && self.ipv4_capable_peers.contains(&peer),
                self.selection_deferral.v4_deferred(),
                session.map(|q| q.v4.end_of_rib_status()),
            )),
            ipv6: Some(family(
                session.is_some() && self.ipv6_capable_peers.contains(&peer),
                self.selection_deferral.v6_deferred(),
                session.map(|q| q.v6.end_of_rib_status()),
            )),
            session_queue_depth: u32::try_from(depth).unwrap_or(u32::MAX),
        })
    }

    /// The export status of each of `prefixes` toward `peer`, in order, or
    /// `None` if `peer` is not configured. Reads only; see the module
    /// documentation.
    ///
    /// Reads at least one, then stops early once `budget` is spent.
    pub(crate) fn export_status(
        &self,
        peer: IpAddr,
        prefixes: &[AnyPrefix],
        budget: &mut HoldBudget,
    ) -> Option<Vec<proto::ExportStatus>> {
        self.export_config_generations.get(&peer)?;
        let session = self.export_session(peer);
        let rib = &*self.rib;
        let local_as = rib.local_as;
        let public_as = rib.confederation_id.unwrap_or(local_as);
        // The send path's peer type: the session's, else the configured one
        // (what the session will have, `on_established`).
        let peer_type = rib
            .peer_types
            .get(&peer)
            .or_else(|| self.peer_config_types.get(&peer))
            .copied()
            .unwrap_or(PeerType::External);
        // As `propagate_to_all_peers` and the walk take it.
        let local_next_hop = rib.own_next_hop_v4(&peer);
        let local_ipv6 = rib.own_next_hop_v6(&peer);
        let treatment_v4 = rib.next_hop_treatment_v4(&peer);
        let treatment_v6 = rib.next_hop_treatment_v6(&peer);

        let verdict_v4 =
            |nlri: Nlri<Ipv4Addr>, adj: &AdjRibOut<Ipv4Addr>, deferred: bool| match self
                .export_policies
                .get(&peer)
            {
                Some(policy) => export_verdict_v4(
                    nlri,
                    &rib.loc_rib,
                    adj,
                    &rib.rr_clients,
                    policy,
                    peer_type,
                    local_as,
                    public_as,
                    local_next_hop,
                    treatment_v4,
                    deferred,
                ),
                None => Verdict::Withheld(WithheldBy::Export(NotSent::Policy)),
            };
        let verdict_v6 =
            |nlri: Nlri<Ipv6Addr>, adj: &AdjRibOut<Ipv6Addr>, deferred: bool| match self
                .export_policies_v6
                .get(&peer)
            {
                Some(policy) => export_verdict_v6(
                    nlri,
                    &rib.loc_rib_v6,
                    adj,
                    &rib.rr_clients,
                    policy,
                    peer_type,
                    local_as,
                    public_as,
                    local_ipv6,
                    treatment_v6,
                    deferred,
                ),
                None => Verdict::Withheld(WithheldBy::Export(NotSent::Policy)),
            };
        let buffered_v4 = |nlri: &Nlri<Ipv4Addr>| {
            // Empty at every lock release (each write ends with a flush), so
            // this is a scan of nothing; looked at in case it is not.
            self.pending_decisions.get(&peer).is_some_and(|d| {
                d.iter()
                    .any(|d| d.nlri().is_some_and(|n| n.masked() == *nlri))
            })
        };
        let buffered_v6 = |nlri: &Nlri<Ipv6Addr>| {
            self.pending_decisions_v6.get(&peer).is_some_and(|d| {
                d.iter()
                    .any(|d| d.nlri().is_some_and(|n| n.masked() == *nlri))
            })
        };
        let v4 = FamilyView {
            loc_rib: &rib.loc_rib,
            oracle: &*self.oracle_v4,
            adj: self.adj_ribs_out.get(&peer),
            queue: session.map(|q| &q.v4),
            mrai: &self.mrai,
            buffered: &buffered_v4,
            negotiated: self.ipv4_capable_peers.contains(&peer),
            deferred: self.selection_deferral.v4_deferred(),
            verdict: &verdict_v4,
        };
        let v6 = FamilyView {
            loc_rib: &rib.loc_rib_v6,
            oracle: &*self.oracle_v6,
            adj: self.adj_ribs_out_v6.get(&peer),
            queue: session.map(|q| &q.v6),
            mrai: &self.mrai_v6,
            buffered: &buffered_v6,
            negotiated: self.ipv6_capable_peers.contains(&peer),
            deferred: self.selection_deferral.v6_deferred(),
            verdict: &verdict_v6,
        };
        let mut out = Vec::new();
        for prefix in prefixes {
            if !out.is_empty() && budget.spent() {
                break;
            }
            out.push(match *prefix {
                AnyPrefix::V4(nlri) => status(peer, nlri.masked(), &v4),
                AnyPrefix::V6(nlri) => status(peer, nlri.masked(), &v6),
            });
            budget.spend(1);
        }
        Some(out)
    }
}

/// One prefix's status toward `peer`. See the module documentation.
fn status<A: IpAddress>(
    peer: IpAddr,
    nlri: Nlri<A>,
    view: &FamilyView<'_, A>,
) -> proto::ExportStatus {
    use proto::{ExportDelivery as D, ExportEligibility as E, ExportPending as P};

    let mut out = proto::ExportStatus {
        prefix: nlri.to_string(),
        requested_next_hop_resolves: true,
        ..Default::default()
    };

    // Selection: the same for every peer.
    let local = PeerId::from(crate::LOCAL_ORIGIN_PEER);
    if let Some(best) = view.loc_rib.best(&nlri) {
        out.selected_next_hop = opt_next_hop_text(best.next_hop);
        match view.loc_rib.best_peer(&nlri) {
            Some(source) if source == local => {
                out.selected_source = proto::RouteSource::Originated as i32;
            }
            Some(source) => {
                out.selected_source = proto::RouteSource::Learned as i32;
                out.selected_peer = source.ip().to_string();
            }
            None => {}
        }
    }
    if let Some(originated) = view.loc_rib.candidate_of(&nlri, local) {
        out.originated = true;
        out.requested_next_hop = opt_next_hop_text(originated.next_hop);
        out.next_hop_requirement = if originated.next_hop_required() {
            proto::NextHopRequirement::Exact
        } else {
            proto::NextHopRequirement::ExportPolicy
        } as i32;
        if view.loc_rib.best_peer(&nlri) != Some(local) {
            out.requested_next_hop_resolves =
                ironbgp_rib::best_path::next_hop_resolves(originated, view.oracle);
        }
    }

    let Some(adj) = view.adj else {
        // Configured peers all have one; defensive.
        out.eligibility = E::Suppressed as i32;
        out.suppression = proto::ExportSuppression::ExportPolicy as i32;
        out.delivery = D::Pending as i32;
        out.pending = P::NoSession as i32;
        return out;
    };

    // Desired: the send path's verdict, as if the family were not deferred.
    let verdict = (view.verdict)(nlri, adj, false);
    #[cfg(test)]
    let verdict = match verdict {
        Verdict::Withheld(_) if mutant(Mutant::ReadbackIgnoresSuppression) => {
            match adj.get(&nlri).or_else(|| view.loc_rib.best(&nlri).cloned()) {
                Some(route) => Verdict::Send(route),
                None => verdict,
            }
        }
        Verdict::Withheld(WithheldBy::NoRoute) => verdict,
        Verdict::Withheld(_) if mutant(Mutant::ReadbackReasonIsPolicy) => {
            Verdict::Withheld(WithheldBy::Export(NotSent::Policy))
        }
        _ => verdict,
    };
    let suppression = match (&view.queue, view.negotiated) {
        (Some(_), false) => Some(proto::ExportSuppression::FamilyNotNegotiated),
        _ => match &verdict {
            Verdict::Send(route) => {
                out.export_next_hop = opt_next_hop_text(route.next_hop);
                None
            }
            Verdict::Withheld(why) => {
                if let WithheldBy::Export(NotSent::NextHopRequired { instead }) = why {
                    out.export_next_hop = opt_next_hop_text(*instead);
                }
                Some(suppression_to_proto(*why))
            }
        },
    };
    match suppression {
        None => out.eligibility = E::Eligible as i32,
        Some(why) => {
            out.eligibility = E::Suppressed as i32;
            out.suppression = why as i32;
        }
    }

    // Delivery.
    let Some(queue) = view.queue else {
        #[cfg(test)]
        if mutant(Mutant::ReadbackIgnoresSession) {
            // The defect: a peer with no session read from its Adj-RIB-Out.
            out.delivery = if adj.contains(&nlri) {
                D::Sent
            } else {
                D::NotAdvertised
            } as i32;
            return out;
        }
        out.delivery = D::Pending as i32;
        out.pending = P::NoSession as i32;
        return out;
    };
    if !view.negotiated {
        // Nothing of the family is ever sent on this session.
        out.delivery = D::NotAdvertised as i32;
        return out;
    }
    let held = adj.get(&nlri);
    let held = held.as_ref();
    out.outbound_next_hop = held
        .map(|r| opt_next_hop_text(r.next_hop))
        .unwrap_or_default();
    if view.deferred {
        out.delivery = D::Pending as i32;
        out.pending = P::SelectionDeferred as i32;
        return out;
    }
    let queued = |out: &mut proto::ExportStatus, stage: proto::ExportQueue, announce: bool| {
        out.delivery = D::Queued as i32;
        out.queue = stage as i32;
        out.queued_action = if announce {
            proto::ExportAction::Announce
        } else {
            proto::ExportAction::Withdraw
        } as i32;
    };
    #[cfg(test)]
    if mutant(Mutant::ReadbackIgnoresQueue) {
        out.delivery = if held.is_some() {
            D::Sent
        } else {
            D::NotAdvertised
        } as i32;
        return out;
    }
    // The order the stages drain in: MRAI releases into the coalescing
    // buffer, which the pump marks into `changes`. A destination MRAI holds
    // is propagated again when its interval ends (`flush_mrai_pending`):
    // owed only if that propagation, the verdict against what the
    // Adj-RIB-Out holds, would announce. A route suppressed since is not
    // announced then (found by the model test: MRAI keeps the destination
    // when a later decision changes nothing).
    if view.mrai.is_pending(peer, &nlri)
        && verdict_kind(&verdict, held) == crate::outbound::DecisionKind::Announce
    {
        queued(&mut out, proto::ExportQueue::Mrai, true);
        return out;
    }
    if (view.buffered)(&nlri) {
        queued(&mut out, proto::ExportQueue::Coalescing, held.is_some());
        return out;
    }
    // The first pass that will visit the prefix and owe the peer an UPDATE
    // for it, by the walk's rule on the verdict it would apply. A walk under
    // way that owes nothing does not excuse a follow-up behind it (a
    // ROUTE-REFRESH re-sends what the peer holds).
    let send = matches!(verdict, Verdict::Send(_));
    let revisit = queue.revisits(&nlri).find(|&r| {
        let (Revisit::Walk(mode) | Revisit::FollowUp(mode)) = r;
        let was_held = mode != WalkMode::Initial && held.is_some();
        visit_owes(mode, was_held, verdict_kind(&verdict, held), send)
    });
    match (queue.pending_entry(&nlri), revisit) {
        // The pump builds the UPDATE from the Adj-RIB-Out when it sends: the
        // route it holds, else a withdrawal if the peer may hold one, else
        // nothing (`pump_family`). A pass that will visit the prefix after
        // makes it what the verdict says: that is what the peer ends with.
        (Some((work, entry)), _) if held.is_some() || entry.was_advertised || revisit.is_some() => {
            let stage = match work {
                Work::Walk => proto::ExportQueue::Walked,
                Work::Later => proto::ExportQueue::Changes,
            };
            let announce = if revisit.is_some() {
                send
            } else {
                held.is_some()
            };
            queued(&mut out, stage, announce);
            if let Some(Revisit::Walk(mode) | Revisit::FollowUp(mode)) = revisit {
                out.walk = walk_to_proto(mode) as i32;
            }
            return out;
        }
        (_, Some(revisit)) => {
            let (stage, mode) = match revisit {
                Revisit::Walk(mode) => (proto::ExportQueue::Walk, mode),
                Revisit::FollowUp(mode) => (proto::ExportQueue::FollowUp, mode),
            };
            queued(&mut out, stage, send);
            out.walk = walk_to_proto(mode) as i32;
            return out;
        }
        _ => {}
    }
    out.delivery = if held.is_some() {
        D::Sent
    } else {
        D::NotAdvertised
    } as i32;
    out
}

fn suppression_to_proto(why: WithheldBy) -> proto::ExportSuppression {
    use proto::ExportSuppression as S;
    match why {
        // Not asked for: eligibility is judged as if the gate were open.
        WithheldBy::Deferred | WithheldBy::NoRoute => S::NoSelectedRoute,
        WithheldBy::SourcePeer => S::SourcePeer,
        WithheldBy::Reflection => S::Reflection,
        WithheldBy::NoLocalIpv6 => S::NoLocalIpv6,
        WithheldBy::Export(NotSent::Policy | NotSent::OtcMemberAs { .. }) => S::ExportPolicy,
        WithheldBy::Export(NotSent::PeersOwnAddress) => S::PeersOwnAddress,
        WithheldBy::Export(NotSent::NextHopRequired { .. }) => S::NextHopRequired,
        WithheldBy::Export(NotSent::NoNextHop) => S::NoNextHop,
        WithheldBy::OriginatorUnknown => S::OriginatorUnknown,
        WithheldBy::IbgpSplitHorizon => S::IbgpSplitHorizon,
    }
}

fn walk_to_proto(mode: WalkMode) -> proto::ExportWalk {
    match mode {
        WalkMode::Initial => proto::ExportWalk::Initial,
        WalkMode::Reevaluate => proto::ExportWalk::Reevaluate,
        WalkMode::Refresh => proto::ExportWalk::Refresh,
    }
}

fn end_of_rib_to_proto(status: EndOfRibStatus) -> proto::EndOfRibStatus {
    use proto::EndOfRibStatus as S;
    match status {
        EndOfRibStatus::NotDue => S::NotDue,
        EndOfRibStatus::AwaitingReplay => S::AwaitingReplay,
        EndOfRibStatus::ReplayBarrier => S::ReplayBarrier,
        EndOfRibStatus::InitialUpdate => S::InitialUpdate,
        EndOfRibStatus::Ready => S::Ready,
        EndOfRibStatus::Sent => S::Sent,
    }
}

/// Why a readback is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadRefused {
    /// No peer with that address is configured.
    UnknownPeer,
    /// The caller's `expect_*_generation` is not the peer's now.
    NotExpected { now: ExportKey },
    /// The scope changed between two chunks of one request.
    Changed { first: ExportKey, now: ExportKey },
}

/// One `GetExportStatus` request, read a chunk per hold of the shared lock.
/// Every chunk must be of the scope the first was, and of the one the caller
/// expects, or the whole read is refused: a response never mixes two
/// sessions or two configurations.
pub(crate) struct ExportRead {
    peer: IpAddr,
    prefixes: Vec<AnyPrefix>,
    expect_config: Option<u64>,
    expect_session: Option<u64>,
    key: Option<ExportKey>,
    scope: Option<proto::ExportScope>,
    statuses: Vec<proto::ExportStatus>,
}

impl ExportRead {
    pub(crate) fn new(
        peer: IpAddr,
        prefixes: Vec<AnyPrefix>,
        expect_config: Option<u64>,
        expect_session: Option<u64>,
    ) -> Self {
        Self {
            peer,
            statuses: Vec::with_capacity(prefixes.len()),
            prefixes,
            expect_config,
            expect_session,
            key: None,
            scope: None,
        }
    }

    /// Reads the next `chunk` prefixes from `state`. Returns whether any are
    /// left.
    ///
    /// # Errors
    ///
    /// [`ReadRefused`]: the read must be answered with an error.
    pub(crate) fn step(
        &mut self,
        state: &DaemonState,
        hold: HoldLimits,
    ) -> Result<bool, ReadRefused> {
        let now = state
            .export_key(self.peer)
            .ok_or(ReadRefused::UnknownPeer)?;
        if self
            .expect_config
            .is_some_and(|c| c != now.config_generation)
            || self
                .expect_session
                .is_some_and(|s| s != now.session_generation)
        {
            return Err(ReadRefused::NotExpected { now });
        }
        #[cfg(test)]
        let now = match self.key {
            Some(first) if mutant(Mutant::ReadbackIgnoresScopeChange) => first,
            _ => now,
        };
        match self.key {
            Some(first) if first != now => return Err(ReadRefused::Changed { first, now }),
            Some(_) => {}
            None => self.key = Some(now),
        }
        let done = self.statuses.len();
        let read = state
            .export_status(
                self.peer,
                &self.prefixes[done..],
                &mut HoldBudget::new(hold),
            )
            .ok_or(ReadRefused::UnknownPeer)?;
        self.statuses.extend(read);
        self.scope = state.export_scope(self.peer);
        Ok(self.statuses.len() < self.prefixes.len())
    }

    /// The response, once [`step`](Self::step) has returned `false`.
    pub(crate) fn finish(self) -> proto::GetExportStatusResponse {
        debug_assert_eq!(self.statuses.len(), self.prefixes.len());
        proto::GetExportStatusResponse {
            scope: self.scope,
            statuses: self.statuses,
        }
    }
}
