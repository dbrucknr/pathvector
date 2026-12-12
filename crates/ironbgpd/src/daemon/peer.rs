// daemon/peer.rs — Peer lifecycle: add, remove, establish, terminate; session listener and command processor.
use super::gr_local::SessionHistory;
use super::gr_rules::{PeerGracefulRestart, StaleRoutes, stale_routes_on_reestablishment};
use super::peering::{import_policy_pair, retire_off_lock};
use super::replay;
use super::startup_gate::ReplayOutcome;
#[allow(clippy::wildcard_imports)]
use super::*;
use ironbgp_session::transport::SESSION_LOG_TARGET;

impl DaemonState {
    pub(crate) fn add_peer(
        &mut self,
        peer: &config::PeerConfig,
        update_sender: mpsc::Sender<UpdateMessage>,
    ) -> bool {
        if self.adj_ribs_in.contains_key(&peer.address) {
            return false;
        }

        let local_as = self.rib.local_as;
        let is_ebgp = peer.remote_as != local_as;
        let confed_member = peer.confederation_member && self.rib.confederation_id.is_some();
        let pt = config_peer_type(local_as, peer.remote_as, confed_member);
        let peer_id = PeerId::from(peer.address);

        let (adj_out, adj_out_v6) =
            make_adj_ribs_out_pair(peer_id, pt, self.rib.reflector_cluster_id());

        self.adj_ribs_in
            .insert(peer.address, AdjRibIn::new(peer_id));
        self.adj_ribs_in_v6
            .insert(peer.address, AdjRibIn::new(peer_id));
        self.adj_ribs_out.insert(peer.address, adj_out);
        self.adj_ribs_out_v6.insert(peer.address, adj_out_v6);
        self.peer_config_types.insert(peer.address, pt);

        let mut export_policy = Policy::new(resolve_export_default(peer.export_default, is_ebgp));
        // No separate `export_default_v6` knob — see the matching comment in
        // `DaemonState::new`.
        let mut export_policy_v6 =
            Policy::new(resolve_export_default(peer.export_default, is_ebgp));
        let resolved_role: Option<Role> = effective_role(peer, local_as).inspect(|&role| {
            install_otc_export_term(&mut export_policy, role, Asn::new(local_as));
            install_otc_export_term(&mut export_policy_v6, role, Asn::new(local_as));
        });
        self.blackhole_sessions
            .insert(peer.address, peer_blackhole(peer, resolved_role));
        self.set_stale_route_time(peer.address, peer.stale_route_time);
        let (import_policy, import_policy_v6) =
            import_policy_pair(peer, local_as, resolved_role, self.rov_reject.as_ref());
        self.import_policies.insert(peer.address, import_policy);
        self.import_policies_v6
            .insert(peer.address, import_policy_v6);
        self.export_policies.insert(peer.address, export_policy);
        self.export_policies_v6
            .insert(peer.address, export_policy_v6);
        self.bump_export_config(peer.address);
        self.update_senders.insert(peer.address, update_sender);
        if let Some(msg) = peer.shutdown_message.clone() {
            self.shutdown_messages.insert(peer.address, msg);
        }
        if let Some(limit) = peer.max_prefixes_v4 {
            self.peer_max_prefixes_v4.insert(peer.address, limit);
        }
        if let Some(limit) = peer.max_prefixes_v6 {
            self.peer_max_prefixes_v6.insert(peer.address, limit);
        }
        if let Some(restart) = peer.max_prefixes_restart.filter(|&r| r > 0) {
            self.peer_max_prefixes_restart.insert(peer.address, restart);
        }
        self.prefix_restarts.configure(peer);
        self.session_peers.insert(peer.address, peer.clone());
        let rib = Arc::make_mut(&mut self.rib);
        rib.peer_remote_as.insert(peer.address, peer.remote_as);
        if peer.next_hop_self {
            rib.next_hop_self_peers.insert(peer.address);
        }
        if let Some(settings) = originated_next_hops(peer) {
            rib.originated_next_hop.insert(peer.address, settings);
        }
        if let Some(role) = resolved_role {
            rib.peer_roles.insert(peer.address, role);
        }
        true
    }

    /// Records that `peer_ip`'s session task has died while the peer stays
    /// configured. Health reports it as degraded until
    /// [`clear_dead_session`](Self::clear_dead_session): the replacement's
    /// `Established`, or the peer's removal (ADR-032).
    pub(crate) fn record_dead_session(&mut self, peer_ip: IpAddr) {
        crate::metrics::on_task_failure(crate::supervision::Task::PeerSession);
        self.dead_sessions.send_modify(|dead| {
            dead.insert(peer_ip);
        });
    }

    /// The peer no longer has a dead session task: it was removed, or its
    /// replacement session is Established.
    pub(crate) fn clear_dead_session(&mut self, peer_ip: IpAddr) {
        self.dead_sessions
            .send_if_modified(|dead| dead.remove(&peer_ip));
    }

    /// Removes all per-peer state for a dynamically removed peer.
    ///
    /// Returns `true` if the peer existed and was removed, `false` if it was
    /// not found.  Callers must also send `SessionCommand::HardStop` to the
    /// peer's session handle and update the BGP listener map.
    pub(crate) fn remove_peer(&mut self, peer_ip: IpAddr) -> bool {
        if !self.adj_ribs_in.contains_key(&peer_ip) {
            return false;
        }
        self.clear_dead_session(peer_ip);
        self.session_restarts.remove(peer_ip);
        self.session_peers.remove(&peer_ip);
        self.adj_ribs_in.remove(&peer_ip);
        self.adj_ribs_in_v6.remove(&peer_ip);
        self.adj_ribs_out.remove(&peer_ip);
        self.adj_ribs_out_v6.remove(&peer_ip);
        self.peer_config_types.remove(&peer_ip);
        // Normally `on_terminated` has already released the peer's null routes;
        // this only matters if the peer is removed with claims still held.
        self.release_peer_blackholes(peer_ip);
        self.import_policies.remove(&peer_ip);
        self.import_policies_v6.remove(&peer_ip);
        self.blackhole_sessions.remove(&peer_ip);
        self.export_policies.remove(&peer_ip);
        self.export_policies_v6.remove(&peer_ip);
        self.export_config_generations.remove(&peer_ip);
        self.update_senders.remove(&peer_ip);
        self.negotiated_max_len.remove(&peer_ip);
        self.ipv4_capable_peers.remove(&peer_ip);
        self.ipv6_capable_peers.remove(&peer_ip);
        self.unnegotiated_log.forget(peer_ip);
        #[cfg(test)]
        let keep = super::mutants::active(super::mutants::Mutant::RibGaugesKeptOnRemoval);
        #[cfg(not(test))]
        let keep = false;
        if !keep {
            self.rib_gauges.remove(&peer_ip);
        }
        self.four_byte_peers.remove(&peer_ip);
        self.route_refresh_peers.remove(&peer_ip);
        self.stale_route_times.remove(&peer_ip);
        self.rib_mut().gr_capable_peers.remove(&peer_ip);
        self.rib_mut().gr_advertised_peers.remove(&peer_ip);
        self.rib_mut().gr_peer_restarting.remove(&peer_ip);
        self.gr.remove_peer(peer_ip);
        retire_off_lock(self.mrai.remove_peer(peer_ip));
        retire_off_lock(self.mrai_v6.remove_peer(peer_ip));
        self.pending_decisions.remove(&peer_ip);
        self.pending_decisions_v6.remove(&peer_ip);
        self.end_peer_queue(peer_ip);
        self.shutdown_messages.remove(&peer_ip);
        self.peer_max_prefixes_v4.remove(&peer_ip);
        self.peer_max_prefixes_v6.remove(&peer_ip);
        self.peer_max_prefixes_restart.remove(&peer_ip);
        self.max_prefix_idle.remove(&peer_ip);
        self.max_prefix_latched.remove(&peer_ip);
        self.prefix_restarts.remove(peer_ip);
        self.closing.forget(peer_ip);
        let rib = Arc::make_mut(&mut self.rib);
        rib.peer_remote_as.remove(&peer_ip);
        rib.peer_types.remove(&peer_ip);
        rib.established_at.remove(&peer_ip);
        rib.hold_times.remove(&peer_ip);
        rib.prefixes_received.remove(&peer_ip);
        rib.prefixes_advertised.remove(&peer_ip);
        rib.local_addrs.remove(&peer_ip);
        rib.peer_bgp_ids.remove(&peer_ip);
        rib.next_hop_self_peers.remove(&peer_ip);
        rib.originated_next_hop.remove(&peer_ip);
        rib.peer_roles.remove(&peer_ip);
        rib.negotiated_roles.remove(&peer_ip);
        // RFC 4724 §4.1: a permanently-removed peer can no longer block
        // release — unlike ordinary disconnect-with-reconnect-expected
        // (`on_terminated`), this peer has left the configured set entirely.
        self.recompute_selection_deferral();
        // Nor can it keep the originated-route store unconfirmed (#501).
        self.confirm_store_if_every_peer_was_told();
        true
    }

    /// Replaces both next-hop oracles once `KernelFib` is initialised.
    // Called only in Linux production code; tests call it on all platforms.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn set_oracles(
        &mut self,
        v4: impl NextHopOracle + Send + Sync + 'static,
        v6: impl NextHopOracle + Send + Sync + 'static,
    ) {
        self.oracle_v4 = Arc::new(v4);
        self.oracle_v6 = Arc::new(v6);
    }

    // ── LocRib mutation wrappers ──────────────────────────────────────────────
    //
    // These clone the oracle Arc before calling rib_mut() so the borrow checker
    // sees two independent borrows of `self` (oracle_v4 vs rib) rather than one
    // mutable borrow of the entire struct.

    /// Syncs the derived `prefixes_received` count for `peer_ip` from the
    /// current `adj_ribs_in` length, and the Adj-RIB-In gauge with it.
    ///
    /// The gauge is set here, with the count, so that every path that
    /// changes the count (an UPDATE, a stale-route sweep, a management call)
    /// also updates the gauge (#459). O(1): called per peer per change, never
    /// per route.
    pub(crate) fn sync_received(&mut self, peer_ip: IpAddr) {
        let v4 = self.adj_ribs_in.get(&peer_ip).map_or(0, AdjRibIn::len);
        let v6 = self.adj_ribs_in_v6.get(&peer_ip).map_or(0, AdjRibIn::len);
        self.rib_mut().prefixes_received.insert(peer_ip, v4 + v6);
        match self.rib_gauges(peer_ip) {
            Some(gauges) => gauges.set_adj_rib_in(v4 + v6),
            None => crate::metrics::set_adj_rib_in(peer_ip, v4 + v6),
        }
    }

    /// `peer_ip`'s Adj-RIB gauges, made now if this is its first count; none
    /// for an address that is not a configured peer, so the handles kept are
    /// bounded by the peers (#522).
    fn rib_gauges(&mut self, peer_ip: IpAddr) -> Option<&crate::metrics::PeerRibGauges> {
        if !self.adj_ribs_in.contains_key(&peer_ip) {
            return None;
        }
        Some(
            self.rib_gauges
                .entry(peer_ip)
                .or_insert_with(|| crate::metrics::PeerRibGauges::new(peer_ip)),
        )
    }

    /// Syncs the derived `prefixes_advertised` count for `peer_ip` from the
    /// current `adj_ribs_out` length, and the Adj-RIB-Out gauge with it.
    ///
    /// As in [`sync_received`](Self::sync_received): the gauge and the count
    /// the management API reports change together, whichever path changed
    /// what the peer has been sent: the event loop, the outbound pump,
    /// origination or a policy change (#459).
    pub(super) fn sync_advertised(&mut self, peer_ip: IpAddr) {
        let v4 = self.adj_ribs_out.get(&peer_ip).map_or(0, AdjRibOut::len);
        let v6 = self.adj_ribs_out_v6.get(&peer_ip).map_or(0, AdjRibOut::len);
        self.rib_mut().prefixes_advertised.insert(peer_ip, v4 + v6);
        match self.rib_gauges(peer_ip) {
            Some(gauges) => gauges.set_adj_rib_out(v4 + v6),
            None => crate::metrics::set_adj_rib_out(peer_ip, v4 + v6),
        }
    }

    /// Whether a max-prefix CEASE is keeping this peer's session down, either
    /// until its restart time or until an operator acts.
    pub(super) fn is_max_prefix_held(&self, peer_ip: IpAddr) -> bool {
        self.max_prefix_idle.contains_key(&peer_ip) || self.max_prefix_latched.contains(&peer_ip)
    }

    /// Makes `updates` the queue for `peer_ip`'s UPDATEs: that of the session
    /// whose `Established` is being handled, and of no other (see
    /// [`UpdateSender`](ironbgp_session::transport::UpdateSender)). Until
    /// then, the queue of the session before it, which is closed once that
    /// session has ended, so nothing meant for it reaches its replacement
    /// (#373). `None` (a test double with no queue) keeps the queue in place.
    pub(crate) fn adopt_update_queue(
        &mut self,
        peer_ip: IpAddr,
        updates: Option<ironbgp_session::transport::UpdateSender>,
    ) {
        if let Some(updates) = updates
            && let Some(slot) = self.update_senders.get_mut(&peer_ip)
        {
            *slot = updates.0;
        }
    }

    /// Confirms an originated-route store this start did not believe, once
    /// every configured peer has had a session with this process (#501,
    /// ADR-073).
    ///
    /// Such a store holds none of the routes an earlier process originated,
    /// and a peer that has not had a session since may still retain them as
    /// stale. A session with this process began with an OPEN whose F bit was
    /// clear (`store_awaits_confirmation` is set only then), and RFC 4724
    /// §4.2 has the peer, on such an OPEN, "immediately remove all the stale
    /// routes from the peer that it is retaining". Established means the peer
    /// answered that OPEN. Once every peer has, no peer holds a route from
    /// before this process, and the store holds every route this process
    /// originated: a later start may believe it.
    ///
    /// A peer being removed is not waited for; nor can a peer this process
    /// was never configured with be. Either keeps what it retained for no
    /// longer than the Restart Time it was given (RFC 4724 §4.2). So this is
    /// checked again when a peer leaves the awaited set (`RemovePeer`, and
    /// the removal at `Retired`), not only when one is Established.
    pub(super) fn confirm_store_if_every_peer_was_told(&mut self) {
        if !self.store_awaits_confirmation {
            return;
        }
        let every_peer_told = self
            .session_peers
            .keys()
            .filter(|peer| !self.pending_removal.contains(peer))
            .all(|&peer| {
                self.established_peers.history(peer) == SessionHistory::EstablishedSinceStart
            });
        if !every_peer_told {
            return;
        }
        self.store_awaits_confirmation = false;
        if let Some(store) = self.originated_store.clone() {
            tokio::spawn(async move { store.confirm().await });
        }
    }

    /// Called when a BGP session reaches Established.
    ///
    /// Records the negotiated peer type, resets the peer's `AdjRibOut` to a
    /// clean slate, and performs a full-table dump of the current best routes
    /// subject to export policy.
    #[allow(clippy::similar_names)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_established(
        &mut self,
        peer_ip: IpAddr,
        peer_bgp_id: Ipv4Addr,
        peer_type: PeerType,
        peer_as: u32,
        hold_time: u16,
        peer_capabilities: &[Capability],
        local_addr: Option<IpAddr>,
    ) {
        let peer_id = PeerId::from(peer_ip);
        self.closing.forget(peer_ip);
        // From here on our OPENs to this peer may claim preserved forwarding.
        self.established_peers.record(peer_ip);
        self.confirm_store_if_every_peer_was_told();
        // A replacement for a dead session task has recovered (ADR-032).
        self.clear_dead_session(peer_ip);

        // RFC 4724 §3: the capability this session's OPEN carried, if any.
        let peer_gr = PeerGracefulRestart::from_capabilities(peer_capabilities);

        // RFC 4724 §4.2 — GR re-establishment: if we were holding stale routes
        // from this peer, cancel the deadline and settle them by the newly
        // received capability. Ahead of the initial table dump below, so that
        // no peer is sent a best path that is about to be removed.
        let gr_verdict = self.gr.deadlines.remove(&peer_ip).map(|_| {
            let verdict = stale_routes_on_reestablishment(peer_gr);
            self.apply_stale_route_verdict(peer_ip, verdict);
            verdict
        });

        // Update snapshot fields.
        {
            let rib = self.rib_mut();
            // Clear any stale EOR state from a previous session (RFC 4724 §2).
            rib.eor_received.remove(&peer_ip);
            rib.eor_received_v6.remove(&peer_ip);
            rib.peer_types.insert(peer_ip, peer_type);
            rib.peer_bgp_ids.insert(peer_ip, peer_bgp_id);
            rib.established_at
                .insert(peer_ip, std::time::Instant::now());
            rib.hold_times.insert(peer_ip, hold_time);
            if let Some(addr) = local_addr {
                rib.local_addrs.insert(peer_ip, addr);
            }
        }
        if let Some(IpAddr::V4(addr)) = local_addr {
            self.gr.retained_local_v4.insert(peer_ip, addr);
        }

        // Record negotiated message size limit for NLRI batching.
        // RFC 8654 §4: what may be sent follows the peer's advertisement.
        let max_len = MessageSizeLimit::advertised_by(peer_capabilities).octets();
        self.negotiated_max_len.insert(peer_ip, max_len);

        let (new_aro, new_aro_v6) =
            make_adj_ribs_out_pair(peer_id, peer_type, self.rib.reflector_cluster_id());
        if let Some(aro) = self.adj_ribs_out.get_mut(&peer_ip) {
            retire_off_lock(std::mem::replace(aro, new_aro));
        }
        // What this session is owed starts empty, as its peer's table does.
        self.start_peer_queue(peer_ip);
        // Reset v6 AdjRibIn only when NOT holding stale v6 routes for this peer.
        // In GR re-establishment with v6, the stale routes stay until EOR prune.
        if gr_verdict.is_none_or(|v| v.ipv6_unicast == StaleRoutes::Remove) {
            self.adj_ribs_in_v6.insert(peer_ip, AdjRibIn::new(peer_id));
        }
        // Freed off the lock, as IPv4's above: on Graceful Restart
        // re-establishment the old table is full, and a 3M-route IPv6 one
        // takes about 250 ms to free.
        if let Some(old) = self.adj_ribs_out_v6.insert(peer_ip, new_aro_v6) {
            retire_off_lock(old);
        }

        // O(1): counting `best_routes()` walked the whole table under the
        // lock on every Established (#281).
        let rib_prefixes = self.rib.loc_rib.best_len() + self.rib.loc_rib_v6.best_len();

        if !self.export_policies.contains_key(&peer_ip) {
            tracing::error!(peer = %peer_ip, "export_policies missing peer — skipping Established event");
            return;
        }
        if !self.adj_ribs_out.contains_key(&peer_ip) {
            tracing::error!(peer = %peer_ip, "adj_ribs_out missing peer — skipping Established event");
            return;
        }
        if !self.update_senders.contains_key(&peer_ip) {
            tracing::error!(peer = %peer_ip, "update_senders missing peer — skipping Established event");
            return;
        }

        // RFC 6793: track whether this peer supports 4-byte ASNs.
        let peer_four_byte = peer_capabilities
            .iter()
            .any(|c| matches!(c, Capability::FourByteAsn(_)));
        if peer_four_byte {
            self.four_byte_peers.insert(peer_ip);
        } else {
            self.four_byte_peers.remove(&peer_ip);
        }

        // RFC 9234: extract the peer's negotiated BGP Role, if any, for later
        // gRPC/CLI visibility. Role-pair compatibility was already enforced by
        // the FSM's `validate_open` before the session could reach Established
        // — this is read-only bookkeeping, not a second enforcement point.
        // The actual `rib_mut()` write is deferred until after `update_tx` is
        // fully consumed below, matching `peer_gr_time`'s handling.
        let peer_role = peer_capabilities.iter().find_map(|c| match c {
            Capability::Role(r) => Some(*r),
            _ => None,
        });

        // RFC 2918: track whether this peer negotiated Route Refresh.
        // Both sides must advertise the capability for ROUTE-REFRESH to be valid.
        let peer_route_refresh = peer_capabilities.contains(&Capability::RouteRefresh)
            && self.config_capabilities.contains(&Capability::RouteRefresh);
        if peer_route_refresh {
            self.route_refresh_peers.insert(peer_ip);
        } else {
            self.route_refresh_peers.remove(&peer_ip);
        }

        // RFC 4724 §3: a zero Restart Time means the peer does not take part
        // in stale-route retention (capability present for End-of-RIB only),
        // but it did still advertise the capability, which matters for the
        // §4.1 Restarting-Speaker wait-set below.
        let peer_gr_time = peer_gr.and_then(PeerGracefulRestart::restart_time);

        // Full-table dump for IPv6 — only for peers that negotiated IPv6 unicast
        // (RFC 4760): sending MP_REACH_NLRI to a peer that did not advertise the
        // Multi-Protocol capability for IPv6 unicast violates the capability
        // negotiation contract and the peer would silently discard the routes.
        let peer_supports_ipv6 =
            peer_capabilities.contains(&Capability::MultiProtocol(AfiSafi::IPV6_UNICAST));
        if peer_supports_ipv6 {
            self.ipv6_capable_peers.insert(peer_ip);
        } else {
            self.ipv6_capable_peers.remove(&peer_ip);
        }
        // Likewise IPv4 unicast (RFC 4760 §8, ADR-055): no IPv4 UPDATE and no
        // IPv4 End-of-RIB to a peer whose Multiprotocol capabilities omit <1, 1>.
        if capabilities::negotiates_ipv4_unicast(peer_capabilities) {
            self.ipv4_capable_peers.insert(peer_ip);
        } else {
            self.ipv4_capable_peers.remove(&peer_ip);
        }
        self.report_own_next_hops(peer_ip, peer_supports_ipv6);
        // Both sets also decide which received routes are applied (ADR-057);
        // a new session logs its own first discard.
        self.unnegotiated_log.forget(peer_ip);

        // RFC 4724 §4.1: each family's initial dump is independently gated
        // by the Restarting-Speaker selection-deferral state. A deferred
        // family is skipped entirely here (AdjRibOut left untouched, no EOR
        // sent) — `recompute_selection_deferral` performs the equivalent
        // dump once that family's gate opens, whether that peer is still
        // connected then or not. The two paths are temporally exclusive: a
        // peer can only be Established during the deferral window by having
        // connected during it, so it is dumped by exactly one path.
        if !self.selection_deferral.v4_deferred() {
            self.dump_family_v4(peer_ip);
        }
        if !self.selection_deferral.v6_deferred() {
            self.dump_family_v6(peer_ip);
        }

        // RFC 4724: update gr_capable_peers from the peer's advertised capability.
        let we_advertise_gr: bool = self.config_capabilities.iter().any(
            |c| matches!(c, Capability::GracefulRestart { restart_time, .. } if *restart_time > 0),
        );
        {
            let rib = self.rib_mut();
            if let Some(t) = peer_gr_time {
                rib.gr_capable_peers.insert(peer_ip, t);
            } else {
                rib.gr_capable_peers.remove(&peer_ip);
            }
            if peer_gr.is_some() {
                rib.gr_advertised_peers.insert(peer_ip);
            } else {
                rib.gr_advertised_peers.remove(&peer_ip);
            }
            if peer_gr.is_some_and(PeerGracefulRestart::restarting) {
                rib.gr_peer_restarting.insert(peer_ip);
            } else {
                rib.gr_peer_restarting.remove(&peer_ip);
            }
            if let Some(role) = peer_role {
                rib.negotiated_roles.insert(peer_ip, role);
            } else {
                rib.negotiated_roles.remove(&peer_ip);
            }
        }
        if let Some(gr) = peer_gr.filter(|gr| gr.restart_time().is_some()) {
            self.gr.peer_families.insert(peer_ip, gr.families());
        } else {
            self.gr.peer_families.remove(&peer_ip);
        }
        // Whatever the peer's Restart Time: that one is for retaining its
        // routes. It retains ours by the "N" bit alone (RFC 8538 §4).
        if peer_gr.is_some_and(PeerGracefulRestart::notification) {
            self.gr.notification_capable_peers.insert(peer_ip);
        } else {
            self.gr.notification_capable_peers.remove(&peer_ip);
        }

        // RFC 4724 §4.1: this peer's establishment (EOR receipt for either
        // family is still to come, but its GR/role/restarting-state
        // bookkeeping above is now final) may satisfy the wait-set, or a
        // peer that will never send EOR (not GR-capable) should stop
        // blocking release immediately rather than waiting for the deadline.
        self.recompute_selection_deferral();

        if peer_gr_time.is_none() && we_advertise_gr {
            tracing::warn!(
                peer = %peer_ip,
                "peer does not support RFC 4724 GracefulRestart (restart_time = 0); \
                 our routes will be withdrawn immediately on session loss"
            );
        }

        let _ = self.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Changed as i32,
            peer: None, // gRPC handler builds PeerState from snapshot
        });

        // The session-up line (ADR-079).
        tracing::info!(
            target: SESSION_LOG_TARGET,
            peer = %peer_ip,
            peer_as,
            peer_bgp_id = %peer_bgp_id,
            local_address = local_addr.map(tracing::field::display),
            hold_time,
            peer_type = %peer_type,
            rib_prefixes,
            "session established"
        );
    }

    /// Releases every blackhole `peer_ip` holds, in both families, and
    /// programs the resulting null-route withdrawals.
    pub(super) fn release_peer_blackholes(&mut self, peer_ip: IpAddr) {
        let peer = PeerId::from(peer_ip);
        let v4 = self.blackholes.v4.release_peer(peer);
        self.program_fib_v4(RibEffects {
            best: Vec::new(),
            blackhole: v4,
        });
        let v6 = self.blackholes.v6.release_peer(peer);
        self.program_fib_v6(RibEffects {
            best: Vec::new(),
            blackhole: v6,
        });
    }

    /// Removes everything `peer_ip` contributed to the IPv4 tables — the
    /// Adj-RIB-In, its Loc-RIB candidates and its blackhole claims — programs
    /// the FIB, and propagates the changes to the other peers. Used for an
    /// address family a Graceful Restart peer did not advertise, or did not
    /// preserve across its restart.
    pub(super) fn flush_family_v4(&mut self, peer_ip: IpAddr) {
        let nlris: Vec<Nlri<Ipv4Addr>> = self
            .adj_ribs_in
            .get_mut(&peer_ip)
            .map(|ari| {
                let held = ari.routes().map(|(n, _)| *n).collect();
                retire_off_lock(ari.clear());
                held
            })
            .unwrap_or_default();
        self.gr.stop_stale_timer_v4(peer_ip);
        let oracle = Arc::clone(&self.oracle_v4);
        let effects = retire_routes(
            PeerId::from(peer_ip),
            nlris.iter().copied(),
            None,
            &mut Arc::make_mut(&mut self.rib).loc_rib,
            &mut self.blackholes.v4,
            &*oracle,
        );
        self.program_fib_v4(effects);
        self.repropagate_peer_prefixes_v4(peer_ip, &nlris);
        self.emit_route_events(&nlris);
    }

    /// IPv6 counterpart of [`flush_family_v4`](Self::flush_family_v4).
    pub(super) fn flush_family_v6(&mut self, peer_ip: IpAddr) {
        let nlris: Vec<Nlri<Ipv6Addr>> = self
            .adj_ribs_in_v6
            .get_mut(&peer_ip)
            .map(|ari| {
                let held = ari.routes().map(|(n, _)| *n).collect();
                retire_off_lock(ari.clear());
                held
            })
            .unwrap_or_default();
        self.gr.stop_stale_timer_v6(peer_ip);
        let oracle = Arc::clone(&self.oracle_v6);
        let effects = retire_routes(
            PeerId::from(peer_ip),
            nlris.iter().copied(),
            None,
            &mut Arc::make_mut(&mut self.rib).loc_rib_v6,
            &mut self.blackholes.v6,
            &*oracle,
        );
        self.program_fib_v6(effects);
        self.repropagate_peer_prefixes_v6(peer_ip, &nlris);
        self.emit_route_events_v6(&nlris);
    }

    ///
    /// Clears the peer's RIB state, resets its outbound table, and propagates
    /// any best-path changes caused by the withdrawal to all remaining
    /// established peers.
    #[allow(clippy::similar_names)]
    #[allow(clippy::needless_pass_by_value)]
    /// `notify` controls whether a `peer_tx` broadcast is sent.  Pass `false`
    /// when the caller will send a more specific event (e.g. `Removed`) instead.
    pub(crate) fn on_terminated(
        &mut self,
        peer_ip: IpAddr,
        reason: TerminationReason,
        notify: bool,
    ) {
        let peer_id = PeerId::from(peer_ip);
        self.closing.forget(peer_ip);

        // RFC 4724 §4.2 + RFC 8538 §4 — decide whether to enter GR helper mode.
        //
        // Enter GR when:
        // - Unclean termination (no NOTIFICATION either way): always eligible.
        //   RFC 4724 §4 keeps the normal BGP procedures for a TCP session
        //   that terminates "due to the sending or receiving of a BGP
        //   NOTIFICATION message".
        // - A NOTIFICATION was received, or this side generated one (Hold
        //   Timer expiry, an error it detected, an automatic reset): eligible
        //   if BOTH sides negotiated the N-bit AND the notification is NOT
        //   CEASE/HardReset (subcode 9). RFC 8538 §4: "The BGP speaker
        //   generating the BGP NOTIFICATION message MUST also follow the rules
        //   for the Receiving Speaker."
        // - Send Hold Timer Expired (RFC 9687): this side generated the
        //   NOTIFICATION, so eligible if both sides negotiated the N-bit.
        // - OperatorStop: never eligible — the peer is being kept down.
        //
        // Additional guards: peer must have advertised a non-zero restart_time,
        // and must not be pending removal.
        let gr_restart_time = self
            .rib
            .gr_capable_peers
            .get(&peer_ip)
            .copied()
            .unwrap_or(0);
        let pending = self.pending_removal.contains(&peer_ip);
        let n_bit_exchanged = self.n_bit_exchanged(peer_ip);
        let notification_gr_eligible = match &reason {
            TerminationReason::Notification(n) | TerminationReason::NotificationSent(n) => {
                use ironbgp_session::message::{CeaseError, NotificationError};
                let is_hard_reset =
                    matches!(&n.error, NotificationError::Cease(CeaseError::HardReset));
                !is_hard_reset && n_bit_exchanged
            }
            TerminationReason::SendHoldTimerExpired => n_bit_exchanged,
            _ => false,
        };
        let enter_gr = !pending
            && gr_restart_time > 0
            && (reason == TerminationReason::Unclean || notification_gr_eligible);

        // Built before the block below forgets the live session's address
        // (`ingress_gate` falls back to `gr.retained_local_v4`, so later soft
        // reconfiguration judges the retained routes the same way).
        let gate = self.ingress_gate(peer_ip);

        // Remove live session state from snapshot.
        {
            let rib = self.rib_mut();
            rib.peer_types.remove(&peer_ip);
            rib.established_at.remove(&peer_ip);
            rib.hold_times.remove(&peer_ip);
            rib.prefixes_received.remove(&peer_ip);
            rib.prefixes_advertised.remove(&peer_ip);
            rib.local_addrs.remove(&peer_ip);
            rib.peer_bgp_ids.remove(&peer_ip);
            rib.eor_received.remove(&peer_ip);
            rib.eor_received_v6.remove(&peer_ip);
            rib.negotiated_roles.remove(&peer_ip);
            rib.gr_advertised_peers.remove(&peer_ip);
            rib.gr_peer_restarting.remove(&peer_ip);
        }
        self.negotiated_max_len.remove(&peer_ip);
        self.ipv4_capable_peers.remove(&peer_ip);
        self.ipv6_capable_peers.remove(&peer_ip);
        self.unnegotiated_log.forget(peer_ip);
        self.four_byte_peers.remove(&peer_ip);
        self.route_refresh_peers.remove(&peer_ip);
        self.rib_mut().gr_capable_peers.remove(&peer_ip);
        retire_off_lock(self.mrai.remove_peer(peer_ip));
        retire_off_lock(self.mrai_v6.remove_peer(peer_ip));
        self.pending_decisions.remove(&peer_ip);
        self.pending_decisions_v6.remove(&peer_ip);
        // What the session was still owed is moot (RFC 4271 §3.1).
        self.end_peer_queue(peer_ip);
        // What was awaiting this session's End-of-RIB; the next one starts over.
        self.gr.stale_nlri.remove(&peer_ip);
        self.gr.stale_nlri_v6.remove(&peer_ip);

        if enter_gr {
            // RFC 4724 §4.2 — only retain routes for families the peer
            // included in its GracefulRestart capability.
            let families = self
                .gr
                .peer_families
                .get(&peer_ip)
                .copied()
                .unwrap_or_default();
            let gr_v4 = families.includes_ipv4_unicast();
            let gr_v6 = families.includes_ipv6_unicast();

            // Flush routes for families NOT covered by the peer's GR capability
            // (RFC 4724 §4.2 retains routes only "for all the address families
            // that were previously received in the Graceful Restart
            // Capability"): out of the Adj-RIB-In, the Loc-RIB, the FIB and —
            // for RFC 7999 blackholes, which have no Loc-RIB entry — the
            // null-route book, then withdrawn from the other peers.
            if !gr_v4 {
                self.flush_family_v4(peer_ip);
            }
            if !gr_v6 {
                self.flush_family_v6(peer_ip);
            }

            // RFC 4724 §4.2, as replaced by RFC 8538 §4.1: "If the "N" bit has
            // not been exchanged with the peer, then to deal with possible
            // consecutive restarts, a route (from the peer) previously marked
            // as stale MUST be deleted." Before this loss is marked, so only
            // routes left stale by an earlier one qualify.
            if !n_bit_exchanged {
                self.delete_still_stale_routes(peer_ip, gr_v4, gr_v6);
            }

            // RFC 8538 §4.1: the stale timer bounds how long they stay stale,
            // across re-establishment and further losses. Armed before they are
            // marked, so that routes still stale keep their time.
            self.arm_stale_timers(peer_ip, gr_v4, gr_v6);

            // GR helper path — retain covered routes; arm deadline timer.
            let deadline =
                Instant::now() + std::time::Duration::from_secs(u64::from(gr_restart_time));
            self.gr.deadlines.insert(peer_ip, deadline);
            // A TCP termination (RFC 4724 §4.2) and a NOTIFICATION with the
            // "N" bit (RFC 8538 §4) both lead here; `reason` says which, with
            // the label `ironbgpd_bgp_sessions_terminated_total` uses.
            super::session_log::session_down(
                peer_ip,
                self.rib.peer_remote_as.get(&peer_ip).copied(),
                &reason,
                super::session_log::RoutesKept::Stale {
                    restart_time: gr_restart_time,
                    ipv4: gr_v4,
                    ipv6: gr_v6,
                },
            );

            // RFC 4724 §4.2 MUST: mark retained routes as stale. Staleness
            // does not change their preference (RFC 9494 §1) — it scopes the
            // End-of-RIB sweep and the Restart Time deadline.
            self.mark_stale_and_repropagate(peer_ip, gr_v4, gr_v6, &gate);

            if notify {
                let _ = self.peer_tx.send(proto::PeerEvent {
                    r#type: proto::PeerEventType::Changed as i32,
                    peer: None,
                });
            }
            return;
        }

        // The Loc-RIB withdrawals and the peer's blackhole claims leave the
        // FIB as one batch.
        let (fx_v4, fx_v6) = self.delete_connection_routes(peer_ip);
        // The prefixes whose best path this teardown removed or replaced: the
        // only ones that can have changed (RFC 4271 §9.2). Not the whole
        // Loc-RIB (#405, #107).
        let mut changed_v4 = changed_nlris(&fx_v4.best);
        changed_v4.sort_unstable();
        let mut changed_v6 = changed_nlris(&fx_v6.best);
        changed_v6.sort_unstable();
        self.program_fib_v4(fx_v4);
        self.program_fib_v6(fx_v6);

        // Reset this peer's outbound state for a clean reconnect.
        let cfg_pt = self
            .peer_config_types
            .get(&peer_ip)
            .copied()
            .unwrap_or(PeerType::External);
        let (new_aro, new_aro_v6) =
            make_adj_ribs_out_pair(peer_id, cfg_pt, self.rib.reflector_cluster_id());
        // Freed off the lock: at 3M routes that takes half a second.
        if let Some(aro) = self.adj_ribs_out.get_mut(&peer_ip) {
            retire_off_lock(std::mem::replace(aro, new_aro));
        }
        if let Some(aro) = self.adj_ribs_out_v6.get_mut(&peer_ip) {
            retire_off_lock(std::mem::replace(aro, new_aro_v6));
        }

        // Tell all other established peers about the best-path changes caused
        // by this teardown.
        //
        // RFC 4271 §3.1 / §8.2.2 delete the lost peer's routes; §9.2 requires
        // the newly unfeasible and newly installed ones to be advertised. That
        // holds per address family: IPv4, then IPv6. Each peer's next hops are
        // treated as on every other path, by its own settings (ADR-018, #405).
        //
        // This runs under the DaemonState write lock, in time proportional to
        // the lost peer's routes; a stall warning is emitted past 100 ms.
        let propagation_start = std::time::Instant::now();
        let prefix_count = changed_v4.len() + changed_v6.len();
        self.repropagate_peer_prefixes_v4(peer_ip, &changed_v4);
        self.repropagate_peer_prefixes_v6(peer_ip, &changed_v6);

        let elapsed = propagation_start.elapsed();
        if elapsed.as_millis() > 100 {
            tracing::warn!(
                peer = %peer_ip,
                prefixes = prefix_count,
                elapsed_ms = elapsed.as_millis(),
                "on_terminated propagation loop held the event-loop lock for > 100 ms; \
                 KEEPALIVE processing for other sessions was stalled for this duration. \
                 Consider removing peers with large route tables during maintenance windows."
            );
        }

        // Emit Withdrawn RouteEvents for every NLRI that lost its best path
        // (or Announced if another peer's route was promoted), and for no
        // other. Without this, the dashboard shows stale routes after a peer
        // disconnects.
        self.emit_route_events(&changed_v4);
        self.emit_route_events_v6(&changed_v6);

        if notify {
            let _ = self.peer_tx.send(proto::PeerEvent {
                r#type: proto::PeerEventType::Changed as i32,
                peer: None, // gRPC handler builds PeerState from snapshot
            });
        }

        super::session_log::session_down(
            peer_ip,
            self.rib.peer_remote_as.get(&peer_ip).copied(),
            &reason,
            super::session_log::RoutesKept::None,
        );
    }
}

/// Applies `AddPeer` / `RemovePeer` commands at runtime, and starts the
/// sessions `replay_timeout` holds: on `CompleteReplay` or at the timeout.
/// Being the one task that does both, it never starts a session of a peer it is
/// in the middle of adding or removing.
///
/// TCP MD5 keys for inbound connections follow the peer set through
/// `listener_keys`, on the live listening sockets:
///
/// - `AddPeer` with an `md5_password` installs the key on the listener
///   *before* the peer is added to `incoming_senders`. The listener then
///   replaces its socket, and [`route_inbound`] drops a connection screened
///   before the key change, so no inbound connection from the peer reaches
///   its session unless the listener enforced the key on it.
/// - `RemovePeer` takes the peer out of `incoming_senders` first, then
///   removes its key.
/// - Key rotation is `RemovePeer` followed by `AddPeer` with the new key
///   once the removal has completed (`AddPeer` is ignored while a removal is
///   pending). The old session ends with the removal; an established
///   connection keeps the key it was accepted with until then.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_command_processor<H, F, P>(
    mut cmd_rx: mpsc::Receiver<DaemonCommand>,
    state: Arc<RwLock<DaemonState>>,
    stop_senders: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    incoming_senders: Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    listener_keys: Md5Keys<P>,
    event_tx: mpsc::Sender<(IpAddr, SessionEvent)>,
    spawn_fn: F,
    cfg: SpawnConfig,
    peer_store: Option<Arc<DynamicPeerStore>>,
) where
    H: SessionHandle + 'static,
    F: Fn(SessionConfig) -> H,
    P: TcpMd5Port,
{
    // `Some` while sessions are held for the controller's replay.
    let mut replay_deadline_at = replay::begin_holding(&state).await;
    let mut closed = false;
    // Woken when a dead session task's replacement is scheduled (ADR-032).
    let restarts_scheduled = state.read().await.session_restarts.wake();

    loop {
        let cmd = tokio::select! {
            // The timeout first, so that a stream of commands cannot put it
            // off.
            biased;
            () = replay::replay_deadline(replay_deadline_at), if replay_deadline_at.is_some() => {
                replay_deadline_at = None;
                replay::expire_replay_timeout(&state, &stop_senders).await;
                continue;
            }
            cmd = cmd_rx.recv(), if !closed => {
                if let Some(cmd) = cmd {
                    cmd
                } else {
                    // The management server is gone. Held sessions still
                    // start at the timeout.
                    closed = true;
                    continue;
                }
            }
            // Never polled once the management server is gone: in production
            // it never is, and tests that close it expect this task to end.
            () = restart_due(&state, &restarts_scheduled), if !closed => {
                let due = state
                    .write()
                    .await
                    .session_restarts
                    .take_due(std::time::Instant::now());
                for peer in due {
                    let Some(Replacement { session, reconnect }) =
                        dead_session_replacement(peer, &state, &stop_senders, &cfg).await
                    else {
                        continue;
                    };
                    // Called here, not in a helper holding a borrow of it
                    // across an await, which would require it to be `Sync`.
                    let handle = spawn_fn(session);
                    install_replacement(
                        peer,
                        handle,
                        reconnect,
                        &state,
                        &stop_senders,
                        &incoming_senders,
                        &event_tx,
                    )
                    .await;
                }
                continue;
            }
            else => break,
        };
        #[cfg(test)]
        if super::mutants::active(super::mutants::Mutant::PeerChangesIgnored)
            && matches!(
                cmd,
                DaemonCommand::AddPeer(_) | DaemonCommand::RemovePeer(_)
            )
        {
            continue;
        }
        match cmd {
            DaemonCommand::Quiesce(reply) => {
                // No peer changes after this: shutdown closes the sessions
                // that exist, so none may be added behind it.
                let _ = reply.send(());
                break;
            }

            DaemonCommand::CompleteReplay(reply) => {
                let outcome = replay::complete_replay(&state, &stop_senders).await;
                if outcome == ReplayOutcome::Released {
                    replay_deadline_at = None;
                }
                // The caller may have given up; the sessions are started.
                let _ = reply.send(outcome);
            }

            DaemonCommand::AddPeer(peer) => {
                // Idempotency: skip if the peer is already configured.
                //
                // Special case: if the peer is present but marked for removal
                // (`pending_removal`), the teardown hasn't completed yet.  We
                // still skip the add — the operator must wait for the Retired
                // event to clear all per-peer state before re-adding.  A warning
                // is logged so operators can diagnose a "silent drop" scenario.
                let (history, held) = {
                    let s = state.read().await;
                    if s.adj_ribs_in.contains_key(&peer.address) {
                        if s.pending_removal.contains(&peer.address) {
                            tracing::warn!(
                                peer = %peer.address,
                                "AddPeer: peer teardown is in progress; \
                                 this AddPeer will be dropped — retry after removal completes"
                            );
                        } else {
                            tracing::debug!(
                                peer = %peer.address,
                                "AddPeer: peer already configured, skipping (idempotent)"
                            );
                        }
                        continue;
                    }
                    // Only this task opens the gate, so `held` stays true
                    // for the whole of this command if it is true now.
                    (
                        s.established_peers.history(peer.address),
                        s.startup_gate.is_holding(),
                    )
                };

                // Held until the peer is registered and saved, so a policy
                // change sees both or neither.
                let mut writer = match &peer_store {
                    Some(store) => Some(store.writer().await),
                    None => None,
                };

                let (session_cfg, reconnect) = peer_session(&peer, &cfg, history);

                // Before the peer can appear in incoming_senders (below).
                if let Some(auth) = &session_cfg.tcp_md5 {
                    set_listener_key(&listener_keys, peer.address, auth.clone());
                }

                let handle = spawn_fn(session_cfg);
                handle.set_reconnect_capabilities(reconnect).await;
                // A held session is started with the rest.
                if !held {
                    handle.start().await;
                }

                let update_sender = super::pump::no_session_queue();
                stop_senders
                    .lock()
                    .unwrap()
                    .insert(peer.address, handle.stop_sender());
                incoming_senders
                    .write()
                    .await
                    .insert(peer.address, handle.incoming_sender());

                // Register all per-peer RIB / policy state.
                crate::lock_timing::write_timed(&state, "peer_add")
                    .await
                    .add_defined_peer(&peer, update_sender);
                // Pre-register metrics gauges before the session-event forwarding
                // task (spawned below) can possibly deliver an Established event —
                // see metrics.rs's `register_peer` doc comment for why this matters.
                crate::metrics::register_peer(peer.address);

                // Forward session events to the main event channel.
                tokio::spawn(forward_events(handle, peer.address, event_tx.clone()));

                if let Some(writer) = &mut writer {
                    report_unsaved_change(peer.address, writer.upsert(peer.clone()).await);
                }
                if held {
                    tracing::info!(peer = %peer.address, remote_as = peer.remote_as, "AddPeer: session held until the replay is complete");
                } else {
                    tracing::info!(peer = %peer.address, remote_as = peer.remote_as, "AddPeer: session started");
                }
            }

            DaemonCommand::RemovePeer(peer_ip) => {
                // Mark for removal until the session's `Retired`. `insert` is
                // false while an earlier removal is outstanding: that one has
                // seen to the session already.
                //
                // The sender is read under the same lock. It is missing only if
                // a dead session's `Retired` has been handled already; handled
                // after this, that event completes the removal.
                let marked = {
                    let mut s = crate::lock_timing::write_timed(&state, "peer_remove").await;
                    let marked =
                        s.adj_ribs_in.contains_key(&peer_ip) && s.pending_removal.insert(peer_ip);
                    if marked {
                        // The peer is no longer waited for: it may have been
                        // the last that kept the store unconfirmed (#501).
                        s.confirm_store_if_every_peer_was_told();
                    }
                    marked.then(|| stop_senders.lock().unwrap().get(&peer_ip).cloned())
                };

                let Some(stop_tx) = marked else {
                    tracing::debug!(
                        peer = %peer_ip,
                        "RemovePeer: not configured or already being removed, skipping"
                    );
                    continue;
                };

                // Stop accepting new inbound connections from this peer, then
                // take its TCP MD5 key off the listener. In this order the
                // listener never hands over a connection from the peer
                // without its key.
                incoming_senders.write().await.remove(&peer_ip);
                remove_listener_key(&listener_keys, peer_ip);

                // Send Cease NOTIFICATION "Peer De-configured" (ADR-024). RFC
                // 4486 §4: "If a BGP speaker decides to de-configure a peer,
                // then the speaker SHOULD send a NOTIFICATION message with the
                // Error Code Cease and the Error Subcode "Peer De-configured"."
                // The peer's shutdown_message is not sent: RFC 9003 §2 allows a
                // Shutdown Communication only with subcode 2 or 4.
                //
                // `HardStop`: the peer's routes are deleted here, so the peer
                // must not retain ours. With the RFC 8538 "N" bit exchanged the
                // session sends the Cease inside a Hard Reset (§3.1, §5.1).
                //
                // Then retire the session, which ends its task and with it the
                // forwarding task. It first delivers the NOTIFICATION and any
                // Terminated, and finishes with Retired, which completes the
                // removal whatever state the session was in.
                if let Some(tx) = stop_tx {
                    let cease = NotificationMessage {
                        error: NotificationError::Cease(CeaseError::PeerDeconfigured),
                        data: vec![],
                    };
                    let _ = tx.send(SessionCommand::HardStop(cease)).await;
                    // A closed channel means the session task has died; its
                    // forwarding task still ends with Retired.
                    let _ = tx.send(SessionCommand::Retire).await;
                } else {
                    // Nothing more is coming from the session: complete the
                    // removal from here, or the address would stay taken.
                    let _ = event_tx
                        .send((
                            peer_ip,
                            SessionEvent::Retired(
                                ironbgp_session::transport::NotificationDelivery::NotWritten,
                            ),
                        ))
                        .await;
                }
                // stop_senders entry is cleaned up when the event loop completes
                // the removal.
                if let Some(store) = &peer_store {
                    forget_removed_peer(&state, store, peer_ip).await;
                }
                tracing::info!(peer = %peer_ip, "RemovePeer: session teardown initiated");
            }
        }
    }
}

/// Resolves once a dead session task's replacement is due.
async fn restart_due(state: &RwLock<DaemonState>, scheduled: &tokio::sync::Notify) {
    loop {
        let earliest = state.read().await.session_restarts.earliest_due();
        match earliest {
            Some(at) => tokio::select! {
                () = tokio::time::sleep_until(at.into()) => return,
                // Rescheduled: read the earliest again.
                () = scheduled.notified() => {}
            },
            None => scheduled.notified().await,
        }
    }
}

/// What a replacement for a dead session task is spawned with.
pub(super) struct Replacement {
    pub(super) session: SessionConfig,
    pub(super) reconnect: Vec<Capability>,
}

/// The replacement for `peer`'s dead session task (ADR-032), built as `AddPeer`
/// builds a session; `None` if the peer has been removed or is being removed
/// since, or already has a session.
///
/// Whether it is started is not decided here but when it is installed (see
/// [`install_replacement`]): a hold that applies now may be released before
/// then.
pub(super) async fn dead_session_replacement(
    peer: IpAddr,
    state: &RwLock<DaemonState>,
    stop_senders: &Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>,
    cfg: &SpawnConfig,
) -> Option<Replacement> {
    let s = state.read().await;
    let peer_cfg = s.session_peers.get(&peer)?;
    if s.pending_removal.contains(&peer) || stop_senders.lock().unwrap().contains_key(&peer) {
        return None;
    }
    let (session, reconnect) = peer_session(peer_cfg, cfg, s.established_peers.history(peer));
    Some(Replacement { session, reconnect })
}

/// Registers a spawned replacement session, starts it unless something holds
/// the peer, and forwards its events.
///
/// The command sender is installed, and the holds are read, under the state
/// write lock. What releases a hold (the max-prefix idle-hold expiry, the
/// startup gate opening, `StartPeer`) takes the same lock and starts the
/// session through that sender. So either the hold is released first and is
/// seen released here, or it is released later and finds the sender: the
/// replacement is never left stopped with nothing to start it (review of
/// #419). The `Start` is queued before the lock is released, as the idle-hold
/// expiry queues its own, so no stop decided later can be overtaken by it.
///
/// A peer removed, or being removed, by then is not given the replacement:
/// dropping the handle ends its task, which has not been started.
pub(super) async fn install_replacement<H: SessionHandle + 'static>(
    peer: IpAddr,
    handle: H,
    reconnect: Vec<Capability>,
    state: &RwLock<DaemonState>,
    stop_senders: &Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>,
    incoming_senders: &RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>,
    event_tx: &mpsc::Sender<(IpAddr, SessionEvent)>,
) {
    handle.set_reconnect_capabilities(reconnect).await;
    let commands = handle.stop_sender();
    let started = {
        let s = crate::lock_timing::write_timed(state, "session_replace").await;
        if !s.session_peers.contains_key(&peer) || s.pending_removal.contains(&peer) {
            tracing::info!(%peer, "peer removed before its replacement session was installed");
            return;
        }
        stop_senders.lock().unwrap().insert(peer, commands.clone());
        let start = !s.startup_gate.is_holding() && !s.is_max_prefix_held(peer);
        // A new session's queue holds at most the capabilities above.
        start
            && commands
                .try_send(SessionCommand::Start)
                .inspect_err(|e| {
                    tracing::error!(%peer, error = %e, "could not start the replacement session");
                })
                .is_ok()
    };
    incoming_senders
        .write()
        .await
        .insert(peer, handle.incoming_sender());
    crate::metrics::on_task_restart(crate::supervision::Task::PeerSession);
    tokio::spawn(forward_events(handle, peer, event_tx.clone()));
    tracing::warn!(
        %peer,
        started,
        "replacement session spawned for a dead session task"
    );
}

/// Binds the listener for `bind_addr`'s address family, ready for
/// [`serve_bgp_listener`]. Separate so that startup knows whether it did.
pub(super) fn bind_bgp_listener<P: TcpMd5Port>(
    bind_addr: std::net::SocketAddr,
    keys: Md5Keys<P>,
) -> std::io::Result<BgpListener<P>> {
    let listener = BgpListener::bind(bind_addr, keys)?;
    tracing::info!(addr = %bind_addr, "BGP listener started");
    Ok(listener)
}

/// Runs a bound BGP listener (RFC 4271 §8:
/// "A BGP implementation MUST connect to and listen on TCP port 179 for
/// incoming connections") and hands each admitted connection to its peer's
/// session.
///
/// The socket is a [`BgpListener`]: it installs `keys`' TCP MD5 keys for
/// this address family before it starts listening, puts keys added or
/// rotated later on the live socket and then replaces the socket (so no
/// connection that predates a key can get through), and only hands over
/// connections the key table admits. In particular, a peer whose required
/// key could not be installed on this socket is rejected, since the kernel
/// would not have checked its handshake. A connection from an address that
/// is not a configured peer is closed; see [`route_inbound`].
///
/// Callers that want both IPv4 and IPv6 inbound connections run two
/// instances of this function concurrently, one bound to `0.0.0.0:<port>`
/// and one to `[::]:<port>`, rather than relying on one dual-stack socket,
/// since whether an IPv6 "any" bind also accepts IPv4-mapped connections is
/// an OS default that varies by platform. The IPv6 socket is always
/// `IPV6_V6ONLY`, so it never competes with the IPv4 listener on the same
/// port, and IPv4 peers only reach the socket that holds their keys. Each
/// listener's bind failure is independent: if only one family fails to
/// bind, the other keeps running (dial-only for the failed family).
///
/// Never returns.
pub(super) async fn serve_bgp_listener<P: TcpMd5Port>(
    mut listener: BgpListener<P>,
    incoming_senders: Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
) {
    loop {
        match listener.accept().await {
            Ok(inbound) => route_inbound(&listener, inbound, &incoming_senders).await,
            Err(e) => {
                tracing::warn!(error = %e, "BGP listener accept error");
                // Do not spin on a persistent error (for example, a failed
                // socket replacement); `accept` retries on the next call.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Hands `inbound` to its peer's session, or closes it.
///
/// The connection must still be [current](BgpListener::is_current) *after*
/// the session is looked up. `AddPeer` installs the peer's TCP MD5 key
/// before adding the peer to `incoming_senders`, so if the lookup finds the
/// peer, any key change made for it is visible here; a connection screened
/// before that change (for example, accepted unkeyed just before `AddPeer`)
/// is closed instead of reaching the new session.
pub(super) async fn route_inbound<P: TcpMd5Port>(
    listener: &BgpListener<P>,
    inbound: Inbound,
    incoming_senders: &RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>,
) {
    let peer = inbound.peer();
    let tx = incoming_senders.read().await.get(&peer.ip()).cloned();
    #[cfg(test)]
    let stale_routed = super::mutants::active(super::mutants::Mutant::StaleInboundRouted);
    #[cfg(not(test))]
    let stale_routed = false;
    match tx {
        Some(_) if !stale_routed && !listener.is_current(&inbound) => {
            tracing::warn!(
                %peer,
                "rejecting inbound BGP connection: the peer's TCP MD5 key changed while it was \
                 being accepted"
            );
        }
        Some(tx) => {
            tracing::debug!(%peer, "accepted inbound BGP connection");
            let _ = tx
                .send(SessionCommand::IncomingConnection(inbound.into_stream()))
                .await;
        }
        None => {
            tracing::debug!(%peer, "rejected inbound BGP connection from unknown peer");
            // dropped here → TCP RST
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use ironbgp_policy::DefaultAction;
    use ironbgp_rib::BestPathChange;
    use ironbgp_session::message::{Capability, MpReachNlri, PathAttribute, Prefix, UpdateMessage};
    use ironbgp_session::transport::TerminationReason;
    use ironbgp_types::{AfiSafi, AsPath, Asn, NextHop, Nlri, Origin, PeerType};

    use crate::daemon::tests::{make_state, with_recording_fib};

    const LOCAL_AS: u32 = 65001;
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PEER_AS: u32 = 65002;

    fn nlri(s: &str) -> Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn announce(prefix: &str) -> UpdateMessage {
        UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(PEER_AS)])),
                PathAttribute::NextHop("192.0.2.1".parse().unwrap()),
            ],
            announced: vec![nlri(prefix)],
        }
    }

    /// On clean termination with a v4 route installed, the FIB manager must receive
    /// a Withdrawn call. Covers the `if let Some(fm)` branch in `on_terminated`
    /// for the non-GR path (peer.rs lines 569-576).
    #[test]
    fn on_terminated_clean_notifies_fib_manager() {
        let (mut state, _rxs) = make_state(LOCAL_AS, &[(IpAddr::V4(PEER_IP), PEER_AS)]);
        let fib = with_recording_fib(&mut state);

        state.on_established(
            IpAddr::V4(PEER_IP),
            PEER_IP,
            PeerType::External,
            PEER_AS,
            90,
            &[],
            None,
        );
        state.on_route_update(IpAddr::V4(PEER_IP), announce("10.0.0.0/8"));
        fib.v4.lock().unwrap().clear();

        state.on_terminated(IpAddr::V4(PEER_IP), TerminationReason::OperatorStop, true);

        let changes = fib.v4_changes();
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, BestPathChange::Withdrawn(_))),
            "FIB manager must receive Withdrawn when peer terminates cleanly"
        );
    }

    /// On clean termination with a v6 route installed, the FIB manager must also
    /// receive a v6 Withdrawn call. Covers the v6 loop body in `on_terminated`
    /// non-GR path (peer.rs lines 573-575).
    #[test]
    fn on_terminated_clean_v6_notifies_fib_manager() {
        let (mut state, _rxs) = make_state(LOCAL_AS, &[(IpAddr::V4(PEER_IP), PEER_AS)]);
        let fib = with_recording_fib(&mut state);
        Arc::make_mut(&mut state.rib).local_ipv6 =
            Some("2001:db8::ff".parse::<Ipv6Addr>().unwrap());

        let v6_caps = vec![Capability::MultiProtocol(AfiSafi::IPV6_UNICAST)];
        state.on_established(
            IpAddr::V4(PEER_IP),
            PEER_IP,
            PeerType::External,
            PEER_AS,
            90,
            &v6_caps,
            None,
        );

        state.set_import_default(IpAddr::V4(PEER_IP), DefaultAction::Accept);
        let nlri_v6: Nlri<Ipv6Addr> = "2001:db8::/32".parse().unwrap();
        state.on_route_update(
            IpAddr::V4(PEER_IP),
            UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(PEER_AS)])),
                    PathAttribute::MpReachNlri(MpReachNlri {
                        afi_safi: AfiSafi::IPV6_UNICAST,
                        next_hop: NextHop::V6("2001:db8::1".parse().unwrap()),
                        prefixes: vec![Prefix::V6(nlri_v6)],
                    }),
                ],
                announced: vec![],
            },
        );
        fib.v6.lock().unwrap().clear();

        state.on_terminated(IpAddr::V4(PEER_IP), TerminationReason::OperatorStop, true);

        let v6_changes = fib.v6.lock().unwrap().clone();
        assert!(
            v6_changes
                .iter()
                .any(|c| matches!(c, BestPathChange::Withdrawn(_))),
            "FIB manager must receive v6 Withdrawn when peer with v6 routes terminates"
        );
    }
}
