// daemon/route.rs — Route processing: import/export, propagation, MRAI, process_update.
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::outbound::{DecisionKind, OutboundDecision};
use ironbgp_types::IpAddress;

impl DaemonState {
    /// Applies one UPDATE from `peer_ip`, returning the NOTIFICATION to send if
    /// it requires the session to be reset.
    ///
    /// The UPDATE is ignored, with no effect on any table or timer and no
    /// NOTIFICATION, unless [`update_peer_type`] accepts the session. A
    /// returned NOTIFICATION closes the session, so the caller must send it.
    ///
    /// [`update_peer_type`]: DaemonState::update_peer_type
    pub(crate) fn on_route_update(
        &mut self,
        peer_ip: IpAddr,
        msg: UpdateMessage,
    ) -> Option<NotificationMessage> {
        tracing::debug!(
            peer = %peer_ip,
            withdrawn = msg.withdrawn.len(),
            announced = msg.announced.len(),
            attrs = msg.attributes.len(),
            "on_route_update called"
        );
        // Must stay ahead of everything, End-of-RIB handling included.
        // `debug`, not `warn`: a refused session can have a full table queued.
        let Some(peer_type) = self.update_peer_type(peer_ip) else {
            tracing::debug!(
                peer = %peer_ip,
                "ignoring UPDATE from a session that is closing or not established"
            );
            return None;
        };
        let notification = self.apply_update(peer_ip, peer_type, msg);
        // Here, and not where each NOTIFICATION is built, so that none can be
        // returned without closing the session.
        if notification.is_some() {
            self.closing.close(peer_ip);
        }
        notification
    }

    /// The families whose routes `peer_ip`'s current session may change
    /// (ADR-057): the sets `on_established` fills from that session's OPEN
    /// (ADR-055) and `on_terminated` empties, so nothing carries over from an
    /// earlier session.
    pub(super) fn negotiated_families(&self, peer_ip: IpAddr) -> family_gate::Negotiated {
        family_gate::Negotiated {
            ipv4_unicast: self.ipv4_capable_peers.contains(&peer_ip),
            ipv6_unicast: self.ipv6_capable_peers.contains(&peer_ip),
        }
    }

    /// The type of the session whose UPDATEs are to be applied, or `None` if
    /// `peer_ip`'s must be ignored.
    ///
    /// RFC 4271 §9: "An UPDATE message may be received only in the Established
    /// state." That excludes:
    ///
    /// - a session that is not registered, between [`on_established`] and
    ///   [`on_terminated`]. One `run_event_loop` refused (max-prefix idle-hold)
    ///   never is, but its UPDATEs may be queued behind its `Established`;
    /// - a session the daemon has decided to end (RFC 4271 §6.7, §8.2.2),
    ///   which stays registered until its `Terminated`;
    /// - a peer being removed, which has been sent its stop.
    ///
    /// [`on_established`]: DaemonState::on_established
    /// [`on_terminated`]: DaemonState::on_terminated
    fn update_peer_type(&self, peer_ip: IpAddr) -> Option<PeerType> {
        if self.closing.is_closing(peer_ip) || self.pending_removal.contains(&peer_ip) {
            return None;
        }
        self.rib.peer_types.get(&peer_ip).copied()
    }

    /// [`on_route_update`](Self::on_route_update) for an accepted session.
    #[allow(clippy::similar_names)]
    fn apply_update(
        &mut self,
        peer_ip: IpAddr,
        peer_type: PeerType,
        msg: UpdateMessage,
    ) -> Option<NotificationMessage> {
        // ADR-057: routes, withdrawals and End-of-RIB markers of a family the
        // session did not negotiate (RFC 4760 §8, RFC 5492 §3) are discarded
        // and counted, ahead of End-of-RIB handling, stale-route bookkeeping,
        // RIB changes and route events. Only that family's part goes: the
        // rest of the UPDATE is applied. Malformation was judged by
        // `ironbgp-session` already, and `process_update` judges RFC 7606
        // on `wire`, the UPDATE as received.
        let negotiated = self.negotiated_families(peer_ip);
        if let Some(eor) = family_gate::discarded_end_of_rib(&msg, negotiated) {
            family_gate::report(&mut self.unnegotiated_log, peer_ip, &[eor], Instant::now());
            return None;
        }
        let wire = family_gate::WireShape::of(&msg);
        let (msg, discarded) = family_gate::split(msg, negotiated);
        family_gate::report(
            &mut self.unnegotiated_log,
            peer_ip,
            &discarded,
            Instant::now(),
        );

        // RFC 4724 §2 — detect End-of-RIB markers before any other processing.
        // Only on the UPDATE as received: one emptied by the split above is
        // not a marker. IPv4 EOR: minimum-length UPDATE (all fields empty).
        let eor = discarded
            .is_empty()
            .then(|| family_gate::end_of_rib_family(&msg))
            .flatten();
        if eor == Some(AfiSafi::IPV4_UNICAST) {
            tracing::info!(peer = %peer_ip, "received IPv4 End-of-RIB marker (RFC 4724 §2)");
            Arc::make_mut(&mut self.rib).eor_received.insert(peer_ip);
            // RFC 4724 §4.2: "Once the End-of-RIB marker for an address family
            // is received from the peer, it MUST immediately remove any routes
            // from the peer that are still marked as stale for that address
            // family." The Adj-RIB-In's mark decides, whichever encoding
            // refreshed the route.
            if let Some(awaited) = self.gr.stale_nlri.remove(&peer_ip) {
                let held = awaited.len();
                let stale = gr::still_stale_among(self.adj_ribs_in.get(&peer_ip), awaited);
                let count = stale.len();
                if count > 0 {
                    // At most once per family per re-establishment: the
                    // awaited set is taken above, so a later End-of-RIB finds
                    // none.
                    tracing::info!(
                        peer = %peer_ip,
                        afi_safi = %AfiSafi::IPV4_UNICAST,
                        reason = "end_of_rib",
                        withdrawn = count,
                        kept = held - count,
                        "EOR received after GR re-establishment — withdrawing \
                         {count} stale NLRI(s) not refreshed by peer"
                    );
                    gr::count_stale_removed(peer_ip, AfiSafi::IPV4_UNICAST, "end_of_rib", count);
                    self.prune_stale_nlri(peer_ip, &stale);
                }
            }
            // RFC 4724 §4.1: this EOR may satisfy the Restarting-Speaker
            // wait-set for the IPv4 family.
            self.recompute_selection_deferral();
            return None;
        }
        // IPv6 EOR: UPDATE with only an empty MP_UNREACH_NLRI for IPv6 unicast.
        if eor == Some(AfiSafi::IPV6_UNICAST) {
            tracing::info!(peer = %peer_ip, "received IPv6 unicast End-of-RIB marker (RFC 4724 §2)");
            Arc::make_mut(&mut self.rib).eor_received_v6.insert(peer_ip);
            // RFC 4724 §4.2, as for IPv4 above.
            if let Some(awaited) = self.gr.stale_nlri_v6.remove(&peer_ip) {
                let held = awaited.len();
                let stale = gr::still_stale_among(self.adj_ribs_in_v6.get(&peer_ip), awaited);
                let count = stale.len();
                if count > 0 {
                    // At most once per family per re-establishment: the
                    // awaited set is taken above, so a later End-of-RIB finds
                    // none.
                    tracing::info!(
                        peer = %peer_ip,
                        afi_safi = %AfiSafi::IPV6_UNICAST,
                        reason = "end_of_rib",
                        withdrawn = count,
                        kept = held - count,
                        "IPv6 EOR received after GR re-establishment — withdrawing \
                         {count} stale IPv6 NLRI(s) not refreshed by peer"
                    );
                    gr::count_stale_removed(peer_ip, AfiSafi::IPV6_UNICAST, "end_of_rib", count);
                    self.prune_stale_nlri_v6(peer_ip, &stale);
                }
            }
            // RFC 4724 §4.1: this EOR may satisfy the Restarting-Speaker
            // wait-set for the IPv6 family.
            self.recompute_selection_deferral();
            return None;
        }

        let peer_id = PeerId::from(peer_ip);
        // RFC 4271 §9.1.2.2 (f): best-path step (f) needs the peer's BGP
        // Identifier, distinct from `peer_ip` (the session's transport
        // address) — see `Route::peer_bgp_id`'s doc comment. `None` if
        // somehow unknown (shouldn't happen for an established session,
        // since the peer's OPEN is required before any UPDATE arrives).
        let peer_bgp_id = self.rib.peer_bgp_ids.get(&peer_ip).copied();

        // Route reflection loop detection (RFC 4456 §8), on receipt.
        //
        // This is the only inbound step. The received UPDATE is not edited:
        // ORIGINATOR_ID and CLUSTER_LIST are added when a route is reflected
        // (`outbound::add_reflection_attributes`), so the Adj-RIB-In holds
        // what the peer sent (RFC 4271 §3.2) and the RFC 7606 checks judge
        // only the peer's attributes.
        //
        // A looped route "SHOULD be ignored", but the peer has still replaced
        // its older route for each announced NLRI (RFC 4271 §3.1 (b), §9),
        // and the UPDATE's withdrawals stand on their own (§9). So the UPDATE
        // is not discarded: its announcements are treated as withdrawn (issue
        // #308). Nothing of the looped route is kept, and the older route
        // leaves the Adj-RIB-In and the Loc-RIB.
        //
        // Only `Internal` peers: RFC 7606 §7.9 / §7.10 discard both
        // attributes from an external neighbor. Only an UPDATE that announces
        // a route: one that announces none has no route to ignore, so it is
        // processed as sent, and RFC 7606 §5.2 still judges its attributes.
        let is_rr = !self.rib.rr_clients.is_empty();
        let announces = !msg.announced.is_empty()
            || msg
                .attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri(mp) if !mp.prefixes.is_empty()));
        let msg = if is_rr && peer_type == PeerType::Internal && announces {
            match ReflectionLoop::find(&msg.attributes, self.rib.local_bgp_id, self.rib.cluster_id)
            {
                Some(found) => {
                    tracing::debug!(
                        peer = %peer_ip,
                        cluster_id = self.rib.cluster_id,
                        "RR loop: {} — announcements treated as withdrawn",
                        found.describe()
                    );
                    treat_as_withdraw(msg)
                }
                None => msg,
            }
        } else {
            msg
        };

        // Collect all IPv4 prefixes the UPDATE names: traditional fields plus
        // any IPv4 NLRIs carried in MP_REACH/MP_UNREACH attributes (RFC 4760).
        // They drive the `watch_routes` events below, so they must be
        // collected before `msg` is moved. Outbound propagation uses the
        // best-path changes instead.
        let mut affected: Vec<Nlri<Ipv4Addr>> = msg
            .withdrawn
            .iter()
            .chain(msg.announced.iter())
            .copied()
            .collect();

        for attr in &msg.attributes {
            match attr {
                PathAttribute::MpUnreachNlri(MpUnreachNlri { afi_safi, prefixes })
                    if *afi_safi == AfiSafi::IPV4_UNICAST =>
                {
                    affected.extend(prefixes.iter().filter_map(|p| {
                        if let Prefix::V4(nlri) = p {
                            Some(*nlri)
                        } else {
                            None
                        }
                    }));
                }
                PathAttribute::MpReachNlri(MpReachNlri {
                    afi_safi, prefixes, ..
                }) if *afi_safi == AfiSafi::IPV4_UNICAST => {
                    affected.extend(prefixes.iter().filter_map(|p| {
                        if let Prefix::V4(nlri) = p {
                            Some(*nlri)
                        } else {
                            None
                        }
                    }));
                }
                _ => {}
            }
        }

        let Some(policy) = self.import_policies.get(&peer_ip) else {
            tracing::error!(peer = %peer_ip, "import_policies missing peer — skipping RouteUpdate");
            return None;
        };
        let Some(policy_v6) = self.import_policies_v6.get(&peer_ip) else {
            tracing::error!(peer = %peer_ip, "import_policies_v6 missing peer — skipping RouteUpdate");
            return None;
        };
        let Some(adj_rib_in) = self.adj_ribs_in.get_mut(&peer_ip) else {
            tracing::error!(peer = %peer_ip, "adj_ribs_in missing peer — skipping RouteUpdate");
            return None;
        };
        // RFC 7999 §3.3: no entry means no agreement — same as the default.
        let no_agreement = PeerBlackhole::denied();
        let blackhole = self
            .blackhole_sessions
            .get(&peer_ip)
            .unwrap_or(&no_agreement);

        // IPv6 AdjRibIn may not exist for all peers (e.g. if capability was not
        // advertised); use a temporary empty table in that case so process_update
        // can take ownership without a conditional.
        let mut scratch_v6 = AdjRibIn::new(peer_id);
        let adj_rib_in_v6 = self
            .adj_ribs_in_v6
            .get_mut(&peer_ip)
            .unwrap_or(&mut scratch_v6);

        // Split mutable borrows across distinct struct fields explicitly so the
        // borrow checker can verify they don't alias.
        let oracle_v4 = Arc::clone(&self.oracle_v4);
        let oracle_v6 = Arc::clone(&self.oracle_v6);
        let local_as = self.rib.local_as;
        let local_v4_addr = self.rib.local_addrs.get(&peer_ip).and_then(|a| match a {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        });
        let local_v6_addr = self.rib.local_ipv6;
        let rib = Arc::make_mut(&mut self.rib);
        let result = process_update(
            peer_id,
            msg,
            adj_rib_in,
            &mut rib.loc_rib,
            adj_rib_in_v6,
            &mut rib.loc_rib_v6,
            policy,
            policy_v6,
            peer_type,
            peer_bgp_id,
            &*oracle_v4,
            &*oracle_v6,
            local_as,
            rib.confederation_id,
            local_v4_addr,
            local_v6_addr,
            blackhole,
            &mut self.blackholes,
            wire,
        );

        // RFC 4486 §4 — Maximum Prefix limit, per family.
        //
        // Checked after `process_update`, so the Adj-RIB-In holds the routes
        // just accepted. Either limit firing causes an immediate CEASE and the
        // deletion of every route of the connection
        // (`delete_over_limit_connection`), which is reconciled with what this
        // UPDATE did before anything is programmed or propagated. So what the
        // UPDATE announced never reaches the FIB or another peer. Its
        // withdrawals do take effect: those routes are gone either way, and
        // the other peers and the FIB are told, as for the rest of the
        // connection's routes. IPv4 and IPv6 each have their own limit,
        // checked independently.
        let exceed_v4 = self
            .peer_max_prefixes_v4
            .get(&peer_ip)
            .is_some_and(|&lim| adj_rib_in.len() > lim as usize);
        let exceed_v6 = self
            .peer_max_prefixes_v6
            .get(&peer_ip)
            .is_some_and(|&lim| adj_rib_in_v6.len() > lim as usize);
        if exceed_v4 || exceed_v6 {
            let (afi, size, limit) = if exceed_v4 {
                (
                    "IPv4",
                    adj_rib_in.len(),
                    *self.peer_max_prefixes_v4.get(&peer_ip).unwrap(),
                )
            } else {
                (
                    "IPv6",
                    adj_rib_in_v6.len(),
                    *self.peer_max_prefixes_v6.get(&peer_ip).unwrap(),
                )
            };
            let hard_reset = self.n_bit_exchanged(peer_ip);
            tracing::warn!(
                peer = %peer_ip,
                afi,
                adj_rib_size = size,
                limit,
                hard_reset,
                "max-prefix limit exceeded ({size} > {limit} {afi}) — \
                 sending CEASE/MaximumNumberOfPrefixesReached (RFC 4486 §4)"
            );
            let restart = self.peer_max_prefixes_restart.get(&peer_ip).copied();
            if let Some(restart_secs) = restart
                && self.prefix_restarts.allow(peer_ip)
            {
                let deadline =
                    Instant::now() + std::time::Duration::from_secs(u64::from(restart_secs));
                self.max_prefix_idle.insert(peer_ip, deadline);
                tracing::info!(
                    peer = %peer_ip,
                    restart_secs,
                    "max-prefix idle-hold: session restarts in {restart_secs}s"
                );
            } else if restart.is_some() {
                // RFC 4486 §4: "Once this bound is reached, the implementation
                // would stop re-trying any BGP connections until some
                // administrative intervention".
                self.max_prefix_latched.insert(peer_ip);
                tracing::error!(
                    peer = %peer_ip,
                    "max-prefix: automatic_retry_limit consecutive restarts reached, so \
                     the session stays down until StartPeer or a daemon restart \
                     (RFC 4486 §4)"
                );
            } else {
                self.max_prefix_latched.insert(peer_ip);
                tracing::warn!(
                    peer = %peer_ip,
                    "max-prefix: no max_prefixes_restart configured, so the session \
                     stays down until StartPeer, the peer is removed and added again, \
                     or the daemon restarts"
                );
            }
            self.delete_over_limit_connection(peer_ip, result.v4, result.v6);
            return Some(max_prefix_cease(hard_reset));
        }

        let notification = result.notification;

        // RFC 4271 §9.2: "All newly installed routes and all newly unfeasible
        // routes for which there is no replacement route SHALL be advertised",
        // and a route already advertised SHOULD NOT be sent again. What a peer
        // is sent depends only on the prefix's best route, so a prefix whose
        // best did not change has nothing to send to anyone. Propagating every
        // prefix of the UPDATE instead cost one Adj-RIB-Out decision per
        // established peer per prefix, O(peers²) per prefix during a
        // multi-peer full-table load.
        let changed = best_changed(&result.v4);
        let changed_v6 = best_changed(&result.v6);

        // FIB programming: best-path changes and RFC 7999 null routes, from
        // one place (`program_fib_*`) so a null route and a forwarding route
        // never both end up in the kernel for one prefix.
        self.program_fib_v4(result.v4);
        self.program_fib_v6(result.v6);

        self.sync_received(peer_ip);

        // Propagate best-path changes to all established peers
        // (`propagate_prefix` applies the split-horizon rules).
        self.propagate_to_all_peers(&changed);
        if !changed_v6.is_empty() {
            self.propagate_to_all_peers_v6(&changed_v6);
        }

        // Notify watchers so the dashboard reflects the updated Loc-RIB and
        // RCV/ADV counters.  `propagate_to_all_peers` already called
        // `sync_advertised`; the PeerEvent flushes that to the dashboard.
        self.emit_route_events(&affected);
        let _ = self.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Changed as i32,
            peer: None,
        });
        notification
    }

    /// Propagates best-path decisions for `nlris` to every currently established
    /// peer and flushes the resulting BGP UPDATE messages.
    ///
    /// Extracted to eliminate the identical loop body duplicated across
    /// `on_route_update`, `set_import_default`, `set_export_default`, and the
    /// origination methods.
    pub(super) fn propagate_to_all_peers(&mut self, nlris: &[Nlri<Ipv4Addr>]) {
        // Only peers that negotiated IPv4 unicast (RFC 4760 §8, ADR-055).
        let established_peers: Vec<IpAddr> = self
            .rib
            .peer_types
            .keys()
            .copied()
            .filter(|ip| self.ipv4_capable_peers.contains(ip))
            .collect();
        let local_as = self.rib.local_as;
        let public_as = self.rib.confederation_id.unwrap_or(local_as);
        // RFC 4724 §4.1: while the IPv4 selection-deferral gate is closed,
        // incremental propagation is suppressed the same way the initial
        // dump is — nothing is written to AdjRibOut until the gate opens.
        let v4_deferred = self.selection_deferral.v4_deferred();
        for peer_ip in established_peers {
            let peer_type = self
                .rib
                .peer_types
                .get(&peer_ip)
                .copied()
                .unwrap_or(PeerType::External);
            let local_next_hop = self.rib.own_next_hop_v4(&peer_ip);
            let Some(export_policy) = self.export_policies.get(&peer_ip) else {
                tracing::error!(peer = %peer_ip, "export_policies missing peer — skipping propagation");
                continue;
            };
            let Some(adj_rib_out) = self.adj_ribs_out.get_mut(&peer_ip) else {
                tracing::error!(peer = %peer_ip, "adj_ribs_out missing peer — skipping propagation");
                continue;
            };
            let rr_clients = &self.rib.rr_clients;
            let loc_rib = &self.rib.loc_rib;
            let next_hop_treatment = self.rib.next_hop_treatment_v4(&peer_ip);
            // RFC 4271 §9.2.1.1: MRAI is applied to eBGP peers only (option
            // (b) of the iBGP SHOULD), per destination. The gate wraps the
            // Adj-RIB-Out diff so a held-back announcement is rolled back out
            // of the Adj-RIB-Out (see `MraiTracker::gate`).
            let mut mrai = (peer_type == PeerType::External).then_some(&mut self.mrai);
            let now = Instant::now();
            let decisions: Vec<PrefixDecision> = nlris
                .iter()
                .map(|&nlri| {
                    let propagate = |adj: &mut AdjRibOut<Ipv4Addr>| {
                        propagate_prefix(
                            nlri,
                            loc_rib,
                            adj,
                            rr_clients,
                            export_policy,
                            peer_type,
                            local_as,
                            public_as,
                            local_next_hop,
                            next_hop_treatment,
                            v4_deferred,
                        )
                    };
                    match mrai.as_deref_mut() {
                        Some(mrai) => mrai.gate(peer_ip, nlri, now, adj_rib_out, propagate),
                        None => propagate(adj_rib_out),
                    }
                })
                .collect();
            // Accumulate into the coalescing buffer; flush_pending() will drain
            // all peers at once when the event channel goes quiet.
            self.pending_decisions
                .entry(peer_ip)
                .or_default()
                .extend(decisions);
        }
        // Sync advertised counts after all propagation is complete.
        let peers: Vec<IpAddr> = self.adj_ribs_out.keys().copied().collect();
        for peer_ip in peers {
            self.sync_advertised(peer_ip);
        }
        let _ = self.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Changed as i32,
            peer: None,
        });
    }

    /// Re-propagates destinations held back by MRAI whose interval has now
    /// elapsed, for both address families.
    ///
    /// Called every MRAI/2 by the event loop, which must call `flush_pending`
    /// afterwards (propagation only buffers). Because a held-back announcement
    /// never reached the peer's Adj-RIB-Out (see [`MraiTracker::gate`]), the
    /// re-propagation diffs the current best route against what the peer
    /// actually holds and so yields the announcement — RFC 4271 §9.2.1.1: "the
    /// last route selected SHALL be advertised at the end of
    /// MinRouteAdvertisementIntervalTimer".
    pub(crate) fn flush_mrai_pending(&mut self) {
        let now = Instant::now();
        let ready = self.mrai.take_ready(now);
        if !ready.is_empty() {
            self.propagate_to_all_peers(&ready);
        }
        let ready_v6 = self.mrai_v6.take_ready(now);
        if !ready_v6.is_empty() {
            self.propagate_to_all_peers_v6(&ready_v6);
        }
    }

    /// Returns `true` if any eBGP peer has destinations held back by MRAI, in
    /// either address family.
    ///
    /// Used by the event loop to decide whether to run `flush_mrai_pending`.
    pub(crate) fn has_mrai_pending(&self) -> bool {
        self.mrai.has_pending() || self.mrai_v6.has_pending()
    }

    /// Reports `affected` to every `WatchRoutes` subscriber
    /// ([`RouteWatchers::mark_v4`](super::route_watch::RouteWatchers::mark_v4)):
    /// each is sent the prefixes' state as the Loc-RIB has it when it gets
    /// to them, `Announced` with the best route or `Withdrawn`.
    pub(super) fn emit_route_events(&self, affected: &[Nlri<Ipv4Addr>]) {
        self.route_watchers.mark_v4(&self.rib, affected);
    }

    /// IPv6 counterpart of [`emit_route_events`](Self::emit_route_events).
    pub(super) fn emit_route_events_v6(&self, affected: &[Nlri<Ipv6Addr>]) {
        self.route_watchers.mark_v6(&self.rib, affected);
    }

    pub(super) fn propagate_to_all_peers_v6(&mut self, nlris: &[Nlri<Ipv6Addr>]) {
        // Only send IPv6 UPDATEs to peers that negotiated the Multi-Protocol
        // capability for IPv6 unicast (RFC 4760).
        let established_peers: Vec<IpAddr> = self
            .rib
            .peer_types
            .keys()
            .copied()
            .filter(|ip| self.ipv6_capable_peers.contains(ip))
            .collect();
        let local_as = self.rib.local_as;
        let public_as = self.rib.confederation_id.unwrap_or(local_as);
        let v6_deferred = self.selection_deferral.v6_deferred();
        for peer_ip in established_peers {
            let peer_type = self
                .rib
                .peer_types
                .get(&peer_ip)
                .copied()
                .unwrap_or(PeerType::External);
            let Some(export_policy_v6) = self.export_policies_v6.get(&peer_ip) else {
                tracing::error!(peer = %peer_ip, "export_policies_v6 missing peer — skipping v6 propagation");
                continue;
            };
            let Some(adj_rib_out_v6) = self.adj_ribs_out_v6.get_mut(&peer_ip) else {
                tracing::error!(peer = %peer_ip, "adj_ribs_out_v6 missing peer — skipping v6 propagation");
                continue;
            };
            let rr_clients = &self.rib.rr_clients;
            let loc_rib_v6 = &self.rib.loc_rib_v6;
            let next_hop_treatment = self.rib.next_hop_treatment_v6(&peer_ip);
            let local_ipv6 = self.rib.own_next_hop_v6(&peer_ip);
            // RFC 4271 §9.2.1.1 is per destination, not per address family,
            // and RFC 4760 does not exempt MP_REACH_NLRI: same eBGP gate as
            // `propagate_to_all_peers`.
            let mut mrai = (peer_type == PeerType::External).then_some(&mut self.mrai_v6);
            let now = Instant::now();
            let decisions: Vec<PrefixDecisionV6> = nlris
                .iter()
                .map(|&nlri| {
                    let propagate = |adj: &mut AdjRibOut<Ipv6Addr>| {
                        propagate_prefix_v6(
                            nlri,
                            loc_rib_v6,
                            adj,
                            rr_clients,
                            export_policy_v6,
                            peer_type,
                            local_as,
                            public_as,
                            local_ipv6,
                            next_hop_treatment,
                            v6_deferred,
                        )
                    };
                    match mrai.as_deref_mut() {
                        Some(mrai) => mrai.gate(peer_ip, nlri, now, adj_rib_out_v6, propagate),
                        None => propagate(adj_rib_out_v6),
                    }
                })
                .collect();
            self.pending_decisions_v6
                .entry(peer_ip)
                .or_default()
                .extend(decisions);
        }
        // Sync advertised counts after all v6 propagation is complete. Needed
        // here too (not just in `propagate_to_all_peers`): `sync_advertised`
        // reads both `adj_ribs_out` and `adj_ribs_out_v6`, but a caller may
        // invoke this v6 path without a preceding/following v4 call (e.g.
        // `on_route_update` when only `affected_v6` is non-empty) — without
        // this, `prefixes_advertised` would stay stale after a v6-only
        // propagation until some unrelated v4 event happened to resync it.
        let peers: Vec<IpAddr> = self.adj_ribs_out_v6.keys().copied().collect();
        for peer_ip in peers {
            self.sync_advertised(peer_ip);
        }
    }

    /// Drains all per-peer coalescing buffers and sends the accumulated
    /// decisions as batched UPDATE messages.
    ///
    /// Called by the event loop when the event channel drains (natural
    /// quiescence after a burst), and before MRAI timer processing. Batching
    /// decisions across multiple `on_route_update` calls maximises the number
    /// of NLRIs packed per UPDATE message — particularly important during
    /// full-table sessions where many prefixes share the same attribute set.
    ///
    /// RFC 4271 §9.2: "the speaker SHOULD try to combine as many feasible
    /// routes as possible in the UPDATE messages."
    ///
    /// This is also where the Loc-RIB size gauges are published: every write
    /// that can change the Loc-RIB ends with a `flush_pending`, whether it
    /// came from the event loop, a timer or a management call (#459). Both
    /// sizes are O(1) to read.
    ///
    /// The sessions with decisions buffered are pumped within one hold's
    /// budget between them, not one each (ADR-071).
    pub(crate) fn flush_pending(&mut self) {
        let mut peers: Vec<IpAddr> = self
            .pending_decisions
            .keys()
            .chain(self.pending_decisions_v6.keys())
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        // Only those with decisions buffered are pumped, as before; the
        // others' empty buffers are dropped.
        peers.retain(|peer_ip| {
            let buffered = self
                .pending_decisions
                .get(peer_ip)
                .is_some_and(|d| !d.is_empty())
                || self
                    .pending_decisions_v6
                    .get(peer_ip)
                    .is_some_and(|d| !d.is_empty());
            if !buffered {
                self.pending_decisions.remove(peer_ip);
                self.pending_decisions_v6.remove(peer_ip);
            }
            buffered
        });
        // In a fixed order, so a run can be repeated. A session the budget
        // does not reach is not left behind: it gets a turn of its own, as
        // soon as its queue has room.
        peers.sort_unstable();
        self.pump_buffered(peers);
        crate::metrics::set_loc_rib_sizes(self.rib.loc_rib.len(), self.rib.loc_rib_v6.len());
    }

    /// Sends IPv4 `decisions` to `peer_ip` now, after (and together with)
    /// anything already buffered for that peer. For callers that cannot wait
    /// for [`flush_pending`](Self::flush_pending).
    pub(super) fn send_decisions(&mut self, peer_ip: IpAddr, decisions: Vec<PrefixDecision>) {
        buffer_decisions(&mut self.pending_decisions, peer_ip, decisions);
        self.flush_peer(peer_ip);
    }

    /// IPv6 counterpart of [`send_decisions`](Self::send_decisions).
    pub(super) fn send_decisions_v6(&mut self, peer_ip: IpAddr, decisions: Vec<PrefixDecisionV6>) {
        buffer_decisions(&mut self.pending_decisions_v6, peer_ip, decisions);
        self.flush_peer(peer_ip);
    }

    /// Drains `peer_ip`'s coalescing buffers into what its session is owed,
    /// and pumps (see `pump`). Nothing is sent around the buffers, so no
    /// decision overtakes an older one; and what is sent is built from the
    /// Adj-RIB-Out when it is sent, which each decision has already updated.
    fn flush_peer(&mut self, peer_ip: IpAddr) {
        let buffered = self
            .pending_decisions
            .get(&peer_ip)
            .is_some_and(|d| !d.is_empty())
            || self
                .pending_decisions_v6
                .get(&peer_ip)
                .is_some_and(|d| !d.is_empty());
        if buffered {
            // The pump marks the buffers first.
            self.pump_peer(peer_ip);
        } else {
            self.pending_decisions.remove(&peer_ip);
            self.pending_decisions_v6.remove(&peer_ip);
        }
    }
}

/// Appends `decisions` to `peer_ip`'s buffer, taking over the allocation when
/// the buffer is empty (a full-table dump is large).
fn buffer_decisions<D>(buffers: &mut HashMap<IpAddr, Vec<D>>, peer_ip: IpAddr, decisions: Vec<D>) {
    let buffer = buffers.entry(peer_ip).or_default();
    if buffer.is_empty() {
        *buffer = decisions;
    } else {
        buffer.extend(decisions);
    }
}

/// RFC 4271 §9.2.1.1 MinRouteAdvertisementIntervalTimer state for one address
/// family, kept per eBGP peer and per destination.
///
/// > "Two UPDATE messages sent by a BGP speaker to a peer that advertise
/// > feasible routes and/or withdrawal of unfeasible routes to some common
/// > set of destinations MUST be separated by at least
/// > MinRouteAdvertisementIntervalTimer. [...] If new routes are selected
/// > multiple times while awaiting the expiration of
/// > MinRouteAdvertisementIntervalTimer, the last route selected SHALL be
/// > advertised at the end of MinRouteAdvertisementIntervalTimer."
///
/// Withdrawals are deliberately **not** held back (the RFC 1771 §9.2.3.1
/// behaviour, which RFC 4271 dropped). Delaying a withdrawal keeps a
/// blackholed path alive at the peer; see `crates/ironbgpd/RFC.md` §9.2.1.1.
pub(crate) struct MraiTracker<A: IpAddress> {
    /// When each destination was last announced to each peer.
    last_sent: HashMap<IpAddr, ironbgp_rib::growing::GrowingMap<Nlri<A>, Instant>>,
    /// Destinations whose announcement is being held back. A set, so several
    /// selections inside one interval collapse to one release.
    pending: HashMap<IpAddr, HashSet<Nlri<A>>>,
}

impl<A: IpAddress> MraiTracker<A> {
    pub(crate) fn new() -> Self {
        Self {
            last_sent: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// Runs `propagate` (one destination's Adj-RIB-Out diff for `peer`) under
    /// the MRAI gate.
    ///
    /// An announcement inside the interval is held back: the Adj-RIB-Out is
    /// restored to the route the peer actually has, the destination is marked
    /// pending, and `NoChange` is returned. Restoring is what makes the later
    /// release work: [`take_ready`](Self::take_ready) re-propagates the
    /// destination, and the diff against the restored entry yields the
    /// announcement. Committing the held-back route instead would make that
    /// diff `NoChange` and strand the peer on a stale path.
    ///
    /// A withdrawal is passed through immediately and cancels any pending
    /// announcement for the destination.
    pub(crate) fn gate<D: OutboundDecision>(
        &mut self,
        peer: IpAddr,
        nlri: Nlri<A>,
        now: Instant,
        adj_rib_out: &mut AdjRibOut<A>,
        propagate: impl FnOnce(&mut AdjRibOut<A>) -> D,
    ) -> D {
        // Only a destination inside its interval can be held back, so only
        // it needs a snapshot of what the peer currently holds.
        let sent = self
            .in_window(peer, &nlri, now)
            .then(|| adj_rib_out.get(&nlri));
        let decision = propagate(adj_rib_out);
        match decision.kind() {
            DecisionKind::Announce => {
                if let Some(sent) = sent {
                    match sent {
                        // eBGP Adj-RIB-Out: `insert` always accepts, and its
                        // confed-segment strip is idempotent on a stored route.
                        Some(route) => {
                            let _ = adj_rib_out.insert(route);
                        }
                        None => {
                            let _ = adj_rib_out.withdraw(&nlri);
                        }
                    }
                    self.pending.entry(peer).or_default().insert(nlri);
                    D::NO_CHANGE
                } else {
                    self.last_sent.entry(peer).or_default().insert(nlri, now);
                    self.cancel_pending(peer, &nlri);
                    decision
                }
            }
            DecisionKind::Withdraw => {
                self.cancel_pending(peer, &nlri);
                if let Some(m) = self.last_sent.get_mut(&peer) {
                    m.remove(&nlri);
                }
                decision
            }
            DecisionKind::NoChange => decision,
        }
    }

    /// `true` if `nlri` was announced to `peer` less than [`MRAI`] ago.
    fn in_window(&self, peer: IpAddr, nlri: &Nlri<A>, now: Instant) -> bool {
        self.last_sent
            .get(&peer)
            .and_then(|m| m.get(nlri))
            .is_some_and(|t| now.saturating_duration_since(*t) < MRAI)
    }

    /// Whether an announcement of `nlri` to `peer` is held back, waiting for
    /// its interval to end.
    pub(crate) fn is_pending(&self, peer: IpAddr, nlri: &Nlri<A>) -> bool {
        self.pending.get(&peer).is_some_and(|p| p.contains(nlri))
    }

    fn cancel_pending(&mut self, peer: IpAddr, nlri: &Nlri<A>) {
        if let Some(p) = self.pending.get_mut(&peer) {
            p.remove(nlri);
        }
    }

    /// Removes and returns every pending destination whose interval has
    /// elapsed for its peer, deduplicated across peers.
    ///
    /// Readiness is per (peer, destination): a destination announced recently
    /// stays pending even if other destinations for the same peer are ready.
    /// A destination still inside its interval for some other peer is safe
    /// to re-propagate anyway — the gate holds it back again for that peer.
    pub(crate) fn take_ready(&mut self, now: Instant) -> Vec<Nlri<A>> {
        let mut ready = HashSet::new();
        for (peer, pending) in &mut self.pending {
            let last_sent = self.last_sent.get(peer);
            pending.retain(|nlri| {
                let elapsed = last_sent
                    .and_then(|m| m.get(nlri))
                    .is_none_or(|t| now.saturating_duration_since(*t) >= MRAI);
                if elapsed {
                    ready.insert(*nlri);
                }
                !elapsed
            });
        }
        ready.into_iter().collect()
    }

    /// `true` if any peer has a held-back destination.
    pub(crate) fn has_pending(&self) -> bool {
        self.pending.values().any(|s| !s.is_empty())
    }

    /// Takes all state for `peer` out (session down / peer removed), for the
    /// caller to free: a stamp for every destination announced to the peer,
    /// as many as the table, which is freed off the lock
    /// ([`retire_off_lock`](super::peering::retire_off_lock)).
    #[must_use = "the peer's stamps, to free off the lock"]
    pub(crate) fn remove_peer(&mut self, peer: IpAddr) -> impl Sized + use<A> {
        (self.last_sent.remove(&peer), self.pending.remove(&peer))
    }

    /// Marks `nlri` as held back for `peer` without going through
    /// [`gate`](Self::gate).
    #[cfg(test)]
    pub(crate) fn defer(&mut self, peer: IpAddr, nlri: Nlri<A>) {
        self.pending.entry(peer).or_default().insert(nlri);
    }

    /// Sets the last-sent stamp of `nlri` for `peer`.
    #[cfg(test)]
    pub(crate) fn set_last_sent(&mut self, peer: IpAddr, nlri: Nlri<A>, at: Instant) {
        self.last_sent.entry(peer).or_default().insert(nlri, at);
    }

    /// Forgets every last-sent stamp, so the next announcement of any
    /// destination to any peer is outside its interval.
    #[cfg(test)]
    pub(crate) fn clear_last_sent(&mut self) {
        self.last_sent.clear();
    }

    /// Moves every last-sent stamp for `peer` to `at` — lets tests expire the
    /// interval without sleeping.
    #[cfg(test)]
    pub(crate) fn backdate_peer(&mut self, peer: IpAddr, at: Instant) {
        if let Some(m) = self.last_sent.get_mut(&peer) {
            for (_, t) in m.iter_mut() {
                *t = at;
            }
        }
    }
}

/// [`withdraw_route`] for every NLRI in `nlris`, recording each effect in `fx`.
fn withdraw_all<A: IpAddress>(
    peer: PeerId,
    nlris: impl IntoIterator<Item = Nlri<A>>,
    adj_rib_in: &mut AdjRibIn<A>,
    loc_rib: &mut LocRib<A>,
    book: &mut BlackholeBook<A>,
    oracle: &dyn NextHopOracle,
    fx: &mut RibEffects<A>,
) {
    for nlri in nlris {
        fx.push(withdraw_route(
            peer, &nlri, adj_rib_in, loc_rib, book, oracle,
        ));
    }
}

/// Return value of [`process_update`]: what the UPDATE changed in each
/// family's RIBs (best-path changes and null-route changes), plus the
/// NOTIFICATION it requires, if any.
/// The prefixes whose best route changed: the ones RFC 4271 §9.2 requires
/// to be advertised (or withdrawn) to peers.
fn best_changed<A: IpAddress>(effects: &RibEffects<A>) -> Vec<Nlri<A>> {
    effects
        .best
        .iter()
        .filter_map(|change| match change {
            BestPathChange::Announced(nlri, _) | BestPathChange::Withdrawn(nlri) => Some(*nlri),
            BestPathChange::Unchanged => None,
        })
        .collect()
}

pub(super) struct UpdateResult {
    pub(super) v4: RibEffects<Ipv4Addr>,
    pub(super) v6: RibEffects<Ipv6Addr>,
    pub(super) notification: Option<NotificationMessage>,
}

/// Applies one UPDATE from `peer` to its Adj-RIBs-In and the Loc-RIBs, for
/// IPv4 and IPv6 unicast, and returns the resulting best-path changes.
///
/// Withdrawals and RFC 7606 treat-as-withdraw remove the peer's route.
/// Every announcement that survives the error and loop checks goes through
/// [`import_announcement`]: it replaces the peer's older route in Adj-RIB-In
/// (RFC 4271 §9), and import policy decides whether it becomes the peer's
/// Loc-RIB candidate or withdraws the older one (§9.1.1, issue #80).
///
/// Pure with respect to I/O: FIB programming and outbound propagation are
/// the caller's job, driven by the returned [`UpdateResult`].
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(super) fn process_update(
    peer: PeerId,
    mut msg: UpdateMessage,
    adj_rib_in: &mut AdjRibIn<Ipv4Addr>,
    loc_rib: &mut LocRib<Ipv4Addr>,
    adj_rib_in_v6: &mut AdjRibIn<Ipv6Addr>,
    loc_rib_v6: &mut LocRib<Ipv6Addr>,
    policy: &Policy<Route<Ipv4Addr>>,
    policy_v6: &Policy<Route<Ipv6Addr>>,
    peer_type: PeerType,
    peer_bgp_id: Option<Ipv4Addr>,
    oracle_v4: &dyn NextHopOracle,
    oracle_v6: &dyn NextHopOracle,
    local_as: u32,
    confederation_id: Option<u32>,
    local_v4_addr: Option<Ipv4Addr>,
    local_v6_addr: Option<Ipv6Addr>,
    blackhole: &PeerBlackhole,
    books: &mut BlackholeBooks,
    wire: family_gate::WireShape,
) -> UpdateResult {
    let mut fx: RibEffects<Ipv4Addr> = RibEffects::default();
    let mut fx_v6: RibEffects<Ipv6Addr> = RibEffects::default();
    let pipeline_v4 = ImportPipeline {
        policy,
        blackhole: &blackhole.v4,
    };
    let pipeline_v6 = ImportPipeline {
        policy: policy_v6,
        blackhole: &blackhole.v6,
    };
    let mut notification: Option<NotificationMessage> = None;
    let withdrawn_count = msg.withdrawn.len();

    // ── Traditional IPv4 withdrawals (RFC 4271 §4.3) ──────────────────────
    for nlri in &msg.withdrawn {
        // If this NLRI had a blackhole kernel route (bypassed LocRib), record
        // it for withdrawal before clearing from AdjRibIn.
        fx.push(withdraw_route(
            peer,
            nlri,
            adj_rib_in,
            loc_rib,
            &mut books.v4,
            oracle_v4,
        ));
    }

    // ── Single pass over path attributes ─────────────────────────────────
    // Extracts scalar attributes shared by all announced NLRIs, and collects
    // the IPv4 and IPv6 unicast NLRIs carried in MP_REACH_NLRI /
    // MP_UNREACH_NLRI (RFC 4760). Any other AFI/SAFI is logged at debug and
    // skipped (`apply_update` has already discarded a family the session did
    // not negotiate, ADR-057).
    let mut has_origin = false;
    let mut has_as_path = false;
    let mut origin = Origin::Incomplete;
    let mut as_path = AsPath::new();
    let mut next_hop: Option<NextHop> = None;
    let mut local_pref: Option<LocalPref> = None;
    let mut med: Option<Med> = None;
    let mut communities = Vec::new();
    let mut large_communities = ironbgp_types::LargeCommunities::new();
    let mut extended_communities = Vec::new();
    let mut atomic_aggregate = false;
    let mut aggregator = None;
    let mut originator_id: Option<Ipv4Addr> = None;
    let mut cluster_list: Vec<u32> = Vec::new();
    let mut otc: Option<Asn> = None;
    let mut unknown: Vec<UnknownAttribute> = Vec::new();
    // (nlri, next_hop) pairs from MP_REACH_NLRI; next_hop is mandatory there.
    let mut mp_v4_announced: Vec<(Nlri<Ipv4Addr>, NextHop)> = Vec::new();
    let mut mp_v4_withdrawn: Vec<Nlri<Ipv4Addr>> = Vec::new();
    let mut mp_v6_announced: Vec<(Nlri<Ipv6Addr>, NextHop)> = Vec::new();
    let mut mp_v6_withdrawn: Vec<Nlri<Ipv6Addr>> = Vec::new();

    for attr in &msg.attributes {
        match attr {
            PathAttribute::Origin(o) => {
                origin = *o;
                has_origin = true;
            }
            PathAttribute::AsPath(p) => {
                as_path = p.clone();
                has_as_path = true;
            }
            PathAttribute::NextHop(ip) => next_hop = Some(NextHop::V4(*ip)),
            // RFC 4271 §5.1.5: "If it is contained in an UPDATE message
            // that is received from an external peer, then this attribute
            // MUST be ignored by the receiving speaker, except in the case
            // of BGP Confederations [RFC5065]." RFC 5065 §5.2 confirms the
            // exception explicitly: "the restriction... is removed" for
            // confederation-member peers — so a `ConfedMember` peer's
            // LOCAL_PREF is accepted alongside `Internal`'s.
            PathAttribute::LocalPref(lp)
                if matches!(peer_type, PeerType::Internal | PeerType::ConfedMember) =>
            {
                local_pref = Some(LocalPref::new(*lp));
            }
            PathAttribute::Med(m) => med = Some(Med::new(*m)),
            PathAttribute::Communities(cs) => communities.clone_from(cs),
            PathAttribute::LargeCommunities(lcs) => large_communities.clone_from(lcs),
            PathAttribute::ExtendedCommunities(ecs) => extended_communities.clone_from(ecs),
            PathAttribute::AtomicAggregate => atomic_aggregate = true,
            PathAttribute::Aggregator(a) => aggregator = Some(*a),
            // RFC 7606 §7.9 / §7.10 revise RFC 4456's error handling: "if
            // the ORIGINATOR_ID [CLUSTER_LIST] attribute is received from an
            // external neighbor, it SHALL be discarded using the approach of
            // 'attribute discard'". Both feed best-path tie-breaking (RFC
            // 4456 §9) and are reflected to iBGP peers, so a peer outside
            // the local AS must not be able to set them.
            //
            // A confederation Member-AS peer is an external peer in RFC
            // 4271's sense ("in a different Autonomous System"), and RFC
            // 5065 lifts only specific restrictions for it (LOCAL_PREF in
            // §5.2, path selection in §5.3) — none for these attributes, and
            // RFC 4456 does not address confederations. They are therefore
            // kept only from `Internal` peers, which matches the outbound
            // side: `route_to_attributes` strips them toward `ConfedMember`
            // peers so cluster IDs stay scoped to one Member-AS.
            PathAttribute::OriginatorId(id) if peer_type == PeerType::Internal => {
                originator_id = Some(*id);
            }
            PathAttribute::ClusterList(list) if peer_type == PeerType::Internal => {
                cluster_list.clone_from(list);
            }
            PathAttribute::OnlyToCustomer(asn) => otc = Some(*asn),
            // RFC 4271 §5: "Paths with unrecognized transitive optional
            // attributes SHOULD be accepted [and] passed... to other BGP
            // peers with the Partial bit... set to 1. Unrecognized
            // non-transitive optional attributes MUST be quietly ignored
            // and not passed along." Optional=bit 0x80, Transitive=bit
            // 0x40 of the attribute Flags octet; store only when both are
            // set, matching ironbgp-session's own encoder condition for
            // when it sets the Partial bit on re-forward.
            PathAttribute::Unknown {
                flags,
                type_code,
                value,
            } if flags & 0x80 != 0 && flags & 0x40 != 0 => {
                unknown.push(UnknownAttribute::new(*type_code, value.clone()));
            }
            PathAttribute::MpReachNlri(mp) => {
                if mp.afi_safi == AfiSafi::IPV4_UNICAST {
                    for prefix in &mp.prefixes {
                        if let Prefix::V4(nlri) = prefix {
                            mp_v4_announced.push((*nlri, mp.next_hop));
                        }
                    }
                } else if mp.afi_safi == AfiSafi::IPV6_UNICAST {
                    for prefix in &mp.prefixes {
                        if let Prefix::V6(nlri) = prefix {
                            mp_v6_announced.push((*nlri, mp.next_hop));
                        }
                    }
                } else {
                    tracing::debug!(
                        peer = %peer,
                        afi_safi = %mp.afi_safi,
                        "MP_REACH_NLRI for unsupported AFI/SAFI — skipping"
                    );
                }
            }
            PathAttribute::MpUnreachNlri(mp) => {
                if mp.afi_safi == AfiSafi::IPV4_UNICAST {
                    for prefix in &mp.prefixes {
                        if let Prefix::V4(nlri) = prefix {
                            mp_v4_withdrawn.push(*nlri);
                        }
                    }
                } else if mp.afi_safi == AfiSafi::IPV6_UNICAST {
                    for prefix in &mp.prefixes {
                        if let Prefix::V6(nlri) = prefix {
                            mp_v6_withdrawn.push(*nlri);
                        }
                    }
                } else {
                    tracing::debug!(
                        peer = %peer,
                        afi_safi = %mp.afi_safi,
                        "MP_UNREACH_NLRI for unsupported AFI/SAFI — skipping"
                    );
                }
            }
            _ => {}
        }
    }

    // ── RFC 7606 §3(d): missing well-known mandatory attribute ────────────
    // "If any of the well-known mandatory attributes are not present in an
    // UPDATE message, then 'treat-as-withdraw' MUST be used." This revises
    // RFC 4271 §6.3, which specified a NOTIFICATION/session reset here.
    //
    // Treat-as-withdraw (RFC 7606 §2): "the UPDATE message... MUST be
    // treated as though all contained routes had been withdrawn just as if
    // they had been listed in the WITHDRAWN ROUTES field... thus causing
    // them to be removed from the Adj-RIB-In" — so any prefix this UPDATE
    // would have announced is actively withdrawn (not merely left
    // un-inserted), and the session stays up with no NOTIFICATION sent.
    let has_v4_announces = !msg.announced.is_empty() || !mp_v4_announced.is_empty();
    let has_any_announces = has_v4_announces || !mp_v6_announced.is_empty();
    // Whether the *wire message* encodes reachable NLRI at all, independent
    // of whether this daemon supports/installs that particular AFI/SAFI
    // locally. `has_any_announces` above is filtered to only the AFI/SAFIs
    // this daemon recognizes (IPv4/IPv6 unicast, via mp_v4_announced/
    // mp_v6_announced) — an MP_REACH_NLRI for an unsupported AFI/SAFI (e.g.
    // IPv4 multicast) is silently skipped in the attribute-processing loop
    // above and never added to those, which would make `has_any_announces`
    // wrongly `false` even though the message plainly does encode reachable
    // NLRI. This check is the RFC 7606 §5.2 gate below's condition — it
    // must not be conflated with "did this daemon install anything."
    //
    // Judged on `wire`, the UPDATE as received: a part discarded because its
    // family was not negotiated (ADR-057) is still part of the message.
    let has_reachable_nlri_on_wire = wire.reachable_nlri;
    if has_any_announces {
        let missing_attr = if !has_origin {
            Some(1u8) // ORIGIN type code
        } else if !has_as_path {
            Some(2u8) // AS_PATH type code
        } else if wire.classic_nlri && next_hop.is_none() {
            // NEXT_HOP required for traditional (non-MP) IPv4 announcements,
            // whether or not IPv4 unicast was negotiated (ADR-057): its
            // absence makes the whole UPDATE treat-as-withdraw.
            Some(3u8) // NEXT_HOP type code
        } else {
            None
        };
        if let Some(attr_type) = missing_attr {
            tracing::warn!(
                peer = %peer,
                attr_type,
                "mandatory well-known attribute missing (RFC 7606 §3(d)) — treat-as-withdraw"
            );
            let treat_as_withdraw_v4: Vec<Nlri<Ipv4Addr>> = msg
                .announced
                .drain(..)
                .chain(mp_v4_announced.drain(..).map(|(nlri, _)| nlri))
                .collect();
            for nlri in treat_as_withdraw_v4 {
                fx.push(withdraw_route(
                    peer,
                    &nlri,
                    adj_rib_in,
                    loc_rib,
                    &mut books.v4,
                    oracle_v4,
                ));
            }
            let treat_as_withdraw_v6: Vec<Nlri<Ipv6Addr>> =
                mp_v6_announced.drain(..).map(|(nlri, _)| nlri).collect();
            for nlri in treat_as_withdraw_v6 {
                fx_v6.push(withdraw_route(
                    peer,
                    &nlri,
                    adj_rib_in_v6,
                    loc_rib_v6,
                    &mut books.v6,
                    oracle_v6,
                ));
            }
        }
    } else if has_reachable_nlri_on_wire {
        // This UPDATE does encode reachable NLRI on the wire (e.g. an
        // MP_REACH_NLRI for an AFI/SAFI this daemon doesn't support/install
        // locally) — `has_any_announces` was false only because nothing
        // from it was recognized, not because the message has no reachable
        // NLRI. RFC 7606 §3(d) treat-as-withdraw still applies to any
        // missing mandatory attribute here, but since nothing was
        // installed for this AFI/SAFI in the first place, there's nothing
        // to actively withdraw either — a silent no-op. Critically, §5.2's
        // session-reset exception below does NOT apply: it's conditioned
        // on no reachable NLRI at all, which isn't the case here.
    } else {
        // ── RFC 7606 §5.2: missing NLRI ────────────────────────────────────
        // "if an UPDATE message is encountered that does contain path
        // attributes other than MP_UNREACH_NLRI and doesn't encode any
        // reachable NLRI, we cannot be confident that the NLRI have been
        // successfully parsed as Section 3(j) requires. For this reason, if
        // any path attribute errors are encountered in such an UPDATE
        // message and if any encountered error specifies an error-handling
        // approach other than 'attribute discard', then the 'session
        // reset' approach MUST be used."
        //
        // Neither `has_any_announces` nor `has_reachable_nlri_on_wire` hold
        // here, so this UPDATE carries no traditional NLRI and no
        // MP_REACH_NLRI at all (reachable or otherwise). The only messages
        // that are *legitimately* attribute-bearing with no reachable NLRI
        // are a
        // fully empty legacy End-of-RIB (no attributes at all) and an
        // MP_UNREACH_NLRI-only End-of-RIB/withdrawal (RFC 4724 §2) — both
        // have no attribute other than MP_UNREACH_NLRI, so `has_non_unreach_attr`
        // is false for them and this block is a no-op. Any other
        // attribute-bearing, NLRI-less UPDATE is exactly the case Section
        // 5.2 describes: there's no reachable NLRI to treat-as-withdraw, so
        // a missing-mandatory-attribute error here (which Section 3(d)
        // would otherwise resolve via treat-as-withdraw) MUST instead reset
        // the session.
        let has_non_unreach_attr = wire.non_unreach_attr;
        if has_non_unreach_attr {
            let missing_attr = if !has_origin {
                Some(1u8) // ORIGIN type code
            } else if !has_as_path {
                Some(2u8) // AS_PATH type code
            } else {
                None
            };
            if let Some(attr_type) = missing_attr {
                tracing::warn!(
                    peer = %peer,
                    attr_type,
                    "mandatory well-known attribute missing on an UPDATE with \
                     no reachable NLRI (RFC 7606 §5.2) — session reset"
                );
                notification = Some(NotificationMessage {
                    error: NotificationError::UpdateMessage(
                        UpdateMsgError::MissingWellKnownAttribute,
                    ),
                    data: vec![attr_type],
                });
            }
        }
    }

    // ── Pre-policy checks on the AS_PATH (issue #138) ───────────────────────
    // AS 0 (RFC 7607), AS_SET / AS_CONFED_SET (RFC 9774) and an AS loop (RFC
    // 4271 §9.1.2 / RFC 5065 §4) are properties of the whole UPDATE, so they are
    // decided once here. They are
    // *applied* per announced NLRI below, not by discarding the NLRI: an
    // announcement dropped here still replaces the peer's older route for
    // the same NLRI (RFC 4271 §9), so that route must leave service. See
    // `IngressDrop::disposition` for which reasons remove the route from the
    // Adj-RIB-In (treat-as-withdraw) and which keep the ineligible
    // replacement there. Withdrawals in this UPDATE are unaffected.
    let gate = IngressGate::new(local_as, confederation_id, local_v4_addr, local_v6_addr);
    let as_path_drop = gate.check_as_path(&as_path);
    if let Some(drop) = as_path_drop
        && (!msg.announced.is_empty() || !mp_v4_announced.is_empty() || !mp_v6_announced.is_empty())
    {
        if drop.disposition() == Disposition::TreatAsWithdraw {
            tracing::warn!(
                peer = %peer,
                %as_path,
                "{} — treat-as-withdraw (RFC 7606)",
                drop.describe()
            );
        } else {
            tracing::debug!(
                peer = %peer,
                local_as,
                %as_path,
                "{} — announcements are ineligible, older routes withdrawn",
                drop.describe()
            );
        }
    }

    // ── RFC 5065 §5: malformed AS_PATH (confederation-relationship-aware) ──
    // These two conditions can only be detected here, not at the wire-decode
    // layer (`ironbgp-session`) — they depend on the *relationship* with
    // the sending peer (External vs. ConfedMember), which the decoder has no
    // visibility into.
    //
    // RFC 5065 §5 delegates handling to "the procedures of [RFC4271],
    // Section 6.3" — it does not hard-code session reset itself, it cites
    // RFC 4271 §6.3's general UPDATE-error procedure by reference. RFC 7606
    // §3 directly amends that same referenced procedure: "amends Section
    // 6.3 of [RFC4271]... Treat-as-withdraw MUST be used for the cases that
    // specify a session reset and involve any of the attributes ORIGIN,
    // AS_PATH, NEXT_HOP, MULTI_EXIT_DISC, or LOCAL_PREF" (§3(e)). Both RFC
    // 5065 §5 conditions specify a session reset and involve AS_PATH, so
    // they fall under §3(e) even though RFC 5065 itself is absent from RFC
    // 7606's formal "Updates:" list — that list names documents whose
    // *own* text RFC 7606 edits, not every document that merely cites RFC
    // 4271 §6.3's procedure by reference. The one carve-out is RFC 7606
    // §3(j)/§5.2: session reset still applies when NLRI wasn't successfully
    // parsed — handled above by gating this whole block on
    // `notification.is_none()`, so an already-decided §5.2 session reset
    // takes precedence and these conditions are only evaluated when NLRI
    // parsing succeeded.
    if has_as_path && notification.is_none() {
        let confed_segment_from_external = peer_type == PeerType::External
            && as_path.segments().iter().any(|seg| {
                matches!(
                    seg,
                    ironbgp_types::AsPathSegment::ConfedSequence(_)
                        | ironbgp_types::AsPathSegment::ConfedSet(_)
                )
            });
        let malformed_from_confed_member = peer_type == PeerType::ConfedMember
            && !matches!(
                as_path.segments().first(),
                Some(ironbgp_types::AsPathSegment::ConfedSequence(_))
            );
        if confed_segment_from_external || malformed_from_confed_member {
            if has_reachable_nlri_on_wire {
                tracing::warn!(
                    peer = %peer,
                    %as_path,
                    confed_segment_from_external,
                    malformed_from_confed_member,
                    "malformed AS_PATH (RFC 5065 §5) — treat-as-withdraw (RFC 7606 §3(e))"
                );
                let treat_as_withdraw_v4: Vec<Nlri<Ipv4Addr>> = msg
                    .announced
                    .drain(..)
                    .chain(mp_v4_announced.drain(..).map(|(nlri, _)| nlri))
                    .collect();
                for nlri in treat_as_withdraw_v4 {
                    fx.push(withdraw_route(
                        peer,
                        &nlri,
                        adj_rib_in,
                        loc_rib,
                        &mut books.v4,
                        oracle_v4,
                    ));
                }
                let treat_as_withdraw_v6: Vec<Nlri<Ipv6Addr>> =
                    mp_v6_announced.drain(..).map(|(nlri, _)| nlri).collect();
                for nlri in treat_as_withdraw_v6 {
                    fx_v6.push(withdraw_route(
                        peer,
                        &nlri,
                        adj_rib_in_v6,
                        loc_rib_v6,
                        &mut books.v6,
                        oracle_v6,
                    ));
                }
            } else {
                // RFC 7606 §5.2: this UPDATE carries path attributes (at
                // least AS_PATH) but no reachable NLRI at all — draining an
                // empty announced-NLRI list would be a silent no-op, and
                // "we cannot be confident that the NLRI have been
                // successfully parsed as Section 3(j) requires. For this
                // reason, if any path attribute errors are encountered in
                // such an UPDATE message and if any encountered error
                // specifies an error-handling approach other than
                // 'attribute discard', then the 'session reset' approach
                // MUST be used." Treat-as-withdraw (§3(e)) is "other than
                // attribute discard", so session reset applies here instead.
                tracing::warn!(
                    peer = %peer,
                    %as_path,
                    confed_segment_from_external,
                    malformed_from_confed_member,
                    "malformed AS_PATH (RFC 5065 §5) on an UPDATE with no reachable NLRI \
                     (RFC 7606 §5.2) — session reset"
                );
                notification = Some(NotificationMessage {
                    error: NotificationError::UpdateMessage(UpdateMsgError::MalformedAsPath),
                    data: vec![],
                });
            }
        }
    }

    // ── Syntactically invalid NEXT_HOP attribute: whole-UPDATE withdraw ──────
    // RFC 4271 §6.3: "Syntactic correctness means that the NEXT_HOP attribute
    // represents a valid IP host address." RFC 7606 §3(e): "'Treat-as-withdraw'
    // MUST be used for the cases that specify a session reset and involve any
    // of the attributes ORIGIN, AS_PATH, NEXT_HOP, ..."; §2 defines it for the
    // UPDATE message, so *every* route it announces is withdrawn, whichever
    // NLRI field or MP_REACH_NLRI carries it (issue #138). An MP_REACH_NLRI
    // next hop is not the NEXT_HOP attribute and is judged per attribute below.
    // RFC 4760 §3: an UPDATE "that carries no NLRI, other than the one encoded in
    // the MP_REACH_NLRI attribute, SHOULD NOT carry the NEXT_HOP attribute. If
    // such a message contains the NEXT_HOP attribute, the BGP speaker that
    // receives the message SHOULD ignore this attribute." So the attribute is
    // only checked when the classic NLRI field actually uses it.
    if let Some(nh) = next_hop
        && wire.classic_nlri
        && gate.check_next_hop(&nh) == Some(IngressDrop::NextHopSyntax)
    {
        tracing::warn!(
            peer = %peer,
            next_hop = ?nh,
            "{} — treat-as-withdraw of every announced NLRI (RFC 7606 §3(e))",
            IngressDrop::NextHopSyntax.describe()
        );
        withdraw_all(
            peer,
            msg.announced
                .drain(..)
                .chain(mp_v4_announced.drain(..).map(|(nlri, _)| nlri)),
            adj_rib_in,
            loc_rib,
            &mut books.v4,
            oracle_v4,
            &mut fx,
        );
        withdraw_all(
            peer,
            mp_v6_announced.drain(..).map(|(nlri, _)| nlri),
            adj_rib_in_v6,
            loc_rib_v6,
            &mut books.v6,
            oracle_v6,
            &mut fx_v6,
        );
    }

    // ── MP_UNREACH_NLRI withdrawals (RFC 4760) ────────────────────────────
    let mp_withdrawn_count = mp_v4_withdrawn.len();
    for nlri in &mp_v4_withdrawn {
        fx.push(withdraw_route(
            peer,
            nlri,
            adj_rib_in,
            loc_rib,
            &mut books.v4,
            oracle_v4,
        ));
    }

    // ── Announcements: traditional NLRIs + MP_REACH_NLRI V4 prefixes ─────
    // Both paths share the same scalar attributes extracted above. The only
    // difference is the next-hop source: traditional NLRIs use the NEXT_HOP
    // path attribute (optional); MP_REACH_NLRI carries next-hop inline
    // (mandatory) and takes precedence when present.
    // `rejected` counts announcements dropped *before* classification (an
    // `IngressDrop`). `import_v4` counts classification outcomes; only its
    // `rejected` (import policy) feeds
    // `ironbgpd_bgp_import_policy_rejected_total` — an authorized or denied
    // BLACKHOLE request is never an import-policy rejection. The log line
    // reports the sum of the ingress and policy rejections.
    let mut rejected = 0usize;
    let mut import_v4 = ImportTally::default();

    // Wrap once; every route in this UPDATE shares the same Arc<AsPath>.
    let shared_as_path = Arc::new(as_path);
    // Likewise the rare attributes, for IPv4 and IPv6 routes alike: one
    // allocation per UPDATE instead of one per prefix, kept shared as the
    // route is copied into the Loc-RIB. ORIGINATOR_ID and CLUSTER_LIST are
    // stored exactly as received: RFC 4456 §9 best-path step (f), the
    // CLUSTER_LIST step and RR loop prevention on re-advertisement read them
    // from the stored route.
    let shared_rare = ironbgp_rib::RareAttrs {
        communities,
        large_communities,
        extended_communities,
        cluster_list,
        atomic_aggregate,
        aggregator,
        originator_id,
        otc,
        unknown,
        // Only a route this speaker originated can require its next hop.
        next_hop_required: false,
    }
    .into_shared();

    let all_announced = msg
        .announced
        .into_iter()
        .map(|nlri| (nlri, next_hop))
        .chain(
            mp_v4_announced
                .into_iter()
                .map(|(nlri, nh)| (nlri, Some(nh))),
        );

    for (nlri, nh) in all_announced {
        // RFC 4271 §5.1.3 / §6.3: validate NEXT_HOP before accepting the
        // route; the AS_PATH verdict was decided once above.
        let nh_drop = nh.as_ref().and_then(|nh| gate.check_next_hop(nh));
        if as_path_drop.is_none()
            && let (Some(drop), Some(nh)) = (nh_drop, nh)
        {
            tracing::warn!(peer = %peer, prefix = %nlri, next_hop = ?nh,
                "dropping route: {}", drop.describe());
        }
        let drop = IngressDrop::most_severe(as_path_drop, nh_drop);
        if let Some(drop) = drop {
            rejected += 1;
            if drop.disposition() == Disposition::TreatAsWithdraw {
                fx.push(withdraw_route(
                    peer,
                    &nlri,
                    adj_rib_in,
                    loc_rib,
                    &mut books.v4,
                    oracle_v4,
                ));
                continue;
            }
        }

        let mut builder =
            RouteBuilder::with_shared_as_path(nlri, origin, Arc::clone(&shared_as_path))
                .peer_type(peer_type);
        if let Some(id) = peer_bgp_id {
            builder = builder.peer_bgp_id(id);
        }
        if let Some(nh) = nh {
            builder = builder.next_hop(nh);
        }
        if let Some(lp) = local_pref {
            builder = builder.local_pref(lp);
        }
        if let Some(m) = med {
            builder = builder.med(m);
        }
        builder = builder.shared_rare(shared_rare.clone());

        let raw = builder.build();

        // An ineligible announcement (AS loop, own NEXT_HOP) replaces the
        // peer's older route in the Adj-RIB-In and is not a Phase 2 input
        // (RFC 4271 §9, §9.1.2). It is never honored as a blackhole either,
        // and retires the null route the peer's older request held.
        if drop.is_some() {
            fx.push(import_ineligible(
                peer,
                raw,
                adj_rib_in,
                loc_rib,
                &mut books.v4,
                oracle_v4,
            ));
            continue;
        }

        // RFC 4271 §9 + §9.1.1 + RFC 7999 §3.3: replace the peer's
        // Adj-RIB-In route, classify it (BLACKHOLE request, or import policy)
        // and reconcile the Loc-RIB and the null-route book with the outcome.
        fx.push(import_announcement(
            peer,
            raw,
            adj_rib_in,
            loc_rib,
            &mut books.v4,
            &pipeline_v4,
            oracle_v4,
            &mut import_v4,
        ));
    }

    // ── MP_UNREACH_NLRI IPv6 withdrawals (RFC 4760) ──────────────────────────
    let mp_v6_withdrawn_count = mp_v6_withdrawn.len();
    for nlri in &mp_v6_withdrawn {
        fx_v6.push(withdraw_route(
            peer,
            nlri,
            adj_rib_in_v6,
            loc_rib_v6,
            &mut books.v6,
            oracle_v6,
        ));
    }

    // ── IPv6 announcements from MP_REACH_NLRI ─────────────────────────────
    // Same BLACKHOLE + import-policy gate as IPv4. RFC 8212: eBGP peers with no
    // explicit policy default to Reject via `policy_v6` default action.
    // Same split as `rejected` / `import_v4` above.
    let mut rejected_v6 = 0usize;
    let mut import_v6 = ImportTally::default();
    for (nlri, nh) in mp_v6_announced {
        // RFC 4271 §5.1.3 / §6.3, RFC 4291 §2.5 / §2.7, RFC 2545 §3: validate
        // the IPv6 next hop; the AS_PATH verdict was decided once above.
        let nh_drop = gate.check_next_hop(&nh);
        if as_path_drop.is_none()
            && let Some(drop) = nh_drop
        {
            tracing::warn!(peer = %peer, prefix = %nlri, next_hop = ?nh,
                "dropping IPv6 route: {}", drop.describe());
        }
        let drop = IngressDrop::most_severe(as_path_drop, nh_drop);
        if let Some(drop) = drop {
            rejected_v6 += 1;
            if drop.disposition() == Disposition::TreatAsWithdraw {
                fx_v6.push(withdraw_route(
                    peer,
                    &nlri,
                    adj_rib_in_v6,
                    loc_rib_v6,
                    &mut books.v6,
                    oracle_v6,
                ));
                continue;
            }
        }
        let mut builder =
            RouteBuilder::with_shared_as_path(nlri, origin, Arc::clone(&shared_as_path))
                .peer_type(peer_type);
        if let Some(id) = peer_bgp_id {
            builder = builder.peer_bgp_id(id);
        }
        builder = builder.next_hop(nh);
        if let Some(lp) = local_pref {
            builder = builder.local_pref(lp);
        }
        if let Some(m) = med {
            builder = builder.med(m);
        }
        builder = builder.shared_rare(shared_rare.clone());

        let raw = builder.build();

        // Same as IPv4: an ineligible announcement replaces the older route
        // and leaves the peer with no candidate and no blackhole claim.
        if drop.is_some() {
            fx_v6.push(import_ineligible(
                peer,
                raw,
                adj_rib_in_v6,
                loc_rib_v6,
                &mut books.v6,
                oracle_v6,
            ));
            continue;
        }

        // Same classification as IPv4 (RFC 4271 §9 + §9.1.1, RFC 7999 §3.3).
        fx_v6.push(import_announcement(
            peer,
            raw,
            adj_rib_in_v6,
            loc_rib_v6,
            &mut books.v6,
            &pipeline_v6,
            oracle_v6,
            &mut import_v6,
        ));
    }

    crate::metrics::on_import_reject(peer.ip(), import_v4.rejected);
    crate::metrics::on_import_reject(peer.ip(), import_v6.rejected);
    // A refused BLACKHOLE request is silent on the wire and in the FIB, so say
    // so: it is the visible symptom of a missing `blackhole_authorized_prefixes`
    // (or a prefix outside it) after upgrading from a version that honored every
    // BLACKHOLE-tagged route.
    let denied = import_v4.blackhole_denied + import_v6.blackhole_denied;
    if denied > 0 {
        tracing::warn!(
            peer = %peer,
            denied,
            "ignored BLACKHOLE announcement(s): session has no BLACKHOLE agreement, the prefix \
             is outside `blackhole_authorized_prefixes`, or it is an RFC 9234 route leak \
             (RFC 7999 §3.3)"
        );
    }
    // One per UPDATE: DEBUG, never INFO (ADR-079).
    tracing::debug!(
        peer = %peer,
        withdrawn = withdrawn_count,
        mp_withdrawn = mp_withdrawn_count,
        mp_v6_withdrawn = mp_v6_withdrawn_count,
        accepted = import_v4.accepted,
        rejected = rejected + import_v4.rejected,
        blackholed = import_v4.blackholed,
        blackhole_denied = import_v4.blackhole_denied,
        accepted_v6 = import_v6.accepted,
        rejected_v6 = rejected_v6 + import_v6.rejected,
        blackholed_v6 = import_v6.blackholed,
        blackhole_denied_v6 = import_v6.blackhole_denied,
        rib_size = loc_rib.len(),
        rib_v6_size = loc_rib_v6.len(),
        "processed UPDATE"
    );
    UpdateResult {
        v4: fx,
        v6: fx_v6,
        notification,
    }
}

/// [`process_update`] for a session with **no** BLACKHOLE agreement (the
/// default) and throwaway null-route books — the shape most tests want, so
/// they state only what differs.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_update(
    peer: PeerId,
    msg: UpdateMessage,
    adj_rib_in: &mut AdjRibIn<Ipv4Addr>,
    loc_rib: &mut LocRib<Ipv4Addr>,
    adj_rib_in_v6: &mut AdjRibIn<Ipv6Addr>,
    loc_rib_v6: &mut LocRib<Ipv6Addr>,
    policy: &Policy<Route<Ipv4Addr>>,
    policy_v6: &Policy<Route<Ipv6Addr>>,
    peer_type: PeerType,
    peer_bgp_id: Option<Ipv4Addr>,
    oracle_v4: &dyn NextHopOracle,
    oracle_v6: &dyn NextHopOracle,
    local_as: u32,
    confederation_id: Option<u32>,
    local_v4_addr: Option<Ipv4Addr>,
    local_v6_addr: Option<Ipv6Addr>,
) -> UpdateResult {
    let wire = family_gate::WireShape::of(&msg);
    process_update(
        peer,
        msg,
        adj_rib_in,
        loc_rib,
        adj_rib_in_v6,
        loc_rib_v6,
        policy,
        policy_v6,
        peer_type,
        peer_bgp_id,
        oracle_v4,
        oracle_v6,
        local_as,
        confederation_id,
        local_v4_addr,
        local_v6_addr,
        &PeerBlackhole::denied(),
        &mut BlackholeBooks::default(),
        wire,
    )
}
