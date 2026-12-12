//! [`DaemonState`]: the routing state the daemon's use cases operate on.
//!
//! Construction lives here. The behaviour is in sibling modules, one
//! `impl DaemonState` block per concern (session lifecycle, route processing,
//! policy changes, origination, Graceful Restart, FIB notifications).

use super::{OriginatedNextHops, originated_next_hops};

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Instant,
};

use ironbgp_policy::Policy;
use ironbgp_rib::{
    AdjRibIn, AdjRibOut, LocRib, PeerId, RareAttrsInterner, Route,
    oracle::{AlwaysReachable, NextHopOracle},
};
use ironbgp_session::message::{Capability, UpdateMessage};
use ironbgp_session::transport::CloseDrains;
use ironbgp_types::{Asn, PeerType, Role};
use tokio::sync::{broadcast, mpsc, watch};

use crate::persistence::{DaemonInstanceId, DynamicPeerStore, PeerPersistence, PolicyLedger};
use crate::shutdown::ShutdownMessage;

use super::{
    RibSnapshot,
    blackhole::{BlackholeBooks, PeerBlackhole},
    closing::ClosingSessions,
    deferral::SelectionDeferral,
    gr::GracefulRestartState,
    gr_local::EstablishedPeers,
    outbound_queue::{HoldLimits, PeerQueue},
    peering::{
        base_export_policy, config_peer_type, effective_role, import_policy_pair,
        install_rov_import_term, make_adj_ribs_out_pair, peer_blackhole, policy_defaults,
    },
    pump::RoomRequests,
    route::MraiTracker,
    startup_gate::StartupGate,
};
use crate::config::StaleRouteTime;
use crate::outbound::{PrefixDecision, PrefixDecisionV6};
use crate::{config, fib as crate_fib, proto};
use crate_fib::ApplyFibChange;

/// Holds all per-peer routing state and applies BGP event semantics.
///
/// Constructed once at startup from config; `run()` feeds it `SessionEvent`s.
/// The struct owns no I/O — callers hold the session handles and event channel,
/// making the routing logic fully unit-testable without real TCP connections.
///
/// Read-heavy fields live in `Arc<RibSnapshot>`; gRPC handlers clone the `Arc`
/// and release the lock immediately so reads never contend with BGP writes.
pub(crate) struct DaemonState {
    /// Read-heavy routing state; cloned cheaply by gRPC handlers.
    pub(crate) rib: Arc<RibSnapshot>,
    /// One shared `RareAttrs` per distinct value among locally originated
    /// routes, both families (ADR-025). Kept out of [`RibSnapshot`], which
    /// readers clone: the interner frees a set once it holds the only
    /// reference, and a clone would hold another.
    pub(crate) originated_attrs: RareAttrsInterner,
    /// What the API changed in the originated routes since the last summary
    /// line (ADR-080).
    pub(crate) route_activity: crate::route_log::RouteActivity,
    pub(crate) import_policies: HashMap<IpAddr, Policy<Route<Ipv4Addr>>>,
    pub(crate) import_policies_v6: HashMap<IpAddr, Policy<Route<Ipv6Addr>>>,
    pub(crate) export_policies: HashMap<IpAddr, Policy<Route<Ipv4Addr>>>,
    pub(crate) export_policies_v6: HashMap<IpAddr, Policy<Route<Ipv6Addr>>>,
    pub(crate) adj_ribs_in: HashMap<IpAddr, AdjRibIn<Ipv4Addr>>,
    pub(crate) adj_ribs_out: HashMap<IpAddr, AdjRibOut<Ipv4Addr>>,
    pub(crate) adj_ribs_in_v6: HashMap<IpAddr, AdjRibIn<Ipv6Addr>>,
    pub(crate) adj_ribs_out_v6: HashMap<IpAddr, AdjRibOut<Ipv6Addr>>,
    /// Static peer type derived from config; used to reset `AdjRibOut` on reconnect.
    pub(crate) peer_config_types: HashMap<IpAddr, PeerType>,
    pub(crate) update_senders: HashMap<IpAddr, mpsc::Sender<UpdateMessage>>,
    /// Local capabilities advertised in OPEN messages.
    pub(crate) config_capabilities: Vec<Capability>,
    /// Largest BGP message that may be sent to each established peer, from the
    /// peer's capabilities (RFC 8654 §4); see
    /// [`MessageSizeLimit`](ironbgp_session::message::MessageSizeLimit).
    /// Removed when the peer transitions out of Established.
    pub(crate) negotiated_max_len: HashMap<IpAddr, usize>,
    /// Established peers with which IPv4 unicast is negotiated: the peer's OPEN
    /// listed the Multiprotocol capability for <1, 1>, or listed no
    /// Multiprotocol capability at all (ADR-055, `negotiates_ipv4_unicast`).
    ///
    /// Only these peers receive IPv4 UPDATEs and the IPv4 End-of-RIB
    /// (RFC 4760 §8, RFC 5492 §3; #426). Same lifecycle as
    /// `ipv6_capable_peers`.
    pub(crate) ipv4_capable_peers: HashSet<IpAddr>,
    /// Peers that negotiated the IPv6 unicast Multi-Protocol capability (RFC 4760).
    ///
    /// Only these peers receive IPv6 MP_REACH_NLRI / MP_UNREACH_NLRI.
    pub(crate) ipv6_capable_peers: HashSet<IpAddr>,
    /// The log rate limit for routes discarded because their family was not
    /// negotiated (ADR-057). Forgotten per peer at each `on_established`, so
    /// each session logs its first discard of a family.
    pub(crate) unnegotiated_log: super::family_gate::DiscardLog,
    /// Each configured peer's Adj-RIB gauges, made at its first count and
    /// dropped when it is removed (`sync_received`, #522).
    pub(crate) rib_gauges: HashMap<IpAddr, crate::metrics::PeerRibGauges>,
    /// Peers that negotiated RFC 6793 `FourByteAsn` capability.
    ///
    /// AS_PATH is sent unchanged to these peers. For absent peers, AS_PATH is
    /// downgraded (4-byte ASNs replaced with AS_TRANS) and AS4_PATH is added.
    pub(crate) four_byte_peers: HashSet<IpAddr>,
    /// Peers that negotiated RFC 2918 `RouteRefresh` capability.
    ///
    /// `SoftReset` (gRPC) may only send a ROUTE-REFRESH message to peers in
    /// this set. RFC 2918 §4: a router MUST NOT send ROUTE-REFRESH without
    /// having received the corresponding capability from the peer.
    pub(crate) route_refresh_peers: HashSet<IpAddr>,
    /// RFC 4271 §9.2.1.1 Minimum Route Advertisement Interval state for IPv4
    /// unicast toward eBGP peers. See [`MraiTracker`].
    pub(crate) mrai: MraiTracker<Ipv4Addr>,
    /// RFC 4271 §9.2.1.1 MRAI state for IPv6 unicast toward eBGP peers.
    pub(crate) mrai_v6: MraiTracker<Ipv6Addr>,
    /// Sessions the daemon has decided to end, whose UPDATEs are ignored until
    /// they are over.
    pub(super) closing: ClosingSessions,
    /// What each Established session still owes its peer (see
    /// `outbound_queue`), by peer. Made by `on_established`, dropped when the
    /// session ends.
    pub(crate) outbound: HashMap<IpAddr, PeerQueue>,
    /// The last [`PeerQueue::generation`] handed out.
    pub(super) outbound_generation: u64,
    /// Each configured peer's export configuration generation: a number no
    /// earlier export configuration of any peer had, given when the peer is
    /// defined (`new`, `add_peer`) and again whenever its export policy
    /// changes (`set_export_defaults`). Nothing else changes what a peer's
    /// export depends on (its type, next-hop settings, reflection and
    /// role are fixed from definition to removal). The export readback
    /// scopes each observation by it (ADR-066).
    pub(crate) export_config_generations: HashMap<IpAddr, u64>,
    /// The last export configuration generation handed out.
    pub(super) export_config_generation: u64,
    /// Sessions whose queue filled with work still owed, for the event loop to
    /// wait on (see `pump`).
    pub(crate) room: Arc<RoomRequests>,
    /// How much one pump, walk steps included, may do under the lock (see
    /// `outbound_queue`).
    pub(crate) hold_limits: HoldLimits,
    /// Hold-down stops decided but not yet queued to their session; see
    /// `unqueued_stops.rs` for the ordering contract `StartPeer` relies on.
    pub(crate) unqueued_stops: super::unqueued_stops::UnqueuedStops,
    /// Per-peer coalescing buffers for outbound IPv4 prefix decisions, in the
    /// order the decisions were made.
    ///
    /// `on_route_update` accumulates decisions here. The event loop calls
    /// `flush_pending` when the event channel drains (natural quiescence),
    /// which marks the prefixes owed to the peer's session and pumps (see
    /// `pump`), so that the decisions of one burst are packed together. Paths
    /// that must send at once go through `send_decisions`, which drains this
    /// buffer with them.
    pub(crate) pending_decisions: HashMap<IpAddr, Vec<PrefixDecision>>,
    /// Per-peer coalescing buffers for outbound IPv6 prefix decisions.
    pub(crate) pending_decisions_v6: HashMap<IpAddr, Vec<PrefixDecisionV6>>,
    /// Peers that have been removed via [`DaemonCommand::RemovePeer`](super::DaemonCommand::RemovePeer) but whose
    /// session has not yet sent `Retired`.
    ///
    /// While a peer is in this set, `Terminated` opens no restart window and
    /// `AddPeer` for its address is ignored. When `Retired` arrives, the event
    /// loop calls [`DaemonState::remove_peer`] to erase all per-peer state.
    pub(crate) pending_removal: HashSet<IpAddr>,
    /// Configured peers whose session task has died, for health reporting.
    /// A watch channel so that reading it needs no lock on this struct.
    pub(crate) dead_sessions: watch::Sender<BTreeSet<IpAddr>>,
    /// Dead session tasks and when each is replaced (GH #223, ADR-032).
    pub(crate) session_restarts: super::session_restarts::SessionRestarts,
    /// The configuration each peer's session was spawned from, to spawn a
    /// replacement for one whose task died. Set with the peer, removed with
    /// it; nothing changes a peer's session settings in between.
    pub(super) session_peers: HashMap<IpAddr, config::PeerConfig>,
    /// Peers in `pending_removal` that `Terminated` has already torn down, so
    /// that `Retired` does not do it again.
    pub(super) removal_torn_down: HashSet<IpAddr>,
    /// Peers a session has been Established with since the process started,
    /// for the Graceful Restart bits of later OPENs to them.
    pub(super) established_peers: EstablishedPeers,
    /// Each peer's configured RFC 8538 §4.1 stale time. A peer with no entry
    /// has the default.
    pub(super) stale_route_times: HashMap<IpAddr, StaleRouteTime>,
    /// RFC 4724 §4.2 GR state: active windows, stale-NLRI snapshots, peer families.
    ///
    /// See [`GracefulRestartState`] for field-level documentation.
    pub(crate) gr: GracefulRestartState,
    /// RFC 4724 §4.1 Restarting-Speaker outbound-advertisement deferral.
    ///
    /// `SelectionDeferral::disabled()` until `run_with` wires the real
    /// `daemon_start`/`selection_deferral_time` post-construction — mirrors
    /// `install_rpki_import_terms`'s pattern to avoid touching this
    /// struct's ~30 existing `DaemonState::new()` test call sites.
    pub(crate) selection_deferral: SelectionDeferral,
    /// Whether BGP sessions are held until the controller has replayed, and
    /// whether End-of-RIB waits for it (ADR-062).
    /// `NotEnabled` until `build_daemon` reads `replay_timeout`.
    pub(crate) startup_gate: StartupGate,
    /// When the replay timeout started the sessions, while End-of-RIB still
    /// waits for `CompleteReplay`: `None` otherwise. For health reporting, a
    /// watch channel so that reading it needs no lock on this struct.
    pub(crate) replay_timed_out: watch::Sender<Option<tokio::time::Instant>>,
    /// The connections retired sessions are still closing, shared by every
    /// session the daemon spawns (`SpawnConfig::close_drains`): a removed
    /// peer's drain outlives its entry here. Shutdown holds every drain, and
    /// waits for them, until a grace before its deadline (ADR-058, ADR-075).
    pub(crate) close_drains: CloseDrains,
    /// RFC 9003 shutdown reason strings, keyed by peer address.
    ///
    /// Populated when a peer is added (static or dynamic) and has a
    /// `shutdown_message` configured. Used by the coordinated shutdown, whose
    /// CEASE/AdministrativeShutdown NOTIFICATION carries the reason. Not used
    /// by `RemovePeer`, which sends CEASE/PeerDeconfigured, a subcode RFC 9003
    /// §2 gives no Shutdown Communication (ADR-024).
    pub(crate) shutdown_messages: HashMap<IpAddr, ShutdownMessage>,
    /// Per-peer IPv4 prefix limit for RFC 4486 §4 enforcement.
    ///
    /// When a peer's `adj_rib_in.len()` (IPv4 only) exceeds this value after
    /// processing an UPDATE, the session is torn down with a
    /// CEASE/MaximumNumberOfPrefixesReached NOTIFICATION.
    ///
    /// Absent when no `max_prefixes_v4` was configured for the peer.
    pub(crate) peer_max_prefixes_v4: HashMap<IpAddr, u32>,
    /// Per-peer IPv6 prefix limit for RFC 4486 §4 enforcement.
    ///
    /// Mirrors `peer_max_prefixes_v4` but checked against `adj_rib_in_v6.len()`.
    /// Either limit firing causes the session to be torn down.
    pub(crate) peer_max_prefixes_v6: HashMap<IpAddr, u32>,
    /// Idle-hold duration (seconds) after a max-prefix CEASE.
    ///
    /// When non-zero, the session is started again this many seconds after the
    /// CEASE. A peer with no entry (`max_prefixes_restart` absent or `0`)
    /// stays down: see `max_prefix_latched`.
    pub(crate) peer_max_prefixes_restart: HashMap<IpAddr, u16>,
    /// Active max-prefix idle-hold deadlines, keyed by peer address.
    ///
    /// Inserted when a max-prefix CEASE is sent and `max_prefixes_restart > 0`.
    /// The session stays stopped until the deadline, when the event loop sends
    /// it [`SessionCommand::Start`](ironbgp_session::transport::SessionCommand::Start) (RFC 4271 §8.1.3 `IdleHoldTimer_Expires`).
    pub(crate) max_prefix_idle: HashMap<IpAddr, Instant>,
    /// Peers stopped by a max-prefix CEASE with no `max_prefixes_restart`, or
    /// past their `automatic_retry_limit` (see `prefix_restarts`).
    ///
    /// Nothing starts these sessions again by itself; `StartPeer`, removing
    /// the peer or restarting the daemon clears the entry. Held in memory
    /// only.
    pub(crate) max_prefix_latched: HashSet<IpAddr>,
    /// RFC 4486 §4: consecutive restarts after a max-prefix CEASE, and their
    /// bound.
    pub(crate) prefix_restarts: super::prefix_restarts::PrefixRestarts,
    /// `WatchRoutes` subscribers: each Loc-RIB change marks its prefixes
    /// for each of them, and each is sent the prefixes' state when it has
    /// read what came before (`route_watch`, #462, ADR-083). A slow
    /// subscriber is never disconnected and slows no one else.
    pub(crate) route_watchers: super::route_watch::RouteWatchers,
    /// Broadcast channel for peer session state changes.
    ///
    /// `WatchPeers` gRPC handlers subscribe at call time. One that falls
    /// more than 1024 events behind ends with `DATA_LOSS` and must
    /// reconnect for a fresh snapshot (`ironbgpd_watch_lagged_total`).
    pub(crate) peer_tx: broadcast::Sender<proto::PeerEvent>,
    /// Which peer changes are saved across a restart.
    pub(crate) peer_persistence: PeerPersistence,
    /// Where they are saved, with policy changes; `None` saves nothing.
    pub(crate) sidecar: Option<DynamicPeerStore>,
    /// The originated-route store (ADR-073): every change to the originated
    /// routes is written to it before it is applied. `None` keeps none.
    pub(crate) originated_store: Option<crate::originated_store::OriginatedStore>,
    /// The store was begun, or kept, unconfirmed by this start, and every
    /// first OPEN this process sends clears F: it is confirmed once every
    /// configured peer has had a session with this process (#501). Cleared
    /// when that is asked for.
    pub(crate) store_awaits_confirmation: bool,
    /// Peers' definitions and the stored policy changes.
    pub(crate) policy_ledger: PolicyLedger,
    /// This process, for clients that must notice a restart.
    pub(crate) instance_id: DaemonInstanceId,
    /// FIB manager: installs / removes kernel routes on best-path changes.
    ///
    /// `None` when no kernel FIB integration is configured (e.g. tests).
    pub(crate) fib_manager: Option<Arc<dyn ApplyFibChange>>,
    /// RPKI RTR client handle. `None` when `[daemon.rpki]` is not configured.
    /// Cheap to clone (Arc-backed); gRPC handlers clone it per-request like
    /// `fib_manager`.
    pub(crate) rpki: Option<ironbgp_rpki::RtrHandle>,
    /// Set when import policy rejects RPKI-Invalid routes
    /// (`reject_invalid = true`), so `add_peer` gives a new peer the same term.
    /// `None` in monitoring-only mode, even though `rpki` is set then.
    pub(super) rov_reject: Option<ironbgp_rpki::RtrHandle>,
    /// RFC 7999 §3.3: each session's BLACKHOLE agreement and authorized prefix
    /// scope. A peer without an entry, or whose entry is denied (the default),
    /// has every BLACKHOLE-tagged announcement refused with no FIB effect.
    pub(crate) blackhole_sessions: HashMap<IpAddr, PeerBlackhole>,
    /// RFC 7999: which peers hold an authorized blackhole for which prefix —
    /// the single record of the kernel null routes this daemon asked for.
    pub(crate) blackholes: BlackholeBooks,
    /// Next-hop oracle consulted on every IPv4 best-path recompute (RFC 4271 §9.1
    /// steps 1 & 8). Defaults to `AlwaysReachable`; replaced with `DaemonOracle`
    /// once `KernelFib` is initialised at startup.
    pub(super) oracle_v4: Arc<dyn NextHopOracle + Send + Sync>,
    /// Next-hop oracle for IPv6 best-path recompute.
    pub(super) oracle_v6: Arc<dyn NextHopOracle + Send + Sync>,
    /// What a peer added at run time is validated against: the same rules the
    /// configuration file's peers pass at startup.
    pub(crate) peer_context: crate::validation::PeerContext,
}

impl DaemonState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        local_as: u32,
        local_bgp_id: Ipv4Addr,
        local_ipv6: Option<Ipv6Addr>,
        cluster_id: Option<u32>,
        confederation_id: Option<u32>,
        peers: &[config::PeerConfig],
        update_senders: HashMap<IpAddr, mpsc::Sender<UpdateMessage>>,
        config_capabilities: Vec<Capability>,
    ) -> Self {
        let rr_clients: HashSet<IpAddr> = peers
            .iter()
            .filter(|p| p.is_rr_client && p.remote_as == local_as)
            .map(|p| p.address)
            .collect();
        let next_hop_self_peers: HashSet<IpAddr> = peers
            .iter()
            .filter(|p| p.next_hop_self)
            .map(|p| p.address)
            .collect();
        let originated_next_hop: HashMap<IpAddr, OriginatedNextHops> = peers
            .iter()
            .filter_map(|p| originated_next_hops(p).map(|o| (p.address, o)))
            .collect();
        let cluster_id = cluster_id.unwrap_or_else(|| u32::from_be_bytes(local_bgp_id.octets()));
        let is_rr = !rr_clients.is_empty();

        // Computed once (rather than inline in each closure below) so the
        // iBGP-guard warning in `effective_role` fires at most once per peer,
        // not once per policy map built from it.
        let peer_roles: HashMap<IpAddr, Role> = peers
            .iter()
            .filter_map(|p| effective_role(p, local_as).map(|r| (p.address, r)))
            .collect();

        let blackhole_sessions: HashMap<IpAddr, PeerBlackhole> = peers
            .iter()
            .map(|p| {
                (
                    p.address,
                    peer_blackhole(p, peer_roles.get(&p.address).copied()),
                )
            })
            .collect();

        let (import_policies, import_policies_v6) = peers
            .iter()
            .map(|p| {
                let role = peer_roles.get(&p.address).copied();
                let (v4, v6) = import_policy_pair(p, local_as, role, None);
                ((p.address, v4), (p.address, v6))
            })
            .unzip();

        // The same peer type as `peer_config_types` below: the OTC added
        // toward a peer outside the confederation carries its identifier.
        let export_peer_type = |p: &config::PeerConfig| {
            config_peer_type(
                local_as,
                p.remote_as,
                p.confederation_member && confederation_id.is_some(),
            )
        };
        let export_policies = peers
            .iter()
            .map(|p| {
                let role = peer_roles.get(&p.address).copied();
                let policy =
                    base_export_policy(p, export_peer_type(p), local_as, confederation_id, role);
                (p.address, policy)
            })
            .collect();

        // There is no separate `export_default_v6` config knob (unlike import,
        // which has `import_default_v6`) — the same `export_default` value
        // governs both address families, mirrored here into its own
        // `Policy<Route<Ipv6Addr>>` since the policy engine is generic per
        // route type, not per peer.
        let export_policies_v6 = peers
            .iter()
            .map(|p| {
                let role = peer_roles.get(&p.address).copied();
                let policy =
                    base_export_policy(p, export_peer_type(p), local_as, confederation_id, role);
                (p.address, policy)
            })
            .collect();

        let adj_ribs_in = peers
            .iter()
            .map(|p| (p.address, AdjRibIn::new(PeerId::from(p.address))))
            .collect();

        let adj_ribs_in_v6 = peers
            .iter()
            .map(|p| (p.address, AdjRibIn::new(PeerId::from(p.address))))
            .collect();

        // A peer's `confederation_member` flag only takes effect when the
        // daemon itself has a `confederation_id` configured — mirrors
        // `effective_confederation_member`'s graceful degradation, without
        // repeating its warning (already logged at session-spawn time,
        // where the full `PeerConfig`/`DaemonConfig` are both in scope).
        let confed_member =
            |p: &config::PeerConfig| p.confederation_member && confederation_id.is_some();

        let peer_config_types = peers
            .iter()
            .map(|p| {
                (
                    p.address,
                    config_peer_type(local_as, p.remote_as, confed_member(p)),
                )
            })
            .collect();

        let (adj_ribs_out, adj_ribs_out_v6) = {
            let mut v4 = HashMap::new();
            let mut v6 = HashMap::new();
            for p in peers {
                let pt = config_peer_type(local_as, p.remote_as, confed_member(p));
                let (aro_v4, aro_v6) = make_adj_ribs_out_pair(
                    PeerId::from(p.address),
                    pt,
                    is_rr.then_some(cluster_id),
                );
                v4.insert(p.address, aro_v4);
                v6.insert(p.address, aro_v6);
            }
            (v4, v6)
        };

        let peer_remote_as = peers.iter().map(|p| (p.address, p.remote_as)).collect();

        let shutdown_messages: HashMap<IpAddr, ShutdownMessage> = peers
            .iter()
            .filter_map(|p| p.shutdown_message.as_ref().map(|m| (p.address, m.clone())))
            .collect();

        let stale_route_times = peers
            .iter()
            .map(|p| (p.address, p.stale_route_time))
            .collect();

        let peer_max_prefixes_v4: HashMap<IpAddr, u32> = peers
            .iter()
            .filter_map(|p| p.max_prefixes_v4.map(|n| (p.address, n)))
            .collect();

        let peer_max_prefixes_v6: HashMap<IpAddr, u32> = peers
            .iter()
            .filter_map(|p| p.max_prefixes_v6.map(|n| (p.address, n)))
            .collect();

        let peer_max_prefixes_restart: HashMap<IpAddr, u16> = peers
            .iter()
            .filter_map(|p| {
                p.max_prefixes_restart
                    .filter(|&r| r > 0)
                    .map(|r| (p.address, r))
            })
            .collect();

        // `WatchPeers`: 1024 events. A subscriber that falls more than 1024
        // events behind sees `RecvError::Lagged`, and its stream ends with
        // DATA_LOSS ("watch stream fell behind"), counted in
        // `ironbgpd_watch_lagged_total{stream="peers"}`; the client must
        // reconnect for a fresh snapshot, which is O(peers). (`WatchRoutes`
        // has no such bound: `route_watch`.)
        let (peer_tx, _) = broadcast::channel(1024);

        let rib = Arc::new(RibSnapshot {
            loc_rib: LocRib::new(),
            loc_rib_v6: LocRib::new(),
            originated_routes: BTreeSet::new(),
            originated_routes_v6: BTreeSet::new(),
            local_as,
            local_bgp_id,
            local_ipv6,
            peer_remote_as,
            peer_types: HashMap::new(),
            established_at: HashMap::new(),
            hold_times: HashMap::new(),
            prefixes_received: HashMap::new(),
            prefixes_advertised: HashMap::new(),
            local_addrs: HashMap::new(),
            next_hop_self_peers,
            originated_next_hop,
            rr_clients,
            cluster_id,
            confederation_id,
            peer_bgp_ids: HashMap::new(),
            eor_received: HashSet::new(),
            eor_received_v6: HashSet::new(),
            gr_capable_peers: HashMap::new(),
            gr_advertised_peers: HashSet::new(),
            gr_peer_restarting: HashSet::new(),
            peer_roles,
            negotiated_roles: HashMap::new(),
        });

        let mut policy_ledger = PolicyLedger::default();
        for p in peers {
            policy_ledger.define_from_file(p.address, policy_defaults(p, local_as));
        }

        Self {
            rib,
            originated_attrs: RareAttrsInterner::new(),
            route_activity: crate::route_log::RouteActivity::default(),
            import_policies,
            import_policies_v6,
            export_policies,
            export_policies_v6,
            adj_ribs_in,
            adj_ribs_out,
            adj_ribs_in_v6,
            adj_ribs_out_v6,
            peer_config_types,
            update_senders,
            config_capabilities,
            negotiated_max_len: HashMap::new(),
            ipv4_capable_peers: HashSet::new(),
            ipv6_capable_peers: HashSet::new(),
            unnegotiated_log: super::family_gate::DiscardLog::default(),
            rib_gauges: HashMap::new(),
            four_byte_peers: HashSet::new(),
            route_refresh_peers: HashSet::new(),
            mrai: MraiTracker::new(),
            mrai_v6: MraiTracker::new(),
            closing: ClosingSessions::default(),
            outbound: HashMap::new(),
            outbound_generation: 0,
            export_config_generations: peers
                .iter()
                .zip(1_u64..)
                .map(|(p, generation)| (p.address, generation))
                .collect(),
            export_config_generation: peers.len() as u64,
            room: Arc::default(),
            hold_limits: HoldLimits::default(),
            unqueued_stops: Default::default(),
            pending_decisions: HashMap::new(),
            pending_decisions_v6: HashMap::new(),
            pending_removal: HashSet::new(),
            dead_sessions: watch::Sender::default(),
            session_restarts: super::session_restarts::SessionRestarts::default(),
            session_peers: peers.iter().map(|p| (p.address, p.clone())).collect(),
            removal_torn_down: HashSet::new(),
            stale_route_times,
            gr: GracefulRestartState::new(),
            established_peers: EstablishedPeers::default(),
            selection_deferral: SelectionDeferral::disabled(),
            startup_gate: StartupGate::NotEnabled,
            replay_timed_out: watch::Sender::default(),
            close_drains: CloseDrains::new(),
            shutdown_messages,
            peer_max_prefixes_v4,
            peer_max_prefixes_v6,
            peer_max_prefixes_restart,
            max_prefix_idle: HashMap::new(),
            max_prefix_latched: HashSet::new(),
            prefix_restarts: super::prefix_restarts::PrefixRestarts::new(peers),
            route_watchers: super::route_watch::RouteWatchers::default(),
            peer_tx,
            peer_persistence: PeerPersistence::default(),
            sidecar: None,
            originated_store: None,
            store_awaits_confirmation: false,
            policy_ledger,
            instance_id: DaemonInstanceId::generate(),
            fib_manager: None,
            rpki: None,
            rov_reject: None,
            blackhole_sessions,
            blackholes: BlackholeBooks::default(),
            oracle_v4: Arc::new(AlwaysReachable),
            oracle_v6: Arc::new(AlwaysReachable),
            // The daemon sets the rest from its configuration; see
            // `bootstrap`.
            peer_context: crate::validation::PeerContext {
                local_as,
                confederation_id,
                md5_enforcement: crate::config::TcpMd5EnforcementConfig::default(),
                graceful_restart_time: 0,
            },
        }
    }

    /// Turns on RFC 6811 reject-Invalid: appends the term to every configured
    /// peer's IPv4 and IPv6 import policy, and records `rtr` so peers added
    /// later get it too.
    ///
    /// Called once, right after the RTR client is spawned — `DaemonState::new`
    /// itself takes no RPKI parameter, since the RTR handle isn't available
    /// until after construction and threading it through would touch this
    /// struct's many existing test call sites.
    pub(crate) fn install_rpki_import_terms(&mut self, rtr: &ironbgp_rpki::RtrHandle) {
        let local_as = Asn::new(self.rib.local_as);
        for policy in self.import_policies.values_mut() {
            install_rov_import_term(policy, rtr, local_as);
        }
        for policy in self.import_policies_v6.values_mut() {
            install_rov_import_term(policy, rtr, local_as);
        }
        self.rov_reject = Some(rtr.clone());
    }
}
