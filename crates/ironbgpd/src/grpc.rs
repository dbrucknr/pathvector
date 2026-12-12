//! gRPC management API server.
//!
//! Exposes three services over a single `tonic` server:
//!
//! - [`PeerService`] — per-peer session state (addresses, AS numbers, uptime,
//!   prefix counts).
//! - [`RibService`] — Loc-RIB queries: best route for a prefix, all best
//!   routes, and all candidate routes for a prefix.
//! - [`PolicyService`] — runtime policy management: replace the import or
//!   export default action for a peer and immediately propagate the change.
//!
//! `PeerService` and `RibService` hold an `Arc<RwLock<DaemonState>>` and
//! acquire a **read** lock for every request.  `PolicyService` requires a
//! **write** lock because it mutates import/export policy maps and re-evaluates
//! RIB state.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use tonic::{Request, Response, Status, transport::server::TcpIncoming};

use ironbgp_policy::DefaultAction;
use ironbgp_rib::PeerId;
use ironbgp_types::{AsPathSegment, LocalPref, Med, NextHop, Origin, PeerType};

use tokio::sync::{mpsc, oneshot};

use ironbgp_session::{message::RouteRefreshMessage, transport::SessionCommand};
use ironbgp_types::AfiSafi;

use crate::{
    DaemonState, RibSnapshot,
    daemon::{
        DaemonCommand, PolicyChange, PolicyChangeError, ReplayOutcome, change_policy,
        list_stored_policies,
    },
    management::{AccessGate, CatchPanic, CountTooLarge, ManagementListener},
    persistence::{Action, Direction, Persistence},
};

// ── Generated protobuf/gRPC code ─────────────────────────────────────────────
//
// The proto types live in a separate `proto.rs` source file so that a
// file-level `#![allow(clippy::all)]` can suppress lints on prost-generated
// code without affecting the rest of this module.  Inner attributes cannot
// appear inside an `include!` expansion in an inline `mod { }` block.

use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use crate::originated_next_hop::RequestedNextHopV6;
use crate::originated_store::{Changes, Journal, Key as StoreKey, OriginatedStore};
use crate::proto;

use proto::{
    AddPeerRequest, AddPeerResponse, Aggregator, AsSegment, ClearStoredPolicyRequest,
    ClearStoredPolicyResponse, CompleteReplayRequest, CompleteReplayResponse, GetBestRouteRequest,
    GetPeerRequest, GetRpkiStatusRequest, GetRpkiStatusResponse, LargeCommunity,
    ListCandidatesRequest, ListOriginatedRoutesRequest, ListOriginatedRoutesResponse,
    ListPeersRequest, ListPeersResponse, ListRoutesRequest, ListRoutesResponse,
    ListStoredPoliciesRequest, ListStoredPoliciesResponse, OriginateRouteRequest,
    OriginateRouteResponse, OriginateRoutesRequest, OriginateRoutesResponse, PeerEvent,
    PeerEventType, PeerState, PolicyAction, RemovePeerRequest, RemovePeerResponse, Route,
    RouteEvent, RouteEventType, RouteResponse, SetExportDefaultRequest, SetExportDefaultResponse,
    SetImportDefaultRequest, SetImportDefaultResponse, SoftResetRequest, SoftResetResponse,
    StartPeerRequest, StartPeerResponse, ValidateRoaRequest, ValidateRoaResponse,
    WatchPeersRequest, WatchRoutesRequest, WithdrawOriginatedRouteRequest,
    WithdrawOriginatedRouteResponse, WithdrawOriginatedRoutesRequest,
    WithdrawOriginatedRoutesResponse,
    daemon_service_server::{DaemonService, DaemonServiceServer},
    origination_service_server::{OriginationService, OriginationServiceServer},
    peer_service_server::{PeerService, PeerServiceServer},
    policy_service_server::{PolicyService, PolicyServiceServer},
    rib_service_server::{RibService, RibServiceServer},
    rpki_service_server::{RpkiService, RpkiServiceServer},
};

// ── Type-conversion helpers ───────────────────────────────────────────────────

fn proto_origin(o: Origin) -> i32 {
    match o {
        Origin::Igp => proto::Origin::Igp as i32,
        Origin::Egp => proto::Origin::Egp as i32,
        Origin::Incomplete => proto::Origin::Incomplete as i32,
    }
}

fn proto_peer_type(pt: PeerType) -> i32 {
    match pt {
        PeerType::External => proto::PeerType::External as i32,
        PeerType::Internal => proto::PeerType::Internal as i32,
        PeerType::Local => proto::PeerType::Unspecified as i32,
        PeerType::ConfedMember => proto::PeerType::ConfedMember as i32,
    }
}

fn proto_as_segment(seg: &AsPathSegment) -> AsSegment {
    let (seg_type, asns): (i32, Vec<u32>) = match seg {
        AsPathSegment::Sequence(asns) => (
            proto::as_segment::Type::Sequence as i32,
            asns.iter().map(|a| a.as_u32()).collect(),
        ),
        AsPathSegment::Set(asns) => (
            proto::as_segment::Type::Set as i32,
            asns.iter().map(|a| a.as_u32()).collect(),
        ),
        AsPathSegment::ConfedSequence(asns) => (
            proto::as_segment::Type::ConfedSequence as i32,
            asns.iter().map(|a| a.as_u32()).collect(),
        ),
        AsPathSegment::ConfedSet(asns) => (
            proto::as_segment::Type::ConfedSet as i32,
            asns.iter().map(|a| a.as_u32()).collect(),
        ),
    };
    AsSegment {
        r#type: seg_type,
        asns,
    }
}

/// Convert an internal `Route<Ipv4Addr>` to its proto representation.
///
/// `peer_id` is the peer from which the route was received; it is stored
/// separately from the route itself in the RIB structures.
pub(crate) fn route_to_proto(
    peer_id: PeerId,
    nlri: ironbgp_types::Nlri<Ipv4Addr>,
    route: &ironbgp_rib::Route<Ipv4Addr>,
) -> Route {
    let peer_address = if route.peer_type == PeerType::Local {
        "local".to_string()
    } else {
        peer_id.ip().to_string()
    };

    let next_hop = match route.next_hop {
        Some(NextHop::V4(ip)) => ip.to_string(),
        Some(NextHop::V6(ip)) => ip.to_string(),
        Some(NextHop::V6WithLinkLocal { global, .. }) => global.to_string(),
        None => String::new(),
    };

    let as_path: Vec<AsSegment> = route
        .as_path
        .segments()
        .iter()
        .map(proto_as_segment)
        .collect();

    let rare = route.rare_or_default();
    let communities: Vec<u32> = rare.communities.iter().map(|c| c.as_u32()).collect();
    let large_communities: Vec<LargeCommunity> = rare
        .large_communities
        .iter()
        .map(|lc| LargeCommunity {
            global_admin: lc.global_administrator,
            local_data1: lc.local_data_1,
            local_data2: lc.local_data_2,
        })
        .collect();
    let extended_communities: Vec<Vec<u8>> = rare
        .extended_communities
        .iter()
        .map(|ec| ec.as_bytes().to_vec())
        .collect();
    let aggregator = rare.aggregator.map(|agg| Aggregator {
        asn: agg.asn.as_u32(),
        address: agg.ip.to_string(),
    });

    Route {
        prefix: nlri.to_string(),
        peer_address,
        peer_type: proto_peer_type(route.peer_type),
        next_hop,
        as_path,
        origin: proto_origin(route.origin),
        local_pref: route.local_pref.map(LocalPref::as_u32),
        med: route.med.map(Med::as_u32),
        communities,
        large_communities,
        extended_communities,
        atomic_aggregate: rare.atomic_aggregate,
        aggregator,
        advertised_next_hops: Vec::new(),
        next_hop_required: rare.next_hop_required,
    }
}

/// A Loc-RIB prefix, for `list_routes` to page through.
#[derive(Clone, Copy)]
enum Key {
    V4(ironbgp_types::Nlri<Ipv4Addr>),
    V6(ironbgp_types::Nlri<Ipv6Addr>),
}

/// Entries per read-guard hold of a whole-table listing (#107).
const LIST_CHUNK: usize = 2048;

/// The one place a listing takes the read lock: `step` runs under
/// successive holds, each told to read at most `chunk` entries into the
/// page it is given, and returns whether more remain. Between holds the
/// guard is released, the page appended to the result and the task yields,
/// so writes go in between. However large the request, no hold reads more
/// than `chunk` entries (#107, #424).
///
/// No clone of the RIB snapshot is held across the listing. One held while a
/// full table is read makes the next write, a block for instance, copy both
/// Loc-RIBs under the write lock (`Arc::make_mut`): about 0.5 s at 3M routes.
/// The result is grown outside the lock: at 3M routes growing it copies
/// hundreds of MiB.
///
/// So a listing is not one atomic view of the table (ADR-033).
async fn read_in_chunks<T>(
    state: &tokio::sync::RwLock<DaemonState>,
    chunk: usize,
    mut step: impl FnMut(&DaemonState, usize, &mut Vec<T>) -> bool,
) -> Vec<T> {
    let chunk = chunk.max(1);
    // Negative control: the snapshot a listing held across its walk before.
    #[cfg(test)]
    let _held =
        if crate::daemon::mutants::active(crate::daemon::mutants::Mutant::ListingHoldsSnapshot) {
            Some(state.read().await.snapshot())
        } else {
            None
        };
    let mut out = Vec::new();
    let mut page = Vec::new();
    loop {
        let guard = crate::lock_timing::read_timed(state, "grpc_read").await;
        let more = step(&guard, chunk, &mut page);
        drop(guard);
        out.append(&mut page);
        if !more {
            return out;
        }
        tokio::task::yield_now().await;
    }
}

/// The chunk a page of a paginated listing is read in.
fn page_chunk() -> usize {
    // Negative control: the whole page in one hold.
    #[cfg(test)]
    if crate::daemon::mutants::active(crate::daemon::mutants::Mutant::PageInOneHold) {
        return usize::MAX;
    }
    LIST_CHUNK
}

/// What a `GetExportStatus` request reads per hold of the read lock.
fn export_status_chunk() -> crate::daemon::outbound_queue::HoldLimits {
    // Negative control: the whole request in one hold.
    #[cfg(test)]
    if crate::daemon::mutants::active(crate::daemon::mutants::Mutant::PageInOneHold) {
        return crate::daemon::outbound_queue::HoldLimits {
            prefixes: usize::MAX,
            time: std::time::Duration::from_secs(3600),
        };
    }
    crate::daemon::export_status::HOLD
}

/// Maps every Loc-RIB best route, IPv4 then IPv6, each family in prefix
/// order, through `v4` / `v6`, `chunk` prefixes per hold of the read lock
/// (see [`read_in_chunks`]).
///
/// A prefix changed during the walk appears as it was when its chunk was
/// read, or not at all if it was removed before. Each prefix appears at most
/// once: the walk resumes after the last prefix it read.
pub(crate) async fn best_routes_chunked<T>(
    state: &tokio::sync::RwLock<DaemonState>,
    chunk: usize,
    mut v4: impl FnMut(
        PeerId,
        ironbgp_types::Nlri<Ipv4Addr>,
        &ironbgp_rib::Route<Ipv4Addr>,
    ) -> Option<T>,
    mut v6: impl FnMut(
        PeerId,
        ironbgp_types::Nlri<Ipv6Addr>,
        &ironbgp_rib::Route<Ipv6Addr>,
    ) -> Option<T>,
) -> Vec<T> {
    let mut after_v4 = None;
    let mut after_v6 = None;
    let mut v4_done = false;
    read_in_chunks(state, chunk, |s, limit, page| {
        let rib = &s.rib;
        let mut read = 0;
        if v4_done {
            for nlri in rib.loc_rib_v6.best_prefixes_after(after_v6).take(limit) {
                read += 1;
                after_v6 = Some(nlri);
                if let (Some(peer), Some(route)) =
                    (rib.loc_rib_v6.best_peer(&nlri), rib.loc_rib_v6.best(&nlri))
                {
                    page.extend(v6(peer, nlri, route));
                }
            }
            return read == limit;
        }
        for nlri in rib.loc_rib.best_prefixes_after(after_v4).take(limit) {
            read += 1;
            after_v4 = Some(nlri);
            if let (Some(peer), Some(route)) =
                (rib.loc_rib.best_peer(&nlri), rib.loc_rib.best(&nlri))
            {
                page.extend(v4(peer, nlri, route));
            }
        }
        // IPv6 starts in the next hold.
        v4_done = read < limit;
        true
    })
    .await
}

pub(crate) fn route_v6_to_proto(
    peer_id: PeerId,
    nlri: ironbgp_types::Nlri<std::net::Ipv6Addr>,
    route: &ironbgp_rib::Route<std::net::Ipv6Addr>,
) -> Route {
    let peer_address = if route.peer_type == PeerType::Local {
        "local".to_string()
    } else {
        peer_id.ip().to_string()
    };

    let next_hop = match route.next_hop {
        Some(NextHop::V4(ip)) => ip.to_string(),
        Some(NextHop::V6(ip)) => ip.to_string(),
        Some(NextHop::V6WithLinkLocal { global, .. }) => global.to_string(),
        None => String::new(),
    };

    let as_path: Vec<AsSegment> = route
        .as_path
        .segments()
        .iter()
        .map(proto_as_segment)
        .collect();

    let rare = route.rare_or_default();
    let communities: Vec<u32> = rare.communities.iter().map(|c| c.as_u32()).collect();
    let large_communities: Vec<LargeCommunity> = rare
        .large_communities
        .iter()
        .map(|lc| LargeCommunity {
            global_admin: lc.global_administrator,
            local_data1: lc.local_data_1,
            local_data2: lc.local_data_2,
        })
        .collect();
    let extended_communities: Vec<Vec<u8>> = rare
        .extended_communities
        .iter()
        .map(|ec| ec.as_bytes().to_vec())
        .collect();
    let aggregator = rare.aggregator.map(|agg| Aggregator {
        asn: agg.asn.as_u32(),
        address: agg.ip.to_string(),
    });

    Route {
        prefix: nlri.to_string(),
        peer_address,
        peer_type: proto_peer_type(route.peer_type),
        next_hop,
        as_path,
        origin: proto_origin(route.origin),
        local_pref: route.local_pref.map(LocalPref::as_u32),
        med: route.med.map(Med::as_u32),
        communities,
        large_communities,
        extended_communities,
        atomic_aggregate: rare.atomic_aggregate,
        aggregator,
        advertised_next_hops: Vec::new(),
        next_hop_required: rare.next_hop_required,
    }
}

// ── PeerService ───────────────────────────────────────────────────────────────

struct PeerServiceImpl {
    state: Arc<tokio::sync::RwLock<DaemonState>>,
    /// Channel to the command processor for AddPeer / RemovePeer at runtime.
    cmd_tx: mpsc::Sender<DaemonCommand>,
    /// Per-peer command senders, used by SoftReset to send ROUTE-REFRESH.
    stop_senders: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
}

/// Renders an RFC 9234 [`ironbgp_types::Role`] the same way as `PeerConfig.role`'s TOML
/// values (`"provider"`, `"rs"`, `"rs_client"`, `"customer"`, `"peer"`), so
/// gRPC/CLI output matches what an operator wrote in config.
fn role_to_str(role: ironbgp_types::Role) -> &'static str {
    match role {
        ironbgp_types::Role::Provider => "provider",
        ironbgp_types::Role::RouteServer => "rs",
        ironbgp_types::Role::RsClient => "rs_client",
        ironbgp_types::Role::Customer => "customer",
        ironbgp_types::Role::Peer => "peer",
    }
}

/// Build a `PeerState` proto message from daemon state for `addr`.
///
/// Returns `None` if `addr` is not in `peer_remote_as` (i.e. not configured).
fn build_peer_state(snap: &RibSnapshot, addr: IpAddr) -> Option<PeerState> {
    let remote_as = *snap.peer_remote_as.get(&addr)?;
    let (session_state, peer_type, hold_time, uptime_seconds) =
        if let Some(&pt) = snap.peer_types.get(&addr) {
            let uptime = snap
                .established_at
                .get(&addr)
                .map_or(0, |t| t.elapsed().as_secs());
            let ht = snap.hold_times.get(&addr).copied().unwrap_or(0);
            (
                proto::SessionState::Established as i32,
                proto_peer_type(pt),
                u32::from(ht),
                uptime,
            )
        } else {
            (
                proto::SessionState::Idle as i32,
                proto::PeerType::Unspecified as i32,
                0u32,
                0u64,
            )
        };

    // O(1) counters — never a Loc-RIB scan (issue #106).
    let stats = snap.peer_rib_stats(addr);

    Some(PeerState {
        address: addr.to_string(),
        remote_as,
        local_as: snap.local_as,
        session_state,
        peer_type,
        hold_time,
        uptime_seconds,
        prefixes_received: stats.received.get(),
        prefixes_accepted: stats.accepted.get(),
        prefixes_advertised: stats.advertised.get(),
        eor_ipv4_received: snap.eor_received.contains(&addr),
        eor_ipv6_received: snap.eor_received_v6.contains(&addr),
        peer_gr_restart_time: snap
            .gr_capable_peers
            .get(&addr)
            .map_or(0, |&t| u32::from(t)),
        configured_role: snap
            .peer_roles
            .get(&addr)
            .map_or_else(String::new, |&r| role_to_str(r).to_string()),
        negotiated_role: snap
            .negotiated_roles
            .get(&addr)
            .map_or_else(String::new, |&r| role_to_str(r).to_string()),
        originated_next_hop_v4: originated_next_hop_to_proto(
            snap.next_hop_treatment_v4(&addr).originated(),
        ),
        originated_next_hop_v6: originated_next_hop_to_proto(
            snap.next_hop_treatment_v6(&addr).originated(),
        ),
    })
}

/// Every configured peer's state, sorted by address for stable CLI output.
///
/// Pure and O(peers): safe to call under the `DaemonState` read guard, which
/// is how the peer handlers use it so they never hold an `Arc<RibSnapshot>`
/// clone (issue #106).
fn peer_states(snap: &RibSnapshot) -> Vec<PeerState> {
    let mut peers: Vec<PeerState> = snap
        .peer_remote_as
        .keys()
        .copied()
        .filter_map(|addr| build_peer_state(snap, addr))
        .collect();
    peers.sort_by_key(|p| p.address.clone());
    peers
}

type PeerEventStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<PeerEvent, Status>> + Send>>;
type RouteEventStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<RouteEvent, Status>> + Send>>;

/// The `originated_next_hop_*` of an `AddPeerRequest`. An unset field is the
/// default; a value this daemon does not know is refused, not read as the
/// default, so a newer client's setting is never silently dropped.
fn originated_next_hop_from_proto(
    value: i32,
    field: &str,
) -> Result<crate::config::OriginatedNextHop, Status> {
    match proto::OriginatedNextHopMode::try_from(value) {
        Ok(proto::OriginatedNextHopMode::Unspecified | proto::OriginatedNextHopMode::Rewrite) => {
            Ok(crate::config::OriginatedNextHop::Rewrite)
        }
        Ok(proto::OriginatedNextHopMode::Preserve) => {
            Ok(crate::config::OriginatedNextHop::Preserve)
        }
        Err(_) => Err(Status::invalid_argument(format!(
            "{field}: {value} is not a known originated next-hop mode"
        ))),
    }
}

fn originated_next_hop_to_proto(mode: crate::config::OriginatedNextHop) -> i32 {
    match mode {
        crate::config::OriginatedNextHop::Rewrite => proto::OriginatedNextHopMode::Rewrite as i32,
        crate::config::OriginatedNextHop::Preserve => proto::OriginatedNextHopMode::Preserve as i32,
    }
}

fn proto_policy_to_config_import(action: i32) -> Option<crate::config::ImportDefault> {
    match PolicyAction::try_from(action).unwrap_or(PolicyAction::Unspecified) {
        PolicyAction::Accept => Some(crate::config::ImportDefault::Accept),
        PolicyAction::Reject => Some(crate::config::ImportDefault::Reject),
        PolicyAction::Unspecified => None,
    }
}

fn proto_policy_to_config_export(action: i32) -> Option<crate::config::ExportDefault> {
    match PolicyAction::try_from(action).unwrap_or(PolicyAction::Unspecified) {
        PolicyAction::Accept => Some(crate::config::ExportDefault::Accept),
        PolicyAction::Reject => Some(crate::config::ExportDefault::Reject),
        PolicyAction::Unspecified => None,
    }
}

/// The wire form of a persistence class.
fn proto_persistence(class: Persistence) -> i32 {
    match class {
        Persistence::Ephemeral => proto::Persistence::Ephemeral as i32,
        Persistence::Durable => proto::Persistence::Durable as i32,
        Persistence::NoState => proto::Persistence::None as i32,
    }
}

#[tonic::async_trait]
impl PeerService for PeerServiceImpl {
    type WatchPeersStream = PeerEventStream;

    async fn list_peers(
        &self,
        _request: Request<ListPeersRequest>,
    ) -> Result<Response<ListPeersResponse>, Status> {
        // Read under the guard, no `Arc<RibSnapshot>` clone: the work is
        // O(peers), and a held clone would make the event loop's next
        // `Arc::make_mut` deep-copy the RIB (issue #106).
        let peers = peer_states(
            &crate::lock_timing::read_timed(&self.state, "grpc_read")
                .await
                .rib,
        );
        Ok(Response::new(ListPeersResponse { peers }))
    }

    async fn get_peer(
        &self,
        request: Request<GetPeerRequest>,
    ) -> Result<Response<PeerState>, Status> {
        let addr: IpAddr = request
            .into_inner()
            .address
            .parse()
            .map_err(|_| Status::invalid_argument("address must be a valid IP address"))?;

        build_peer_state(
            &crate::lock_timing::read_timed(&self.state, "grpc_read")
                .await
                .rib,
            addr,
        )
        .map(Response::new)
        .ok_or_else(|| Status::not_found(format!("peer {addr} is not configured")))
    }

    async fn watch_peers(
        &self,
        _request: Request<WatchPeersRequest>,
    ) -> Result<Response<Self::WatchPeersStream>, Status> {
        // Subscribe and read the initial state under ONE read guard: no delta
        // can land between the two, and no `Arc<RibSnapshot>` clone is held
        // (issue #106).
        let (rx, mut events) = {
            let state = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
            let rx = state.peer_tx.subscribe();
            let events: Vec<PeerEvent> = peer_states(&state.rib)
                .into_iter()
                .map(|ps| PeerEvent {
                    r#type: PeerEventType::Current as i32,
                    peer: Some(ps),
                })
                .collect();
            (rx, events)
        };
        events.push(PeerEvent {
            r#type: PeerEventType::EndInitial as i32,
            peer: None,
        });
        let snapshot = events;

        // Hold a Weak so that dropping the last strong Arc (i.e. daemon
        // shutdown) closes peer_tx and naturally terminates the stream, while
        // still allowing snapshot reads for state-change signals.
        let state_weak = Arc::downgrade(&self.state);

        let stream = async_stream::stream! {
            for event in snapshot {
                yield Ok(event);
            }
            // Forward live deltas; reconnect on lag.
            let mut live = BroadcastStream::new(rx);
            while let Some(item) = live.next().await {
                match item {
                    Ok(PeerEvent { peer: None, .. }) => {
                        // on_terminated / on_established broadcast a signal
                        // without the peer payload.  Re-read the snapshot and
                        // emit one Changed event per configured peer so every
                        // subscriber gets a consistent view.  Peer removals are
                        // not detected here — the daemon broadcasts an explicit
                        // Removed event (with peer: Some) for those.
                        let Some(state) = state_weak.upgrade() else { break };
                        let changed: Vec<PeerEvent> = peer_states(&crate::lock_timing::read_timed(&state, "grpc_read").await.rib)
                            .into_iter()
                            .map(|ps| PeerEvent {
                                r#type: PeerEventType::Changed as i32,
                                peer: Some(ps),
                            })
                            .collect();
                        for e in changed {
                            yield Ok(e);
                        }
                    }
                    Ok(event) => {
                        // Direct event — the daemon built the full payload.
                        // Currently used for Removed (carries last-known
                        // remote_as / local_as so subscribers can identify
                        // the peer without re-reading the snapshot).
                        yield Ok(event);
                    }
                    Err(_lagged) => {
                        crate::metrics::on_watch_lagged("peers");
                        yield Err(Status::data_loss(
                            "watch stream fell behind; reconnect to receive a fresh snapshot",
                        ));
                        break;
                    }
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn add_peer(
        &self,
        request: Request<AddPeerRequest>,
    ) -> Result<Response<AddPeerResponse>, Status> {
        let req = request.into_inner();

        let addr: std::net::IpAddr = req
            .address
            .parse()
            .map_err(|_| Status::invalid_argument("address must be a valid IP address"))?;

        let port: u16 = if req.port == 0 {
            179
        } else {
            u16::try_from(req.port)
                .map_err(|_| Status::invalid_argument("port must be in range 1–65535"))?
        };

        let import_default = proto_policy_to_config_import(req.import_default);
        let export_default = proto_policy_to_config_export(req.export_default);
        // proto3 cannot tell an unset string from an empty one, so "" means
        // "no TCP MD5". Anything else must be a valid key (1–80 bytes).
        let md5_password = if req.md5_password.is_empty() {
            None
        } else {
            Some(
                crate::config::Md5Password::try_from(req.md5_password)
                    .map_err(|e| Status::invalid_argument(format!("md5_password: {e}")))?,
            )
        };

        let originated_next_hop_v4 =
            originated_next_hop_from_proto(req.originated_next_hop_v4, "originated_next_hop_v4")?;
        let originated_next_hop_v6 =
            originated_next_hop_from_proto(req.originated_next_hop_v6, "originated_next_hop_v6")?;

        let peer = crate::config::PeerConfig {
            ebgp_multihop: None,
            ttl_security_hops: None,
            address: addr,
            port,
            remote_as: req.remote_as,
            import_default,
            export_default,
            import_default_v6: None,
            md5_password,
            is_rr_client: false,
            next_hop_self: false,
            originated_next_hop_v4,
            originated_next_hop_v6,
            hold_time: None,
            shutdown_message: None,
            connect_retry_time: None,
            max_prefixes_v4: None,
            max_prefixes_v6: None,
            max_prefixes_restart: None,
            idle_hold_time: None,
            max_idle_hold_time: None,
            automatic_retry_limit: None,
            role: None,
            // TODO(RFC 5065): the AddPeer RPC does not yet expose a
            // confederation_member field; dynamically-added peers cannot be
            // configured as confederation members until the proto surface
            // is extended.
            confederation_member: false,
            stale_route_time: Default::default(),
            blackhole_authorized_prefixes: None,
        };

        // The rules the configuration file's peers pass at startup, so that a
        // peer cannot be added here that the file would be refused for.
        let context = crate::lock_timing::read_timed(&self.state, "grpc_read")
            .await
            .peer_context;
        let report = crate::validation::validate_peer(&peer, &context);
        for warning in report.warnings() {
            tracing::warn!(peer = %addr, "AddPeer: {warning}");
        }
        if let Some(refusal) = report.refusal() {
            return Err(Status::invalid_argument(refusal));
        }

        // Reject the add if the peer is currently being torn down.  The command
        // processor drops AddPeer silently when `pending_removal` contains the
        // address, so returning FAILED_PRECONDITION here gives the caller a
        // meaningful error rather than a silent OK that never takes effect.
        //
        // Note: this is a snapshot-based pre-check; a concurrent RemovePeer that
        // races after this point will still cause the add to be dropped with a
        // warn! in the command processor.  Callers should poll list_peers until
        // the peer is absent before retrying add_peer after a remove.
        let persistence = {
            let s = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
            if s.pending_removal.contains(&addr) {
                return Err(Status::failed_precondition(format!(
                    "peer {addr} removal is in progress; \
                     retry add_peer after the peer disappears from list_peers"
                )));
            }
            s.peer_persistence.of_peer_change(addr)
        };

        self.cmd_tx
            .send(DaemonCommand::AddPeer(peer))
            .await
            .map_err(|_| Status::internal("daemon command channel closed"))?;

        Ok(Response::new(AddPeerResponse {
            persistence: proto_persistence(persistence),
        }))
    }

    async fn remove_peer(
        &self,
        request: Request<RemovePeerRequest>,
    ) -> Result<Response<RemovePeerResponse>, Status> {
        let addr: std::net::IpAddr = request
            .into_inner()
            .address
            .parse()
            .map_err(|_| Status::invalid_argument("address must be a valid IP address"))?;

        // Verify the peer exists before sending the command so the caller gets a
        // NOT_FOUND immediately rather than silently doing nothing.
        let persistence = {
            let s = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
            if !s.rib.peer_remote_as.contains_key(&addr) {
                return Err(Status::not_found(format!("peer {addr} is not configured")));
            }
            s.peer_persistence.of_peer_change(addr)
        };

        self.cmd_tx
            .send(DaemonCommand::RemovePeer(addr))
            .await
            .map_err(|_| Status::internal("daemon command channel closed"))?;

        Ok(Response::new(RemovePeerResponse {
            persistence: proto_persistence(persistence),
        }))
    }

    async fn soft_reset(
        &self,
        request: Request<SoftResetRequest>,
    ) -> Result<Response<SoftResetResponse>, Status> {
        let req = request.into_inner();

        let addr: IpAddr = req
            .address
            .parse()
            .map_err(|_| Status::invalid_argument("address must be a valid IP address"))?;

        let afi_safi = match req.afi_safi.as_str() {
            "" | "ipv4" => AfiSafi::IPV4_UNICAST,
            "ipv6" => AfiSafi::IPV6_UNICAST,
            other => {
                return Err(Status::invalid_argument(format!(
                    "unknown afi_safi '{other}': use 'ipv4' or 'ipv6'"
                )));
            }
        };

        // Verify peer exists, session is established, and Route Refresh was
        // negotiated (RFC 2918 §4: MUST NOT send without capability from peer).
        {
            let s = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
            let snap = s.snapshot();
            if !snap.peer_remote_as.contains_key(&addr) {
                return Err(Status::not_found(format!("peer {addr} is not configured")));
            }
            if !snap.peer_types.contains_key(&addr) {
                return Err(Status::failed_precondition(format!(
                    "peer {addr} session is not established"
                )));
            }
            if !s.route_refresh_peers.contains(&addr) {
                return Err(Status::failed_precondition(format!(
                    "peer {addr} did not negotiate Route Refresh capability (RFC 2918)"
                )));
            }
        }

        let tx = self
            .stop_senders
            .lock()
            .unwrap()
            .get(&addr)
            .cloned()
            .ok_or_else(|| {
                Status::failed_precondition(format!("peer {addr} session is not established"))
            })?;

        tx.send(SessionCommand::RouteRefresh(RouteRefreshMessage::new(
            afi_safi,
        )))
        .await
        .map_err(|_| Status::internal("session command channel closed"))?;

        Ok(Response::new(SoftResetResponse {
            persistence: proto_persistence(Persistence::NoState),
        }))
    }

    async fn start_peer(
        &self,
        request: Request<StartPeerRequest>,
    ) -> Result<Response<StartPeerResponse>, Status> {
        use crate::daemon::StartPeerError;

        let addr: IpAddr = request
            .into_inner()
            .address
            .parse()
            .map_err(|_| Status::invalid_argument("address must be a valid IP address"))?;
        let session = self.stop_senders.lock().unwrap().get(&addr).cloned();
        let mut s = self.state.write().await;
        s.start_peer(addr, session.as_ref()).map_err(|e| match e {
            StartPeerError::NotConfigured => {
                Status::not_found(format!("peer {addr} is not configured"))
            }
            StartPeerError::Removing => {
                Status::failed_precondition(format!("peer {addr} is being removed"))
            }
            StartPeerError::StartupHeld => {
                Status::failed_precondition("the daemon holds every session until CompleteReplay")
            }
            StartPeerError::NoSession => Status::failed_precondition(format!(
                "peer {addr} has no session task; it needs RemovePeer"
            )),
            StartPeerError::Busy => {
                Status::unavailable(format!("peer {addr}'s session is busy; retry"))
            }
            StartPeerError::StopPending => Status::unavailable(format!(
                "peer {addr}'s session is being stopped; retry once the stop is queued"
            )),
        })?;
        Ok(Response::new(StartPeerResponse {
            persistence: proto_persistence(Persistence::Ephemeral),
        }))
    }

    async fn complete_replay(
        &self,
        request: Request<CompleteReplayRequest>,
    ) -> Result<Response<CompleteReplayResponse>, Status> {
        let claimed = request.into_inner().daemon_instance_id;
        if claimed.is_empty() {
            return Err(Status::invalid_argument(
                "daemon_instance_id is required: read it from ListOriginatedRoutes",
            ));
        }
        // The ID is fixed for the life of the process, so this check cannot
        // go stale between here and the command processor.
        if claimed
            != crate::lock_timing::read_timed(&self.state, "grpc_read")
                .await
                .instance_id
                .to_string()
        {
            return Err(Status::failed_precondition(
                "daemon_instance_id is not this process's: the daemon restarted, so replay again",
            ));
        }

        let (reply, outcome) = oneshot::channel();
        let closed = || Status::internal("daemon command channel closed");
        self.cmd_tx
            .send(DaemonCommand::CompleteReplay(reply))
            .await
            .map_err(|_| closed())?;
        let outcome = outcome.await.map_err(|_| closed())?;
        let outcome = match outcome {
            ReplayOutcome::Released => proto::ReplayOutcome::Released,
            ReplayOutcome::AlreadyReleased => proto::ReplayOutcome::AlreadyReleased,
            ReplayOutcome::TimedOut => proto::ReplayOutcome::TimedOut,
            ReplayOutcome::NotEnabled => proto::ReplayOutcome::NotEnabled,
        };

        Ok(Response::new(CompleteReplayResponse {
            outcome: outcome as i32,
            persistence: proto_persistence(Persistence::Ephemeral),
        }))
    }
}

// ── RibService ────────────────────────────────────────────────────────────────

struct RibServiceImpl {
    state: Arc<tokio::sync::RwLock<DaemonState>>,
}

fn parse_nlri(s: &str) -> Result<ironbgp_types::Nlri<Ipv4Addr>, Status> {
    s.parse()
        .map_err(|_| Status::invalid_argument(format!("'{s}' is not valid CIDR notation")))
}

fn parse_nlri_v6(s: &str) -> Result<ironbgp_types::Nlri<Ipv6Addr>, Status> {
    s.parse()
        .map_err(|_| Status::invalid_argument(format!("'{s}' is not valid IPv6 CIDR notation")))
}

#[tonic::async_trait]
impl RibService for RibServiceImpl {
    type WatchRoutesStream = RouteEventStream;

    async fn get_best_route(
        &self,
        request: Request<GetBestRouteRequest>,
    ) -> Result<Response<RouteResponse>, Status> {
        let prefix = request.into_inner().prefix;
        // Read under the guard: a clone of the snapshot outliving it would
        // make the next write copy the whole RIB (#107).
        let guard = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
        let snap = &guard.rib;

        // Try IPv4 first; if parsing fails, try IPv6.
        if let Ok(nlri) = prefix.parse::<ironbgp_types::Nlri<Ipv4Addr>>() {
            let resp = match snap.loc_rib.best(&nlri) {
                Some(route) => {
                    let peer_id = snap.loc_rib.best_peer(&nlri).unwrap_or_else(|| {
                        PeerId::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    });
                    RouteResponse {
                        found: true,
                        route: Some(route_to_proto(peer_id, route.nlri, route)),
                    }
                }
                None => RouteResponse {
                    found: false,
                    route: None,
                },
            };
            return Ok(Response::new(resp));
        }

        if let Ok(nlri) = prefix.parse::<ironbgp_types::Nlri<Ipv6Addr>>() {
            let resp = match snap.loc_rib_v6.best(&nlri) {
                Some(route) => {
                    let peer_id = snap.loc_rib_v6.best_peer(&nlri).unwrap_or_else(|| {
                        PeerId::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    });
                    RouteResponse {
                        found: true,
                        route: Some(route_v6_to_proto(peer_id, route.nlri, route)),
                    }
                }
                None => RouteResponse {
                    found: false,
                    route: None,
                },
            };
            return Ok(Response::new(resp));
        }

        Err(Status::invalid_argument(format!(
            "'{prefix}' is not valid CIDR notation"
        )))
    }

    async fn list_routes(
        &self,
        request: Request<ListRoutesRequest>,
    ) -> Result<Response<ListRoutesResponse>, Status> {
        let req = request.into_inner();
        let peer_filter_str = req.peer_address;
        let page_size = req.page_size as usize;
        let page_token = req.page_token;

        // Parse the optional peer filter; error early on a bad address.
        let peer_filter: Option<PeerId> = if peer_filter_str.is_empty() {
            None
        } else {
            let addr: IpAddr = peer_filter_str
                .parse()
                .map_err(|_| Status::invalid_argument("peer_address must be a valid IP address"))?;
            Some(PeerId::from(addr))
        };

        let keep = |peer: PeerId| peer_filter.is_none_or(|f| f == peer);
        let (routes, next_page_token) = if page_size == 0 {
            // No pagination requested — return everything, unsorted, read a
            // chunk at a time (see `best_routes_chunked`).
            let routes = best_routes_chunked(
                &self.state,
                LIST_CHUNK,
                |peer, nlri, route| keep(peer).then(|| route_to_proto(peer, nlri, route)),
                |peer, nlri, route| keep(peer).then(|| route_v6_to_proto(peer, nlri, route)),
            )
            .await;
            (routes, String::new())
        } else {
            // Sorted by prefix so the cursor (the last prefix returned) orders
            // the pages. The page starts at the first prefix after the cursor,
            // found by its position in that order rather than by looking the
            // cursor up: a cursor whose route has since left the table then
            // still resumes in the right place, instead of starting over and
            // returning every route again.
            //
            // Only the keys are collected; only the page's routes are
            // converted to proto. A full table is over a million routes, and
            // converting all of them for every page made listing one
            // quadratic.
            let mut all: Vec<(String, Key)> = best_routes_chunked(
                &self.state,
                LIST_CHUNK,
                |peer, nlri, _| keep(peer).then(|| (nlri.to_string(), Key::V4(nlri))),
                |peer, nlri, _| keep(peer).then(|| (nlri.to_string(), Key::V6(nlri))),
            )
            .await;
            all.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            let start = if page_token.is_empty() {
                0
            } else {
                all.partition_point(|(prefix, _)| prefix.as_str() <= page_token.as_str())
            };
            let end = start.saturating_add(page_size).min(all.len());
            // The page's routes as they are now, a chunk per hold whatever
            // `page_size` asks for: one that left the table since its key was
            // read is left out.
            let keys = &all[start..end];
            let chunk = page_chunk();
            let mut next = 0;
            let page: Vec<Route> = read_in_chunks(&self.state, chunk, |s, limit, page| {
                let rib = &s.rib;
                let take = limit.min(keys.len() - next);
                page.extend(
                    keys[next..next + take]
                        .iter()
                        .filter_map(|(_, key)| match *key {
                            Key::V4(nlri) => {
                                let peer = rib.loc_rib.best_peer(&nlri).filter(|&p| keep(p))?;
                                Some(route_to_proto(peer, nlri, rib.loc_rib.best(&nlri)?))
                            }
                            Key::V6(nlri) => {
                                let peer = rib.loc_rib_v6.best_peer(&nlri).filter(|&p| keep(p))?;
                                Some(route_v6_to_proto(peer, nlri, rib.loc_rib_v6.best(&nlri)?))
                            }
                        }),
                );
                next += take;
                next < keys.len()
            })
            .await;
            let next_token = if end < all.len() {
                all[end - 1].0.clone()
            } else {
                String::new()
            };
            (page, next_token)
        };

        Ok(Response::new(ListRoutesResponse {
            routes,
            next_page_token,
        }))
    }

    async fn watch_routes(
        &self,
        request: Request<WatchRoutesRequest>,
    ) -> Result<Response<Self::WatchRoutesStream>, Status> {
        let peer_filter_str = request.into_inner().peer_address;

        // Resolve optional peer filter; "local" maps to LOCAL_ORIGIN_PEER.
        let peer_filter: Option<PeerId> = if peer_filter_str.is_empty() {
            None
        } else if peer_filter_str == "local" {
            Some(PeerId::from(crate::LOCAL_ORIGIN_PEER))
        } else {
            let addr: IpAddr = peer_filter_str.parse().map_err(|_| {
                Status::invalid_argument("peer_address must be a valid IP address or \"local\"")
            })?;
            Some(PeerId::from(addr))
        };

        // Subscribe before the walk reads anything, so that every change from
        // here on is marked for this subscriber.
        let (watch, mut walk) = {
            let guard = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
            (
                guard.route_watchers.subscribe(),
                crate::daemon::route_watch::Walk::new(&guard.rib),
            )
        };
        // A Weak, as `watch_peers` holds: the stream must not keep the
        // daemon's state alive. Once it is gone the stream ends.
        let state = Arc::downgrade(&self.state);
        let keep = move |peer: PeerId| peer_filter.is_none_or(|f| f == peer);

        // The current table, walked a chunk per read hold, each chunk sent
        // before the next is read: no copy of the table (ADR-033). Then the
        // prefixes changed since the subscription, as the table has them
        // when they are sent, for as long as the client reads (ADR-083).
        let stream = async_stream::stream! {
            loop {
                let Some(state) = state.upgrade() else { return };
                let mut chunk = Vec::new();
                let more = {
                    let guard = crate::lock_timing::read_timed(&state, "grpc_read").await;
                    watch.walk(&guard.rib, &mut walk, LIST_CHUNK, keep, &mut chunk)
                };
                drop(state);
                for event in chunk {
                    yield Ok(event);
                }
                if !more {
                    break;
                }
                // A chunk the filter emptied yields nothing above.
                tokio::task::yield_now().await;
            }
            yield Ok(RouteEvent {
                r#type: RouteEventType::EndInitial as i32,
                route: None,
                withdrawn_prefix: None,
            });
            loop {
                let Some(state) = state.upgrade() else { return };
                let events = {
                    let guard = crate::lock_timing::read_timed(&state, "grpc_read").await;
                    watch.take(&guard.rib, LIST_CHUNK)
                };
                drop(state);
                if events.is_empty() {
                    watch.changed().await;
                    continue;
                }
                for event in events {
                    yield Ok(event);
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn list_candidates(
        &self,
        request: Request<ListCandidatesRequest>,
    ) -> Result<Response<ListRoutesResponse>, Status> {
        let prefix = request.into_inner().prefix;
        let nlri = parse_nlri(&prefix)?;

        // Under the guard, as in `get_best_route`.
        let guard = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
        let snap = &guard.rib;
        let routes: Vec<Route> = snap
            .loc_rib
            .candidates(&nlri)
            .map(|map| {
                map.iter()
                    .map(|(peer_id, route)| route_to_proto(*peer_id, route.nlri, route))
                    .collect()
            })
            .unwrap_or_default();

        Ok(Response::new(ListRoutesResponse {
            routes,
            next_page_token: String::new(),
        }))
    }
}

// ── PolicyService ─────────────────────────────────────────────────────────────

struct PolicyServiceImpl {
    state: Arc<tokio::sync::RwLock<DaemonState>>,
}

/// Parse an IPv4 or IPv6 peer address from a gRPC request field, returning a
/// gRPC `INVALID_ARGUMENT` status on failure.
fn parse_peer_address(raw: &str) -> Result<IpAddr, Status> {
    raw.parse::<IpAddr>()
        .map_err(|_| Status::invalid_argument(format!("'{raw}' is not a valid IP address")))
}

/// Map a `PolicyAction` proto enum to a [`DefaultAction`], returning
/// `INVALID_ARGUMENT` for the unspecified/unknown variant.
fn parse_policy_action(action: i32) -> Result<DefaultAction, Status> {
    match PolicyAction::try_from(action) {
        Ok(PolicyAction::Accept) => Ok(DefaultAction::Accept),
        Ok(PolicyAction::Reject) => Ok(DefaultAction::Reject),
        _ => Err(Status::invalid_argument(
            "action must be POLICY_ACTION_ACCEPT or POLICY_ACTION_REJECT",
        )),
    }
}

fn parse_policy_direction(direction: i32) -> Result<Direction, Status> {
    match proto::PolicyDirection::try_from(direction) {
        Ok(proto::PolicyDirection::Import) => Ok(Direction::Import),
        Ok(proto::PolicyDirection::Export) => Ok(Direction::Export),
        _ => Err(Status::invalid_argument(
            "direction must be POLICY_DIRECTION_IMPORT or POLICY_DIRECTION_EXPORT",
        )),
    }
}

fn proto_policy_action(action: Action) -> i32 {
    match action {
        Action::Accept => PolicyAction::Accept as i32,
        Action::Reject => PolicyAction::Reject as i32,
    }
}

impl PolicyServiceImpl {
    async fn change(
        &self,
        peer_address: &str,
        direction: Direction,
        change: PolicyChange,
    ) -> Result<i32, Status> {
        let peer = parse_peer_address(peer_address)?;
        change_policy(&self.state, peer, direction, change)
            .await
            .map(proto_persistence)
            .map_err(|e| match e {
                PolicyChangeError::UnknownPeer => {
                    Status::not_found(format!("peer {peer} is not configured"))
                }
                PolicyChangeError::NothingStored => Status::not_found(format!(
                    "no {direction} policy change is stored for peer {peer}"
                )),
                PolicyChangeError::NotSaved(e) => Status::internal(format!(
                    "the change was not saved, so it was not applied: {e}"
                )),
                PolicyChangeError::Interrupted(e) => Status::internal(format!(
                    "the change did not finish; see ListStoredPolicies for what was saved: {e}"
                )),
            })
    }
}

#[tonic::async_trait]
impl PolicyService for PolicyServiceImpl {
    async fn set_import_default(
        &self,
        request: Request<SetImportDefaultRequest>,
    ) -> Result<Response<SetImportDefaultResponse>, Status> {
        let req = request.into_inner();
        parse_peer_address(&req.peer_address)?;
        let action = parse_policy_action(req.action)?.into();
        let persistence = self
            .change(
                &req.peer_address,
                Direction::Import,
                PolicyChange::Set(action),
            )
            .await?;
        Ok(Response::new(SetImportDefaultResponse { persistence }))
    }

    async fn set_export_default(
        &self,
        request: Request<SetExportDefaultRequest>,
    ) -> Result<Response<SetExportDefaultResponse>, Status> {
        let req = request.into_inner();
        parse_peer_address(&req.peer_address)?;
        let action = parse_policy_action(req.action)?.into();
        let persistence = self
            .change(
                &req.peer_address,
                Direction::Export,
                PolicyChange::Set(action),
            )
            .await?;
        Ok(Response::new(SetExportDefaultResponse { persistence }))
    }

    async fn list_stored_policies(
        &self,
        _request: Request<ListStoredPoliciesRequest>,
    ) -> Result<Response<ListStoredPoliciesResponse>, Status> {
        let unspecified = PolicyAction::Unspecified as i32;
        let policies = list_stored_policies(&self.state)
            .await
            .into_iter()
            .map(|view| proto::StoredPolicy {
                peer_address: view.stored.address.to_string(),
                direction: match view.stored.direction {
                    Direction::Import => proto::PolicyDirection::Import as i32,
                    Direction::Export => proto::PolicyDirection::Export as i32,
                },
                action: proto_policy_action(view.stored.action),
                effective_ipv4: view
                    .in_force
                    .map_or(unspecified, |f| proto_policy_action(f.ipv4)),
                effective_ipv6: view
                    .in_force
                    .map_or(unspecified, |f| proto_policy_action(f.ipv6)),
                definition_changed: view.definition_changed,
            })
            .collect();
        Ok(Response::new(ListStoredPoliciesResponse { policies }))
    }

    async fn clear_stored_policy(
        &self,
        request: Request<ClearStoredPolicyRequest>,
    ) -> Result<Response<ClearStoredPolicyResponse>, Status> {
        let req = request.into_inner();
        let direction = parse_policy_direction(req.direction)?;
        let persistence = self
            .change(&req.peer_address, direction, PolicyChange::Clear)
            .await?;
        Ok(Response::new(ClearStoredPolicyResponse { persistence }))
    }
}

// ── OriginationService ────────────────────────────────────────────────────────

struct OriginationServiceImpl {
    state: Arc<tokio::sync::RwLock<DaemonState>>,
    /// How a batch is applied (`grpc_batch.rs`, ADR-064).
    holds: batch::Holds,
    /// Where every change is written, and flushed, before it is applied
    /// (ADR-073). `None` without `forwarding_state_after_crash`.
    store: Option<OriginatedStore>,
}

impl OriginationServiceImpl {
    /// Over `state`, with [`batch::Holds::default`] and no store.
    #[cfg(test)]
    fn new(state: Arc<tokio::sync::RwLock<DaemonState>>) -> Self {
        Self {
            state,
            holds: batch::Holds::default(),
            store: None,
        }
    }

    /// The right to write to the store, if there is one, for a single
    /// change (`kind`: `grpc_originate` or `grpc_withdraw`): held from before
    /// the change is written until after it is applied, so that the store has
    /// it in the order the RIB does (ADR-073).
    ///
    /// A batch holds the journal for one hold of the state lock at a time
    /// (`batch::apply_journalled`), so the change waits for at most one hold
    /// of a batch (ADR-064). The wait is recorded in
    /// `ironbgpd_originated_store_journal_wait_seconds{kind}`; a wait through more
    /// than one batch hold, which the design rules out, is counted in
    /// `ironbgpd_single_change_waited_past_one_hold_total{kind}` and logged.
    async fn journal_for_single(&self, kind: &'static str) -> Option<Journal<'_>> {
        let store = self.store.as_ref()?;
        let (journal, waited) = store.journal_for_single().await;
        metrics::histogram!("ironbgpd_originated_store_journal_wait_seconds", "kind" => kind)
            .record(waited.time.as_secs_f64());
        if waited.batch_holds > 1 {
            metrics::counter!(
                "ironbgpd_single_change_waited_past_one_hold_total",
                "kind" => kind
            )
            .increment(1);
            tracing::warn!(
                kind,
                batch_holds = waited.batch_holds,
                waited_ms = waited.time.as_secs_f64() * 1e3,
                "a single change waited for the originated-route store through more than one \
                 hold of a batch; it should wait for at most one (ADR-064)"
            );
        }
        Some(journal)
    }
}

/// The store's records for originating `v4` and `v6`, keyed by the prefix
/// the RIB stores (host bits cleared), each with the route as
/// `ListOriginatedRoutes` would return it.
fn originations(
    v4: &[ironbgp_rib::Route<Ipv4Addr>],
    v6: &[ironbgp_rib::Route<Ipv6Addr>],
) -> Changes {
    use prost::Message as _;
    let local = PeerId::from(crate::LOCAL_ORIGIN_PEER);
    let mut changes = Changes::default();
    for route in v4 {
        let nlri = route.nlri.masked();
        changes.originate(
            StoreKey::v4(nlri),
            &route_to_proto(local, nlri, route).encode_to_vec(),
        );
    }
    for route in v6 {
        let nlri = route.nlri.masked();
        changes.originate(
            StoreKey::v6(nlri),
            &route_v6_to_proto(local, nlri, route).encode_to_vec(),
        );
    }
    changes
}

/// The store's records for originating the batch's `v4` and `v6`, in request
/// `order`, and where each entry's record ends: the records of entries `a..b`
/// are the bytes from the end of `a - 1` (0 for the first) to the end of
/// `b - 1`.
fn originations_in_order(
    v4: &[ironbgp_rib::Route<Ipv4Addr>],
    v6: &[ironbgp_rib::Route<Ipv6Addr>],
    order: &[Family],
) -> (Changes, Vec<usize>) {
    use prost::Message as _;
    let local = PeerId::from(crate::LOCAL_ORIGIN_PEER);
    let mut changes = Changes::default();
    let mut ends = Vec::with_capacity(order.len());
    let (mut v4, mut v6) = (v4.iter(), v6.iter());
    for family in order {
        match family {
            Family::V4 => {
                let route = v4.next().expect("one v4 route per v4 entry");
                let nlri = route.nlri.masked();
                changes.originate(
                    StoreKey::v4(nlri),
                    &route_to_proto(local, nlri, route).encode_to_vec(),
                );
            }
            Family::V6 => {
                let route = v6.next().expect("one v6 route per v6 entry");
                let nlri = route.nlri.masked();
                changes.originate(
                    StoreKey::v6(nlri),
                    &route_v6_to_proto(local, nlri, route).encode_to_vec(),
                );
            }
        }
        ends.push(changes.len());
    }
    (changes, ends)
}

/// The store's records for withdrawing `v4` and `v6`.
fn withdrawals(
    v4: &[ironbgp_types::Nlri<Ipv4Addr>],
    v6: &[ironbgp_types::Nlri<Ipv6Addr>],
) -> Changes {
    let mut changes = Changes::default();
    for nlri in v4 {
        changes.withdraw(StoreKey::v4(*nlri));
    }
    for nlri in v6 {
        changes.withdraw(StoreKey::v6(*nlri));
    }
    changes
}

// ── DaemonService ─────────────────────────────────────────────────────────────

/// The request behaviours this daemon implements, for `GetFeatures`.
///
/// proto3 lets an older daemon ignore a field it does not know and report
/// success, so a client asks for these before sending a request that depends
/// on one (see `Feature` in the proto).
pub(crate) const FEATURES: &[proto::Feature] = &[
    proto::Feature::OriginateExactNextHop,
    proto::Feature::PeerOriginatedNextHop,
    proto::Feature::ExportStatus,
];

#[derive(Clone, Copy, Default)]
pub(crate) struct DaemonServiceImpl;

#[tonic::async_trait]
impl DaemonService for DaemonServiceImpl {
    async fn get_features(
        &self,
        _: Request<proto::GetFeaturesRequest>,
    ) -> Result<Response<proto::GetFeaturesResponse>, Status> {
        Ok(Response::new(proto::GetFeaturesResponse {
            features: FEATURES.iter().map(|&f| f as i32).collect(),
        }))
    }
}

/// The `OriginationService` handlers over `state`, for daemon tests that follow
/// an RPC through to what peers are sent.
#[cfg(test)]
pub(crate) fn origination_service(
    state: Arc<tokio::sync::RwLock<DaemonState>>,
) -> impl OriginationService {
    OriginationServiceImpl::new(state)
}

/// Whether the request requires its next hop to be advertised exactly.
fn next_hop_required(req: &OriginateRouteRequest) -> Result<bool, Status> {
    match proto::NextHopRequirement::try_from(req.next_hop_requirement) {
        Ok(proto::NextHopRequirement::Unspecified | proto::NextHopRequirement::ExportPolicy) => {
            Ok(false)
        }
        Ok(proto::NextHopRequirement::Exact) => Ok(true),
        Err(_) => Err(Status::invalid_argument(format!(
            "next_hop_requirement: {} is not a known requirement",
            req.next_hop_requirement
        ))),
    }
}

/// Parse an `OriginateRouteRequest` into a `Route<Ipv4Addr>`.
fn parse_originate_request(
    req: OriginateRouteRequest,
) -> Result<ironbgp_rib::Route<Ipv4Addr>, Status> {
    use ironbgp_rib::RouteBuilder;
    use ironbgp_types::{
        Community, ExtendedCommunity, LargeCommunity as TypesLargeCommunity, Nlri, Origin, PeerType,
    };

    let nlri: Nlri<Ipv4Addr> = req.prefix.parse().map_err(|_| {
        Status::invalid_argument(format!("'{}' is not valid CIDR notation", req.prefix))
    })?;
    let required = next_hop_required(&req)?;

    let next_hop_ip: Ipv4Addr = req.next_hop.parse().map_err(|_| {
        Status::invalid_argument(format!("'{}' is not a valid IPv4 next-hop", req.next_hop))
    })?;

    let origin = match proto::Origin::try_from(req.origin) {
        Ok(proto::Origin::Igp) => Origin::Igp,
        Ok(proto::Origin::Egp) => Origin::Egp,
        _ => Origin::Incomplete,
    };

    if next_hop_ip.is_unspecified() {
        return Err(Status::invalid_argument("next_hop must not be 0.0.0.0"));
    }

    let communities: Vec<Community> = req.communities.into_iter().map(Community::from).collect();

    let large_communities: Vec<TypesLargeCommunity> = req
        .large_communities
        .into_iter()
        .map(|lc| TypesLargeCommunity {
            global_administrator: lc.global_admin,
            local_data_1: lc.local_data1,
            local_data_2: lc.local_data2,
        })
        .collect();

    let extended_communities: Vec<ExtendedCommunity> = req
        .extended_communities
        .into_iter()
        .map(|bytes| {
            let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
                Status::invalid_argument("each extended_community must be exactly 8 bytes")
            })?;
            Ok::<ExtendedCommunity, Status>(ExtendedCommunity::from_bytes(arr))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut builder = RouteBuilder::new(nlri, origin, ironbgp_types::AsPath::new())
        .next_hop(ironbgp_types::NextHop::V4(next_hop_ip))
        .peer_type(PeerType::Local);
    if required {
        builder = builder.next_hop_required();
    }

    for c in communities {
        builder = builder.community(c);
    }
    for lc in large_communities {
        builder = builder.large_community(lc);
    }
    for ec in extended_communities {
        builder = builder.extended_community(ec);
    }
    if let Some(lp) = req.local_pref {
        builder = builder.local_pref(ironbgp_types::LocalPref::new(lp));
    }
    if let Some(med) = req.med {
        builder = builder.med(ironbgp_types::Med::new(med));
    }

    Ok(builder.build())
}

/// Parse an `OriginateRouteRequest` whose prefix is IPv6 into a `Route<Ipv6Addr>`.
fn parse_originate_request_v6(
    req: OriginateRouteRequest,
) -> Result<ironbgp_rib::Route<Ipv6Addr>, Status> {
    use ironbgp_rib::RouteBuilder;
    use ironbgp_types::{
        Community, ExtendedCommunity, LargeCommunity as TypesLargeCommunity, Nlri, Origin, PeerType,
    };

    let nlri: Nlri<Ipv6Addr> = req.prefix.parse().map_err(|_| {
        Status::invalid_argument(format!("'{}' is not valid CIDR notation", req.prefix))
    })?;

    let next_hop = RequestedNextHopV6::parse(&req.next_hop).map_err(|why| {
        Status::invalid_argument(format!(
            "'{}' is not a valid IPv6 next-hop: {why}",
            req.next_hop
        ))
    })?;
    let required = next_hop_required(&req)?;
    if required && next_hop == RequestedNextHopV6::Speaker {
        return Err(Status::invalid_argument(
            "next_hop_requirement EXACT needs an address: \"\" and \"::\" mean this speaker, \
             whose address differs per peer",
        ));
    }

    let origin = match proto::Origin::try_from(req.origin) {
        Ok(proto::Origin::Igp) => Origin::Igp,
        Ok(proto::Origin::Egp) => Origin::Egp,
        _ => Origin::Incomplete,
    };

    let communities: Vec<Community> = req.communities.into_iter().map(Community::from).collect();
    let large_communities: Vec<TypesLargeCommunity> = req
        .large_communities
        .into_iter()
        .map(|lc| TypesLargeCommunity {
            global_administrator: lc.global_admin,
            local_data_1: lc.local_data1,
            local_data_2: lc.local_data2,
        })
        .collect();
    let extended_communities: Vec<ExtendedCommunity> = req
        .extended_communities
        .into_iter()
        .map(|bytes| {
            let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
                Status::invalid_argument("each extended_community must be exactly 8 bytes")
            })?;
            Ok::<ExtendedCommunity, Status>(ExtendedCommunity::from_bytes(arr))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut builder =
        RouteBuilder::new(nlri, origin, ironbgp_types::AsPath::new()).peer_type(PeerType::Local);
    if let RequestedNextHopV6::Address(address) = next_hop {
        builder = builder.next_hop(ironbgp_types::NextHop::V6(address.address()));
    }
    if required {
        builder = builder.next_hop_required();
    }
    for c in communities {
        builder = builder.community(c);
    }
    for lc in large_communities {
        builder = builder.large_community(lc);
    }
    for ec in extended_communities {
        builder = builder.extended_community(ec);
    }
    if let Some(lp) = req.local_pref {
        builder = builder.local_pref(ironbgp_types::LocalPref::new(lp));
    }
    if let Some(med) = req.med {
        builder = builder.med(ironbgp_types::Med::new(med));
    }

    Ok(builder.build())
}

/// The family of one entry of an origination batch, in request order, so that
/// a conflict can be reported by its position in the request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// Refuses a batch in which two entries name the same prefix — host bits
/// ignored, as the RIB keys on the masked prefix — with different routes.
///
/// There is one local-origin slot per prefix, so a later entry would silently
/// replace an earlier one after that one was validated (an EXACT entry
/// replaced by another next hop, say), and the caller would be told both were
/// originated. Identical entries describe one route and are
/// accepted. `routes` are `family`'s entries in request order; `order` is the
/// whole batch, from which this family's entries are picked so the error can
/// name request positions.
fn refuse_conflicting_duplicates<A: ironbgp_types::IpAddress>(
    routes: &[ironbgp_rib::Route<A>],
    order: &[Family],
    family: Family,
) -> Result<(), Status> {
    // The route as stored: masked prefix; `received_at` is a build timestamp,
    // not part of the request.
    let canonical = |route: &ironbgp_rib::Route<A>| {
        let mut route = route.clone();
        route.nlri = route.nlri.masked();
        route.received_at = 0;
        route
    };
    let positions = order
        .iter()
        .enumerate()
        .filter(|&(_, &f)| f == family)
        .map(|(i, _)| i);
    let mut seen: HashMap<ironbgp_types::Nlri<A>, (usize, ironbgp_rib::Route<A>)> =
        HashMap::with_capacity(routes.len());
    let mut problems = Vec::new();
    for (route, position) in routes.iter().zip(positions) {
        let route = canonical(route);
        match seen.get(&route.nlri) {
            Some((first, earlier)) if *earlier != route => problems.push(format!(
                "routes[{first}] and routes[{position}] both originate {} with different attributes",
                route.nlri
            )),
            Some(_) => {}
            None => {
                seen.insert(route.nlri, (position, route));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        // Bounded: a batch of conflicts would otherwise be refused with a
        // message too large for the trailer that carries it (ADR-064).
        Err(Status::invalid_argument(batch::bounded_list(
            &problems,
            "one route per prefix, host bits ignored; nothing was originated",
        )))
    }
}

/// Refuses the origination if a route that requires its next hop would be sent
/// another one toward an established peer.
///
/// Called before anything is committed, so a refused request changes nothing
/// (ADR-018): a successful call never means "this route was advertised with a
/// different next hop". Each route is judged as if it were selected, so this
/// does not depend on it winning best-path selection, and it says nothing of a
/// competing learned route for the same prefix, which is exported as usual.
fn refuse_unmet(
    state: &DaemonState,
    v4: &[ironbgp_rib::Route<Ipv4Addr>],
    v6: &[ironbgp_rib::Route<Ipv6Addr>],
) -> Result<(), Status> {
    let mut problems = Vec::new();
    for route in v4 {
        unmet_v4(state, route, &mut problems);
    }
    for route in v6 {
        unmet_v6(state, route, &mut problems);
    }
    unmet_refusal(&problems)
}

/// [`refuse_unmet`] for a batch, judged in holds of the read lock
/// (`grpc_batch::read_in_holds`) so that a batch of `EXACT` routes does not
/// hold off writers for all of it. Nothing of the batch is applied yet.
///
/// What a route is judged against can change between two holds, or between
/// the last and the batch's first write: a peer can come up, or an export
/// policy change. That is the same as a change made just after a batch
/// applied in one hold: the send path (`outbound::finish_export`) never
/// advertises a route with a required next hop with another one, it
/// suppresses it toward that peer, and the per-peer listing shows it
/// (ADR-018, ADR-064). The check is the caller's early answer, not the
/// guarantee.
async fn refuse_unmet_in_holds(
    state: &tokio::sync::RwLock<DaemonState>,
    limits: crate::daemon::HoldLimits,
    v4: &[ironbgp_rib::Route<Ipv4Addr>],
    v6: &[ironbgp_rib::Route<Ipv6Addr>],
) -> Result<(), Status> {
    let v4: Vec<_> = v4.iter().filter(|r| r.next_hop_required()).collect();
    let v6: Vec<_> = v6.iter().filter(|r| r.next_hop_required()).collect();
    let mut problems = Vec::new();
    let mut next = 0;
    batch::read_in_holds(
        state,
        "grpc_originate_batch_check",
        limits,
        v4.len() + v6.len(),
        |state, n| {
            for i in next..next + n {
                match v4.get(i) {
                    Some(route) => unmet_v4(state, route, &mut problems),
                    None => unmet_v6(state, v6[i - v4.len()], &mut problems),
                }
            }
            next += n;
        },
    )
    .await;
    unmet_refusal(&problems)
}

/// Adds what is wrong with `route`, if it requires its next hop and some
/// established peer would be sent another.
fn unmet_v4(state: &DaemonState, route: &ironbgp_rib::Route<Ipv4Addr>, problems: &mut Vec<String>) {
    if !route.next_hop_required() {
        return;
    }
    let unmet = state.unmet_required_next_hop_v4(route);
    if !unmet.is_empty() {
        problems.push(describe_unmet(
            &route.nlri.to_string(),
            route.next_hop,
            "originated_next_hop_v4",
            &unmet,
        ));
    }
}

/// [`unmet_v4`] for an IPv6 route.
fn unmet_v6(state: &DaemonState, route: &ironbgp_rib::Route<Ipv6Addr>, problems: &mut Vec<String>) {
    if !route.next_hop_required() {
        return;
    }
    let unmet = state.unmet_required_next_hop_v6(route);
    if !unmet.is_empty() {
        problems.push(describe_unmet(
            &route.nlri.to_string(),
            route.next_hop,
            "originated_next_hop_v6",
            &unmet,
        ));
    }
}

/// The refusal for `problems`, if there are any.
fn unmet_refusal(problems: &[String]) -> Result<(), Status> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Status::failed_precondition(batch::bounded_list(
            problems,
            "nothing was originated",
        )))
    }
}

fn describe_unmet(
    prefix: &str,
    required: Option<NextHop>,
    setting: &str,
    unmet: &[crate::daemon::UnmetNextHop],
) -> String {
    let show = |next_hop: Option<NextHop>| match next_hop {
        Some(NextHop::V4(address)) => address.to_string(),
        Some(
            NextHop::V6(address)
            | NextHop::V6WithLinkLocal {
                global: address, ..
            },
        ) => address.to_string(),
        None => "no next hop".to_owned(),
    };
    let peers: Vec<String> = unmet
        .iter()
        .map(|u| match u.why {
            crate::daemon::Unmet::IsPeersAddress => format!(
                "{} ({}): it is that peer's own address, which an originated route must not be \
                 advertised with (RFC 4271 section 5.1.3)",
                u.peer, u.peer_type
            ),
            crate::daemon::Unmet::SentInstead(instead) => {
                format!(
                    "{} ({}): it would be sent {}",
                    u.peer,
                    u.peer_type,
                    show(instead)
                )
            }
        })
        .collect();
    format!(
        "{prefix}: next hop {} is required, but toward {}. Set {setting} = \"preserve\" on the \
         peer, or originate without next_hop_requirement EXACT",
        show(required),
        peers.join(" and toward ")
    )
}

/// Returns true if `prefix` parses as an IPv6 CIDR (contains ':').
fn is_ipv6_prefix(prefix: &str) -> bool {
    prefix.contains(':')
}

impl OriginationServiceImpl {
    async fn originate_route_unbounded(
        &self,
        request: Request<OriginateRouteRequest>,
    ) -> Result<Response<OriginateRouteResponse>, Status> {
        let req = request.into_inner();
        // With a store, the request is judged once before it is written, so
        // that a refusal writes nothing, and again under the lock that
        // applies it (ADR-073).
        let mut journal = self.journal_for_single("grpc_originate").await;
        let log_route = crate::route_log::lines_enabled();
        let (advertised_next_hops, logged) = if is_ipv6_prefix(&req.prefix) {
            let route = parse_originate_request_v6(req)?;
            tracing::debug!(prefix = %route.nlri, "OriginateRoute (IPv6)");
            if let Some(journal) = journal.as_mut() {
                refuse_unmet(
                    &*crate::lock_timing::read_timed(&self.state, "grpc_read").await,
                    &[],
                    std::slice::from_ref(&route),
                )?;
                journal
                    .persist(originations(&[], std::slice::from_ref(&route)))
                    .await;
            }
            let mut state = crate::lock_timing::write_timed(&self.state, "grpc_originate").await;
            refuse_unmet(&state, &[], std::slice::from_ref(&route))?;
            let nlri = route.nlri.masked();
            let logged = log_route.then(|| (true, nlri.to_string(), route.next_hop));
            state.originate_route_v6(route);
            (state.advertised_next_hops_v6(&nlri), logged)
        } else {
            let route = parse_originate_request(req)?;
            tracing::debug!(prefix = %route.nlri, "OriginateRoute");
            if let Some(journal) = journal.as_mut() {
                refuse_unmet(
                    &*crate::lock_timing::read_timed(&self.state, "grpc_read").await,
                    std::slice::from_ref(&route),
                    &[],
                )?;
                journal
                    .persist(originations(std::slice::from_ref(&route), &[]))
                    .await;
            }
            let mut state = crate::lock_timing::write_timed(&self.state, "grpc_originate").await;
            refuse_unmet(&state, std::slice::from_ref(&route), &[])?;
            let nlri = route.nlri.masked();
            let logged = log_route.then(|| (false, nlri.to_string(), route.next_hop));
            state.originate_route(route);
            (state.advertised_next_hops_v4(&nlri), logged)
        };
        drop(journal);
        // After the lock is released: a line is I/O (ADR-080).
        if let Some((v6, prefix, next_hop)) = logged {
            crate::route_log::originated(v6, [(prefix, next_hop)]);
        }
        Ok(Response::new(OriginateRouteResponse {
            persistence: proto_persistence(Persistence::Ephemeral),
            advertised_next_hops,
        }))
    }

    async fn originate_routes_unbounded(
        &self,
        request: Request<OriginateRoutesRequest>,
    ) -> Result<Response<OriginateRoutesResponse>, Status> {
        let routes_req = request.into_inner().routes;
        let count = u32::try_from(routes_req.len()).unwrap_or(u32::MAX);
        // Split into v4 and v6 batches; process each with its own originate call.
        // `order` keeps the request order, to name an entry by its position.
        // Off the async workers: judging a batch of the largest size is
        // hundreds of milliseconds of CPU in a debug build, during which a
        // worker would run nothing else (ADR-064).
        let keep = self.store.is_some();
        let log_routes = crate::route_log::lines_enabled();
        let (v4, v6, order, changes, logged) = batch::off_the_runtime(move || {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            let mut order = Vec::with_capacity(routes_req.len());
            for req in routes_req {
                if is_ipv6_prefix(&req.prefix) {
                    let route = parse_originate_request_v6(req)?;
                    order.push(Family::V6);
                    v6.push(route);
                } else {
                    let route = parse_originate_request(req)?;
                    order.push(Family::V4);
                    v4.push(route);
                }
            }
            refuse_conflicting_duplicates(&v4, &order, Family::V4)?;
            refuse_conflicting_duplicates(&v6, &order, Family::V6)?;
            // In request order, with where each entry's record ends, so that
            // each hold writes exactly the entries it applies (ADR-073).
            let changes = if keep {
                originations_in_order(&v4, &v6, &order)
            } else {
                (Changes::default(), Vec::new())
            };
            // Copied only when the per-route lines are on (ADR-080).
            let logged = log_routes.then(|| {
                let v4: Vec<_> = v4.iter().map(|r| (r.nlri.masked(), r.next_hop)).collect();
                let v6: Vec<_> = v6.iter().map(|r| (r.nlri.masked(), r.next_hop)).collect();
                (v4, v6)
            });
            Ok((v4, v6, order, changes, logged))
        })
        .await?;
        tracing::debug!(count, "OriginateRoutes (batch)");
        // All or nothing: one entry that cannot be honoured originates none,
        // and every entry is judged before any is applied.
        refuse_unmet_in_holds(&self.state, self.holds.limits, &v4, &v6).await?;
        // In request order, in bounded holds (ADR-064): a single change waits
        // for one hold of the batch, not for the batch. With a store, each
        // hold's entries are written and flushed before that hold applies
        // them, under the journal held for that hold only (ADR-073).
        let total = order.len();
        let (mut v4, mut v6) = (v4.into_iter(), v6.into_iter());
        let mut next = 0;
        let (changes, ends) = changes;
        batch::apply_journalled(
            &self.state,
            "grpc_originate_batch",
            &self.holds,
            total,
            self.store.as_ref(),
            batch::Write::Before,
            |run| {
                let from = if run.start == 0 {
                    0
                } else {
                    ends[run.start - 1]
                };
                changes.part(from..ends[run.end - 1])
            },
            |state, n| {
                let run = &order[next..next + n];
                next += n;
                let in_v4 = run.iter().filter(|f| **f == Family::V4).count();
                let run_v4: Vec<_> = v4.by_ref().take(in_v4).collect();
                let run_v6: Vec<_> = v6.by_ref().take(n - in_v4).collect();
                // The two families never name the same prefix, so their
                // order within a run does not matter.
                if !run_v4.is_empty() {
                    state.originate_routes(run_v4);
                }
                if !run_v6.is_empty() {
                    state.originate_routes_v6(run_v6);
                }
            },
        )
        .await
        .map_err(|stopped| stopped.status(total))?;
        // Written once all of it is applied, off the async workers: at the
        // largest batch, many seconds of formatting and writing (ADR-080).
        if let Some((v4, v6)) = logged {
            batch::off_the_runtime_logging(move || {
                crate::route_log::originated(false, v4);
                crate::route_log::originated(true, v6);
            })
            .await;
        }
        // The count and nothing per route or per peer (ADR-061): a response
        // that grew with the batch could pass the client's limit after the
        // batch was applied (#461). What each peer has is read with
        // ListOriginatedRoutes, a page at a time.
        Ok(Response::new(OriginateRoutesResponse {
            count,
            persistence: proto_persistence(Persistence::Ephemeral),
            ..OriginateRoutesResponse::default()
        }))
    }

    async fn withdraw_originated_route_unbounded(
        &self,
        request: Request<WithdrawOriginatedRouteRequest>,
    ) -> Result<Response<WithdrawOriginatedRouteResponse>, Status> {
        let prefix = request.into_inner().prefix;
        tracing::debug!(%prefix, "WithdrawOriginatedRoute");
        let (v4, v6) = if is_ipv6_prefix(&prefix) {
            (None, Some(parse_nlri_v6(&prefix)?))
        } else {
            (Some(parse_nlri(&prefix)?), None)
        };
        // A withdrawal is written after it is applied, under the journal
        // held throughout, so the store never lacks a route the RIB still
        // originates: one cut off before it is written leaves the store
        // holding the route, which is safe (ADR-073).
        let mut journal = self.journal_for_single("grpc_withdraw").await;
        let mut state = crate::lock_timing::write_timed(&self.state, "grpc_withdraw").await;
        if let Some(nlri) = v6 {
            state.withdraw_originated_route_v6(nlri);
        }
        if let Some(nlri) = v4 {
            state.withdraw_originated_route(nlri);
        }
        drop(state);
        if let Some(journal) = journal.as_mut() {
            journal
                .persist(withdrawals(v4.as_slice(), v6.as_slice()))
                .await;
        }
        drop(journal);
        if crate::route_log::lines_enabled() {
            crate::route_log::withdrawn(false, v4.map(ironbgp_types::Nlri::masked));
            crate::route_log::withdrawn(true, v6.map(ironbgp_types::Nlri::masked));
        }
        Ok(Response::new(WithdrawOriginatedRouteResponse {
            persistence: proto_persistence(Persistence::Ephemeral),
        }))
    }

    async fn withdraw_originated_routes_unbounded(
        &self,
        request: Request<WithdrawOriginatedRoutesRequest>,
    ) -> Result<Response<WithdrawOriginatedRoutesResponse>, Status> {
        let prefixes = request.into_inner().prefixes;
        let count = u32::try_from(prefixes.len()).unwrap_or(u32::MAX);
        tracing::debug!(count, "WithdrawOriginatedRoutes (batch)");
        // Every prefix is parsed before any is withdrawn, off the async
        // workers as `originate_routes`.
        let (v4, v6, order) = batch::off_the_runtime(move || {
            let mut v4: Vec<ironbgp_types::Nlri<Ipv4Addr>> = Vec::new();
            let mut v6: Vec<ironbgp_types::Nlri<Ipv6Addr>> = Vec::new();
            let mut order = Vec::with_capacity(prefixes.len());
            for p in &prefixes {
                if is_ipv6_prefix(p) {
                    v6.push(parse_nlri_v6(p)?);
                    order.push(Family::V6);
                } else {
                    v4.push(parse_nlri(p)?);
                    order.push(Family::V4);
                }
            }
            Ok((v4, v6, order))
        })
        .await?;
        // In request order, in bounded holds, as `originate_routes`. With a
        // store, each hold's entries are written after that hold applies
        // them, under the journal held for that hold only: a batch stopped
        // part way, or a request cut off, leaves the store holding routes the
        // RIB no longer has, never the reverse (ADR-073).
        let total = order.len();
        let (mut at_v4, mut at_v6, mut next) = (0, 0, 0);
        let (mut written_v4, mut written_v6) = (0, 0);
        batch::apply_journalled(
            &self.state,
            "grpc_withdraw_batch",
            &self.holds,
            total,
            self.store.as_ref(),
            batch::Write::After,
            |run| {
                let in_v4 = order[run.clone()]
                    .iter()
                    .filter(|f| **f == Family::V4)
                    .count();
                let in_v6 = run.len() - in_v4;
                let written = withdrawals(
                    &v4[written_v4..written_v4 + in_v4],
                    &v6[written_v6..written_v6 + in_v6],
                );
                written_v4 += in_v4;
                written_v6 += in_v6;
                written
            },
            |state, n| {
                let run = &order[next..next + n];
                next += n;
                let in_v4 = run.iter().filter(|f| **f == Family::V4).count();
                let in_v6 = n - in_v4;
                if in_v4 > 0 {
                    state.withdraw_originated_routes(&v4[at_v4..at_v4 + in_v4]);
                }
                if in_v6 > 0 {
                    state.withdraw_originated_routes_v6(&v6[at_v6..at_v6 + in_v6]);
                }
                at_v4 += in_v4;
                at_v6 += in_v6;
            },
        )
        .await
        .map_err(|stopped| stopped.status(total))?;
        if crate::route_log::lines_enabled() {
            batch::off_the_runtime_logging(move || {
                crate::route_log::withdrawn(false, v4.iter().map(|n| n.masked()));
                crate::route_log::withdrawn(true, v6.iter().map(|n| n.masked()));
            })
            .await;
        }
        Ok(Response::new(WithdrawOriginatedRoutesResponse {
            count,
            persistence: proto_persistence(Persistence::Ephemeral),
        }))
    }
}

/// Every refusal of a change is answered with a message of at most
/// `batch::MESSAGE_BYTES`, whatever the request: an error that echoes a
/// field, or lists every bad entry of a batch, could otherwise outgrow the
/// trailer that carries it, and the caller would see a transport error
/// instead of why nothing was applied (ADR-064).
#[tonic::async_trait]
impl OriginationService for OriginationServiceImpl {
    async fn originate_route(
        &self,
        request: Request<OriginateRouteRequest>,
    ) -> Result<Response<OriginateRouteResponse>, Status> {
        self.originate_route_unbounded(request)
            .await
            .map_err(batch::bounded)
    }

    async fn originate_routes(
        &self,
        request: Request<OriginateRoutesRequest>,
    ) -> Result<Response<OriginateRoutesResponse>, Status> {
        self.originate_routes_unbounded(request)
            .await
            .map_err(batch::bounded)
    }

    async fn withdraw_originated_route(
        &self,
        request: Request<WithdrawOriginatedRouteRequest>,
    ) -> Result<Response<WithdrawOriginatedRouteResponse>, Status> {
        self.withdraw_originated_route_unbounded(request)
            .await
            .map_err(batch::bounded)
    }

    async fn withdraw_originated_routes(
        &self,
        request: Request<WithdrawOriginatedRoutesRequest>,
    ) -> Result<Response<WithdrawOriginatedRoutesResponse>, Status> {
        self.withdraw_originated_routes_unbounded(request)
            .await
            .map_err(batch::bounded)
    }

    async fn get_export_status(
        &self,
        request: Request<proto::GetExportStatusRequest>,
    ) -> Result<Response<proto::GetExportStatusResponse>, Status> {
        use crate::daemon::export_status::{AnyPrefix, ExportRead, MAX_PREFIXES, ReadRefused};

        let req = request.into_inner();
        let peer = parse_peer_address(&req.peer_address)?;
        if req.prefixes.is_empty() || req.prefixes.len() > MAX_PREFIXES {
            return Err(Status::invalid_argument(format!(
                "name 1 to {MAX_PREFIXES} prefixes; {} were named",
                req.prefixes.len()
            )));
        }
        let prefixes = req
            .prefixes
            .iter()
            .map(|p| {
                Ok(if is_ipv6_prefix(p) {
                    AnyPrefix::V6(parse_nlri_v6(p)?)
                } else {
                    AnyPrefix::V4(parse_nlri(p)?)
                })
            })
            .collect::<Result<Vec<_>, Status>>()?;
        let mut read = ExportRead::new(
            peer,
            prefixes,
            req.expect_config_generation,
            req.expect_session_generation,
        );
        loop {
            let guard = crate::lock_timing::read_timed(&self.state, "export_status").await;
            let more = read.step(&guard, export_status_chunk());
            drop(guard);
            match more {
                Ok(true) => tokio::task::yield_now().await,
                Ok(false) => break,
                Err(ReadRefused::UnknownPeer) => {
                    return Err(Status::not_found(format!("no peer {peer} is configured")));
                }
                Err(ReadRefused::NotExpected { now }) => {
                    return Err(Status::failed_precondition(format!(
                        "peer {peer} is now at config_generation {} and session_generation {}",
                        now.config_generation, now.session_generation
                    )));
                }
                Err(ReadRefused::Changed { first, now }) => {
                    return Err(Status::aborted(format!(
                        "peer {peer}'s session or export configuration changed while the \
                         request was read (config_generation {} -> {}, session_generation \
                         {} -> {}); read it again",
                        first.config_generation,
                        now.config_generation,
                        first.session_generation,
                        now.session_generation
                    )));
                }
            }
        }
        Ok(Response::new(read.finish()))
    }

    async fn list_originated_routes(
        &self,
        request: Request<ListOriginatedRoutesRequest>,
    ) -> Result<Response<ListOriginatedRoutesResponse>, Status> {
        let req = request.into_inner();
        let page_size = req.page_size as usize;
        let after = OriginCursor::parse(&req.page_token)?;

        // Everything at once (`page_size` 0), or one page, bounded in encoded
        // bytes: either way a chunk per hold of the read lock (see
        // `read_in_chunks`), never one hold that reads every peer's
        // Adj-RIB-Out for a whole page.
        let (want, budget) = if page_size == 0 {
            (usize::MAX, usize::MAX)
        } else {
            (page_size, ORIGINATED_PAGE_BYTES)
        };
        let chunk = page_chunk();
        let mut cursor = after;
        let mut taken = 0_usize;
        let mut bytes = 0_usize;
        let mut more = false;
        let mut daemon_instance_id = String::new();
        let mut bad_cursor = None;
        let routes = read_in_chunks(&self.state, chunk, |s, limit, page| {
            daemon_instance_id = s.instance_id.to_string();
            let limit = limit.min(want - taken);
            let read = originated_page(&s.rib, s, cursor, limit, budget, &mut bytes, taken == 0);
            more = read.more;
            taken += read.routes.len();
            if let Some(last) = read.routes.last() {
                match OriginCursor::parse(&last.prefix) {
                    Ok(c) => cursor = c,
                    Err(e) => {
                        bad_cursor = Some(e);
                        return false;
                    }
                }
            }
            page.extend(read.routes);
            more && !read.full && taken < want
        })
        .await;
        if let Some(e) = bad_cursor {
            return Err(e);
        }
        let next_page_token = routes
            .last()
            .filter(|_| more && page_size != 0)
            .map(|r| r.prefix.clone())
            .unwrap_or_default();
        Ok(Response::new(ListOriginatedRoutesResponse {
            routes,
            daemon_instance_id,
            next_page_token,
        }))
    }
}

/// What each peer has in its Adj-RIB-Out for an originated prefix.
trait AdvertisedLookup {
    fn v4(&self, nlri: &ironbgp_types::Nlri<Ipv4Addr>) -> Vec<proto::AdvertisedNextHop>;
    fn v6(&self, nlri: &ironbgp_types::Nlri<Ipv6Addr>) -> Vec<proto::AdvertisedNextHop>;
}

impl AdvertisedLookup for DaemonState {
    fn v4(&self, nlri: &ironbgp_types::Nlri<Ipv4Addr>) -> Vec<proto::AdvertisedNextHop> {
        self.advertised_next_hops_v4(nlri)
    }
    fn v6(&self, nlri: &ironbgp_types::Nlri<Ipv6Addr>) -> Vec<proto::AdvertisedNextHop> {
        self.advertised_next_hops_v6(nlri)
    }
}

/// Where a page of originated routes starts: after this prefix. IPv4 prefixes
/// come first, then IPv6.
#[derive(Debug, Clone, Copy)]
enum OriginCursor {
    Start,
    V4(ironbgp_types::Nlri<Ipv4Addr>),
    V6(ironbgp_types::Nlri<Ipv6Addr>),
}

impl OriginCursor {
    fn parse(token: &str) -> Result<Self, Status> {
        Ok(if token.is_empty() {
            Self::Start
        } else if is_ipv6_prefix(token) {
            Self::V6(parse_nlri_v6(token)?)
        } else {
            Self::V4(parse_nlri(token)?)
        })
    }
}

/// What a page of originated routes holds at most, in encoded bytes, unless its
/// one route is larger. Under the 4 MiB a gRPC client takes by default, with
/// room for the rest of the response.
const ORIGINATED_PAGE_BYTES: usize = 3 << 20;

/// Up to `limit` originated routes after `after`, and whether more follow.
/// The read also ends before `bytes` (what the page already holds) passes
/// `byte_budget`, except that the first route of a page (`first_of_page`) is
/// always taken: a page is never empty while routes remain.
///
/// Each is the route that was originated, with the attributes it was given,
/// whether or not it is the best path for its prefix.
fn originated_page(
    rib: &RibSnapshot,
    advertised: &dyn AdvertisedLookup,
    after: OriginCursor,
    limit: usize,
    byte_budget: usize,
    bytes: &mut usize,
    first_of_page: bool,
) -> OriginatedRead {
    use prost::Message as _;
    use std::ops::Bound::{Excluded, Unbounded};

    let local = PeerId::from(crate::LOCAL_ORIGIN_PEER);
    let v4_from = match after {
        OriginCursor::Start => Some(Unbounded),
        OriginCursor::V4(nlri) => Some(Excluded(nlri)),
        OriginCursor::V6(_) => None,
    };
    let v6_from = match after {
        OriginCursor::V6(nlri) => Excluded(nlri),
        _ => Unbounded,
    };
    let v4 = v4_from
        .into_iter()
        .flat_map(|from| rib.originated_routes.range((from, Unbounded)))
        .filter_map(|&nlri| {
            let route = *rib.loc_rib.candidates(&nlri)?.get(&local)?;
            let mut proto = route_to_proto(local, nlri, route);
            proto.advertised_next_hops = advertised.v4(&nlri);
            Some(proto)
        });
    let v6 = rib
        .originated_routes_v6
        .range((v6_from, Unbounded))
        .filter_map(|&nlri| {
            let route = *rib.loc_rib_v6.candidates(&nlri)?.get(&local)?;
            let mut proto = route_v6_to_proto(local, nlri, route);
            proto.advertised_next_hops = advertised.v6(&nlri);
            Some(proto)
        });

    let mut routes = v4.chain(v6).peekable();
    let mut page = Vec::new();
    let mut full = false;
    while page.len() < limit {
        let fits = |route: &Route| {
            // As one element of the repeated field: tag, length, message.
            let size = route.encoded_len();
            let total = bytes.saturating_add(1 + prost::length_delimiter_len(size) + size);
            let fits = (first_of_page && page.is_empty()) || total <= byte_budget;
            if fits {
                *bytes = total;
            }
            fits
        };
        let Some(route) = routes.next_if(fits) else {
            full = routes.peek().is_some();
            break;
        };
        page.push(route);
    }
    OriginatedRead {
        more: routes.peek().is_some(),
        routes: page,
        full,
    }
}

/// One chunk of originated routes read by [`originated_page`].
struct OriginatedRead {
    routes: Vec<Route>,
    /// Routes remain after these.
    more: bool,
    /// The page's byte budget stopped the read: the page is complete.
    full: bool,
}

// ── RpkiService ────────────────────────────────────────────────────────────────
//
// Read-only in this phase: exposes RTR session status and per-(prefix, AS)
// ROA validity for operator inspection. Does not filter or otherwise affect
// route processing — see crates/ironbgp-rpki/README.md for the phased rollout.

struct RpkiServiceImpl {
    state: Arc<tokio::sync::RwLock<DaemonState>>,
}

fn roa_validity_to_proto(v: ironbgp_rpki::RoaValidity) -> proto::RoaValidityState {
    match v {
        ironbgp_rpki::RoaValidity::Valid => proto::RoaValidityState::Valid,
        ironbgp_rpki::RoaValidity::Invalid => proto::RoaValidityState::Invalid,
        ironbgp_rpki::RoaValidity::NotFound => proto::RoaValidityState::NotFound,
    }
}

#[tonic::async_trait]
impl RpkiService for RpkiServiceImpl {
    async fn get_rpki_status(
        &self,
        _request: Request<GetRpkiStatusRequest>,
    ) -> Result<Response<GetRpkiStatusResponse>, Status> {
        let guard = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
        let Some(handle) = &guard.rpki else {
            return Ok(Response::new(GetRpkiStatusResponse {
                enabled: false,
                ..Default::default()
            }));
        };
        let status = handle.status();
        let rtr_version = status
            .version
            .map(|v| match v {
                ironbgp_rpki::RtrVersion::V0 => "0",
                ironbgp_rpki::RtrVersion::V1 => "1",
            })
            .unwrap_or_default()
            .to_string();
        let last_update_unix = status.wall_clock_update.and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
        });
        Ok(Response::new(GetRpkiStatusResponse {
            enabled: true,
            connected: status.connected,
            rtr_version,
            serial: status.serial,
            #[allow(clippy::cast_possible_truncation)]
            roa_count: status.roa_count as u64,
            last_update_unix,
            last_error: status.last_error.unwrap_or_default(),
            #[allow(clippy::cast_possible_truncation)]
            largest_answer_records: status.largest_answer_records as u64,
            #[allow(clippy::cast_possible_truncation)]
            max_answer_records: status.max_answer_records.get() as u64,
        }))
    }

    async fn validate_roa(
        &self,
        request: Request<ValidateRoaRequest>,
    ) -> Result<Response<ValidateRoaResponse>, Status> {
        let req = request.into_inner();
        let guard = crate::lock_timing::read_timed(&self.state, "grpc_read").await;
        let Some(handle) = &guard.rpki else {
            return Err(Status::failed_precondition(
                "RPKI/RTR is not configured on this daemon",
            ));
        };

        let state = if let Ok(nlri) = req.prefix.parse::<ironbgp_types::Nlri<Ipv4Addr>>() {
            handle.validate_v4(nlri.prefix().ip(), nlri.prefix_len(), req.origin_as)
        } else if let Ok(nlri) = req.prefix.parse::<ironbgp_types::Nlri<Ipv6Addr>>() {
            handle.validate_v6(nlri.prefix().ip(), nlri.prefix_len(), req.origin_as)
        } else {
            return Err(Status::invalid_argument(format!(
                "'{}' is not valid CIDR notation",
                req.prefix
            )));
        };

        Ok(Response::new(ValidateRoaResponse {
            state: roa_validity_to_proto(state) as i32,
        }))
    }
}

// ── Server entrypoint ─────────────────────────────────────────────────────────

/// Start the gRPC management server where `listener` says.
///
/// Called once from `run()` as a background Tokio task.  Logs an error and
/// returns (rather than panicking) if the server fails to bind or encounters a
/// fatal transport error.
pub(crate) async fn serve(
    state: Arc<tokio::sync::RwLock<DaemonState>>,
    listener: ManagementListener,
    cmd_tx: mpsc::Sender<DaemonCommand>,
    stop_senders: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
) {
    let addr = listener.address;
    let incoming = match TcpIncoming::bind(addr) {
        // As `Server::serve` does; `serve_with_incoming` leaves it to us.
        Ok(incoming) => incoming.with_nodelay(Some(true)),
        Err(e) => {
            tracing::error!(%addr, error = %e, "gRPC management API cannot listen");
            return;
        }
    };
    if listener.is_exposed_without_authentication() {
        tracing::warn!(
            %addr,
            "management API is exposed in plaintext without authentication (allow_insecure): \
             any host that can reach it can change routing"
        );
    }
    tracing::info!(
        %addr,
        mutual_tls = listener.tls.is_some(),
        reflection = listener.reflection,
        "gRPC management API listening"
    );
    serve_on(incoming, state, listener, cmd_tx, stop_senders).await;
}

/// The largest request, encoded, that any RPC takes: gRPC's usual default,
/// stated rather than inherited so that the bound is visible and documented
/// (management.proto, ADR-061).
///
/// A larger request is refused with `OUT_OF_RANGE` while tonic decodes it,
/// before the method runs, so nothing is applied; [`CountTooLarge`] counts it.
/// No response of an RPC that changes state grows with its request or with
/// the number of peers, except `OriginateRoute`'s one entry per peer, so every
/// request this lets through gets a response a client with default limits
/// reads.
pub(crate) const MAX_REQUEST_BYTES: usize = 4 << 20;

/// [`serve`] on a socket that is already bound, so that tests can use an
/// ephemeral port. `listener.address` is not used.
pub(crate) async fn serve_on(
    incoming: TcpIncoming,
    state: Arc<tokio::sync::RwLock<DaemonState>>,
    listener: ManagementListener,
    cmd_tx: mpsc::Sender<DaemonCommand>,
    stop_senders: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
) {
    let peer_svc = PeerServiceServer::new(PeerServiceImpl {
        state: Arc::clone(&state),
        cmd_tx,
        stop_senders,
    })
    .max_decoding_message_size(MAX_REQUEST_BYTES);
    let rib_svc = RibServiceServer::new(RibServiceImpl {
        state: Arc::clone(&state),
    })
    .max_decoding_message_size(MAX_REQUEST_BYTES);
    let policy_svc = PolicyServiceServer::new(PolicyServiceImpl {
        state: Arc::clone(&state),
    })
    .max_decoding_message_size(MAX_REQUEST_BYTES);
    let (store, panics) = {
        let s = state.read().await;
        (s.originated_store.clone(), s.handler_panics.clone())
    };
    let origination_svc = OriginationServiceServer::new(OriginationServiceImpl {
        state: Arc::clone(&state),
        holds: batch::Holds::daemon(listener.lifecycle.clone()),
        store,
    })
    .max_decoding_message_size(MAX_REQUEST_BYTES);
    let rpki_svc = RpkiServiceServer::new(RpkiServiceImpl {
        state: Arc::clone(&state),
    })
    .max_decoding_message_size(MAX_REQUEST_BYTES);
    let daemon_svc =
        DaemonServiceServer::new(DaemonServiceImpl).max_decoding_message_size(MAX_REQUEST_BYTES);
    let reflection_svc = match listener
        .reflection
        .then(|| {
            tonic_reflection::server::Builder::configure()
                .register_encoded_file_descriptor_set(proto::FILE_DESCRIPTOR_SET)
                .build_v1()
        })
        .transpose()
    {
        Ok(svc) => svc,
        Err(e) => {
            tracing::error!(error = %e, "failed to build gRPC reflection service");
            return;
        }
    };

    let mut server = tonic::transport::Server::builder();
    let policy = match listener.tls {
        Some(tls) => {
            server = match server.tls_config(tls.server) {
                Ok(server) => server,
                // `ManagementListener::load` has built this once already.
                Err(e) => {
                    tracing::error!(error = %e, "failed to configure management TLS");
                    return;
                }
            };
            Some(tls.policy)
        }
        None => None,
    };

    if let Err(e) = server
        // Outermost, so that a panic anywhere in a request is caught
        // (ADR-087).
        .layer(CatchPanic::new(panics))
        .layer(CountTooLarge)
        .layer(AccessGate::new(policy, listener.lifecycle.clone()))
        .add_service(peer_svc)
        .add_service(rib_svc)
        .add_service(policy_svc)
        .add_service(origination_svc)
        .add_service(rpki_svc)
        .add_service(daemon_svc)
        .add_optional_service(reflection_svc)
        .serve_with_incoming(incoming)
        .await
    {
        tracing::error!(error = %e, "gRPC server terminated with error");
    }
}

#[path = "grpc_batch.rs"]
pub(crate) mod batch;

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "grpc_batch_tests.rs"]
mod batch_tests;

#[cfg(test)]
#[path = "grpc_persistence_tests.rs"]
mod persistence_tests;

#[cfg(test)]
#[path = "grpc_origination_tests.rs"]
mod origination_tests;

#[cfg(test)]
#[path = "grpc_route_log_tests.rs"]
mod route_log_tests;

#[cfg(test)]
#[path = "grpc_error_path_tests.rs"]
mod error_path_tests;

#[cfg(test)]
#[path = "grpc_listing_tests.rs"]
mod listing_tests;

#[cfg(test)]
#[path = "grpc_export_status_tests.rs"]
mod export_status_tests;

#[cfg(test)]
#[path = "grpc_watch_tests.rs"]
mod watch_tests;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};

    use ironbgp_rib::{PeerId, RouteBuilder};
    use ironbgp_types::{
        AsPath, AsPathSegment, Asn, Community, LargeCommunity as TypesLargeCommunity, NextHop,
        Origin, PeerType,
    };
    use tokio::sync::{RwLock, mpsc};
    use tonic::Request;

    use ironbgp_session::transport::{SessionCommand, TerminationReason};

    use super::{
        OriginationServiceImpl, PeerServiceImpl, PolicyServiceImpl, RibServiceImpl,
        build_peer_state, parse_nlri, parse_originate_request, parse_peer_address,
        parse_policy_action, proto, proto_as_segment, proto_origin, route_to_proto,
        route_v6_to_proto,
    };
    use tokio_stream::StreamExt as _;

    /// Returns a no-op DaemonCommand sender for tests that do not exercise
    /// AddPeer / RemovePeer.  The receiver is immediately dropped so any
    /// attempted sends are silently discarded.
    fn noop_cmd_tx() -> mpsc::Sender<crate::daemon::DaemonCommand> {
        let (tx, _rx) = mpsc::channel(1);
        tx
    }

    fn noop_stop_senders() -> Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>> {
        Arc::new(Mutex::new(HashMap::new()))
    }

    use crate::{
        DaemonState,
        config::{self, ExportDefault, ImportDefault},
        daemon::DaemonCommand,
    };
    use proto::{
        AddPeerRequest, GetBestRouteRequest, GetPeerRequest, ListCandidatesRequest,
        ListOriginatedRoutesRequest, ListPeersRequest, ListRoutesRequest, OriginateRouteRequest,
        OriginateRoutesRequest, RemovePeerRequest, SetExportDefaultRequest,
        SetImportDefaultRequest, WatchPeersRequest, WatchRoutesRequest,
        WithdrawOriginatedRouteRequest, WithdrawOriginatedRoutesRequest,
        origination_service_server::OriginationService, peer_service_server::PeerService,
        policy_service_server::PolicyService, rib_service_server::RibService,
    };

    fn make_state(local_as: u32, peers: &[(Ipv4Addr, u32)]) -> DaemonState {
        let mut senders = HashMap::new();
        for &(ip, _) in peers {
            let (tx, _rx) = mpsc::channel(64);
            senders.insert(IpAddr::V4(ip), tx);
        }
        let peer_configs: Vec<config::PeerConfig> = peers
            .iter()
            .map(|&(address, remote_as)| config::PeerConfig {
                ebgp_multihop: None,
                ttl_security_hops: None,
                address: IpAddr::V4(address),
                port: 179,
                remote_as,
                import_default: Some(ImportDefault::Accept),
                export_default: Some(ExportDefault::Accept),
                import_default_v6: None,
                md5_password: None,
                is_rr_client: false,
                next_hop_self: false,
                originated_next_hop_v4: Default::default(),
                originated_next_hop_v6: Default::default(),
                hold_time: None,
                shutdown_message: None,
                connect_retry_time: None,
                max_prefixes_v4: None,
                max_prefixes_v6: None,
                max_prefixes_restart: None,
                idle_hold_time: None,
                max_idle_hold_time: None,
                automatic_retry_limit: None,
                role: None,
                confederation_member: false,
                stale_route_time: Default::default(),
                blackhole_authorized_prefixes: None,
            })
            .collect();
        DaemonState::new(
            local_as,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            None,
            &peer_configs,
            senders,
            vec![],
        )
    }

    fn nlri(s: &str) -> ironbgp_types::Nlri<Ipv4Addr> {
        s.parse().unwrap()
    }

    fn peer(ip: &str) -> PeerId {
        PeerId::from(ip.parse::<Ipv4Addr>().unwrap())
    }

    /// A `WatchRoutes` subscriber that has read its snapshot, read as a
    /// queue: what the changes since report, in the order it is sent.
    struct RouteTap {
        watch: Arc<crate::daemon::route_watch::RouteWatch>,
        state: Arc<RwLock<DaemonState>>,
        queue: std::collections::VecDeque<proto::RouteEvent>,
    }

    impl RouteTap {
        async fn new(state: &Arc<RwLock<DaemonState>>) -> Self {
            let s = state.read().await;
            Self {
                watch: s.route_watchers.subscribe_synced(&s.rib),
                state: Arc::clone(state),
                queue: std::collections::VecDeque::new(),
            }
        }

        fn try_recv(&mut self) -> Result<proto::RouteEvent, &'static str> {
            if self.queue.is_empty() {
                let s = self.state.try_read().expect("the state is not locked");
                self.queue.extend(self.watch.drain(&s.rib));
            }
            self.queue.pop_front().ok_or("nothing pending")
        }
    }

    fn arc_state(local_as: u32, peers: &[(Ipv4Addr, u32)]) -> Arc<RwLock<DaemonState>> {
        Arc::new(RwLock::new(make_state(local_as, peers)))
    }

    fn route_igp(n: ironbgp_types::Nlri<Ipv4Addr>, pt: PeerType) -> ironbgp_rib::Route<Ipv4Addr> {
        RouteBuilder::new(n, Origin::Igp, AsPath::from_sequence(vec![Asn::new(65002)]))
            .next_hop(NextHop::V4("10.0.0.1".parse().unwrap()))
            .peer_type(pt)
            .build()
    }

    // ── build_peer_state ──────────────────────────────────────────────────────

    #[test]
    fn test_build_peer_state_unknown_address_returns_none() {
        let s = make_state(65001, &[]);
        assert!(build_peer_state(&s.rib, "10.0.0.99".parse().unwrap()).is_none());
    }

    #[test]
    fn test_build_peer_state_idle_peer() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let s = make_state(65001, &[(addr, 65002)]);
        let ps = build_peer_state(&s.rib, IpAddr::V4(addr)).unwrap();

        assert_eq!(ps.address, "10.0.0.2");
        assert_eq!(ps.remote_as, 65002);
        assert_eq!(ps.local_as, 65001);
        assert_eq!(ps.session_state, proto::SessionState::Idle as i32);
        assert_eq!(ps.peer_type, proto::PeerType::Unspecified as i32);
        assert_eq!(ps.hold_time, 0);
        assert_eq!(ps.uptime_seconds, 0);
        assert_eq!(ps.prefixes_received, 0);
        assert_eq!(ps.prefixes_accepted, 0);
        assert_eq!(ps.prefixes_advertised, 0);
    }

    #[test]
    fn test_build_peer_state_established_peer() {
        use ironbgp_types::PeerType;

        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(addr, 65002)]);
        s.on_established(
            IpAddr::V4(addr),
            addr,
            PeerType::External,
            65002,
            90,
            &[],
            None,
        );

        let ps = build_peer_state(&s.rib, IpAddr::V4(addr)).unwrap();
        assert_eq!(ps.session_state, proto::SessionState::Established as i32);
        assert_eq!(ps.peer_type, proto::PeerType::External as i32);
        assert_eq!(ps.hold_time, 90);
        // uptime may be 0 or 1 depending on timing — just check it's present
        assert!(ps.uptime_seconds < 5);
    }

    #[test]
    fn test_build_peer_state_prefix_counts() {
        use ironbgp_types::PeerType;

        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(addr, 65002)]);
        s.on_established(
            IpAddr::V4(addr),
            addr,
            PeerType::External,
            65002,
            90,
            &[],
            None,
        );

        // Insert a route so the counts are non-zero.
        let n = nlri("10.0.0.0/8");
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::from_sequence(vec![Asn::new(65002)]))
            .peer_type(PeerType::External)
            .build();
        s.adj_ribs_in
            .get_mut(&IpAddr::V4(addr))
            .unwrap()
            .insert(route.clone());
        s.rib_insert_v4(peer("10.0.0.2"), route);
        s.sync_received(IpAddr::V4(addr));

        let ps = build_peer_state(&s.rib, IpAddr::V4(addr)).unwrap();
        assert_eq!(ps.prefixes_received, 1);
        assert_eq!(ps.prefixes_accepted, 1);
    }

    #[test]
    fn test_build_peer_state_role_absent_by_default() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let s = make_state(65001, &[(addr, 65002)]);
        let ps = build_peer_state(&s.rib, IpAddr::V4(addr)).unwrap();
        assert_eq!(ps.configured_role, "");
        assert_eq!(ps.negotiated_role, "");
    }

    #[test]
    fn test_build_peer_state_includes_configured_and_negotiated_role() {
        use ironbgp_types::Role;

        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(addr, 65002)]);
        s.rib_mut()
            .peer_roles
            .insert(IpAddr::V4(addr), Role::Customer);
        s.rib_mut()
            .negotiated_roles
            .insert(IpAddr::V4(addr), Role::Provider);

        let ps = build_peer_state(&s.rib, IpAddr::V4(addr)).unwrap();
        assert_eq!(ps.configured_role, "customer");
        assert_eq!(ps.negotiated_role, "provider");
    }

    // ── prefixes_accepted is the incremental best-path win count (#106) ───────

    /// `prefixes_accepted` is "Loc-RIB prefixes whose winner is this peer".
    /// Two peers announce the same prefix with different AS_PATH lengths
    /// (RFC 4271 §9.1.2.2 (a)-(c): shorter path wins), so the count must follow
    /// the winner, not the announcer, as routes come, go and sessions drop.
    #[test]
    fn test_prefixes_accepted_follows_winner_through_withdraw_and_teardown() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};

        let a1: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a2: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let mut s = make_state(65001, &[(a1, 65002), (a2, 65003)]);
        for (a, asn) in [(a1, 65002), (a2, 65003)] {
            s.on_established(IpAddr::V4(a), a, PeerType::External, asn, 90, &[], None);
        }
        let announce = |s: &mut DaemonState, a: Ipv4Addr, path: Vec<u32>, prefix: &str| {
            s.on_route_update(
                IpAddr::V4(a),
                ironbgp_session::message::UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(
                            path.into_iter().map(Asn::new).collect(),
                        )),
                        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 100)),
                    ],
                    announced: vec![nlri(prefix)],
                },
            );
        };
        let accepted = |s: &DaemonState, a: Ipv4Addr| {
            build_peer_state(&s.rib, IpAddr::V4(a))
                .unwrap()
                .prefixes_accepted
        };

        // peer 1 (longer path) announces both prefixes; peer 2 (shorter path)
        // takes over one of them.
        announce(&mut s, a1, vec![65002, 64000], "10.1.0.0/16");
        announce(&mut s, a1, vec![65002, 64000], "10.2.0.0/16");
        assert_eq!((accepted(&s, a1), accepted(&s, a2)), (2, 0));
        announce(&mut s, a2, vec![65003], "10.1.0.0/16");
        assert_eq!((accepted(&s, a1), accepted(&s, a2)), (1, 1));
        // Received counts every announced prefix; accepted only wins.
        let ps1 = build_peer_state(&s.rib, IpAddr::V4(a1)).unwrap();
        assert_eq!(ps1.prefixes_received, 2);
        assert_eq!(ps1.prefixes_accepted, 1);

        // The winner withdraws: peer 1 is promoted back.
        s.on_route_update(
            IpAddr::V4(a2),
            UpdateMessage {
                withdrawn: vec![nlri("10.1.0.0/16")],
                attributes: vec![],
                announced: vec![],
            },
        );
        assert_eq!((accepted(&s, a1), accepted(&s, a2)), (2, 0));

        // Session teardown flushes the peer's routes from the Loc-RIB.
        s.on_terminated(IpAddr::V4(a1), TerminationReason::OperatorStop, false);
        assert_eq!((accepted(&s, a1), accepted(&s, a2)), (0, 0));
    }

    /// An IPv6-only peer's accepted count is its IPv6 wins. (It used to read
    /// only the IPv4 Loc-RIB and so always showed 0 beside a non-zero
    /// `prefixes_received`.)
    #[test]
    fn test_prefixes_accepted_counts_ipv6_best_paths() {
        use ironbgp_session::message::{MpReachNlri, PathAttribute, Prefix, UpdateMessage};
        use ironbgp_types::AfiSafi;

        let a: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(a, 65002)]);
        Arc::make_mut(&mut s.rib).local_ipv6 = Some("2001:db8::1".parse().unwrap());
        s.on_established(
            IpAddr::V4(a),
            a,
            PeerType::External,
            65002,
            90,
            &[ironbgp_session::message::Capability::MultiProtocol(
                AfiSafi::IPV6_UNICAST,
            )],
            None,
        );
        s.on_route_update(
            IpAddr::V4(a),
            UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65002)])),
                    PathAttribute::MpReachNlri(MpReachNlri {
                        afi_safi: AfiSafi::IPV6_UNICAST,
                        next_hop: ironbgp_types::NextHop::V6("2001:db8::2".parse().unwrap()),
                        prefixes: vec![Prefix::V6(nlri6("2001:db8:1::/48"))],
                    }),
                ],
                announced: vec![],
            },
        );
        let ps = build_peer_state(&s.rib, IpAddr::V4(a)).unwrap();
        assert_eq!(ps.prefixes_received, 1);
        assert_eq!(ps.prefixes_accepted, 1);
    }

    /// Regression for #106: `list_peers` / `get_peer` / `watch_peers` must not
    /// scan the Loc-RIB per peer. With 8 peers over a 120k-prefix Loc-RIB the
    /// old implementation did ~1M `best_peer` lookups per call (hundreds of
    /// ms in a debug build); the counters make it O(peers). The 100 ms budget
    /// is ~3 orders of magnitude above the new cost and well below the old.
    #[tokio::test]
    async fn test_list_peers_cost_is_independent_of_loc_rib_size() {
        use std::time::{Duration, Instant};

        const PEERS: u8 = 8;
        const PER_PEER: usize = 15_000;
        let addrs: Vec<(Ipv4Addr, u32)> = (0..PEERS)
            .map(|i| (Ipv4Addr::new(10, 0, 0, 2 + i), 65002 + u32::from(i)))
            .collect();
        let mut s = make_state(65001, &addrs);
        for (n, &(a, asn)) in addrs.iter().enumerate() {
            for i in 0..PER_PEER {
                let idx = n * PER_PEER + i;
                let prefix = format!(
                    "{}.{}.{}.0/24",
                    11 + idx / 65_536,
                    (idx / 256) % 256,
                    idx % 256
                );
                let route = RouteBuilder::new(
                    nlri(&prefix),
                    Origin::Igp,
                    AsPath::from_sequence(vec![Asn::new(asn)]),
                )
                .next_hop(ironbgp_types::NextHop::V4(a))
                .peer_type(PeerType::External)
                .build();
                s.rib_insert_v4(PeerId::from(IpAddr::V4(a)), route);
            }
        }
        assert_eq!(s.rib.loc_rib.len(), usize::from(PEERS) * PER_PEER);
        let svc = PeerServiceImpl {
            state: Arc::new(RwLock::new(s)),
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let t = Instant::now();
        let resp = svc
            .list_peers(Request::new(ListPeersRequest {}))
            .await
            .unwrap()
            .into_inner();
        let list_elapsed = t.elapsed();
        assert_eq!(resp.peers.len(), usize::from(PEERS));
        assert!(
            resp.peers.iter().all(|p| p.prefixes_accepted == 15_000),
            "each peer wins exactly its own prefixes"
        );

        let t = Instant::now();
        let one = svc
            .get_peer(Request::new(GetPeerRequest {
                address: addrs[0].0.to_string(),
            }))
            .await
            .unwrap()
            .into_inner();
        let get_elapsed = t.elapsed();
        assert_eq!(one.prefixes_accepted, 15_000);

        assert!(
            list_elapsed < Duration::from_millis(100),
            "list_peers took {list_elapsed:?} — it is scanning the Loc-RIB again"
        );
        assert!(
            get_elapsed < Duration::from_millis(100),
            "get_peer took {get_elapsed:?} — it is scanning the Loc-RIB again"
        );
    }

    // ── route_to_proto ────────────────────────────────────────────────────────

    #[test]
    fn test_route_to_proto_basic_fields() {
        use ironbgp_types::{NextHop, PeerType};
        use std::net::Ipv4Addr;

        let n = nlri("192.168.0.0/24");
        let route = RouteBuilder::new(
            n,
            Origin::Igp,
            AsPath::from_sequence(vec![Asn::new(65002), Asn::new(65001)]),
        )
        .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .peer_type(PeerType::External)
        .build();

        let r = route_to_proto(peer("10.0.0.2"), n, &route);
        assert_eq!(r.prefix, "192.168.0.0/24");
        assert_eq!(r.peer_address, "10.0.0.2");
        assert_eq!(r.next_hop, "10.0.0.1");
        assert_eq!(r.as_path.len(), 1); // one Sequence segment
        assert_eq!(r.as_path[0].asns, vec![65002, 65001]);
        assert_eq!(r.origin, proto::Origin::Igp as i32);
        assert!(!r.atomic_aggregate);
        assert!(r.aggregator.is_none());
    }

    #[test]
    fn test_route_to_proto_optional_attributes() {
        use ironbgp_types::{LocalPref, Med, PeerType};

        let n = nlri("10.0.0.0/8");
        let route = RouteBuilder::new(n, Origin::Incomplete, AsPath::new())
            .local_pref(LocalPref::new(200))
            .med(Med::new(100))
            .community(Community::from_parts(65000, 1))
            .peer_type(PeerType::Internal)
            .build();

        let r = route_to_proto(peer("10.0.0.3"), n, &route);
        assert_eq!(r.local_pref, Some(200));
        assert_eq!(r.med, Some(100));
        assert_eq!(
            r.communities,
            vec![Community::from_parts(65000, 1).as_u32()]
        );
        assert_eq!(r.peer_type, proto::PeerType::Internal as i32);
    }

    #[test]
    fn test_route_to_proto_large_community() {
        let n = nlri("10.0.0.0/8");
        let lc = TypesLargeCommunity::new(65000, 1, 2);
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .large_community(lc)
            .build();

        let r = route_to_proto(peer("10.0.0.2"), n, &route);
        assert_eq!(r.large_communities.len(), 1);
        assert_eq!(r.large_communities[0].global_admin, 65000);
        assert_eq!(r.large_communities[0].local_data1, 1);
        assert_eq!(r.large_communities[0].local_data2, 2);
    }

    // ── proto_origin ──────────────────────────────────────────────────────────

    #[test]
    fn test_proto_origin_egp() {
        assert_eq!(proto_origin(Origin::Egp), proto::Origin::Egp as i32);
    }

    #[test]
    fn test_proto_origin_incomplete() {
        assert_eq!(
            proto_origin(Origin::Incomplete),
            proto::Origin::Incomplete as i32
        );
    }

    // ── proto_as_segment — confederation variants ─────────────────────────────

    #[test]
    fn test_proto_as_segment_set() {
        let asns = vec![Asn::new(65100), Asn::new(65101)];
        let seg = proto_as_segment(&AsPathSegment::Set(asns));
        assert_eq!(seg.r#type, proto::as_segment::Type::Set as i32);
        assert_eq!(seg.asns, vec![65100, 65101]);
    }

    #[test]
    fn test_proto_as_segment_confed_sequence() {
        let asns = vec![Asn::new(65100)];
        let seg = proto_as_segment(&AsPathSegment::ConfedSequence(asns));
        assert_eq!(seg.r#type, proto::as_segment::Type::ConfedSequence as i32);
        assert_eq!(seg.asns, vec![65100]);
    }

    #[test]
    fn test_proto_as_segment_confed_set() {
        let asns = vec![Asn::new(65200), Asn::new(65201)];
        let seg = proto_as_segment(&AsPathSegment::ConfedSet(asns));
        assert_eq!(seg.r#type, proto::as_segment::Type::ConfedSet as i32);
        assert_eq!(seg.asns, vec![65200, 65201]);
    }

    // ── parse_nlri / parse_nlri_v6 ───────────────────────────────────────────

    #[test]
    fn test_parse_nlri_v6_invalid_returns_invalid_argument() {
        let err = super::parse_nlri_v6("not-a-cidr").unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err2 = super::parse_nlri_v6("2001:db8::/999").unwrap_err();
        assert_eq!(err2.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_nlri_valid_cidrs() {
        assert!(parse_nlri("10.0.0.0/8").is_ok());
        assert!(parse_nlri("192.168.1.0/24").is_ok());
        assert!(parse_nlri("0.0.0.0/0").is_ok());
    }

    #[test]
    fn test_parse_nlri_invalid_returns_invalid_argument() {
        let err = parse_nlri("not-a-cidr").unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let err2 = parse_nlri("10.0.0.0/99").unwrap_err();
        assert_eq!(err2.code(), tonic::Code::InvalidArgument);
    }

    // ── PeerService::list_peers ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_list_peers_empty_state() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .list_peers(Request::new(ListPeersRequest {}))
            .await
            .unwrap();
        assert!(resp.into_inner().peers.is_empty());
    }

    #[tokio::test]
    async fn test_list_peers_returns_all_configured_peers_sorted() {
        let a1: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a2: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let state = arc_state(65001, &[(a1, 65002), (a2, 65003)]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .list_peers(Request::new(ListPeersRequest {}))
            .await
            .unwrap();
        let peers = resp.into_inner().peers;

        assert_eq!(peers.len(), 2);
        // Sorted by address string.
        assert_eq!(peers[0].address, "10.0.0.2");
        assert_eq!(peers[0].remote_as, 65002);
        assert_eq!(peers[1].address, "10.0.0.3");
        assert_eq!(peers[1].remote_as, 65003);
    }

    #[tokio::test]
    async fn test_list_peers_established_peer_shows_established_state() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        state.write().await.on_established(
            IpAddr::V4(addr),
            addr,
            PeerType::External,
            65002,
            90,
            &[],
            None,
        );

        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .list_peers(Request::new(ListPeersRequest {}))
            .await
            .unwrap();
        let peers = resp.into_inner().peers;

        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].session_state,
            proto::SessionState::Established as i32
        );
    }

    // ── PeerService::get_peer ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_peer_idle() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let resp = svc
            .get_peer(Request::new(GetPeerRequest {
                address: "10.0.0.2".into(),
            }))
            .await
            .unwrap();
        let ps = resp.into_inner();
        assert_eq!(ps.address, "10.0.0.2");
        assert_eq!(ps.remote_as, 65002);
        assert_eq!(ps.session_state, proto::SessionState::Idle as i32);
    }

    #[tokio::test]
    async fn test_get_peer_not_found_returns_not_found_status() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let err = svc
            .get_peer(Request::new(GetPeerRequest {
                address: "10.0.0.99".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn test_get_peer_invalid_address_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let err = svc
            .get_peer(Request::new(GetPeerRequest {
                address: "not-an-ip".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── PeerService::add_peer / remove_peer ──────────────────────────────────

    #[tokio::test]
    async fn test_add_peer_invalid_address() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "not-an-ip".into(),
                remote_as: 65002,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_add_peer_rejects_as_zero() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 0,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().starts_with("remote_as: AS 0 is reserved"),
            "{}",
            err.message()
        );
    }

    #[tokio::test]
    async fn test_add_peer_rejects_as_trans() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 23456,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("23456"));
    }

    /// Issue #234: the file and `AddPeer` share one rule set, so a peer the
    /// file would be refused for is refused here too, with the rule's reason.
    #[tokio::test]
    async fn add_peer_applies_the_same_rules_as_the_config_file() {
        let state = arc_state(65001, &[]);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let svc = PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        let add = |address: &str, remote_as: u32, md5: &str| {
            svc.add_peer(Request::new(AddPeerRequest {
                address: address.into(),
                remote_as,
                md5_password: md5.into(),
                ..Default::default()
            }))
        };

        // RFC 5925 §8, tcp_md5_enforcement = "required" (the default): TCP MD5
        // cannot be applied to an IPv6 peer, so the session could not connect.
        let err = add("2001:db8::1", 65002, "key").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().starts_with("md5_password: "),
            "{}",
            err.message()
        );
        assert!(
            cmd_rx.try_recv().is_err(),
            "a refused add reached the daemon"
        );

        // Under "best-effort" the same request is a warning, and goes through.
        state.write().await.peer_context.md5_enforcement =
            crate::config::TcpMd5EnforcementConfig::BestEffort;
        add("2001:db8::1", 65002, "key").await.unwrap();
        assert!(cmd_rx.try_recv().is_ok());

        // A host that cannot be a peer.
        for address in ["0.0.0.0", "224.0.0.5"] {
            let err = add(address, 65002, "").await.unwrap_err();
            assert!(err.message().starts_with("address: "), "{}", err.message());
        }
        // RFC 7300 §5: a Last ASN is no protocol error, so it is accepted.
        add("192.0.2.7", 65535, "").await.unwrap();
        // All the problems at once, as for the file.
        let err = add("0.0.0.0", 0, "").await.unwrap_err();
        assert!(err.message().contains("address: "), "{}", err.message());
        assert!(err.message().contains("remote_as: "), "{}", err.message());
    }

    #[tokio::test]
    async fn test_add_peer_sends_command_on_valid_request() {
        let state = arc_state(65001, &[]);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state,
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                port: 0,
                ..Default::default()
            }))
            .await
            .expect("add_peer must succeed for valid args");
        // This daemon has no sidecar, so nothing it is told is saved.
        assert_eq!(
            resp.into_inner().persistence(),
            proto::Persistence::Ephemeral
        );

        let cmd = cmd_rx.try_recv().expect("command must have been sent");
        let DaemonCommand::AddPeer(cfg) = cmd else {
            panic!("expected AddPeer command")
        };
        assert_eq!(
            cfg.address,
            "10.0.0.2".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(cfg.remote_as, 65002);
        assert_eq!(cfg.port, 179, "port 0 must default to 179");
    }

    /// The originated next-hop settings reach the daemon as the validated
    /// type, per family. Unset is the default (`rewrite`); a value this daemon
    /// does not know is refused, not read as the default.
    #[tokio::test]
    async fn test_add_peer_originated_next_hop_modes() {
        use crate::config::OriginatedNextHop::{Preserve, Rewrite};
        use proto::OriginatedNextHopMode as Mode;
        for (v4, v6, expected) in [
            (
                Mode::Unspecified as i32,
                Mode::Unspecified as i32,
                (Rewrite, Rewrite),
            ),
            (
                Mode::Rewrite as i32,
                Mode::Preserve as i32,
                (Rewrite, Preserve),
            ),
            (
                Mode::Preserve as i32,
                Mode::Unspecified as i32,
                (Preserve, Rewrite),
            ),
        ] {
            let state = arc_state(65001, &[]);
            let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
            let svc = PeerServiceImpl {
                state,
                cmd_tx,
                stop_senders: noop_stop_senders(),
            };
            svc.add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                originated_next_hop_v4: v4,
                originated_next_hop_v6: v6,
                ..Default::default()
            }))
            .await
            .expect("add_peer must succeed");
            let Ok(DaemonCommand::AddPeer(cfg)) = cmd_rx.try_recv() else {
                panic!("expected AddPeer command")
            };
            assert_eq!(
                (cfg.originated_next_hop_v4, cfg.originated_next_hop_v6),
                expected
            );
        }

        let state = arc_state(65001, &[]);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state,
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                originated_next_hop_v6: 9,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().contains("originated_next_hop_v6"),
            "{}",
            err.message()
        );
        assert!(cmd_rx.try_recv().is_err(), "no peer may be added");
    }

    /// Linux limits keys to `TCP_MD5SIG_MAXKEYLEN` (80) bytes; a longer
    /// key must be rejected when the peer is added, not left to fail on
    /// every connect attempt.
    #[tokio::test]
    async fn test_add_peer_rejects_md5_password_over_80_bytes() {
        let state = arc_state(65001, &[]);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state,
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                md5_password: format!("hunter2-secret{}", "x".repeat(67)),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("md5_password"), "{}", err.message());
        // The rejected key must not come back to the caller or its logs.
        assert!(!format!("{err:?}").contains("hunter2"), "{err:?}");
        assert!(cmd_rx.try_recv().is_err(), "no peer may be added");
    }

    /// A valid key reaches the daemon as a validated `Md5Password`. An empty
    /// proto3 string is "unset" (proto3 has no presence for scalars), so it
    /// means no TCP MD5, exactly as omitting the field does.
    #[tokio::test]
    async fn test_add_peer_md5_password_valid_and_unset() {
        for (sent, expected) in [
            ("k".repeat(80), Some("k".repeat(80).parse().unwrap())),
            (String::new(), None),
        ] {
            let state = arc_state(65001, &[]);
            let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
            let svc = PeerServiceImpl {
                state,
                cmd_tx,
                stop_senders: noop_stop_senders(),
            };
            svc.add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                md5_password: sent,
                ..Default::default()
            }))
            .await
            .expect("add_peer must succeed");
            let Ok(DaemonCommand::AddPeer(cfg)) = cmd_rx.try_recv() else {
                panic!("expected AddPeer command")
            };
            assert_eq!(cfg.md5_password, expected);
        }
    }

    #[tokio::test]
    async fn test_remove_peer_invalid_address() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .remove_peer(Request::new(RemovePeerRequest {
                address: "bad".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_remove_peer_not_found() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .remove_peer(Request::new(RemovePeerRequest {
                address: "10.0.0.2".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn test_remove_peer_sends_command_when_peer_exists() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state,
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        svc.remove_peer(Request::new(RemovePeerRequest {
            address: "10.0.0.2".into(),
        }))
        .await
        .expect("remove_peer must succeed for a configured peer");

        let cmd = cmd_rx.try_recv().expect("command must have been sent");
        let DaemonCommand::RemovePeer(ip) = cmd else {
            panic!("expected RemovePeer command")
        };
        assert_eq!(ip, addr);
    }

    /// `add_peer` must return `FAILED_PRECONDITION` when the peer is in
    /// `pending_removal` — not `OK` with a silently-dropped command.
    #[tokio::test]
    async fn test_add_peer_fails_precondition_during_pending_removal() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);

        // Mark the peer as mid-teardown.
        state.write().await.pending_removal.insert(IpAddr::V4(addr));

        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state,
            cmd_tx,
            stop_senders: noop_stop_senders(),
        };
        let err = svc
            .add_peer(Request::new(AddPeerRequest {
                address: "10.0.0.2".into(),
                remote_as: 65002,
                ..Default::default()
            }))
            .await
            .unwrap_err();

        assert_eq!(
            err.code(),
            tonic::Code::FailedPrecondition,
            "add_peer must return FAILED_PRECONDITION while peer is in pending_removal"
        );
        assert!(
            err.message().contains("removal is in progress"),
            "error message must mention removal; got: {}",
            err.message()
        );

        // No command must have been sent to the channel.
        assert!(
            cmd_rx.try_recv().is_err(),
            "no DaemonCommand must be sent when FAILED_PRECONDITION is returned"
        );
    }

    // ── start_peer: RFC 4486 §4 administrative intervention ─────────────────

    /// `StartPeer` sends the session a `ManualStart` and releases a
    /// maximum-prefix hold-down; each refusal has its status code.
    #[tokio::test]
    async fn start_peer_starts_the_session_and_maps_refusals() {
        let peer_ip: Ipv4Addr = "10.9.0.7".parse().unwrap();
        let peer = IpAddr::V4(peer_ip);
        let state = arc_state(65001, &[(peer_ip, 65002)]);
        state.write().await.max_prefix_latched.insert(peer);
        let (tx, mut rx) = mpsc::channel(1);
        let stop_senders = noop_stop_senders();
        stop_senders.lock().unwrap().insert(peer, tx);
        let (cmd_tx, _cmd_rx) = mpsc::channel(4);
        let svc = PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx,
            stop_senders,
        };
        let start = |address: &str| {
            Request::new(proto::StartPeerRequest {
                address: address.into(),
            })
        };

        let response = svc.start_peer(start("10.9.0.7")).await.unwrap();
        assert_eq!(
            response.into_inner().persistence,
            proto::Persistence::Ephemeral as i32
        );
        assert!(matches!(rx.try_recv(), Ok(SessionCommand::Start)));
        assert!(!state.read().await.max_prefix_latched.contains(&peer));

        // The queue holds one command: a second Start fills it, a third
        // finds it full and changes nothing.
        svc.start_peer(start("10.9.0.7")).await.unwrap();
        let busy = svc.start_peer(start("10.9.0.7")).await.unwrap_err();
        assert_eq!(busy.code(), tonic::Code::Unavailable);

        let invalid = svc.start_peer(start("nope")).await.unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        let unknown = svc.start_peer(start("10.9.0.8")).await.unwrap_err();
        assert_eq!(unknown.code(), tonic::Code::NotFound);
        state.write().await.pending_removal.insert(peer);
        let removing = svc.start_peer(start("10.9.0.7")).await.unwrap_err();
        assert_eq!(removing.code(), tonic::Code::FailedPrecondition);
    }

    // ── soft_reset: RFC 2918 capability guard ────────────────────────────────

    /// `soft_reset` must return `FAILED_PRECONDITION` if the peer did not
    /// negotiate Route Refresh (RFC 2918 §4: MUST NOT send without capability).
    #[tokio::test]
    async fn soft_reset_returns_failed_precondition_when_route_refresh_not_negotiated() {
        let peer_ip: Ipv4Addr = "10.9.0.1".parse().unwrap();
        let state = arc_state(65001, &[(peer_ip, 65002)]);

        // Mark peer as Established (peer_types populated) but NOT in route_refresh_peers.
        {
            let mut s = state.write().await;
            let rib = Arc::make_mut(&mut s.rib);
            rib.peer_types
                .insert(IpAddr::V4(peer_ip), PeerType::External);
            // route_refresh_peers deliberately NOT populated.
        }

        let (stop_tx, _stop_rx) = mpsc::channel(4);
        let stop_senders = Arc::new(Mutex::new(HashMap::from([(IpAddr::V4(peer_ip), stop_tx)])));

        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders,
        };

        let req = Request::new(proto::SoftResetRequest {
            address: peer_ip.to_string(),
            afi_safi: String::new(),
        });
        let status = svc.soft_reset(req).await.unwrap_err();
        assert_eq!(
            status.code(),
            tonic::Code::FailedPrecondition,
            "soft_reset must return FAILED_PRECONDITION when RouteRefresh not negotiated"
        );
    }

    /// `soft_reset` must succeed and send `SessionCommand::RouteRefresh` when
    /// the session is established and Route Refresh was negotiated.
    #[tokio::test]
    async fn soft_reset_sends_route_refresh_when_capability_negotiated() {
        use ironbgp_session::transport::SessionCommand;
        let peer_ip: Ipv4Addr = "10.9.0.2".parse().unwrap();
        let state = arc_state(65001, &[(peer_ip, 65002)]);

        // Mark peer as Established AND in route_refresh_peers.
        {
            let mut s = state.write().await;
            let rib = Arc::make_mut(&mut s.rib);
            rib.peer_types
                .insert(IpAddr::V4(peer_ip), PeerType::External);
            s.route_refresh_peers.insert(IpAddr::V4(peer_ip));
        }

        let (stop_tx, mut stop_rx) = mpsc::channel(4);
        let stop_senders = Arc::new(Mutex::new(HashMap::from([(IpAddr::V4(peer_ip), stop_tx)])));

        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders,
        };

        let req = Request::new(proto::SoftResetRequest {
            address: peer_ip.to_string(),
            afi_safi: "ipv4".to_string(),
        });
        let resp = svc.soft_reset(req).await.expect("soft_reset must succeed");
        assert_eq!(resp.into_inner().persistence(), proto::Persistence::None);

        let cmd = stop_rx
            .try_recv()
            .expect("RouteRefresh command must be enqueued");
        match cmd {
            SessionCommand::RouteRefresh(rr) => {
                use ironbgp_types::AfiSafi;
                assert_eq!(
                    rr.afi_safi,
                    AfiSafi::IPV4_UNICAST,
                    "RouteRefresh must carry IPV4_UNICAST AFI/SAFI"
                );
            }
            other => panic!("expected RouteRefresh, got {other:?}"),
        }
    }

    // ── watch_peers: Removed event ────────────────────────────────────────────

    /// When the daemon broadcasts an explicit `Removed` event (with `peer: Some`),
    /// the `watch_peers` stream must forward it directly to subscribers with the
    /// correct type and peer payload — no diffing, no re-reading snapshot.
    #[tokio::test]
    async fn test_watch_peers_explicit_removed_event_forwarded_directly() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let resp = svc
            .watch_peers(Request::new(WatchPeersRequest {}))
            .await
            .expect("watch_peers");
        let mut stream = resp.into_inner();

        // Drain the snapshot (Current + EndInitial).
        while let Some(Ok(ev)) = stream.next().await {
            if ev.r#type == proto::PeerEventType::EndInitial as i32 {
                break;
            }
        }

        // Simulate the event loop broadcasting an explicit Removed event with
        // fully-populated identity fields (as the daemon does after remove_peer).
        let _ = state.read().await.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Removed as i32,
            peer: Some(proto::PeerState {
                address: addr.to_string(),
                remote_as: 65002,
                local_as: 65001,
                ..Default::default()
            }),
        });

        let ev = stream.next().await.unwrap().unwrap();
        assert_eq!(
            ev.r#type,
            proto::PeerEventType::Removed as i32,
            "stream must forward Removed event directly"
        );

        let ps = ev.peer.expect("Removed event must carry a PeerState");
        assert_eq!(ps.address, "10.0.0.2");
        assert_eq!(ps.remote_as, 65002, "remote_as must be preserved");
        assert_eq!(ps.local_as, 65001, "local_as must be preserved");

        drop(state);
        drop(svc);
        assert!(stream.next().await.is_none());
    }

    /// After receiving a `Removed` event, a subsequent `Changed(None)` signal
    /// must NOT re-emit a Removed for the same peer — the peer is already gone.
    /// This guards against double-emission if both signals somehow arrive.
    #[tokio::test]
    async fn test_watch_peers_changed_after_removed_does_not_re_emit_removed() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };

        let resp = svc
            .watch_peers(Request::new(WatchPeersRequest {}))
            .await
            .expect("watch_peers");
        let mut stream = resp.into_inner();

        // Drain snapshot.
        while let Some(Ok(ev)) = stream.next().await {
            if ev.r#type == proto::PeerEventType::EndInitial as i32 {
                break;
            }
        }

        // Step 1: broadcast Removed — peer removed from state first.
        {
            let mut s = state.write().await;
            s.remove_peer(IpAddr::V4(addr));
            let _ = s.peer_tx.send(proto::PeerEvent {
                r#type: proto::PeerEventType::Removed as i32,
                peer: Some(proto::PeerState {
                    address: addr.to_string(),
                    remote_as: 65002,
                    local_as: 65001,
                    ..Default::default()
                }),
            });
        }

        let removed_ev = stream.next().await.unwrap().unwrap();
        assert_eq!(
            removed_ev.r#type,
            proto::PeerEventType::Removed as i32,
            "first event must be Removed"
        );

        // Step 2: broadcast a Changed(None) signal — snapshot is now empty.
        let _ = state.read().await.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Changed as i32,
            peer: None,
        });

        // The Changed(None) arm re-reads the snapshot (peer already gone) and
        // emits Changed for each present peer.  With an empty snapshot, no
        // events are emitted — stream goes quiet until sender closes.
        drop(state);
        drop(svc);
        // Stream must end cleanly without emitting a second Removed.
        assert!(
            stream.next().await.is_none(),
            "no further events must be emitted after empty snapshot Changed(None)"
        );
    }

    // ── RibService::get_best_route ────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_best_route_not_found() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let resp = svc
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "10.0.0.0/8".into(),
            }))
            .await
            .unwrap();
        let rr = resp.into_inner();
        assert!(!rr.found);
        assert!(rr.route.is_none());
    }

    #[tokio::test]
    async fn test_get_best_route_found() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            let n = nlri("10.0.0.0/8");
            let route = route_igp(n, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(addr))
                .unwrap()
                .insert(route.clone());
            s.rib_insert_v4(peer("10.0.0.2"), route);
        }

        let svc = RibServiceImpl { state };
        let resp = svc
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "10.0.0.0/8".into(),
            }))
            .await
            .unwrap();
        let rr = resp.into_inner();
        assert!(rr.found);
        let r = rr.route.unwrap();
        assert_eq!(r.prefix, "10.0.0.0/8");
        assert_eq!(r.peer_address, "10.0.0.2");
    }

    #[tokio::test]
    async fn test_get_best_route_invalid_cidr_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let err = svc
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "bad/prefix".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── RibService::list_routes ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_list_routes_empty_rib() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let resp = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap();
        assert!(resp.into_inner().routes.is_empty());
    }

    #[tokio::test]
    async fn test_list_routes_all_routes_no_filter() {
        let a1: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a2: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let state = arc_state(65001, &[(a1, 65002), (a2, 65003)]);
        {
            let mut s = state.write().await;
            s.on_established(IpAddr::V4(a1), a1, PeerType::External, 65002, 90, &[], None);
            s.on_established(IpAddr::V4(a2), a2, PeerType::External, 65003, 90, &[], None);

            let n1 = nlri("10.0.0.0/8");
            let r1 = route_igp(n1, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(a1))
                .unwrap()
                .insert(r1.clone());
            s.rib_insert_v4(peer("10.0.0.2"), r1);

            let n2 = nlri("192.168.0.0/24");
            let r2 = route_igp(n2, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(a2))
                .unwrap()
                .insert(r2.clone());
            s.rib_insert_v4(peer("10.0.0.3"), r2);
        }

        let svc = RibServiceImpl { state };
        let resp = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap();
        assert_eq!(resp.into_inner().routes.len(), 2);
    }

    #[tokio::test]
    async fn test_list_routes_with_peer_filter() {
        let a1: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a2: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let state = arc_state(65001, &[(a1, 65002), (a2, 65003)]);
        {
            let mut s = state.write().await;
            s.on_established(IpAddr::V4(a1), a1, PeerType::External, 65002, 90, &[], None);
            s.on_established(IpAddr::V4(a2), a2, PeerType::External, 65003, 90, &[], None);

            let n1 = nlri("10.0.0.0/8");
            let r1 = route_igp(n1, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(a1))
                .unwrap()
                .insert(r1.clone());
            s.rib_insert_v4(peer("10.0.0.2"), r1);

            let n2 = nlri("192.168.0.0/24");
            let r2 = route_igp(n2, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(a2))
                .unwrap()
                .insert(r2.clone());
            s.rib_insert_v4(peer("10.0.0.3"), r2);
        }

        let svc = RibServiceImpl { state };
        let resp = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: "10.0.0.2".into(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap();
        let routes = resp.into_inner().routes;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].peer_address, "10.0.0.2");
    }

    #[tokio::test]
    async fn test_list_routes_bad_peer_filter_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let err = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: "not-an-ip".into(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── RibService::list_routes (pagination) ─────────────────────────────────

    /// Build a RIB with three routes on two peers for pagination tests.
    async fn three_route_state() -> Arc<tokio::sync::RwLock<DaemonState>> {
        let a1: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a2: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let state = arc_state(65001, &[(a1, 65002), (a2, 65003)]);
        let mut s = state.write().await;
        s.on_established(IpAddr::V4(a1), a1, PeerType::External, 65002, 90, &[], None);
        s.on_established(IpAddr::V4(a2), a2, PeerType::External, 65003, 90, &[], None);
        for (prefix, addr) in [
            ("10.0.0.0/8", a1),
            ("172.16.0.0/12", a2),
            ("192.168.0.0/24", a1),
        ] {
            let n = nlri(prefix);
            let r = route_igp(n, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(addr))
                .unwrap()
                .insert(r.clone());
            s.rib_insert_v4(peer(&addr.to_string()), r);
        }
        drop(s);
        state
    }

    #[tokio::test]
    async fn test_list_routes_pagination_first_page() {
        let svc = RibServiceImpl {
            state: three_route_state().await,
        };
        let resp = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 2,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.routes.len(), 2, "first page should have 2 routes");
        assert!(
            !resp.next_page_token.is_empty(),
            "should have a next page token"
        );
        // sorted by prefix string; first two alphabetically
        assert_eq!(resp.routes[0].prefix, "10.0.0.0/8");
        assert_eq!(resp.routes[1].prefix, "172.16.0.0/12");
    }

    #[tokio::test]
    async fn test_list_routes_pagination_second_page_is_last() {
        let svc = RibServiceImpl {
            state: three_route_state().await,
        };
        // Get the cursor from the first page.
        let first = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 2,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        let cursor = first.next_page_token.clone();

        let svc2 = RibServiceImpl {
            state: three_route_state().await,
        };
        let resp = svc2
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 2,
                page_token: cursor,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.routes.len(), 1, "second page should have 1 route");
        assert!(resp.next_page_token.is_empty(), "no more pages");
        assert_eq!(resp.routes[0].prefix, "192.168.0.0/24");
    }

    /// A page resumes after its cursor even when the cursor's route has
    /// left the table since the previous page: listing must neither restart
    /// (returning routes again) nor skip any that remain.
    #[tokio::test]
    async fn test_list_routes_pagination_survives_a_withdrawn_cursor() {
        let state = three_route_state().await;
        let svc = RibServiceImpl {
            state: Arc::clone(&state),
        };
        let page = |token: String| ListRoutesRequest {
            peer_address: String::new(),
            page_size: 1,
            page_token: token,
        };
        let first = svc
            .list_routes(Request::new(page(String::new())))
            .await
            .unwrap()
            .into_inner();
        let second = svc
            .list_routes(Request::new(page(first.next_page_token)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.routes[0].prefix, "172.16.0.0/12");
        let cursor = second.next_page_token;
        assert_eq!(cursor, "172.16.0.0/12");

        // The cursor's route goes away before the next page is asked for.
        {
            let mut s = state.write().await;
            let winner = s.rib.loc_rib.best_peer(&nlri("172.16.0.0/12")).unwrap();
            let _ = s.rib_withdraw_v4(&winner, &nlri("172.16.0.0/12"));
        }

        let third = svc
            .list_routes(Request::new(page(cursor)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            third
                .routes
                .iter()
                .map(|r| r.prefix.as_str())
                .collect::<Vec<_>>(),
            vec!["192.168.0.0/24"],
            "resumes after the vanished cursor, not from the start"
        );
        assert!(
            third.next_page_token.is_empty(),
            "and that was the last page"
        );
    }

    #[tokio::test]
    async fn test_list_routes_pagination_page_size_zero_returns_all() {
        let svc = RibServiceImpl {
            state: three_route_state().await,
        };
        let resp = svc
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.routes.len(), 3, "page_size=0 should return all routes");
        assert!(
            resp.next_page_token.is_empty(),
            "no pagination token when all returned"
        );
    }

    /// Issue #71 through the management API: `OriginateRoute` accepts a prefix
    /// with host bits, which RFC 4271 §4.3 says are irrelevant ("the value of
    /// the trailing bits is irrelevant"). Every spelling must name the one
    /// destination, and every response must name it canonically.
    #[tokio::test]
    async fn issue_71_originate_with_host_bits_is_one_canonical_destination() {
        let state = arc_state(65001, &[]);
        let origination = OriginationServiceImpl::new(Arc::clone(&state));
        let rib = RibServiceImpl {
            state: Arc::clone(&state),
        };

        for prefix in ["10.1.2.3/8", "10.200.0.1/8"] {
            let req = OriginateRouteRequest {
                prefix: prefix.into(),
                ..minimal_originate_req()
            };
            origination
                .originate_route(Request::new(req))
                .await
                .expect("originate_route");
        }

        let listed = origination
            .list_originated_routes(Request::new(ListOriginatedRoutesRequest::default()))
            .await
            .unwrap()
            .into_inner()
            .routes;
        let prefixes: Vec<&str> = listed.iter().map(|r| r.prefix.as_str()).collect();
        assert_eq!(prefixes, ["10.0.0.0/8"], "one destination, listed once");

        let best = rib
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "10.9.9.9/8".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(best.found);
        assert_eq!(best.route.unwrap().prefix, "10.0.0.0/8");

        let candidates = rib
            .list_candidates(Request::new(ListCandidatesRequest {
                prefix: "10.9.9.9/8".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .routes;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].prefix, "10.0.0.0/8");

        origination
            .withdraw_originated_route(Request::new(WithdrawOriginatedRouteRequest {
                prefix: "10.3.3.3/8".into(),
            }))
            .await
            .unwrap();
        let s = state.read().await;
        assert!(s.rib.originated_routes.is_empty());
        assert!(s.rib.loc_rib.is_empty());
    }

    // ── RibService::list_candidates ───────────────────────────────────────────

    #[tokio::test]
    async fn test_list_candidates_empty_returns_empty() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let resp = svc
            .list_candidates(Request::new(ListCandidatesRequest {
                prefix: "10.0.0.0/8".into(),
            }))
            .await
            .unwrap();
        assert!(resp.into_inner().routes.is_empty());
    }

    #[tokio::test]
    async fn test_list_candidates_found() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            let n = nlri("10.0.0.0/8");
            let route = route_igp(n, PeerType::External);
            s.adj_ribs_in
                .get_mut(&IpAddr::V4(addr))
                .unwrap()
                .insert(route.clone());
            s.rib_insert_v4(peer("10.0.0.2"), route);
        }

        let svc = RibServiceImpl { state };
        let resp = svc
            .list_candidates(Request::new(ListCandidatesRequest {
                prefix: "10.0.0.0/8".into(),
            }))
            .await
            .unwrap();
        let routes = resp.into_inner().routes;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "10.0.0.0/8");
        assert_eq!(routes[0].peer_address, "10.0.0.2");
    }

    #[tokio::test]
    async fn test_list_candidates_invalid_cidr_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };

        let err = svc
            .list_candidates(Request::new(ListCandidatesRequest {
                prefix: "bad".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── route_to_proto — aggregator ──────────────────────────────────────────

    #[test]
    fn test_route_to_proto_aggregator() {
        use ironbgp_types::{Aggregator, Asn, PeerType};

        let n = nlri("10.0.0.0/8");
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .aggregator(Aggregator {
                asn: Asn::new(65000),
                ip: "192.0.2.1".parse().unwrap(),
            })
            .peer_type(PeerType::External)
            .build();

        let r = route_to_proto(peer("10.0.0.2"), n, &route);
        let agg = r.aggregator.expect("aggregator must be present");
        assert_eq!(agg.asn, 65000);
        assert_eq!(agg.address, "192.0.2.1");
    }

    // ── route_to_proto — V6 next-hop branches ────────────────────────────────

    #[test]
    fn test_route_to_proto_v6_nexthop() {
        use ironbgp_types::{NextHop, PeerType};

        let n = nlri("10.0.0.0/8");
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6(v6))
            .peer_type(PeerType::External)
            .build();

        let r = route_to_proto(peer("10.0.0.2"), n, &route);
        assert_eq!(r.next_hop, "2001:db8::1");
    }

    #[test]
    fn test_route_to_proto_v6_with_link_local_nexthop() {
        use ironbgp_types::{NextHop, PeerType};

        let n = nlri("10.0.0.0/8");
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6WithLinkLocal { global, link_local })
            .peer_type(PeerType::External)
            .build();

        // V6WithLinkLocal renders as the global address.
        let r = route_to_proto(peer("10.0.0.2"), n, &route);
        assert_eq!(r.next_hop, "2001:db8::1");
    }

    // ── parse_peer_address ────────────────────────────────────────────────────

    #[test]
    fn test_parse_peer_address_valid() {
        let ip = parse_peer_address("10.0.0.1").unwrap();
        assert_eq!(ip, "10.0.0.1".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn test_parse_peer_address_invalid_returns_invalid_argument() {
        let err = parse_peer_address("not-an-ip").unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("not-an-ip"));
    }

    // ── parse_policy_action ───────────────────────────────────────────────────

    #[test]
    fn test_parse_policy_action_accept() {
        use ironbgp_policy::DefaultAction;
        let action = parse_policy_action(proto::PolicyAction::Accept as i32).unwrap();
        assert!(matches!(action, DefaultAction::Accept));
    }

    #[test]
    fn test_parse_policy_action_reject() {
        use ironbgp_policy::DefaultAction;
        let action = parse_policy_action(proto::PolicyAction::Reject as i32).unwrap();
        assert!(matches!(action, DefaultAction::Reject));
    }

    #[test]
    fn test_parse_policy_action_unspecified_returns_invalid_argument() {
        // PolicyAction::Unspecified (value 0) must be rejected.
        let err = parse_policy_action(proto::PolicyAction::Unspecified as i32).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── PolicyService::set_import_default ─────────────────────────────────────

    #[tokio::test]
    async fn test_set_import_default_accept_success() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: "10.0.0.2".into(),
            action: proto::PolicyAction::Accept as i32,
        }))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_set_import_default_reject_success() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: "10.0.0.2".into(),
            action: proto::PolicyAction::Reject as i32,
        }))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_set_import_default_invalid_address_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_import_default(Request::new(SetImportDefaultRequest {
                peer_address: "not-an-ip".into(),
                action: proto::PolicyAction::Accept as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_set_import_default_unknown_peer_returns_not_found() {
        let state = arc_state(65001, &[]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_import_default(Request::new(SetImportDefaultRequest {
                peer_address: "10.0.0.99".into(),
                action: proto::PolicyAction::Accept as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn test_set_import_default_invalid_action_returns_invalid_argument() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_import_default(Request::new(SetImportDefaultRequest {
                peer_address: "10.0.0.2".into(),
                action: proto::PolicyAction::Unspecified as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── PolicyService with established peer + routes (exchange scenario) ────────
    //
    // All previous policy tests use empty state (no established peers, no routes)
    // so propagate_to_all_peers is never exercised.  These tests mirror the
    // scripts/exchange.sh phase 3 scenario exactly.

    #[tokio::test]
    async fn test_set_import_default_reject_with_established_peer_and_routes() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn, Nlri};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        // Simulate BGP session reaching Established (GoBGP peer).
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(peer_ip),
                peer_ip,
                PeerType::External,
                65001,
                90,
                &[],
                None,
            );
        }

        // Simulate GoBGP sending 3 routes (like exchange script phase 1).
        let routes: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
        for prefix in routes {
            let nlri: Nlri<Ipv4Addr> = prefix.parse().unwrap();
            let mut s = state.write().await;
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(ironbgp_types::Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                        PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                    ],
                    announced: vec![nlri],
                },
            );
        }

        // Verify routes are in loc_rib before the policy change.
        {
            let s = state.read().await;
            assert_eq!(s.rib.loc_rib.len(), 3, "3 GoBGP routes must be in loc_rib");
        }

        // Phase 3: flip to reject-import — mirrors `ironbgp policy set-import 127.0.0.1 reject`.
        let svc = PolicyServiceImpl {
            state: Arc::clone(&state),
        };
        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: "127.0.0.1".into(),
            action: proto::PolicyAction::Reject as i32,
        }))
        .await
        .expect("set_import_default reject must succeed with populated rib");

        // All 3 routes should now be gone from loc_rib.
        {
            let s = state.read().await;
            assert_eq!(
                s.rib.loc_rib.len(),
                0,
                "loc_rib must be empty after reject-import policy"
            );
        }

        // Restore: flip back to accept-import.
        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: "127.0.0.1".into(),
            action: proto::PolicyAction::Accept as i32,
        }))
        .await
        .expect("set_import_default accept must succeed");
    }

    #[tokio::test]
    async fn test_set_export_default_reject_with_established_peer_and_routes() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn, Nlri};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(peer_ip),
                peer_ip,
                PeerType::External,
                65001,
                90,
                &[],
                None,
            );
        }

        // Inject a route into loc_rib via origination (simulates phase 2).
        {
            let mut s = state.write().await;
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(ironbgp_types::Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                        PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                    ],
                    announced: vec!["10.0.0.0/8".parse::<Nlri<Ipv4Addr>>().unwrap()],
                },
            );
        }

        let svc = PolicyServiceImpl {
            state: Arc::clone(&state),
        };
        svc.set_export_default(Request::new(SetExportDefaultRequest {
            peer_address: "127.0.0.1".into(),
            action: proto::PolicyAction::Reject as i32,
        }))
        .await
        .expect("set_export_default reject must succeed with populated rib");
    }

    // ── PolicyService::set_export_default ─────────────────────────────────────

    #[tokio::test]
    async fn test_set_export_default_accept_success() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        svc.set_export_default(Request::new(SetExportDefaultRequest {
            peer_address: "10.0.0.2".into(),
            action: proto::PolicyAction::Accept as i32,
        }))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_set_export_default_reject_success() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        svc.set_export_default(Request::new(SetExportDefaultRequest {
            peer_address: "10.0.0.2".into(),
            action: proto::PolicyAction::Reject as i32,
        }))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_set_export_default_invalid_address_returns_invalid_argument() {
        let state = arc_state(65001, &[]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_export_default(Request::new(SetExportDefaultRequest {
                peer_address: "bad-addr".into(),
                action: proto::PolicyAction::Accept as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_set_export_default_unknown_peer_returns_not_found() {
        let state = arc_state(65001, &[]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_export_default(Request::new(SetExportDefaultRequest {
                peer_address: "10.0.0.99".into(),
                action: proto::PolicyAction::Reject as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn test_set_export_default_invalid_action_returns_invalid_argument() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PolicyServiceImpl { state };

        let err = svc
            .set_export_default(Request::new(SetExportDefaultRequest {
                peer_address: "10.0.0.2".into(),
                action: proto::PolicyAction::Unspecified as i32,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── parse_originate_request ───────────────────────────────────────────────

    fn minimal_originate_req() -> OriginateRouteRequest {
        OriginateRouteRequest {
            prefix: "192.0.2.0/24".to_owned(),
            next_hop: "10.0.0.1".to_owned(),
            origin: proto::Origin::Igp as i32,
            communities: vec![],
            large_communities: vec![],
            extended_communities: vec![],
            local_pref: None,
            med: None,
            next_hop_requirement: Default::default(),
        }
    }

    #[test]
    fn test_parse_originate_request_valid() {
        let route = parse_originate_request(minimal_originate_req()).unwrap();
        assert_eq!(route.nlri.to_string(), "192.0.2.0/24");
    }

    #[test]
    fn test_parse_originate_request_invalid_prefix() {
        let mut req = minimal_originate_req();
        req.prefix = "not-cidr".to_owned();
        let err = parse_originate_request(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_originate_request_invalid_next_hop() {
        let mut req = minimal_originate_req();
        req.next_hop = "not-an-ip".to_owned();
        let err = parse_originate_request(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_originate_request_invalid_ext_community_length() {
        let mut req = minimal_originate_req();
        req.extended_communities = vec![vec![0x00; 7]]; // wrong length
        let err = parse_originate_request(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_originate_request_with_communities() {
        let mut req = minimal_originate_req();
        req.communities = vec![(65000_u32 << 16) | 0x29A];
        req.large_communities = vec![proto::LargeCommunity {
            global_admin: 65000,
            local_data1: 1,
            local_data2: 2,
        }];
        req.extended_communities = vec![vec![0u8; 8]];
        let route = parse_originate_request(req).unwrap();
        let rare = route.rare_or_default();
        assert!(!rare.communities.is_empty());
        assert!(!rare.large_communities.is_empty());
        assert!(!rare.extended_communities.is_empty());
    }

    #[test]
    fn test_parse_originate_request_with_local_pref_and_med() {
        let mut req = minimal_originate_req();
        req.local_pref = Some(200);
        req.med = Some(50);
        let route = parse_originate_request(req).unwrap();
        assert!(route.local_pref.is_some());
        assert!(route.med.is_some());
    }

    #[test]
    fn test_parse_originate_request_egp_origin() {
        let mut req = minimal_originate_req();
        req.origin = proto::Origin::Egp as i32;
        let route = parse_originate_request(req).unwrap();
        assert_eq!(route.origin, ironbgp_types::Origin::Egp);
    }

    #[test]
    fn test_parse_originate_request_incomplete_origin() {
        let mut req = minimal_originate_req();
        req.origin = proto::Origin::Incomplete as i32;
        let route = parse_originate_request(req).unwrap();
        assert_eq!(route.origin, ironbgp_types::Origin::Incomplete);
    }

    // ── parse_originate_request_v6 ────────────────────────────────────────────

    fn minimal_originate_req_v6() -> OriginateRouteRequest {
        OriginateRouteRequest {
            prefix: "2001:db8::/32".to_owned(),
            next_hop: "::".to_owned(),
            origin: proto::Origin::Igp as i32,
            communities: vec![],
            large_communities: vec![],
            extended_communities: vec![],
            local_pref: None,
            med: None,
            next_hop_requirement: Default::default(),
        }
    }

    #[test]
    fn test_parse_originate_request_v6_valid() {
        use super::parse_originate_request_v6;
        let route = parse_originate_request_v6(minimal_originate_req_v6()).unwrap();
        assert_eq!(route.nlri.to_string(), "2001:db8::/32");
        assert_eq!(route.next_hop, None, "'::' means this speaker");
    }

    #[test]
    fn test_parse_originate_request_v6_invalid_prefix() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.prefix = "not-cidr".to_owned();
        let err = parse_originate_request_v6(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_originate_request_v6_with_communities() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.communities = vec![(65000_u32 << 16) | 1];
        req.large_communities = vec![proto::LargeCommunity {
            global_admin: 65000,
            local_data1: 1,
            local_data2: 2,
        }];
        req.extended_communities = vec![vec![0u8; 8]];
        let route = parse_originate_request_v6(req).unwrap();
        let rare = route.rare_or_default();
        assert!(!rare.communities.is_empty());
        assert!(!rare.large_communities.is_empty());
        assert!(!rare.extended_communities.is_empty());
    }

    #[test]
    fn test_parse_originate_request_v6_with_local_pref_and_med() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.local_pref = Some(100);
        req.med = Some(50);
        let route = parse_originate_request_v6(req).unwrap();
        assert!(route.local_pref.is_some());
        assert!(route.med.is_some());
    }

    #[test]
    fn test_parse_originate_request_v6_invalid_ext_community_length() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.extended_communities = vec![vec![0x00; 5]];
        let err = parse_originate_request_v6(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_parse_originate_request_v6_egp_origin() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.origin = proto::Origin::Egp as i32;
        let route = parse_originate_request_v6(req).unwrap();
        assert_eq!(route.origin, ironbgp_types::Origin::Egp);
    }

    #[test]
    fn test_parse_originate_request_v6_incomplete_origin() {
        use super::parse_originate_request_v6;
        let mut req = minimal_originate_req_v6();
        req.origin = proto::Origin::Incomplete as i32;
        let route = parse_originate_request_v6(req).unwrap();
        assert_eq!(route.origin, ironbgp_types::Origin::Incomplete);
    }

    // ── list_routes: peer-filter mismatch (v6 None branch) ───────────────────

    #[tokio::test]
    async fn test_list_routes_v6_peer_filter_excludes_unmatched_peer() {
        // Insert a v6 route from peer 10.0.0.2, but filter on 10.0.0.3.
        // The v6 filter_map must take the None branch (line 518 in original).
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            let n = nlri6("2001:db8::/32");
            s.rib_insert_v6(PeerId::from(addr), route_v6_igp(n, PeerType::External));
        }
        let svc = RibServiceImpl { state };
        let resp = svc
            .list_routes(Request::new(proto::ListRoutesRequest {
                peer_address: "10.0.0.3".into(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap();
        assert!(
            resp.into_inner().routes.is_empty(),
            "mismatched peer filter must exclude v6 routes"
        );
    }

    // ── watch_routes: peer-filter mismatch (None branches) ───────────────────

    #[tokio::test]
    async fn test_watch_routes_peer_filter_excludes_unmatched_v4_and_v6() {
        // Insert routes from peer 10.0.0.2 (v4 + v6), filter on 10.0.0.3.
        // Both filter_map None branches (v4 line 558, v6 line 570) must be taken.
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(addr, 65002)]);
        s.on_established(
            IpAddr::V4(addr),
            addr,
            PeerType::External,
            65002,
            90,
            &[],
            None,
        );
        let n4 = nlri("192.0.2.0/24");
        s.rib_insert_v4(peer("10.0.0.2"), route_igp(n4, PeerType::External));
        let n6 = nlri6("2001:db8::/32");
        s.rib_insert_v6(PeerId::from(addr), route_v6_igp(n6, PeerType::External));
        let state = Arc::new(RwLock::new(s));

        let svc = RibServiceImpl { state };
        let resp = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: "10.0.0.3".into(),
            }))
            .await
            .unwrap();
        let mut stream = resp.into_inner();

        // Only the EndInitial marker must arrive — no Current events for any route.
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(
            first.r#type,
            proto::RouteEventType::EndInitial as i32,
            "mismatched peer filter must suppress all current events"
        );
    }

    // ── route_v6_to_proto ─────────────────────────────────────────────────────

    fn nlri6(s: &str) -> ironbgp_types::Nlri<std::net::Ipv6Addr> {
        s.parse().unwrap()
    }

    fn peer6(ip: &str) -> PeerId {
        PeerId::from(ip.parse::<Ipv4Addr>().unwrap())
    }

    fn route_v6_igp(
        n: ironbgp_types::Nlri<std::net::Ipv6Addr>,
        pt: PeerType,
    ) -> ironbgp_rib::Route<std::net::Ipv6Addr> {
        use ironbgp_types::NextHop;
        RouteBuilder::new(n, Origin::Igp, AsPath::from_sequence(vec![Asn::new(65002)]))
            .next_hop(NextHop::V6("2001:db8::1".parse().unwrap()))
            .peer_type(pt)
            .build()
    }

    #[test]
    fn test_route_v6_to_proto_basic_fields() {
        let n = nlri6("2001:db8::/32");
        let route = route_v6_igp(n, PeerType::External);
        let r = route_v6_to_proto(peer6("10.0.0.2"), n, &route);
        assert_eq!(r.prefix, "2001:db8::/32");
        assert_eq!(r.peer_address, "10.0.0.2");
        assert_eq!(r.next_hop, "2001:db8::1");
        assert_eq!(r.origin, proto_origin(ironbgp_types::Origin::Igp));
    }

    #[test]
    fn test_route_v6_to_proto_v4_next_hop() {
        use ironbgp_types::NextHop;
        let n = nlri6("2001:db8::/32");
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .peer_type(PeerType::External)
            .build();
        let r = route_v6_to_proto(peer6("10.0.0.2"), n, &route);
        assert_eq!(r.next_hop, "10.0.0.1");
    }

    #[test]
    fn test_route_v6_to_proto_v6_with_link_local_next_hop() {
        use ironbgp_types::NextHop;
        let n = nlri6("2001:db8::/32");
        let global: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .next_hop(NextHop::V6WithLinkLocal { global, link_local })
            .peer_type(PeerType::External)
            .build();
        let r = route_v6_to_proto(peer6("10.0.0.2"), n, &route);
        assert_eq!(r.next_hop, "2001:db8::1");
    }

    #[test]
    fn test_route_v6_to_proto_with_aggregator() {
        use ironbgp_types::{Aggregator, Asn};
        let n = nlri6("2001:db8::/32");
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .aggregator(Aggregator::new(Asn::new(65001), Ipv4Addr::new(10, 0, 0, 1)))
            .peer_type(PeerType::External)
            .build();
        let r = route_v6_to_proto(peer6("10.0.0.2"), n, &route);
        let agg = r.aggregator.expect("aggregator must be set");
        assert_eq!(agg.asn, 65001);
        assert_eq!(agg.address, "10.0.0.1");
    }

    #[test]
    fn test_route_v6_to_proto_with_communities() {
        use ironbgp_types::{Community, ExtendedCommunity, LargeCommunity as TypesLC};
        let n = nlri6("2001:db8::/32");
        let route = RouteBuilder::new(n, Origin::Igp, AsPath::new())
            .community(Community::from(0x0001_0001u32))
            .large_community(TypesLC {
                global_administrator: 1,
                local_data_1: 2,
                local_data_2: 3,
            })
            .extended_community(ExtendedCommunity::from_bytes([0u8; 8]))
            .peer_type(PeerType::External)
            .build();
        let r = route_v6_to_proto(peer6("10.0.0.2"), n, &route);
        assert_eq!(r.communities.len(), 1);
        assert_eq!(r.large_communities.len(), 1);
        assert_eq!(r.extended_communities.len(), 1);
    }

    // ── RibService::get_best_route (IPv6) ─────────────────────────────────────

    #[tokio::test]
    async fn test_get_best_route_v6_found() {
        let state = arc_state(65001, &[]);
        {
            let mut s = state.write().await;
            let n = nlri6("2001:db8::/32");
            s.rib_insert_v6(
                PeerId::from(Ipv4Addr::new(10, 0, 0, 2)),
                route_v6_igp(n, PeerType::External),
            );
        }
        let svc = RibServiceImpl { state };
        let resp = svc
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "2001:db8::/32".into(),
            }))
            .await
            .unwrap();
        let rr = resp.into_inner();
        assert!(rr.found);
        let r = rr.route.unwrap();
        assert_eq!(r.prefix, "2001:db8::/32");
    }

    #[tokio::test]
    async fn test_get_best_route_v6_not_found() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };
        let resp = svc
            .get_best_route(Request::new(GetBestRouteRequest {
                prefix: "2001:db8::/32".into(),
            }))
            .await
            .unwrap();
        let rr = resp.into_inner();
        assert!(!rr.found);
    }

    // ── RibService::list_routes (IPv6) ────────────────────────────────────────

    #[tokio::test]
    async fn test_list_routes_includes_v6_routes() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            let n = nlri6("2001:db8::/32");
            s.rib_insert_v6(PeerId::from(addr), route_v6_igp(n, PeerType::External));
        }
        let svc = RibServiceImpl { state };
        let resp = svc
            .list_routes(Request::new(proto::ListRoutesRequest {
                peer_address: String::new(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap();
        let routes = resp.into_inner().routes;
        assert!(
            routes.iter().any(|r| r.prefix == "2001:db8::/32"),
            "IPv6 route must appear in list_routes"
        );
    }

    // ── RibService::watch_routes (IPv6) ───────────────────────────────────────

    #[tokio::test]
    async fn test_watch_routes_includes_v6_current_events() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            let n = nlri6("2001:db8::/32");
            s.rib_insert_v6(PeerId::from(addr), route_v6_igp(n, PeerType::External));
        }
        let svc = RibServiceImpl { state };
        let resp = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: String::new(),
            }))
            .await
            .unwrap();
        let mut stream = resp.into_inner();

        let current = stream.next().await.unwrap().unwrap();
        assert_eq!(current.r#type, proto::RouteEventType::Current as i32);
        let r = current.route.unwrap();
        assert_eq!(r.prefix, "2001:db8::/32");
    }

    // ── OriginationService: IPv6 dispatch ─────────────────────────────────────

    #[tokio::test]
    async fn test_originate_route_v6_inserts_into_loc_rib_v6() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        svc.originate_route(Request::new(minimal_originate_req_v6()))
            .await
            .expect("originate_route v6");

        let s = state.read().await;
        let n: ironbgp_types::Nlri<Ipv6Addr> = "2001:db8::/32".parse().unwrap();
        assert!(
            s.rib.loc_rib_v6.best(&n).is_some(),
            "v6 route must be in loc_rib_v6"
        );
    }

    // ── OriginationService handlers ───────────────────────────────────────────

    #[tokio::test]
    async fn test_originate_route_inserts_into_loc_rib() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        svc.originate_route(Request::new(minimal_originate_req()))
            .await
            .expect("originate_route");

        let s = state.read().await;
        let nlri: ironbgp_types::Nlri<Ipv4Addr> = "192.0.2.0/24".parse().unwrap();
        assert!(s.rib.originated_routes.contains(&nlri));
    }

    #[tokio::test]
    async fn test_originate_route_event_carries_route_payload() {
        let state = arc_state(65001, &[]);
        // Subscribe before originating so we catch the event.
        let mut rx = RouteTap::new(&state).await;
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        svc.originate_route(Request::new(minimal_originate_req()))
            .await
            .expect("originate_route");

        let event = rx.try_recv().expect("an Announced RouteEvent");

        assert_eq!(event.r#type, proto::RouteEventType::Announced as i32);
        let route = event
            .route
            .expect("Announced event must carry route payload");
        assert_eq!(route.prefix, "192.0.2.0/24");
        assert_eq!(route.peer_address, "local"); // LOCAL_ORIGIN_PEER sentinel
        assert_eq!(route.next_hop, "10.0.0.1");
    }

    #[tokio::test]
    async fn test_originate_route_invalid_prefix_returns_error() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);
        let mut req = minimal_originate_req();
        req.prefix = "bad".to_owned();
        let err = svc.originate_route(Request::new(req)).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_originate_routes_batch_inserts_all() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        let resp = svc
            .originate_routes(Request::new(OriginateRoutesRequest {
                routes: vec![
                    OriginateRouteRequest {
                        prefix: "192.0.2.0/24".to_owned(),
                        ..minimal_originate_req()
                    },
                    OriginateRouteRequest {
                        prefix: "198.51.100.0/24".to_owned(),
                        ..minimal_originate_req()
                    },
                ],
            }))
            .await
            .expect("originate_routes")
            .into_inner();

        assert_eq!(resp.count, 2);
        let s = state.read().await;
        assert_eq!(s.rib.originated_routes.len(), 2);
    }

    #[tokio::test]
    async fn test_originate_routes_batch_invalid_returns_error() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);
        let err = svc
            .originate_routes(Request::new(OriginateRoutesRequest {
                routes: vec![OriginateRouteRequest {
                    prefix: "bad".to_owned(),
                    ..minimal_originate_req()
                }],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_withdraw_originated_route_removes_from_loc_rib() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        svc.originate_route(Request::new(minimal_originate_req()))
            .await
            .unwrap();
        svc.withdraw_originated_route(Request::new(WithdrawOriginatedRouteRequest {
            prefix: "192.0.2.0/24".to_owned(),
        }))
        .await
        .expect("withdraw_originated_route");

        let s = state.read().await;
        let nlri: ironbgp_types::Nlri<Ipv4Addr> = "192.0.2.0/24".parse().unwrap();
        assert!(!s.rib.originated_routes.contains(&nlri));
    }

    #[tokio::test]
    async fn test_withdraw_originated_route_invalid_prefix_returns_error() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);
        let err = svc
            .withdraw_originated_route(Request::new(WithdrawOriginatedRouteRequest {
                prefix: "bad".to_owned(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_withdraw_originated_routes_batch() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        svc.originate_routes(Request::new(OriginateRoutesRequest {
            routes: vec![
                OriginateRouteRequest {
                    prefix: "192.0.2.0/24".to_owned(),
                    ..minimal_originate_req()
                },
                OriginateRouteRequest {
                    prefix: "198.51.100.0/24".to_owned(),
                    ..minimal_originate_req()
                },
            ],
        }))
        .await
        .unwrap();

        let resp = svc
            .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                prefixes: vec!["192.0.2.0/24".to_owned(), "198.51.100.0/24".to_owned()],
            }))
            .await
            .expect("withdraw_originated_routes")
            .into_inner();

        assert_eq!(resp.count, 2);
        assert!(state.read().await.rib.originated_routes.is_empty());
    }

    #[tokio::test]
    async fn test_withdraw_originated_routes_invalid_prefix_returns_error() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);
        let err = svc
            .withdraw_originated_routes(Request::new(WithdrawOriginatedRoutesRequest {
                prefixes: vec!["bad".to_owned()],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_list_originated_routes_empty() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);
        let resp = svc
            .list_originated_routes(Request::new(ListOriginatedRoutesRequest::default()))
            .await
            .expect("list_originated_routes")
            .into_inner();
        assert!(resp.routes.is_empty());
    }

    #[tokio::test]
    async fn test_list_originated_routes_after_originate() {
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(state);

        svc.originate_route(Request::new(minimal_originate_req()))
            .await
            .unwrap();

        let resp = svc
            .list_originated_routes(Request::new(ListOriginatedRoutesRequest::default()))
            .await
            .expect("list_originated_routes")
            .into_inner();

        assert_eq!(resp.routes.len(), 1);
        assert_eq!(resp.routes[0].prefix, "192.0.2.0/24");
        assert_eq!(resp.routes[0].peer_address, "local");
    }

    // ── WatchPeers / WatchRoutes streaming handlers ───────────────────────────

    #[tokio::test]
    async fn test_watch_peers_empty_state_yields_end_initial() {
        let state = arc_state(65001, &[]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .watch_peers(Request::new(WatchPeersRequest {}))
            .await
            .expect("watch_peers");
        // Drop svc so the broadcast sender closes, which terminates the stream.
        drop(svc);
        let mut stream = resp.into_inner();
        // No peers configured → only EndInitial event
        let ev = stream.next().await.unwrap().unwrap();
        assert_eq!(ev.r#type, proto::PeerEventType::EndInitial as i32);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_watch_peers_with_peer_yields_current_then_end_initial() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PeerServiceImpl {
            state,
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .watch_peers(Request::new(WatchPeersRequest {}))
            .await
            .expect("watch_peers");
        drop(svc);
        let mut stream = resp.into_inner();

        let current = stream.next().await.unwrap().unwrap();
        assert_eq!(current.r#type, proto::PeerEventType::Current as i32);

        let end = stream.next().await.unwrap().unwrap();
        assert_eq!(end.r#type, proto::PeerEventType::EndInitial as i32);

        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_watch_peers_peer_none_broadcast_emits_changed_with_state() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);
        let svc = PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        };
        let resp = svc
            .watch_peers(Request::new(WatchPeersRequest {}))
            .await
            .expect("watch_peers");
        let mut stream = resp.into_inner();

        // Drain the snapshot (Current + EndInitial).
        while let Some(Ok(ev)) = stream.next().await {
            if ev.r#type == proto::PeerEventType::EndInitial as i32 {
                break;
            }
        }

        // Simulate on_terminated / on_established broadcasting peer: None.
        let _ = state.read().await.peer_tx.send(proto::PeerEvent {
            r#type: proto::PeerEventType::Changed as i32,
            peer: None,
        });

        // The stream should enrich the signal and emit one Changed event with
        // the current peer state (Idle, since peer_types has no entry).
        let ev = stream.next().await.unwrap().unwrap();
        assert_eq!(ev.r#type, proto::PeerEventType::Changed as i32);
        let ps = ev
            .peer
            .expect("peer payload must be present after enrichment");
        assert_eq!(ps.address, "10.0.0.2");
        assert_eq!(ps.remote_as, 65002);
        assert_eq!(ps.session_state, proto::SessionState::Idle as i32);

        // Close the sender so the stream terminates.
        drop(state);
        drop(svc);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_watch_routes_empty_state_yields_end_initial() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };
        let resp = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: String::new(),
            }))
            .await
            .expect("watch_routes");
        let mut stream = resp.into_inner();
        // No routes → only EndInitial
        let ev = stream.next().await.unwrap().unwrap();
        assert_eq!(ev.r#type, proto::RouteEventType::EndInitial as i32);
        // The daemon's state goes: the stream ends.
        drop(svc);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_watch_routes_invalid_peer_address_returns_error() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };
        let result = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: "not-an-ip".to_owned(),
            }))
            .await;
        match result {
            Err(status) => assert_eq!(status.code(), tonic::Code::InvalidArgument),
            Ok(_) => panic!("expected InvalidArgument error"),
        }
    }

    #[tokio::test]
    async fn test_watch_routes_local_filter_yields_end_initial() {
        let state = arc_state(65001, &[]);
        let svc = RibServiceImpl { state };
        let resp = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: "local".to_owned(),
            }))
            .await
            .expect("watch_routes local");
        let mut stream = resp.into_inner();
        let ev = stream.next().await.unwrap().unwrap();
        assert_eq!(ev.r#type, proto::RouteEventType::EndInitial as i32);
        // The daemon's state goes: the stream ends.
        drop(svc);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_watch_routes_with_routes_yields_current_events() {
        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let mut s = make_state(65001, &[(addr, 65002)]);
        s.on_established(
            IpAddr::V4(addr),
            addr,
            ironbgp_types::PeerType::External,
            65002,
            90,
            &[],
            None,
        );
        let n = nlri("192.0.2.0/24");
        s.rib_insert_v4(
            peer(addr.to_string().as_str()),
            route_igp(n, PeerType::External),
        );
        let state = Arc::new(RwLock::new(s));

        let svc = RibServiceImpl { state };
        let resp = svc
            .watch_routes(Request::new(WatchRoutesRequest {
                peer_address: String::new(),
            }))
            .await
            .expect("watch_routes with routes");
        let mut stream = resp.into_inner();

        let current = stream.next().await.unwrap().unwrap();
        assert_eq!(current.r#type, proto::RouteEventType::Current as i32);
        assert!(current.route.is_some());

        let end = stream.next().await.unwrap().unwrap();
        assert_eq!(end.r#type, proto::RouteEventType::EndInitial as i32);
        // The daemon's state goes: the stream ends.
        drop(svc);
        assert!(stream.next().await.is_none());
    }

    // ── Event emission: on_route_update ───────────────────────────────────────

    /// on_route_update must emit an Announced RouteEvent for each accepted
    /// prefix so the dashboard's watch_routes stream reflects peer-received
    /// routes without requiring a full reconnect/snapshot.
    #[tokio::test]
    async fn test_on_route_update_emits_announced_route_events() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        let mut route_rx = RouteTap::new(&state).await;

        let mut s = state.write().await;
        s.on_established(
            IpAddr::V4(peer_ip),
            peer_ip,
            PeerType::External,
            65001,
            90,
            &[],
            None,
        );

        let announced = vec![nlri("10.0.0.0/8"), nlri("172.16.0.0/12")];
        s.on_route_update(
            IpAddr::V4(peer_ip),
            UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(ironbgp_types::Origin::Igp),
                    PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                    PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                ],
                announced: announced.clone(),
            },
        );
        drop(s);

        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for _ in 0..announced.len() {
            let ev = route_rx
                .try_recv()
                .expect("RouteEvent must be emitted for each announced prefix");
            assert_eq!(
                ev.r#type,
                proto::RouteEventType::Announced as i32,
                "event type must be Announced"
            );
            let route = ev.route.expect("Announced event must carry route payload");
            seen.insert(route.prefix);
        }
        assert!(seen.contains("10.0.0.0/8"), "10/8 RouteEvent missing");
        assert!(
            seen.contains("172.16.0.0/12"),
            "172.16/12 RouteEvent missing"
        );
    }

    /// on_route_update must emit a Withdrawn RouteEvent when a peer withdraws
    /// a prefix that was previously accepted into the Loc-RIB.
    #[tokio::test]
    async fn test_on_route_update_emits_withdrawn_route_event() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(peer_ip),
                peer_ip,
                PeerType::External,
                65001,
                90,
                &[],
                None,
            );
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(ironbgp_types::Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                        PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                    ],
                    announced: vec![nlri("10.0.0.0/8")],
                },
            );
        } // write lock released before subscribe

        // Subscribe after the announce so the channel only sees the withdraw.
        // No tasks are running between the drop above and here, so no events
        // can be lost.
        let mut route_rx = RouteTap::new(&state).await;

        {
            let mut s = state.write().await;
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![nlri("10.0.0.0/8")],
                    attributes: vec![],
                    announced: vec![],
                },
            );
        }

        let ev = route_rx
            .try_recv()
            .expect("Withdrawn RouteEvent must be emitted");
        assert_eq!(ev.r#type, proto::RouteEventType::Withdrawn as i32);
        assert_eq!(
            ev.withdrawn_prefix.as_deref(),
            Some("10.0.0.0/8"),
            "withdrawn_prefix must name the removed NLRI"
        );
    }

    /// on_route_update must emit a PeerEvent::Changed after processing so the
    /// dashboard's RCV counter (and ADV from propagation) refreshes without
    /// waiting for a session reconnect.
    #[tokio::test]
    async fn test_on_route_update_emits_peer_changed_event() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        let mut peer_rx = state.read().await.peer_tx.subscribe();

        let mut s = state.write().await;
        s.on_established(
            IpAddr::V4(peer_ip),
            peer_ip,
            PeerType::External,
            65001,
            90,
            &[],
            None,
        );

        // Drain the PeerEvent fired by on_established.
        drop(s);
        while peer_rx.try_recv().is_ok() {}
        let mut s = state.write().await;

        s.on_route_update(
            IpAddr::V4(peer_ip),
            UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(ironbgp_types::Origin::Igp),
                    PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                    PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                ],
                announced: vec![nlri("10.0.0.0/8")],
            },
        );
        drop(s);

        // At least one PeerEvent::Changed must arrive so the RCV counter
        // refreshes on the dashboard.
        let ev = peer_rx
            .try_recv()
            .expect("PeerEvent::Changed must be emitted after on_route_update");
        assert_eq!(ev.r#type, proto::PeerEventType::Changed as i32);
    }

    /// set_import_default must emit RouteEvents for all affected NLRIs so the
    /// dashboard reflects policy-driven adds and removes without a reconnect.
    #[tokio::test]
    async fn test_set_import_default_emits_route_events() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(peer_ip),
                peer_ip,
                PeerType::External,
                65001,
                90,
                &[],
                None,
            );
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(ironbgp_types::Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                        PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                    ],
                    announced: vec![nlri("192.168.0.0/16")],
                },
            );
        }

        // Subscribe after the initial announce so we only see the policy events.
        let mut route_rx = RouteTap::new(&state).await;

        let svc = PolicyServiceImpl {
            state: Arc::clone(&state),
        };

        // Flip to reject — 192.168/16 should be withdrawn from the dashboard.
        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: peer_ip.to_string(),
            action: proto::PolicyAction::Reject as i32,
        }))
        .await
        .expect("set_import_default reject");

        let ev = route_rx
            .try_recv()
            .expect("Withdrawn RouteEvent must be emitted on reject-import");
        assert_eq!(ev.r#type, proto::RouteEventType::Withdrawn as i32);
        assert_eq!(ev.withdrawn_prefix.as_deref(), Some("192.168.0.0/16"));

        // Flip back to accept — 192.168/16 should reappear on the dashboard.
        svc.set_import_default(Request::new(SetImportDefaultRequest {
            peer_address: peer_ip.to_string(),
            action: proto::PolicyAction::Accept as i32,
        }))
        .await
        .expect("set_import_default accept");

        let ev = route_rx
            .try_recv()
            .expect("Announced RouteEvent must be emitted on accept-import");
        assert_eq!(ev.r#type, proto::RouteEventType::Announced as i32);
        let route = ev.route.expect("Announced event must carry route payload");
        assert_eq!(route.prefix, "192.168.0.0/16");
    }

    // ── In-process integration test: real tonic server + IronbgpClient ─────
    //
    // Starts a real tonic gRPC server on a random port and calls it via
    // IronbgpClient over an actual H2C connection to catch routing or
    // transport-level bugs that direct handler-call tests cannot detect.

    async fn start_grpc_server_for_integration(
        state: Arc<tokio::sync::RwLock<DaemonState>>,
    ) -> std::net::SocketAddr {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let policy_svc =
            proto::policy_service_server::PolicyServiceServer::new(PolicyServiceImpl {
                state: Arc::clone(&state),
            });
        let peer_svc = proto::peer_service_server::PeerServiceServer::new(PeerServiceImpl {
            state: Arc::clone(&state),
            cmd_tx: noop_cmd_tx(),
            stop_senders: noop_stop_senders(),
        });
        let origination_svc = proto::origination_service_server::OriginationServiceServer::new(
            OriginationServiceImpl::new(Arc::clone(&state)),
        );

        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(peer_svc)
                .add_service(policy_svc)
                .add_service(origination_svc)
                .add_service(proto::daemon_service_server::DaemonServiceServer::new(
                    super::DaemonServiceImpl,
                ))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        addr
    }

    /// on_terminated must emit Withdrawn RouteEvents for every NLRI whose best
    /// path was removed when the peer disconnected. Without this the dashboard
    /// shows stale routes after a session drops.
    #[tokio::test]
    async fn test_on_terminated_emits_withdrawn_route_events() {
        use ironbgp_session::message::{PathAttribute, UpdateMessage};
        use ironbgp_types::{AsPath, Asn};

        let peer_ip: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let state = arc_state(65002, &[(peer_ip, 65001)]);

        // Establish and announce two routes, then drop the lock so subscribe
        // works without hitting the RwLock deadlock.
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(peer_ip),
                peer_ip,
                PeerType::External,
                65001,
                90,
                &[],
                None,
            );
            s.on_route_update(
                IpAddr::V4(peer_ip),
                UpdateMessage {
                    withdrawn: vec![],
                    attributes: vec![
                        PathAttribute::Origin(ironbgp_types::Origin::Igp),
                        PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65001)])),
                        PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
                    ],
                    announced: vec![nlri("10.0.0.0/8"), nlri("172.16.0.0/12")],
                },
            );
        }

        // Subscribe after the announce; the channel only sees the withdraw events.
        let mut route_rx = RouteTap::new(&state).await;

        {
            let mut s = state.write().await;
            s.on_terminated(IpAddr::V4(peer_ip), TerminationReason::Unclean, true);
        }

        let mut withdrawn: std::collections::HashSet<String> = std::collections::HashSet::new();
        while let Ok(ev) = route_rx.try_recv() {
            if ev.r#type == proto::RouteEventType::Withdrawn as i32
                && let Some(pfx) = ev.withdrawn_prefix
            {
                withdrawn.insert(pfx);
            }
        }
        assert!(
            withdrawn.contains("10.0.0.0/8"),
            "Withdrawn RouteEvent for 10/8 must be emitted on peer termination"
        );
        assert!(
            withdrawn.contains("172.16.0.0/12"),
            "Withdrawn RouteEvent for 172.16/12 must be emitted on peer termination"
        );
    }

    #[tokio::test]
    async fn test_policy_service_over_real_h2c_connection() {
        use ironbgp_client::{DaemonClient, IronbgpClient};

        let peer_ip: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let state = arc_state(65001, &[(peer_ip, 65002)]);
        let addr = start_grpc_server_for_integration(Arc::clone(&state)).await;

        let mut client = IronbgpClient::connect(format!("http://{addr}")).expect("connect");

        client
            .set_import_default(&peer_ip.to_string(), false)
            .await
            .expect("set_import_default reject via H2C failed");

        client
            .set_import_default(&peer_ip.to_string(), true)
            .await
            .expect("set_import_default accept via H2C failed");
    }

    // ── parse_originate_request — input validation ────────────────────────────

    #[test]
    fn test_parse_originate_request_rejects_unspecified_next_hop() {
        let req = OriginateRouteRequest {
            prefix: "10.0.0.0/8".into(),
            next_hop: "0.0.0.0".into(),
            origin: 0,
            communities: vec![],
            large_communities: vec![],
            extended_communities: vec![],
            local_pref: None,
            med: None,
            next_hop_requirement: Default::default(),
        };
        let err = super::parse_originate_request(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // ── OriginationService::originate_route — upsert semantics ───────────────

    #[tokio::test]
    async fn test_originate_route_upsert_replaces_previous_route() {
        // RFC: "Idempotent: re-originating the same prefix replaces the previous route."
        // Verify that the second origination wins, including updated attributes.
        let state = arc_state(65001, &[]);
        let svc = OriginationServiceImpl::new(Arc::clone(&state));

        // First origination: no community.
        svc.originate_route(Request::new(OriginateRouteRequest {
            prefix: "10.0.0.0/8".into(),
            next_hop: "10.0.0.1".into(),
            origin: 0,
            communities: vec![],
            large_communities: vec![],
            extended_communities: vec![],
            local_pref: None,
            med: None,
            next_hop_requirement: Default::default(),
        }))
        .await
        .unwrap();

        // Second origination: same prefix, adds a community.
        svc.originate_route(Request::new(OriginateRouteRequest {
            prefix: "10.0.0.0/8".into(),
            next_hop: "10.0.0.2".into(),
            origin: 0,
            communities: vec![Community::from_parts(65000, 100).as_u32()],
            large_communities: vec![],
            extended_communities: vec![],
            local_pref: None,
            med: None,
            next_hop_requirement: Default::default(),
        }))
        .await
        .unwrap();

        // Only one route should be in the Loc-RIB, and it must be the second one.
        let svc_rib = super::RibServiceImpl {
            state: Arc::clone(&state),
        };
        let resp = svc_rib
            .list_routes(Request::new(ListRoutesRequest {
                peer_address: String::new(),
                page_size: 0,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.routes.len(), 1, "upsert must not duplicate the prefix");
        let route = &resp.routes[0];
        assert_eq!(route.next_hop, "10.0.0.2", "second origination must win");
        assert_eq!(
            route.communities,
            vec![Community::from_parts(65000, 100).as_u32()],
            "updated attributes must be present"
        );
    }

    // ── RibService::list_routes — pagination ──────────────────────────────────

    #[tokio::test]
    async fn test_list_routes_pagination_returns_all_routes_across_pages() {
        use ironbgp_types::PeerType;

        let addr: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let state = arc_state(65001, &[(addr, 65002)]);

        // Insert 10 routes across distinct /24 prefixes.
        {
            let mut s = state.write().await;
            s.on_established(
                IpAddr::V4(addr),
                addr,
                PeerType::External,
                65002,
                90,
                &[],
                None,
            );
            for i in 0..10u8 {
                let prefix: ironbgp_types::Nlri<Ipv4Addr> =
                    format!("10.0.{i}.0/24").parse().unwrap();
                let route = RouteBuilder::new(
                    prefix,
                    Origin::Igp,
                    ironbgp_types::AsPath::from_sequence(vec![Asn::new(65002)]),
                )
                .next_hop(ironbgp_types::NextHop::V4("10.0.0.2".parse().unwrap()))
                .peer_type(PeerType::External)
                .build();
                s.adj_ribs_in
                    .get_mut(&IpAddr::V4(addr))
                    .unwrap()
                    .insert(route.clone());
                s.rib_insert_v4(peer("10.0.0.2"), route);
            }
        }

        let svc = RibServiceImpl { state };

        // Fetch 3 pages of 4, then a final page of 2.
        let mut all_prefixes = Vec::new();
        let mut token = String::new();
        loop {
            let resp = svc
                .list_routes(Request::new(ListRoutesRequest {
                    peer_address: String::new(),
                    page_size: 4,
                    page_token: token.clone(),
                }))
                .await
                .unwrap()
                .into_inner();
            for r in &resp.routes {
                all_prefixes.push(r.prefix.clone());
            }
            token = resp.next_page_token;
            if token.is_empty() {
                break;
            }
        }

        assert_eq!(
            all_prefixes.len(),
            10,
            "all 10 routes must be returned across pages"
        );
        // Each prefix must appear exactly once.
        all_prefixes.sort();
        all_prefixes.dedup();
        assert_eq!(all_prefixes.len(), 10, "no duplicates across pages");
    }

    // ── RpkiService ──────────────────────────────────────────────────────────

    use super::{RpkiServiceImpl, roa_validity_to_proto};
    use proto::{
        GetRpkiStatusRequest, RoaValidityState, ValidateRoaRequest,
        rpki_service_server::RpkiService,
    };

    #[tokio::test]
    async fn get_rpki_status_reports_disabled_when_unconfigured() {
        let svc = RpkiServiceImpl {
            state: arc_state(65001, &[]),
        };
        let resp = svc
            .get_rpki_status(Request::new(GetRpkiStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(!resp.enabled);
        assert!(!resp.connected);
    }

    #[tokio::test]
    async fn validate_roa_fails_precondition_when_unconfigured() {
        let svc = RpkiServiceImpl {
            state: arc_state(65001, &[]),
        };
        let err = svc
            .validate_roa(Request::new(ValidateRoaRequest {
                prefix: "192.0.2.0/24".to_string(),
                origin_as: 65001,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    /// A configured-but-never-synced RTR client (pointed at a closed port so
    /// it never connects) deterministically reports `enabled: true,
    /// connected: false`, and validates every query as `NotFound` — proving
    /// the wiring and proto translation without needing to fabricate ROA
    /// data (`RoaTable`'s insert path is `pub(crate)` to ironbgp-rpki and
    /// already covered by that crate's own test suite).
    async fn state_with_unsynced_rpki() -> Arc<RwLock<DaemonState>> {
        let state = arc_state(65001, &[]);
        let (handle, _join) = ironbgp_rpki::RtrClient::spawn(ironbgp_rpki::RtrConfig {
            host: "127.0.0.1".to_string(),
            port: 1, // reserved; nothing listens here
            ..Default::default()
        });
        state.write().await.rpki = Some(handle);
        state
    }

    #[tokio::test]
    async fn get_rpki_status_reports_enabled_but_disconnected_when_never_synced() {
        let state = state_with_unsynced_rpki().await;
        let svc = RpkiServiceImpl { state };
        let resp = svc
            .get_rpki_status(Request::new(GetRpkiStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(resp.enabled);
        assert!(!resp.connected);
        assert_eq!(resp.roa_count, 0);
    }

    /// The answer size and its bound reach the management API (ADR-077): a
    /// cache built from two ROAs is one answer of 2, under the default bound
    /// of 2 000 000.
    #[tokio::test]
    async fn get_rpki_status_reports_the_answer_size_and_its_bound() {
        let state = arc_state(65001, &[]);
        state.write().await.rpki = Some(ironbgp_rpki::for_testing(
            [
                (Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64496),
                (Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64496),
            ],
            std::iter::empty(),
        ));
        let svc = RpkiServiceImpl { state };
        let resp = svc
            .get_rpki_status(Request::new(GetRpkiStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.largest_answer_records, 2);
        assert_eq!(resp.max_answer_records, 2_000_000);
    }

    #[tokio::test]
    async fn validate_roa_returns_not_found_for_unsynced_table() {
        let state = state_with_unsynced_rpki().await;
        let svc = RpkiServiceImpl { state };
        let resp = svc
            .validate_roa(Request::new(ValidateRoaRequest {
                prefix: "192.0.2.0/24".to_string(),
                origin_as: 65001,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.state, RoaValidityState::NotFound as i32);
    }

    #[tokio::test]
    async fn validate_roa_v6_returns_not_found_for_unsynced_table() {
        let state = state_with_unsynced_rpki().await;
        let svc = RpkiServiceImpl { state };
        let resp = svc
            .validate_roa(Request::new(ValidateRoaRequest {
                prefix: "2001:db8::/32".to_string(),
                origin_as: 65001,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.state, RoaValidityState::NotFound as i32);
    }

    #[tokio::test]
    async fn validate_roa_rejects_malformed_prefix() {
        let state = state_with_unsynced_rpki().await;
        let svc = RpkiServiceImpl { state };
        let err = svc
            .validate_roa(Request::new(ValidateRoaRequest {
                prefix: "not-a-prefix".to_string(),
                origin_as: 65001,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn roa_validity_maps_to_correct_proto_variant() {
        assert_eq!(
            roa_validity_to_proto(ironbgp_rpki::RoaValidity::Valid),
            RoaValidityState::Valid
        );
        assert_eq!(
            roa_validity_to_proto(ironbgp_rpki::RoaValidity::Invalid),
            RoaValidityState::Invalid
        );
        assert_eq!(
            roa_validity_to_proto(ironbgp_rpki::RoaValidity::NotFound),
            RoaValidityState::NotFound
        );
    }
}
