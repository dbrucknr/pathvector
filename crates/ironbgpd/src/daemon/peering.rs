//! Domain rules that turn a peer's configuration into session semantics:
//! peer type, presented AS number, BGP Role, import and export policies and
//! outbound tables. No I/O, no async; the only shared state is the RPKI cache
//! handle an RFC 6811 policy term reads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironbgp_policy::{
    AnyCondition, BgpRoute, Condition, DefaultAction, OtcLeakCondition, OtcPropagationCondition,
    Policy, Reject, RoaValidityCondition, SetOtc, Term,
};
use ironbgp_rib::{AdjRibOut, PeerId, Route};
use ironbgp_rpki::{RoaValidity, RtrHandle};
use ironbgp_types::{Asn, IpAddress, PeerType, Role};

use super::blackhole::PeerBlackhole;
use crate::otc_drops::{Counted, OtcDrop};
use crate::{
    config,
    persistence::{PerFamily, PolicyDefaults},
};

/// Resolves the effective import default action for a peer (RFC 8212).
///
/// eBGP peers with no explicit setting default to `Reject`; iBGP peers default
/// to `Accept`. An explicit `import_default` in config always wins.
pub(super) fn resolve_import_default(
    opt: Option<config::ImportDefault>,
    is_ebgp: bool,
) -> DefaultAction {
    match opt {
        Some(d) => DefaultAction::from(d),
        None if is_ebgp => DefaultAction::Reject,
        None => DefaultAction::Accept,
    }
}

/// Resolves the effective export default action for a peer (RFC 8212).
///
/// eBGP peers with no explicit setting default to `Reject` — no routes are
/// advertised unless a policy term explicitly accepts them. iBGP peers default
/// to `Accept`. An explicit `export_default` in config always wins.
pub(super) fn resolve_export_default(
    opt: Option<config::ExportDefault>,
    is_ebgp: bool,
) -> DefaultAction {
    match opt {
        Some(d) => DefaultAction::from(d),
        None if is_ebgp => DefaultAction::Reject,
        None => DefaultAction::Accept,
    }
}

/// The default actions `peer`'s definition gives it, with RFC 8212's rule for
/// an unset value: what [`import_policy_pair`] and [`base_export_policy`] build
/// their policies from.
pub(crate) fn policy_defaults(peer: &config::PeerConfig, local_as: u32) -> PolicyDefaults {
    let is_ebgp = peer.remote_as != local_as;
    let import = |default| resolve_import_default(default, is_ebgp).into();
    PolicyDefaults {
        import: PerFamily {
            ipv4: import(peer.import_default),
            // As `import_policy_pair`: unset follows IPv4's setting.
            ipv6: import(peer.import_default_v6.or(peer.import_default)),
        },
        export: PerFamily::both(resolve_export_default(peer.export_default, is_ebgp).into()),
    }
}

/// Derives the peer type (iBGP / eBGP / confederation Member-AS) from the
/// configured AS numbers and confederation membership.
///
/// `local_as == remote_as` is checked first regardless of `confed_member`:
/// a peer with matching AS numbers is definitionally same-AS iBGP even if
/// `confederation_member` was mistakenly also set (matches BIRD's
/// `is_internal`, which is likewise computed independently of confederation
/// state).
pub(super) fn config_peer_type(local_as: u32, remote_as: u32, confed_member: bool) -> PeerType {
    if local_as == remote_as {
        PeerType::Internal
    } else if confed_member {
        PeerType::ConfedMember
    } else {
        PeerType::External
    }
}

/// Resolves the AS number this daemon presents to a specific peer, in the
/// OPEN message's `my_as` field and the `FourByteAsn` capability.
///
/// RFC 5065 §4: "A member of a BGP confederation MUST use its AS
/// Confederation Identifier in all transactions with peers that are not
/// members of its confederation... this number is used in OPEN messages...
/// A member of a BGP confederation MUST use its Member-AS Number in all
/// transactions with peers that are members of the same confederation."
/// `local_as` is the private Member-AS Number; only `External` peers see
/// `confederation_id` instead. Falls back to `local_as` when no
/// confederation is configured, so behavior is unchanged for non-confederation
/// deployments.
pub(super) fn effective_session_as(
    local_as: u32,
    confederation_id: Option<u32>,
    peer_type: PeerType,
) -> u32 {
    match peer_type {
        PeerType::External => confederation_id.unwrap_or(local_as),
        PeerType::Internal | PeerType::ConfedMember | PeerType::Local => local_as,
    }
}

/// Creates a matched pair of `AdjRibOut` tables (IPv4 + IPv6) for one peer.
///
/// Both tables are created with identical reflecting/non-reflecting mode so they
/// can never diverge. When acting as a route reflector (`reflector_cluster_id`
/// is `Some`) and the peer is iBGP, both tables use
/// [`AdjRibOut::new_reflecting`]; otherwise both use [`AdjRibOut::new`].
///
/// All sites that construct outbound RIBs for a peer MUST use this function
/// instead of calling `AdjRibOut::new` / `new_reflecting` directly. This is the
/// single enforcement point for RFC 4456 §8 outbound-table invariant:
/// `adj_ribs_out[p].reflects() == adj_ribs_out_v6[p].reflects()` for every peer.
pub(super) fn make_adj_ribs_out_pair(
    peer_id: PeerId,
    peer_type: PeerType,
    reflector_cluster_id: Option<u32>,
) -> (AdjRibOut<Ipv4Addr>, AdjRibOut<Ipv6Addr>) {
    match reflector_cluster_id {
        Some(cluster_id) if peer_type == PeerType::Internal => (
            AdjRibOut::new_reflecting(peer_id, peer_type, cluster_id),
            AdjRibOut::new_reflecting(peer_id, peer_type, cluster_id),
        ),
        _ => (
            AdjRibOut::new(peer_id, peer_type),
            AdjRibOut::new(peer_id, peer_type),
        ),
    }
}

/// Drops `table`, a peer's replaced Adj-RIB-Out, on a blocking thread, so
/// that the caller's hold of the state lock does not pay for it.
///
/// Freeing a table of millions of routes takes about half a second at 3M
/// (#281 part 4), and the tables are replaced, at a session's teardown and
/// at its establishment, under the state lock. Nothing reads the old table
/// again. Without a runtime (some unit tests) it is dropped here.
pub(super) fn retire_off_lock<T: Send + 'static>(table: T) {
    #[cfg(test)]
    if super::mutants::active(super::mutants::Mutant::RetiredInline) {
        drop(table);
        return;
    }
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(move || drop(table))),
        Err(_) => drop(table),
    }
}

/// Resolves the effective RFC 9234 role for `peer`, or `None` if Role/OTC
/// must not apply to this session.
///
/// RFC 9234 is eBGP-only by definition (Provider/Customer/Peer/RS/RS-Client
/// relationships don't exist between routers in the same AS). Applying it to
/// an iBGP peer anyway would send a meaningless `Capability::Role` in OPEN
/// and, worse, could reject a route that legitimately carries OTC — attached
/// correctly by another border router's real eBGP session and reflected to
/// us over iBGP — as a false leak. Warns once (rather than failing startup)
/// so a config typo doesn't silently disable a peer, matching how other
/// eBGP-only features already degrade gracefully.
pub(super) fn effective_role(peer: &config::PeerConfig, local_as: u32) -> Option<Role> {
    let role = peer.role?;
    if peer.remote_as == local_as {
        tracing::warn!(
            peer = %peer.address,
            "role is configured but this is an iBGP peer (remote_as == local_as); \
             RFC 9234 is eBGP-only — ignoring role for this peer"
        );
        return None;
    }
    Some(role.into())
}

/// Resolves whether `peer` should be classified as a confederation
/// Member-AS (RFC 5065), or `false` if confederation membership must not
/// apply to this session.
///
/// Requires `confederation_id` to be configured — a peer with
/// `confederation_member = true` under an unconfigured confederation is
/// treated as a plain eBGP peer. Warns once (rather than failing startup)
/// so a config typo doesn't silently disable a peer, matching
/// [`effective_role`]'s graceful-degradation pattern. Takes the resolved
/// `confederation_id` scalar (rather than the whole `DaemonConfig`) to
/// match `effective_role`'s existing `local_as: u32` convention — callers
/// may only have `SpawnConfig`'s copy of it in scope, not the full config.
pub(super) fn effective_confederation_member(
    peer: &config::PeerConfig,
    confederation_id: Option<u32>,
) -> bool {
    if !peer.confederation_member {
        return false;
    }
    if confederation_id.is_none() {
        tracing::warn!(
            peer = %peer.address,
            "confederation_member is configured but daemon.confederation_id is unset; \
             ignoring confederation membership for this peer"
        );
        return false;
    }
    true
}

/// The BLACKHOLE agreement a peer's configuration describes (RFC 7999 §3.3):
/// denied unless `blackhole_authorized_prefixes` is set. A session with an
/// RFC 9234 role keeps leak detection in force for blackhole requests.
pub(super) fn peer_blackhole(peer: &config::PeerConfig, role: Option<Role>) -> PeerBlackhole {
    PeerBlackhole::from_config(
        peer.blackhole_authorized_prefixes.as_ref(),
        role.map(|r| (r, Asn::new(peer.remote_as), peer.address)),
    )
}

/// RFC 9234 §5 ingress terms for a peer configured with `session_role`.
///
/// Always installs the leak-detection term (a no-op for roles it doesn't
/// apply to — see [`OtcLeakCondition`]'s doc comment). Additionally installs
/// the ingress-attach term (`OTC = peer_asn`) when `session_role` is
/// `Customer`, `Peer`, or `RsClient` — i.e. the route came from our
/// Provider/Peer/RS on this session.
///
/// `peer` and `afi` (`ipv4` or `ipv6`) name the policy's session and family:
/// each leak the term rejects is counted and logged under them
/// ([`crate::otc_drops`]). The leak term is the policy's first, so a match
/// is always a rejection.
pub(super) fn install_otc_import_term<R: BgpRoute>(
    policy: &mut Policy<R>,
    session_role: Role,
    peer_asn: Asn,
    peer: IpAddr,
    afi: &'static str,
) {
    policy.add_term(Term::new(
        Counted::new(
            OtcLeakCondition::new(session_role, peer_asn),
            peer,
            afi,
            OtcDrop::IngressLeak,
        ),
        Reject,
    ));
    if matches!(session_role, Role::Customer | Role::Peer | Role::RsClient) {
        policy.add_term(Term::new(AnyCondition, SetOtc::new(peer_asn)));
    }
}

/// RFC 9234 §5 egress terms for a peer configured with `session_role`.
///
/// Installs the propagation-block term (reject routes that already carry
/// OTC) when `session_role` is `Customer`, `Peer`, or `RsClient` — i.e.
/// we're sending to our Provider/Peer/RS on this session. Installs the
/// egress-attach term (`OTC = local_asn`) when `session_role` is `Provider`,
/// `Peer`, or `RouteServer` — i.e. we're sending to our Customer/Peer/RS-Client.
///
/// `local_asn` is "the AS number of the local AS" as this peer sees it: the
/// AS Confederation Identifier toward a peer outside our confederation, the
/// Member-AS Number toward a member ([`effective_session_as`]; RFC 9234 §5:
/// "If an OTC Attribute is added on egress from the AS Confederation, its
/// value MUST equal the AS Confederation Identifier"; RFC 5065 §4).
///
/// The propagation block is not counted: export policy is also evaluated for
/// read-only management queries, so a count here would include them. The
/// confederation egress rule is counted where verdicts are applied
/// (`outbound::apply_verdict`).
pub(super) fn install_otc_export_term<R: BgpRoute>(
    policy: &mut Policy<R>,
    session_role: Role,
    local_asn: Asn,
) {
    if matches!(session_role, Role::Customer | Role::Peer | Role::RsClient) {
        policy.add_term(Term::new(OtcPropagationCondition, Reject));
    }
    if matches!(
        session_role,
        Role::Provider | Role::Peer | Role::RouteServer
    ) {
        policy.add_term(Term::new(AnyCondition, SetOtc::new(local_asn)));
    }
}

/// The RFC 6811 reject-Invalid import term (`[daemon.rpki] reject_invalid`).
///
/// RFC 6811 §3 leaves the use of the validation state to route policy.
/// `Valid` and `NotFound` routes do not match, so they fall through to the
/// policy's default action.
pub(super) fn install_rov_import_term<A>(
    policy: &mut Policy<Route<A>>,
    rtr: &RtrHandle,
    local_as: Asn,
) where
    A: IpAddress,
    Route<A>: BgpRoute,
    RoaValidityCondition<A>: Condition<Route<A>> + 'static,
{
    policy.add_term(Term::new(
        RoaValidityCondition::<A>::new(rtr.clone(), RoaValidity::Invalid, local_as),
        Reject,
    ));
}

/// A peer's IPv4 and IPv6 import policies: the RFC 8212 default for its type,
/// the RFC 9234 ingress terms when it has a role, and the RFC 6811
/// reject-Invalid term when `rov` is set.
///
/// Startup and `AddPeer` both build import policy here, so a term added here
/// reaches every peer. `rov` is `None` at startup only because the RPKI client
/// does not exist yet; `DaemonState::install_rpki_import_terms` appends the
/// same term to those peers later.
pub(super) fn import_policy_pair(
    peer: &config::PeerConfig,
    local_as: u32,
    role: Option<Role>,
    rov: Option<&RtrHandle>,
) -> (Policy<Route<Ipv4Addr>>, Policy<Route<Ipv6Addr>>) {
    // import_default_v6 takes precedence; falls back to import_default,
    // then to the RFC 8212 default for the peer type.
    let default_v6 = peer.import_default_v6.or(peer.import_default);
    let mut v4 = base_import_policy(peer, peer.import_default, local_as, role, "ipv4");
    let mut v6 = base_import_policy(peer, default_v6, local_as, role, "ipv6");
    if let Some(rtr) = rov {
        install_rov_import_term(&mut v4, rtr, Asn::new(local_as));
        install_rov_import_term(&mut v6, rtr, Asn::new(local_as));
    }
    (v4, v6)
}

/// One address family's import policy before any RPKI term: the RFC 8212
/// default, plus the RFC 9234 ingress terms when the peer has a role.
fn base_import_policy<R: BgpRoute>(
    peer: &config::PeerConfig,
    default: Option<config::ImportDefault>,
    local_as: u32,
    role: Option<Role>,
    afi: &'static str,
) -> Policy<R> {
    let mut policy = Policy::new(resolve_import_default(default, peer.remote_as != local_as));
    if let Some(role) = role {
        install_otc_import_term(
            &mut policy,
            role,
            Asn::new(peer.remote_as),
            peer.address,
            afi,
        );
    }
    policy
}

/// A peer's export policy for one family as configured: the RFC 8212 default for its type, plus the RFC 9234 egress
/// terms when it has a role. `peer_type` is the peer's configured type
/// ([`config_peer_type`]): the OTC this side adds carries the AS number the
/// peer sees ([`effective_session_as`]), the AS Confederation Identifier for
/// a peer outside our confederation.
///
/// Startup and `AddPeer` both build export policy here.
pub(super) fn base_export_policy<R: BgpRoute>(
    peer: &config::PeerConfig,
    peer_type: PeerType,
    local_as: u32,
    confederation_id: Option<u32>,
    role: Option<Role>,
) -> Policy<R> {
    let mut policy = Policy::new(resolve_export_default(
        peer.export_default,
        peer.remote_as != local_as,
    ));
    if let Some(role) = role {
        let otc = effective_session_as(local_as, confederation_id, peer_type);
        install_otc_export_term(&mut policy, role, Asn::new(otc));
    }
    policy
}

#[cfg(test)]
mod retire_tests {
    use super::retire_off_lock;
    use crate::daemon::mutants::{Mutant, activate};
    use std::sync::mpsc;
    use std::thread::ThreadId;
    use std::time::Duration;

    struct Table(mpsc::Sender<ThreadId>);

    impl Drop for Table {
        fn drop(&mut self) {
            let _ = self.0.send(std::thread::current().id());
        }
    }

    fn dropped_on(table_rx: &mpsc::Receiver<ThreadId>) -> ThreadId {
        table_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the table was never dropped")
    }

    /// A replaced Adj-RIB-Out is freed off the caller's thread, which holds
    /// the state lock.
    #[tokio::test]
    async fn a_replaced_table_is_freed_off_the_lock_holders_thread() {
        let (tx, rx) = mpsc::channel();
        retire_off_lock(Table(tx));
        assert_ne!(dropped_on(&rx), std::thread::current().id());
    }

    /// Negative control: dropped where it is replaced, it is freed on the
    /// caller's thread, and the check above fails.
    #[tokio::test]
    async fn the_off_lock_check_fails_when_the_table_is_retired_inline() {
        let _mutant = activate(Mutant::RetiredInline);
        let (tx, rx) = mpsc::channel();
        retire_off_lock(Table(tx));
        assert_eq!(dropped_on(&rx), std::thread::current().id());
    }

    /// Without a runtime there is no blocking pool: the table is dropped at
    /// once.
    #[test]
    fn without_a_runtime_a_table_is_dropped_at_once() {
        let (tx, rx) = mpsc::channel();
        retire_off_lock(Table(tx));
        assert_eq!(rx.try_recv().unwrap(), std::thread::current().id());
    }
}
