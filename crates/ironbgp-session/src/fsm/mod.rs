//! BGP session Finite State Machine (RFC 4271 §8).
//!
//! A pure, synchronous state machine. Feed [`FsmInput`] events via
//! [`Fsm::process`] and execute the returned [`FsmOutput`] actions.
//! The FSM holds no timers, no sockets, and performs no I/O — the transport
//! layer owns those resources and drives the FSM.
//!
//! # Automatic restart
//!
//! RFC 4271 §8.2.2 leaves a failed session in Idle. §8.1.1
//! (`AllowAutomaticStart`) leaves starting it again to local logic, and here
//! that logic is: **every teardown that ends in Idle and that the caller did
//! not ask for starts the `IdleHoldTimer`** ([`FsmOutput::StartIdleHoldTimer`]),
//! and its expiry ([`FsmInput::IdleHoldTimerExpired`], §8.1.3 Event 13) is an
//! `AutomaticStart` (Event 3) into Connect. That covers a rejected OPEN, a
//! Finite State Machine Error, an UPDATE error, a message that does not
//! decode, a received NOTIFICATION, a failed connection and an expired hold or
//! send-hold timer. The session owns
//! this restart; nothing above it needs to send `ManualStart` to recover from a
//! protocol failure.
//!
//! The `ConnectRetryTimer` keeps its §8 role: it paces TCP connection attempts
//! in Connect and Active, and is never running in Idle. §8.2.2 Idle lists
//! `ConnectRetryTimer_Expires` (Event 9) among the events that do "not cause
//! change in the state of the local system".
//!
//! Four things stay down until [`FsmInput::ManualStart`]:
//!
//! * [`FsmInput::ManualStop`];
//! * [`FsmInput::NotificationToSend`], which also cancels a retry that is
//!   already pending (peer removal, or a maximum-prefix limit the caller holds
//!   the session down for);
//! * [`FsmInput::CloseWithoutNotification`], the same stop without the
//!   NOTIFICATION, for a planned restart a Graceful Restart peer should ride
//!   out;
//! * a peer rejected for lacking a required capability. RFC 5492 §3: "If
//!   terminated, such peering SHOULD NOT be re-established automatically."
//!
//! A local identity of AS 0 is refused before any OPEN (RFC 7607 §2) and is not
//! retried either.
//!
//! The FSM does not choose the `IdleHoldTime`. The transport does, with
//! `DampPeerOscillations` and RFC 4486 §4's bound on consecutive retries (see
//! [`IdleHoldPolicy`]); when that bound is reached the session stays in Idle
//! until [`FsmInput::ManualStart`]. Connection attempts in Connect and Active
//! wait [`SessionConfig::connect_retry_time`](crate::transport::SessionConfig),
//! never less than
//! [`MIN_CONNECT_RETRY_TIME`](crate::transport::MIN_CONNECT_RETRY_TIME).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ironbgp_types::{AfiSafi, PeerType, ReservedAsZero, Role, SpeakerAsn};

mod idle_hold;
#[cfg(test)]
mod idle_hold_tests;
#[cfg(test)]
mod open_as_zero_tests;
mod recovery;
mod required_capability;
#[cfg(test)]
mod required_capability_tests;
#[cfg(test)]
mod role_correctness_tests;
mod route_refresh;
mod send_hold;

pub(crate) use idle_hold::Damping;
pub use idle_hold::{DAMPING_RESET_AFTER, IdleHoldPolicy, MIN_IDLE_HOLD_TIME, refuses_retry};
use recovery::Outcome;
pub use recovery::UpdateRecovery;
#[cfg(test)]
pub(crate) use recovery::make_treat_as_withdraw;
pub use required_capability::RequiredCapability;
pub use send_hold::{InvalidSendHoldTime, SendHoldTime};

use crate::message::{
    BgpMessage, Capability, CeaseError, DecodeFailure, DecodeFailureClass, MessageType,
    NotificationError, NotificationMessage, OpenMessage, OpenMsgError, UpdateMessage,
    encode_capability_value,
};

/// Placed in the two-byte `my_as` field when the real ASN exceeds 16 bits
/// (RFC 6793).
const AS_TRANS: u16 = 23456;
/// Hold timer value while waiting for the peer's OPEN after sending ours.
const OPEN_HOLD_TIMER: Duration = Duration::from_secs(240);
/// The interval the FSM puts in [`FsmOutput::StartConnectRetryTimer`]: RFC
/// 4271 §10's suggested 120 s.
///
/// **Not the interval the session waits.** The transport ignores this value
/// and arms the timer with
/// [`SessionConfig::connect_retry_time`](crate::transport::SessionConfig)
/// (the peer's `connect_retry_time`, by default
/// [`DEFAULT_CONNECT_RETRY_TIME`](crate::transport::DEFAULT_CONNECT_RETRY_TIME),
/// also 120 s), never less than
/// [`MIN_CONNECT_RETRY_TIME`](crate::transport::MIN_CONNECT_RETRY_TIME).
/// The two agree only by default (issue #490).
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_secs(120);

// ── Configuration ─────────────────────────────────────────────────────────────

/// Local configuration for a BGP session.
///
/// RFC 7607 §2: "A router MUST NOT initiate a connection claiming to be AS 0."
/// If `local_as`, `public_as` or a [`Capability::FourByteAsn`] value is 0, the
/// FSM stays in [`State::Idle`] on `ManualStart`, logs an error and never
/// sends an OPEN. A peer that claims AS 0 gets Bad Peer AS whatever `peer_as`
/// says.
#[derive(Debug, Clone)]
pub struct FsmConfig {
    /// Local AS number, used for own-AS classification (`peer_as ==
    /// local_as` → `Internal`) and, for `ConfedMember`/`Internal` peers, as
    /// the AS placed in `my_as` and the `FourByteAsn` capability.
    pub local_as: u32,
    /// AS number placed in the OPEN message's `my_as` field and the
    /// `FourByteAsn` capability sent to *this* peer.
    ///
    /// RFC 5065 §4: "A member of a BGP confederation MUST use its AS
    /// Confederation Identifier in all transactions with peers that are not
    /// members of its confederation. This ... is used in OPEN messages ...
    /// A member ... MUST use its Member-AS Number in all transactions with
    /// peers that are members of the same confederation." Callers resolve
    /// this per peer: `local_as` (Member-AS) for `Internal`/`ConfedMember`
    /// peers, the Confederation Identifier for `External` peers. Equal to
    /// `local_as` when no confederation is configured.
    pub public_as: u32,
    /// Local BGP identifier (router-id).
    pub local_bgp_id: Ipv4Addr,
    /// Proposed hold time in seconds. `0` disables the hold timer; any other
    /// value must be ≥ 3.
    pub hold_time: u16,
    /// Capabilities advertised in the OPEN message. Include
    /// [`Capability::FourByteAsn`] when `local_as > 65535`.
    pub capabilities: Vec<Capability>,
    /// Capabilities that the peer MUST advertise, each compared as
    /// [`RequiredCapability`] describes. A peer that lacks one is refused with
    /// Unsupported Capability (RFC 5492 §3), or Role Mismatch for a Role (RFC
    /// 9234 §4.2). Empty by default.
    pub required_capabilities: Vec<RequiredCapability>,
    /// Expected peer AS. `None` skips AS validation.
    pub peer_as: Option<u32>,
    /// Whether the peer is a fellow BGP confederation Member-AS (RFC 5065),
    /// rather than a genuine external peer. Classifies the established
    /// session's [`PeerType`] as [`PeerType::ConfedMember`] instead of
    /// [`PeerType::External`] when `peer_as != local_as`. Has no effect when
    /// `peer_as == local_as` (already classified `Internal`).
    pub confederation_member: bool,
    /// RFC 9687 `SendHoldTime` for this peer.
    pub send_hold_time: SendHoldTime,
}

// ── Events ────────────────────────────────────────────────────────────────────

/// Whether an OPEN with these capabilities sets the "N" bit (RFC 8538 §2).
///
/// RFC 4724 §3: "the receiver of the advertisement MUST ignore all but the last
/// instance of the Graceful Restart Capability."
fn sets_n_bit(capabilities: &[Capability]) -> bool {
    capabilities
        .iter()
        .rev()
        .find_map(|capability| match capability {
            Capability::GracefulRestart { restart_flags, .. } => Some(restart_flags & 0x04 != 0),
            _ => None,
        })
        .unwrap_or(false)
}

/// Whether a peer that loses the TCP connection keeps our routes as stale
/// (RFC 4724 §4.2), going by the last Graceful Restart capability of each OPEN
/// (RFC 4724 §3: "ignore all but the last instance").
///
/// Ours must list at least one family with a non-zero Restart Time: §4.2 has
/// the peer retain "the routes received from the peer for all the address
/// families that were previously received in the Graceful Restart
/// Capability", and §5's Established-state change applies when "the Graceful
/// Restart Capability with one or more AFIs/SAFIs has been received". A
/// Restart Time of zero would have it delete them at once ("If the session
/// does not get re-established within the "Restart Time" ..."). The peer's
/// must be present: §4 makes the procedures conditional on the capability
/// being "understood by the Receiving Speaker", and advertising it is how a
/// speaker says it supports them (§3, an empty list "supports procedures for
/// the Receiving Speaker").
fn retains_on_tcp_failure(ours: &[Capability], peers: &[Capability]) -> bool {
    let last = |capabilities: &[Capability]| {
        capabilities
            .iter()
            .rev()
            .find(|c| matches!(c, Capability::GracefulRestart { .. }))
            .cloned()
    };
    let ours_lists_families = matches!(
        last(ours),
        Some(Capability::GracefulRestart { restart_time, families, .. })
            if restart_time > 0 && !families.is_empty()
    );
    ours_lists_families && last(peers).is_some()
}

/// Events that drive FSM state transitions.
#[derive(Debug, Clone)]
pub enum FsmInput {
    /// Operator command to start the session.
    ManualStart,
    /// Operator command to tear down the session (RFC 4271 §8.1.2 Event 2).
    /// No automatic reconnect: only [`FsmInput::ManualStart`] restarts it.
    ManualStop,
    /// The connect-retry timer fired.
    ConnectRetryTimerExpired,
    /// The `IdleHoldTimer` fired (RFC 4271 §8.1.3 Event 13,
    /// `IdleHoldTimer_Expires`): the session has waited out its back-off in
    /// Idle and starts again, as on `AutomaticStart` (Event 3).
    IdleHoldTimerExpired,
    /// RFC 4271 §8.1.2 Event 5, `AutomaticStart_with_PassiveTcpEstablishment`:
    /// start from Idle without dialling, into Active, where the next
    /// [`FsmInput::TcpConnected`] is the connection accepted (Event 17).
    ///
    /// The transport sends it for one case only: a collision candidate it
    /// tracks as a connection of its own (§8.2.1, "Each FSM corresponds to
    /// exactly one TCP connection") outlives the connection the session had,
    /// whose failure took the session to Idle with an automatic restart
    /// pending (issue #165). Ignored outside Idle.
    AutomaticStartPassive,
    /// The hold timer fired.
    HoldTimerExpired,
    /// The keepalive timer fired.
    KeepaliveTimerExpired,
    /// The send hold timer fired: no BGP message could be sent for the
    /// `SendHoldTime` (RFC 9687 §4.2, Event 29).
    SendHoldTimerExpired,
    /// Outbound TCP connection was successfully established.
    TcpConnected,
    /// TCP connection attempt failed or was refused.
    TcpFailed,
    /// An inbound TCP connection arrived while an outbound connection is in
    /// progress and the local BGP ID is higher than the peer's.  RFC 4271 §6.8:
    /// close the outbound connection and restart over the incoming one.  Unlike
    /// `TcpFailed`, this does NOT emit [`FsmOutput::SessionTerminated`] —
    /// the collision is a physical-layer event, not a session teardown.
    CollisionDetected,
    /// A complete BGP message was received from the peer.
    MessageReceived(BgpMessage),
    /// Stop and stay stopped, sending the given NOTIFICATION if an OPEN has
    /// gone out. Like [`FsmInput::ManualStop`] it applies in every state and
    /// there is no automatic reconnect: only [`FsmInput::ManualStart`]
    /// restarts the session.
    ///
    /// Used for peer removal with an RFC 9003 shutdown message, and for an
    /// `AutomaticStop` after which the FSM must not restart on its own
    /// (RFC 4271 §8.1.1 `AllowAutomaticStart` false, or an `IdleHoldTimer` the
    /// caller owns), such as a maximum-prefix limit. For a teardown that should
    /// reconnect, use [`FsmInput::AutomaticStop`].
    NotificationToSend(crate::message::NotificationMessage),
    /// Stop and stay stopped, closing the TCP connection **without** a
    /// NOTIFICATION. Like [`FsmInput::NotificationToSend`] in every other
    /// respect: it applies in every state, the session goes to Idle, and only
    /// [`FsmInput::ManualStart`] restarts it.
    ///
    /// RFC 4271 has no event for this. It is §8.2.2's `ManualStop` (Event 2)
    /// less "sends the NOTIFICATION message with a Cease": in each state the
    /// FSM stops the timers it has running (`ConnectRetryTimer` in Connect and
    /// Active; `HoldTimer` in [`State::OpenSent`]; `HoldTimer` and
    /// `KeepaliveTimer` in [`State::OpenConfirm`] and Established; the RFC
    /// 9687 `SendHoldTimer` on leaving Established; a pending `IdleHoldTimer`
    /// in Idle), drops the connection,
    /// reports [`FsmOutput::SessionTerminated`] if it was Established, and
    /// starts nothing. The peer sees the connection close with no NOTIFICATION
    /// before it: a `TcpConnectionFails` (Event 18), on which a peer that
    /// received our Graceful Restart capability "MUST retain the routes" as
    /// stale (RFC 4724 §4.2, §5). Any NOTIFICATION would instead have it follow
    /// "the normal BGP procedures" (§4) and flush, unless both speakers set the
    /// RFC 8538 "N" bit. `SessionCommand::StopForRestart` picks between the two.
    ///
    /// Closing without a NOTIFICATION departs from RFC 4486 §4, which says a
    /// speaker that administratively shuts down a peering "SHOULD send" Cease /
    /// Administrative Shutdown. That is what this input is for: RFC 4724 §4.2
    /// closes a connection the same way ("no NOTIFICATION message should be
    /// sent -- the previous TCP session is simply closed").
    CloseWithoutNotification,
    /// The local system tears down an Established session by its own logic:
    /// send the given NOTIFICATION, close, and reconnect after the
    /// `IdleHoldTimer`.
    ///
    /// This covers an RFC 4271 §8.1.2 Event 8 (`AutomaticStop`) that should be
    /// retried, such as running out of room to send to the peer, and an UPDATE
    /// error the caller detects (§8.2.2 Established, Event 28), such as RFC
    /// 7606 §5.2's session reset. §8.2.2 leaves the session in Idle in both
    /// cases; when it is started again is local policy (§8.1.1
    /// `AllowAutomaticStart`), and this FSM does it with the
    /// `IdleHoldTimer`. A stop the FSM must not undo on its own, such as a
    /// maximum-prefix limit, is [`FsmInput::NotificationToSend`].
    ///
    /// The full [`NotificationMessage`] is carried so the data field is
    /// preserved verbatim.
    AutomaticStop(crate::message::NotificationMessage),
    /// An UPDATE with a malformed path attribute was received, together with
    /// its RFC 7606 recovery decision.
    ///
    /// This is RFC 4271 §8.2.2 Event 27 or Event 28 depending on the
    /// decision, and — like a normal UPDATE — is only acted on according to
    /// the *current state*: ignored in `Idle`; connection dropped in
    /// `Connect`/`Active`; a Finite State Machine Error NOTIFICATION in
    /// `OpenSent`/`OpenConfirm` (regardless of the recovery decision, since
    /// RFC 7606 does not authorize processing any UPDATE before
    /// `Established`); and only in `Established` is the recovery applied
    /// (a recovered UPDATE is forwarded and restarts the `HoldTimer`; a
    /// session reset sends its NOTIFICATION and reconnects).
    ///
    /// The payload is an opaque [`UpdateRecovery`], obtainable only from
    /// [`UpdateRecovery::classify`], so a recovery outcome cannot be
    /// fabricated or applied outside this state machine. Feeding
    /// `MessageReceived(BgpMessage::MalformedUpdate(_))` is equivalent: it is
    /// classified and routed here.
    MalformedUpdate(UpdateRecovery),
    /// A message was received that could not be decoded: RFC 4271 §8.2.2
    /// Event 21 (`BGPHeaderErr`), 22 (`BGPOpenMsgErr`) or 28 (`UpdateMsgErr`),
    /// or a malformed NOTIFICATION.
    ///
    /// The session ends, and restarts after the `IdleHoldTimer`. What is sent
    /// first depends on the state:
    ///
    /// | Failure | `OpenSent` | `OpenConfirm` | Established |
    /// |---|---|---|---|
    /// | header | its §6.1 NOTIFICATION | the same | the same |
    /// | OPEN body | its §6.2 NOTIFICATION | the same | FSM Error |
    /// | UPDATE body | FSM Error | FSM Error | its §6.3 NOTIFICATION |
    /// | NOTIFICATION | nothing | nothing | nothing |
    ///
    /// The FSM Errors follow §8.2.2, which lists these events among each
    /// state's "any other event" (RFC 6608 §4 gives the subcode). §8.2.2 lists
    /// a header error (Event 21) there for Established too; §6.1's "MUST be
    /// indicated by sending the NOTIFICATION message with the Error Code
    /// Message Header Error" is followed instead. Nothing is ever sent back
    /// for a NOTIFICATION (§6.4). Connect and Active send nothing, having no
    /// OPEN out.
    DecodeFailed(DecodeFailure),
}

// ── Actions ───────────────────────────────────────────────────────────────────

/// Actions the transport layer must execute after an FSM transition.
///
/// Actions within a single response are ordered: execute them in sequence.
#[derive(Debug, Clone, PartialEq)]
pub enum FsmOutput {
    /// Initiate an outbound TCP connection to the configured peer address.
    InitiateTcpConnect,
    /// Close the TCP connection (no-op if already closed).
    CloseTcpConnection,
    /// Transmit a BGP message to the peer.
    SendMessage(BgpMessage),
    /// (Re)start the connect-retry timer. The interval carried is always the
    /// FSM's 120 s constant, and the transport does not use it: it waits
    /// [`SessionConfig::connect_retry_time`](crate::transport::SessionConfig),
    /// never less than
    /// [`MIN_CONNECT_RETRY_TIME`](crate::transport::MIN_CONNECT_RETRY_TIME).
    StartConnectRetryTimer(Duration),
    /// Cancel the connect-retry timer.
    StopConnectRetryTimer,
    /// The session went to Idle and is to start again by itself: start the
    /// `IdleHoldTimer` (RFC 4271 §8.1.1). The transport picks the
    /// `IdleHoldTime`, damping peer oscillations, and may instead keep the
    /// session in Idle until a `ManualStart` (RFC 4486 §4).
    StartIdleHoldTimer,
    /// Cancel the `IdleHoldTimer`.
    StopIdleHoldTimer,
    /// (Re)start the hold timer. Replaces any running hold timer.
    StartHoldTimer(Duration),
    /// Cancel the hold timer.
    StopHoldTimer,
    /// (Re)start the keepalive timer. This is a one-shot timer; the FSM
    /// re-emits this action each time [`FsmInput::KeepaliveTimerExpired`]
    /// is processed.
    StartKeepaliveTimer(Duration),
    /// Cancel the keepalive timer.
    StopKeepaliveTimer,
    /// Start the RFC 9687 `SendHoldTimer`. Each time a BGP message is sent
    /// while it runs, the transport restarts it with this value.
    StartSendHoldTimer(Duration),
    /// Cancel the `SendHoldTimer`.
    StopSendHoldTimer,
    /// The session reached [`State::Established`].
    SessionEstablished(SessionInfo),
    /// The session was torn down (after being Established).
    SessionTerminated,
    /// An UPDATE was received; forward to the RIB layer.
    RouteUpdate(UpdateMessage),
    /// The peer asked for the Adj-RIB-Out of this address family again
    /// (RFC 2918 §4). Emitted only in Established, for a normal request
    /// (RFC 7313 subtype 0) for a family our OPEN advertised.
    RouteRefreshRequested(AfiSafi),
}

/// Information surfaced when the session reaches [`State::Established`].
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    /// Resolved peer AS (prefers [`Capability::FourByteAsn`] over `my_as`).
    pub peer_as: u32,
    /// Peer BGP identifier.
    pub peer_bgp_id: Ipv4Addr,
    /// Negotiated hold time (`min(local, peer)`; `0` means disabled).
    pub hold_time: u16,
    /// Capabilities advertised by the peer in its OPEN.
    pub peer_capabilities: Vec<Capability>,
    /// Whether this is an iBGP or eBGP session.
    ///
    /// `Internal` when `peer_as == local_as`; `External` otherwise.
    /// Used by the RIB layer for best-path step 7 and iBGP split horizon.
    pub peer_type: PeerType,
    /// Local TCP address for this session (RFC 4271 §5.1.3 `NEXT_HOP` source).
    ///
    /// Set by the transport layer from `TcpStream::local_addr()` at connect
    /// time. `None` for injected (test) transports that bypass real TCP.
    /// Carries the full address family (v4 or v6, matching the session's own
    /// transport) — the daemon decides how to use it per address family.
    pub local_addr: Option<IpAddr>,
    /// Where to queue the UPDATEs to send on this session, and only this one.
    ///
    /// Set by the transport layer, like `local_addr`; `None` from the FSM
    /// itself and from test doubles that have no queue. See [`UpdateSender`].
    pub updates: Option<UpdateSender>,
}

/// The sending end of one session's outbound UPDATE queue.
///
/// Each time a session reaches Established the transport layer makes a new
/// queue and hands its sender out with [`SessionInfo`]. It closes the queue
/// when that session leaves Established, discarding what was still queued.
/// So an UPDATE built for one session is never written on another (RFC 4271
/// §3.1: closing the connection "implicitly removes all routes the pair of
/// speakers had advertised to each other from service", so what the next
/// session's peer holds starts from nothing), and a sender can tell the two
/// ways a send can fail apart:
///
/// - [`TrySendError::Full`](tokio::sync::mpsc::error::TrySendError::Full): the
///   session is up and its queue has no room yet. Wait for room.
/// - [`TrySendError::Closed`](tokio::sync::mpsc::error::TrySendError::Closed):
///   the session has ended. Whatever was meant for it is moot.
///
/// Compares equal to another sender of the same queue.
#[derive(Debug, Clone)]
pub struct UpdateSender(pub tokio::sync::mpsc::Sender<UpdateMessage>);

impl PartialEq for UpdateSender {
    fn eq(&self, other: &Self) -> bool {
        self.0.same_channel(&other.0)
    }
}

// ── States ────────────────────────────────────────────────────────────────────

/// The six BGP FSM states (RFC 4271 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

// ── FSM ───────────────────────────────────────────────────────────────────────

/// BGP session finite state machine.
///
/// # Usage
///
/// ```rust
/// use std::net::Ipv4Addr;
/// use ironbgp_session::fsm::{Fsm, FsmConfig, FsmInput, SendHoldTime, State};
///
/// let fsm = Fsm::new(FsmConfig {
///     local_as: 65001,
///     local_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
///     hold_time: 90,
///     capabilities: vec![],
///     required_capabilities: vec![],
///     peer_as: Some(65002),
///     confederation_member: false,
///     public_as: 65001,
///     send_hold_time: SendHoldTime::RECOMMENDED,
/// });
/// assert_eq!(fsm.state(), State::Idle);
/// ```
pub struct Fsm {
    state: State,
    config: FsmConfig,
    /// Peer OPEN stored when we validate it in [`State::OpenSent`].
    peer_open: Option<OpenMessage>,
    /// Negotiated hold time, set on entry to [`State::OpenConfirm`].
    negotiated_hold_time: u16,
    /// Whether the `SendHoldTimer` was started and not yet stopped.
    send_hold_running: bool,
    /// Replaces `config.capabilities` in every OPEN sent after the session
    /// has first reached [`State::Established`].
    reconnect_capabilities: Option<Vec<Capability>>,
    /// Whether this session has ever reached [`State::Established`].
    has_been_established: bool,
    /// What the last session to reach [`State::Established`] negotiated about
    /// Graceful Restart. Kept after it ends: RFC 8538 §2, new Graceful Restart
    /// parameters "apply once the session has transitioned into ESTABLISHED
    /// state".
    last_established: Negotiated,
}

/// See [`Fsm`]'s `last_established`.
#[derive(Debug, Clone, Copy, Default)]
struct Negotiated {
    /// Both speakers set the RFC 8538 "N" bit.
    n_bit_exchanged: bool,
    /// The peer would keep our routes if the connection failed
    /// ([`retains_on_tcp_failure`]).
    retains_on_tcp_failure: bool,
}

impl Fsm {
    /// Create a new FSM in [`State::Idle`].
    #[must_use]
    pub fn new(config: FsmConfig) -> Self {
        Self {
            state: State::Idle,
            config,
            peer_open: None,
            negotiated_hold_time: 0,
            send_hold_running: false,
            reconnect_capabilities: None,
            has_been_established: false,
            last_established: Negotiated::default(),
        }
    }

    /// Current FSM state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Set the capabilities to advertise once the session has been
    /// Established. The OPEN of the current session, and what it negotiated,
    /// are not affected.
    pub(crate) fn set_reconnect_capabilities(&mut self, caps: Vec<Capability>) {
        self.reconnect_capabilities = Some(caps);
    }

    /// The capability set of the current OPEN, or of the next one before it is
    /// sent. [`SessionConfig::capabilities`](crate::transport::SessionConfig)
    /// is only where it starts.
    pub(crate) fn local_capabilities(&self) -> &[crate::message::Capability] {
        &self.config.capabilities
    }

    /// BGP Identifier received in the peer's OPEN message.
    ///
    /// `None` until the peer's OPEN has been validated (i.e., before
    /// [`State::OpenConfirm`]).  Used by the transport layer to resolve RFC
    /// 4271 §6.8 connection collisions.
    #[must_use]
    pub fn peer_bgp_id(&self) -> Option<Ipv4Addr> {
        self.peer_open.as_ref().map(|o| o.bgp_id)
    }

    /// The AS numbers, ours and the peer's, that RFC 6286 §2.3 compares when a
    /// collision is between equal BGP Identifiers: "the connection initiated by
    /// the BGP speaker with the larger AS number is preserved." §2.3: "This
    /// extension covers cases in which the 4-octet AS numbers are involved".
    ///
    /// Each side's AS is the one its OPEN on this session carries, so both
    /// speakers compare the same pair. RFC 6793 §4.1: when both OPENs carry the
    /// four-octet AS capability, a speaker "MUST use the AS number encoded in
    /// the Capability Value field ... in lieu of the "My Autonomous System"
    /// field". Otherwise both `my_as` fields are compared; §4.2.1 allows such
    /// a peering "only if the NEW BGP speaker has a two-octet AS number".
    ///
    /// Of several four-octet AS capabilities in `peer`, the first counts: the
    /// one [`Fsm::validate_open`] checked against the expected peer AS.
    pub(crate) fn collision_as_numbers(&self, peer: &OpenMessage) -> (u32, u32) {
        match (
            four_octet_as(&self.config.capabilities),
            four_octet_as(&peer.capabilities),
        ) {
            (Some(ours), Some(theirs)) => (ours, theirs),
            _ => (
                u32::from(u16::try_from(self.config.public_as).unwrap_or(AS_TRANS)),
                u32::from(peer.my_as),
            ),
        }
    }

    /// The form `notification` takes when it ends the session for good: a
    /// Cease / Hard Reset carrying it if both speakers set the RFC 8538 "N" bit
    /// on the last established session, and unchanged otherwise.
    ///
    /// RFC 8538 §3.1: "When the "N" bit has been exchanged, a Hard Reset
    /// message is used to indicate to the peer that the session is to be fully
    /// terminated." §4: "A BGP speaker SHOULD NOT send a Hard Reset to a peer
    /// from which it has not received the "N" bit."
    pub(crate) fn hard_reset_if_negotiated(
        &self,
        notification: NotificationMessage,
    ) -> NotificationMessage {
        let already = notification.error == NotificationError::Cease(CeaseError::HardReset);
        if self.last_established.n_bit_exchanged && !already {
            notification.into_hard_reset()
        } else {
            notification
        }
    }

    /// How to stop the session for a planned restart, so that the peer keeps
    /// our routes as stale where the RFCs let it: the input that stops it.
    ///
    /// Decided by the last session to reach Established, as
    /// [`Self::hard_reset_if_negotiated`] is:
    ///
    /// - both speakers set the RFC 8538 "N" bit: `notification`, as
    ///   [`FsmInput::NotificationToSend`]. It is not a Hard Reset, so it is
    ///   "Graceful" (§3), and the peer "MUST follow the rules for the Receiving
    ///   Speaker" (§4);
    /// - no "N", and the peer would retain our routes on a TCP failure
    ///   (Graceful Restart negotiated, with families in ours; see
    ///   [`retains_on_tcp_failure`]): [`FsmInput::CloseWithoutNotification`].
    ///   A NOTIFICATION would make it flush: RFC 4724 §4, "the normal BGP
    ///   procedures MUST be followed when the TCP session terminates due to the
    ///   sending or receiving of a BGP NOTIFICATION message";
    /// - otherwise, or before any session has been established: `notification`.
    ///   Nothing would keep the routes, and RFC 4486 §4's Cease is owed.
    #[must_use]
    pub(crate) fn stop_for_restart(&self, notification: NotificationMessage) -> FsmInput {
        let Negotiated {
            n_bit_exchanged,
            retains_on_tcp_failure,
        } = self.last_established;
        if retains_on_tcp_failure && !n_bit_exchanged {
            FsmInput::CloseWithoutNotification
        } else {
            FsmInput::NotificationToSend(notification)
        }
    }

    /// The OPEN sent on the current connection, while waiting for the peer's
    /// OPEN or KEEPALIVE ([`State::OpenSent`] or [`State::OpenConfirm`]).
    /// `None` in every other state.
    ///
    /// The transport sends this same OPEN on a second connection it tracks
    /// for RFC 4271 §6.8 collision detection. If that connection is adopted,
    /// [`FsmInput::TcpConnected`] builds the same message again, because the
    /// capability set was fixed when this OPEN was built.
    #[must_use]
    pub(crate) fn current_open(&self) -> Option<OpenMessage> {
        if !matches!(self.state, State::OpenSent | State::OpenConfirm) {
            return None;
        }
        local_speaker_as(&self.config)
            .ok()
            .map(|public_as| self.make_open(public_as))
    }

    /// Whether the peer advertised the Graceful Restart capability in its OPEN.
    ///
    /// `false` before the peer's OPEN has been validated. Used by the
    /// transport layer to apply RFC 4724 §4.2's Established-state collision
    /// override instead of RFC 4271 §6.8's default (reject) behavior.
    #[must_use]
    pub fn peer_has_graceful_restart(&self) -> bool {
        self.peer_open.as_ref().is_some_and(|o| {
            o.capabilities
                .iter()
                .any(|c| matches!(c, Capability::GracefulRestart { .. }))
        })
    }

    /// Feed one input event, advance the FSM, and return the ordered list of
    /// actions to execute.
    pub fn process(&mut self, input: FsmInput) -> Vec<FsmOutput> {
        // A raw `MalformedUpdate` message is the same event as the classified
        // input; normalise so no state handler can mistake it for an
        // "unexpected message type".
        let input = match input {
            FsmInput::MessageReceived(BgpMessage::MalformedUpdate(m)) => {
                FsmInput::MalformedUpdate(UpdateRecovery::classify(m))
            }
            other => other,
        };
        let mut outputs = match self.state {
            State::Idle => self.on_idle(&input),
            State::Connect => self.on_connect(&input),
            State::Active => self.on_active(&input),
            State::OpenSent => self.on_open_sent(input),
            State::OpenConfirm => self.on_open_confirm(&input),
            State::Established => self.on_established(input),
        };
        // RFC 9687 §4.3: "The SendHoldTimer is stopped following any
        // transition out of the Established state". First, so that sending the
        // NOTIFICATION of that transition does not restart it.
        if self.state != State::Established && std::mem::take(&mut self.send_hold_running) {
            outputs.insert(0, FsmOutput::StopSendHoldTimer);
        }
        outputs
    }

    // ── Per-state handlers ────────────────────────────────────────────────────

    fn on_idle(&mut self, input: &FsmInput) -> Vec<FsmOutput> {
        match input {
            // RFC 4271 §8.2.2 Idle: "In response to a ManualStart event (Event
            // 1) or an AutomaticStart event (Event 3), the local system: ...
            // starts the ConnectRetryTimer with the initial value, initiates
            // a TCP connection to the other BGP peer, listens for a
            // connection that may be initiated by the remote BGP peer, and
            // changes its state to Connect." `IdleHoldTimer_Expires` (Event
            // 13) ends the hold that delayed the AutomaticStart.
            FsmInput::ManualStart | FsmInput::IdleHoldTimerExpired => {
                // RFC 7607 §2: "A router MUST NOT initiate a connection
                // claiming to be AS 0."
                if let Err(e) = local_speaker_as(&self.config) {
                    tracing::error!("not starting the BGP session: {e}");
                    return vec![];
                }
                self.state = State::Connect;
                vec![
                    FsmOutput::StopIdleHoldTimer,
                    FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
                    FsmOutput::InitiateTcpConnect,
                ]
            }
            // RFC 4271 §8.2.2 Idle: "In response to a
            // ManualStart_with_PassiveTcpEstablishment event (Event 4) or
            // AutomaticStart_with_PassiveTcpEstablishment event (Event 5), the
            // local system: initializes all BGP resources, sets the
            // ConnectRetryCounter to zero, starts the ConnectRetryTimer with
            // the initial value, listens for a connection that may be
            // initiated by the remote peer, and changes its state to Active."
            // It replaces any restart the IdleHoldTimer was holding back.
            FsmInput::AutomaticStartPassive => {
                if let Err(e) = local_speaker_as(&self.config) {
                    tracing::error!("not starting the BGP session: {e}");
                    return vec![];
                }
                self.state = State::Active;
                vec![
                    FsmOutput::StopIdleHoldTimer,
                    FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
                ]
            }
            // An automatic restart may be pending here (the IdleHoldTimer
            // started on the way into Idle). An operator stop cancels it:
            // only `ManualStart` brings the session back.
            FsmInput::ManualStop
            | FsmInput::NotificationToSend(_)
            | FsmInput::CloseWithoutNotification => {
                vec![FsmOutput::StopIdleHoldTimer]
            }
            // Including `ConnectRetryTimerExpired` (Event 9): "Any other
            // event (Events 9-12, 15-28) received in the Idle state does not
            // cause change in the state of the local system."
            _ => vec![],
        }
    }

    fn on_connect(&mut self, input: &FsmInput) -> Vec<FsmOutput> {
        match input {
            FsmInput::TcpConnected => self.do_tcp_connected(),
            FsmInput::TcpFailed => {
                self.state = State::Active;
                vec![FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL)]
            }
            FsmInput::ConnectRetryTimerExpired => vec![
                FsmOutput::InitiateTcpConnect,
                FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
            ],
            // No NOTIFICATION is sent before an OPEN, so the two stops are one.
            FsmInput::ManualStop
            | FsmInput::NotificationToSend(_)
            | FsmInput::CloseWithoutNotification => self.do_stop_pre_open(),
            // RFC 4271 §8.2.2 Connect: "In response to any other events
            // (Events 8, 10-11, 13, 19, 23, 25-28)": stop the
            // ConnectRetryTimer, drop the TCP connection, → Idle. No
            // NOTIFICATION is listed. Events 27 (UpdateMsg) and 28
            // (UpdateMsgErr) are handled here for every recovery outcome.
            // Events 21 and 22 too: no NOTIFICATION without
            // `SendNOTIFICATIONwithoutOPEN`.
            FsmInput::MessageReceived(BgpMessage::Update(_))
            | FsmInput::MalformedUpdate(_)
            | FsmInput::DecodeFailed(_) => self.drop_and_restart_pre_open(),
            _ => vec![],
        }
    }

    fn on_active(&mut self, input: &FsmInput) -> Vec<FsmOutput> {
        match input {
            FsmInput::TcpConnected => self.do_tcp_connected(),
            FsmInput::ConnectRetryTimerExpired => {
                self.state = State::Connect;
                vec![
                    FsmOutput::InitiateTcpConnect,
                    FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
                ]
            }
            // No NOTIFICATION is sent before an OPEN, so the two stops are one.
            FsmInput::ManualStop
            | FsmInput::NotificationToSend(_)
            | FsmInput::CloseWithoutNotification => self.do_stop_pre_open(),
            // RFC 4271 §8.2.2 Active: "In response to any other event
            // (Events 8, 10-11, 13, 19, 23, 25-28)" — as Connect above.
            FsmInput::MessageReceived(BgpMessage::Update(_))
            | FsmInput::MalformedUpdate(_)
            | FsmInput::DecodeFailed(_) => self.drop_and_restart_pre_open(),
            _ => vec![],
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_open_sent(&mut self, input: FsmInput) -> Vec<FsmOutput> {
        match input {
            FsmInput::MessageReceived(BgpMessage::Open(peer_open)) => {
                match self.validate_open(&peer_open) {
                    Ok(negotiated) => {
                        self.negotiated_hold_time = negotiated;
                        self.peer_open = Some(peer_open);
                        self.state = State::OpenConfirm;
                        let mut out = vec![FsmOutput::SendMessage(BgpMessage::Keepalive)];
                        push_timer_actions(&mut out, negotiated);
                        out
                    }
                    Err((error, data)) => {
                        self.state = State::Idle;
                        let restart = restarts_after_rejecting_open(&error);
                        let mut out = vec![
                            FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                                error,
                                data,
                            })),
                            FsmOutput::StopHoldTimer,
                            FsmOutput::CloseTcpConnection,
                        ];
                        if restart {
                            out.push(FsmOutput::StartIdleHoldTimer);
                        }
                        out
                    }
                }
            }
            // RFC 4271 §8.2.2 OpenSent, Event 24 (NotifMsgVerErr): "sets the
            // ConnectRetryTimer to zero, releases all BGP resources, drops
            // the TCP connection, and changes its state to Idle" — no
            // NOTIFICATION. Any other NOTIFICATION is Event 25 (NotifMsg),
            // which OpenSent lists among "any other event (Events 9, 11-13,
            // 20, 25-28)": it "sends the NOTIFICATION with the Error Code
            // Finite State Machine Error", RFC 6608 §4 subcode 1, Data the
            // type of the unexpected message (3). Unlike OpenConfirm and
            // Established, which close silently on Event 25. §6.4 only bars
            // reporting an error *in* the received NOTIFICATION; a malformed
            // one is `DecodeFailed` and gets nothing (`reply_in_open_sent`).
            FsmInput::MessageReceived(BgpMessage::Notification(n)) if is_version_error(&n) => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            FsmInput::TcpFailed => {
                self.state = State::Active;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
                ]
            }
            FsmInput::DecodeFailed(failure) => {
                self.state = State::Idle;
                let mut out: Vec<FsmOutput> = failure
                    .reply_in_open_sent()
                    .map(send_notification)
                    .into_iter()
                    .collect();
                out.extend([
                    FsmOutput::StopHoldTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]);
                out
            }
            FsmInput::HoldTimerExpired => {
                self.state = State::Idle;
                vec![
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::HoldTimerExpired,
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            FsmInput::ManualStop => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // As below, without the NOTIFICATION.
            FsmInput::CloseWithoutNotification => {
                self.state = State::Idle;
                vec![FsmOutput::StopHoldTimer, FsmOutput::CloseTcpConnection]
            }
            // RFC 4271 §8.2.2 OpenSent, Events 2 and 8: "sends the
            // NOTIFICATION with a Cease", drops the connection, Idle.
            FsmInput::NotificationToSend(msg) => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(msg)),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // RFC 4271 §8.2.2, OpenSent/Event 19: "If this connection is to
            // be dropped due to connection collision, the local system
            // sends a NOTIFICATION with a Cease" (subcode Connection
            // Collision Resolution, RFC 4486 §4 subcode 7 — the same
            // CeaseError variant this codebase already round-trips).
            // Transition to Active so the next TcpConnected is valid.
            FsmInput::CollisionDetected => {
                self.peer_open = None;
                self.state = State::Active;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::Cease(CeaseError::ConnectionCollisionResolution),
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // Any other message type in OpenSent is unexpected (RFC 4271 §6.5
            // subcode 1). This includes UPDATE (Event 27) and *any* malformed
            // UPDATE (Event 28 or a recovered one): §8.2.2 OpenSent, "In
            // response to any other event (Events 9, 11-13, 20, 25-28), the
            // local system: sends the NOTIFICATION with the Error Code
            // Finite State Machine Error" — RFC 7606 recovery never applies
            // before Established.
            unexpected @ (FsmInput::MessageReceived(_) | FsmInput::MalformedUpdate(_)) => {
                self.state = State::Idle;
                vec![
                    fsm_error(NotificationError::FsmErrorOpenSent, &unexpected),
                    FsmOutput::StopHoldTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            _ => vec![],
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_open_confirm(&mut self, input: &FsmInput) -> Vec<FsmOutput> {
        match input {
            FsmInput::MessageReceived(BgpMessage::Keepalive) => {
                let Some(info) = self.build_session_info() else {
                    // peer_open is None in OpenConfirm — this is a programming error,
                    // not a protocol event. Reset cleanly rather than panic so the
                    // daemon stays up and the peer can retry.
                    tracing::error!("peer_open missing in OpenConfirm; resetting session to Idle");
                    self.state = State::Idle;
                    return vec![
                        FsmOutput::StopHoldTimer,
                        FsmOutput::StopKeepaliveTimer,
                        FsmOutput::CloseTcpConnection,
                        FsmOutput::StartIdleHoldTimer,
                    ];
                };
                self.state = State::Established;
                self.has_been_established = true;
                self.last_established = Negotiated {
                    n_bit_exchanged: sets_n_bit(&self.config.capabilities)
                        && sets_n_bit(&info.peer_capabilities),
                    retains_on_tcp_failure: retains_on_tcp_failure(
                        &self.config.capabilities,
                        &info.peer_capabilities,
                    ),
                };
                let mut out = vec![FsmOutput::SessionEstablished(info)];
                if self.negotiated_hold_time > 0 {
                    let ht = hold_duration(self.negotiated_hold_time);
                    let ka = keepalive_interval(self.negotiated_hold_time);
                    out.push(FsmOutput::StartHoldTimer(ht));
                    out.push(FsmOutput::StartKeepaliveTimer(ka));
                }
                // RFC 9687 §4.3, OpenConfirm/Event 26: "starts the
                // SendHoldTimer if the SendHoldTime is non-zero".
                if let Some(value) = self
                    .config
                    .send_hold_time
                    .resolve(self.negotiated_hold_time)
                {
                    self.send_hold_running = true;
                    out.push(FsmOutput::StartSendHoldTimer(value));
                }
                out
            }
            // No `SessionTerminated`: this connection never reached
            // Established, so no BGP session ended, as with every other
            // failure before Established. Routes a consumer retains from an
            // earlier session for Graceful Restart are bounded by RFC 4724
            // §4.2's "If the session does not get re-established within the
            // "Restart Time"", and a failed handshake re-establishes nothing
            // (issue #218).
            FsmInput::MessageReceived(BgpMessage::Notification(_)) | FsmInput::TcpFailed => {
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            FsmInput::DecodeFailed(failure) => {
                let reply = match failure.class() {
                    DecodeFailureClass::Header(n) | DecodeFailureClass::Open(n) => Some(n.clone()),
                    DecodeFailureClass::Update(_) => Some(NotificationMessage {
                        error: NotificationError::FsmErrorOpenConfirm,
                        data: vec![MessageType::Update as u8],
                    }),
                    DecodeFailureClass::Notification(_) => None,
                };
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Idle;
                let mut out: Vec<FsmOutput> = reply.map(send_notification).into_iter().collect();
                out.extend([
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]);
                out
            }
            FsmInput::KeepaliveTimerExpired => {
                let mut out = vec![FsmOutput::SendMessage(BgpMessage::Keepalive)];
                if self.negotiated_hold_time > 0 {
                    out.push(FsmOutput::StartKeepaliveTimer(keepalive_interval(
                        self.negotiated_hold_time,
                    )));
                }
                out
            }
            FsmInput::HoldTimerExpired => {
                self.state = State::Idle;
                vec![
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::HoldTimerExpired,
                        data: vec![],
                    })),
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            FsmInput::ManualStop => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // As below, without the NOTIFICATION.
            FsmInput::CloseWithoutNotification => {
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // As OpenSent: send the NOTIFICATION, drop the connection, Idle.
            FsmInput::NotificationToSend(msg) => {
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(msg.clone())),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // RFC 4271 §8.2.2, OpenConfirm/Event 23 (OpenCollisionDump):
            // "the local system: sends a NOTIFICATION with a Cease... drops
            // the TCP connection... changes its state to Idle" — this FSM
            // returns to Active (not Idle) per this project's collision
            // model (see the OpenSent arm above), but the NOTIFICATION is
            // required regardless of the resulting state.
            FsmInput::CollisionDetected => {
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Active;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::Cease(CeaseError::ConnectionCollisionResolution),
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                ]
            }
            // Any other message type in OpenConfirm is unexpected (RFC 4271
            // §6.5 subcode 2), including every malformed UPDATE: §8.2.2
            // OpenConfirm, "In response to any other event (Events 9, 12-13,
            // 20, 27-28), the local system: sends a NOTIFICATION with a code
            // of Finite State Machine Error".
            unexpected @ (FsmInput::MessageReceived(_) | FsmInput::MalformedUpdate(_)) => {
                self.state = State::Idle;
                vec![
                    fsm_error(NotificationError::FsmErrorOpenConfirm, unexpected),
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            _ => vec![],
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_established(&mut self, input: FsmInput) -> Vec<FsmOutput> {
        match input {
            FsmInput::MessageReceived(BgpMessage::Keepalive) => self.reset_hold_if_active(),
            FsmInput::MessageReceived(BgpMessage::Update(update)) => self.accept_update(update),
            // RFC 7606 recovery is applied *here, and only here*, after the
            // state machine has established that an UPDATE is permitted.
            FsmInput::MalformedUpdate(recovery) => match recovery.into_outcome() {
                // RFC 4271 §8.2.2 Established, Event 28 (UpdateMsgErr).
                Outcome::SessionReset(notif) => self.notify_and_restart(notif),
                // RFC 7606 §2: the recovered UPDATE is processed as an
                // ordinary Event 27 UPDATE — including the HoldTimer restart.
                Outcome::TreatAsWithdraw(update) | Outcome::AttributeDiscard(update) => {
                    self.accept_update(update)
                }
            },
            FsmInput::MessageReceived(BgpMessage::Notification(_)) | FsmInput::TcpFailed => {
                self.end_without_notification()
            }
            FsmInput::DecodeFailed(failure) => match failure.class() {
                DecodeFailureClass::Header(n) | DecodeFailureClass::Update(n) => {
                    self.notify_and_restart(n.clone())
                }
                // As for a well-formed OPEN here: Event 22 draws an FSM Error.
                DecodeFailureClass::Open(_) => self.notify_and_restart(NotificationMessage {
                    error: NotificationError::FsmErrorEstablished,
                    data: vec![MessageType::Open as u8],
                }),
                DecodeFailureClass::Notification(_) => self.end_without_notification(),
            },
            FsmInput::KeepaliveTimerExpired => {
                let mut out = vec![FsmOutput::SendMessage(BgpMessage::Keepalive)];
                if self.negotiated_hold_time > 0 {
                    out.push(FsmOutput::StartKeepaliveTimer(keepalive_interval(
                        self.negotiated_hold_time,
                    )));
                }
                out
            }
            FsmInput::HoldTimerExpired => {
                self.state = State::Idle;
                vec![
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::HoldTimerExpired,
                        data: vec![],
                    })),
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            // RFC 9687 §4.3, Established/Event 29: optionally send the
            // NOTIFICATION "if the local system can determine that doing so
            // will not delay" the teardown (the transport does not wait for
            // it), release resources, drop the connection, go to Idle. As for
            // Hold Timer expiry, restarting later is local policy.
            FsmInput::SendHoldTimerExpired => self.notify_and_restart(NotificationMessage {
                error: NotificationError::SendHoldTimerExpired,
                data: vec![],
            }),
            FsmInput::ManualStop => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
                        error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                        data: vec![],
                    })),
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                ]
            }
            // RFC 2918 §4: "A BGP speaker may send a ROUTE-REFRESH message to
            // its peer only if it has received the Route Refresh Capability
            // from its peer." So whether one is allowed here depends on our
            // OPEN alone; without it, the arm below sends an FSM Error.
            FsmInput::MessageReceived(BgpMessage::RouteRefresh(request))
                if self.config.capabilities.contains(&Capability::RouteRefresh) =>
            {
                self.on_route_refresh(&request)
            }
            // Any other unexpected message type in Established (RFC 4271 §6.5 subcode 3).
            unexpected @ FsmInput::MessageReceived(_) => {
                self.state = State::Idle;
                vec![
                    fsm_error(NotificationError::FsmErrorEstablished, &unexpected),
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                    FsmOutput::StartIdleHoldTimer,
                ]
            }
            // RFC 4724 §4.2 (modifies RFC 4271 §8.2.2 Established): when the
            // peer has advertised the Graceful Restart Capability, a new
            // incoming TCP connection is treated as proof the old one died
            // even though we never observed its failure. "Acting accordingly"
            // means: "the previous TCP session MUST be closed, and the new
            // one retained... no NOTIFICATION message should be sent -- the
            // previous TCP session is simply closed." State goes to Connect
            // (not Idle) so the caller can immediately adopt the incoming
            // connection as if it were a fresh outbound one.
            //
            // The transport layer only sends this input here when
            // `peer_has_graceful_restart()` is true — a non-GR peer keeps the
            // plain RFC 4271 §6.8 behavior of rejecting the duplicate
            // incoming connection outright.
            FsmInput::CollisionDetected => {
                self.peer_open = None;
                self.negotiated_hold_time = 0;
                self.state = State::Connect;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                    FsmOutput::StartConnectRetryTimer(CONNECT_RETRY_INTERVAL),
                ]
            }
            // Stop with a specific NOTIFICATION (peer removal, or a limit the
            // caller holds the session down for) — no automatic reconnect.
            FsmInput::NotificationToSend(msg) => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::SendMessage(BgpMessage::Notification(msg)),
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                ]
            }
            // As above, without the NOTIFICATION: the peer sees a TCP failure
            // (Event 18) and, with our Graceful Restart capability, retains
            // our routes (RFC 4724 §4.2, §5). No automatic reconnect.
            FsmInput::CloseWithoutNotification => {
                self.state = State::Idle;
                vec![
                    FsmOutput::StopHoldTimer,
                    FsmOutput::StopKeepaliveTimer,
                    FsmOutput::CloseTcpConnection,
                    FsmOutput::SessionTerminated,
                ]
            }
            // The local system's own teardown (Event 8, or an Event 28 the
            // caller detected) — unlike the three arms above, reconnect.
            FsmInput::AutomaticStop(msg) => self.notify_and_restart(msg),
            _ => vec![],
        }
    }

    // ── Shared sub-routines ────────────────────────────────────────────────────

    /// RFC 4271 §8.2.2 Established, Event 27 (UpdateMsg): "processes the
    /// message, restarts its `HoldTimer`, if the negotiated `HoldTime` value is
    /// non-zero, and remains in the Established state."
    fn accept_update(&self, update: UpdateMessage) -> Vec<FsmOutput> {
        let mut out = self.reset_hold_if_active();
        out.push(FsmOutput::RouteUpdate(update));
        out
    }

    /// Send `notif`, drop the connection, go to Idle and schedule a restart.
    ///
    /// RFC 4271 §8.2.2 Established, Event 28 (UpdateMsgErr): "sends a
    /// NOTIFICATION message with an Update error, ... deletes all routes
    /// associated with this connection, ... drops the TCP connection, ...
    /// changes its state to Idle." `AutomaticStop` (Event 8) does the same with
    /// a Cease. The `IdleHoldTimer` started here is this implementation's
    /// automatic restart; the RFC leaves its timing to local policy.
    fn notify_and_restart(&mut self, notif: NotificationMessage) -> Vec<FsmOutput> {
        self.state = State::Idle;
        vec![
            FsmOutput::StopHoldTimer,
            FsmOutput::StopKeepaliveTimer,
            FsmOutput::SendMessage(BgpMessage::Notification(notif)),
            FsmOutput::CloseTcpConnection,
            FsmOutput::SessionTerminated,
            FsmOutput::StartIdleHoldTimer,
        ]
    }

    /// The Established session is over and nothing is to be sent: the peer
    /// sent a NOTIFICATION, or the connection failed (RFC 4271 §8.2.2
    /// Established, Events 18, 24 and 25).
    fn end_without_notification(&mut self) -> Vec<FsmOutput> {
        self.peer_open = None;
        self.negotiated_hold_time = 0;
        self.state = State::Idle;
        vec![
            FsmOutput::StopHoldTimer,
            FsmOutput::StopKeepaliveTimer,
            FsmOutput::CloseTcpConnection,
            FsmOutput::SessionTerminated,
            FsmOutput::StartIdleHoldTimer,
        ]
    }

    /// [`FsmInput::TcpConnected`] from Connect or Active: send OPEN, enter [`State::OpenSent`].
    fn do_tcp_connected(&mut self) -> Vec<FsmOutput> {
        if self.has_been_established
            && let Some(caps) = &self.reconnect_capabilities
        {
            self.config.capabilities.clone_from(caps);
        }
        // Checked again here: the capability set can differ between
        // connection attempts.
        let public_as = match local_speaker_as(&self.config) {
            Ok(public_as) => public_as,
            Err(e) => {
                tracing::error!("not sending OPEN: {e}");
                return self.do_stop_pre_open();
            }
        };
        let open = self.make_open(public_as);
        self.state = State::OpenSent;
        vec![
            FsmOutput::StopConnectRetryTimer,
            FsmOutput::SendMessage(BgpMessage::Open(open)),
            FsmOutput::StartHoldTimer(OPEN_HOLD_TIMER),
        ]
    }

    /// RFC 4271 §8.2.2 Connect and Active, "any other events": "if the
    /// `ConnectRetryTimer` is running, stops and resets the `ConnectRetryTimer`
    /// (sets to zero)", drop the TCP connection, go to Idle, and start again
    /// after the `IdleHoldTimer`.
    fn drop_and_restart_pre_open(&mut self) -> Vec<FsmOutput> {
        self.state = State::Idle;
        vec![
            FsmOutput::StopConnectRetryTimer,
            FsmOutput::CloseTcpConnection,
            FsmOutput::StartIdleHoldTimer,
        ]
    }

    /// Go to Idle from Connect or Active with no restart: the caller stopped
    /// the session, or the local identity cannot be used.
    fn do_stop_pre_open(&mut self) -> Vec<FsmOutput> {
        self.state = State::Idle;
        vec![
            FsmOutput::StopConnectRetryTimer,
            FsmOutput::CloseTcpConnection,
        ]
    }

    /// Restart the hold timer if the negotiated hold time is non-zero.
    fn reset_hold_if_active(&self) -> Vec<FsmOutput> {
        if self.negotiated_hold_time > 0 {
            vec![FsmOutput::StartHoldTimer(hold_duration(
                self.negotiated_hold_time,
            ))]
        } else {
            vec![]
        }
    }

    /// Build the OPEN message we send to the peer.
    fn make_open(&self, public_as: SpeakerAsn) -> OpenMessage {
        // RFC 5065 §4: advertise `public_as` (the Confederation Identifier for
        // `External` peers, the Member-AS Number otherwise), not `local_as`
        // directly — see `FsmConfig::public_as`.
        let my_as = u16::try_from(public_as.as_u32()).unwrap_or(AS_TRANS);
        OpenMessage {
            version: 4,
            my_as,
            hold_time: self.config.hold_time,
            bgp_id: self.config.local_bgp_id,
            capabilities: self.config.capabilities.clone(),
        }
    }

    /// Validate a received OPEN, returning the negotiated hold time on success.
    /// Validates the peer's OPEN message. Returns the negotiated hold time on
    /// success, or `(error, data)` where `data` is the NOTIFICATION payload.
    pub(crate) fn validate_open(
        &self,
        peer: &OpenMessage,
    ) -> Result<u16, (NotificationError, Vec<u8>)> {
        // RFC 4271 §6.2: the Data field is "the largest, locally-supported
        // version number less than the version the remote BGP peer bid", or
        // the smallest supported if that is greater. Only 4 is supported. The
        // decoder refuses such an OPEN first; this is for one built directly.
        if peer.version != 4 {
            return Err((
                NotificationError::OpenMessage(OpenMsgError::UnsupportedVersionNumber),
                vec![0, 4],
            ));
        }

        // RFC 6286 §2.2 replaces RFC 4271 §6.2's "valid unicast IP host
        // address" rule: "If the BGP Identifier field of the OPEN message is
        // zero, or if it is the same as the BGP Identifier of the local BGP
        // speaker and the message is from an internal peer, then the Error
        // Subcode is set to "Bad BGP Identifier"." §2.1 makes the identifier
        // "a 4-octet, unsigned, non-zero integer", so a value that looks like
        // a multicast or broadcast address is valid. The internal-peer half is
        // below, once the peer's AS is known.
        if peer.bgp_id == Ipv4Addr::UNSPECIFIED {
            return Err((
                NotificationError::OpenMessage(OpenMsgError::BadBgpIdentifier),
                vec![],
            ));
        }

        // RFC 7607 §2: zero as the peer AS is Bad Peer AS, whether or not a
        // particular peer AS is expected.
        let bad_peer_as = || {
            (
                NotificationError::OpenMessage(OpenMsgError::BadPeerAs),
                vec![],
            )
        };
        let peer_as = peer_speaker_as(peer).map_err(|_| bad_peer_as())?.as_u32();

        // RFC 6286 §2.2, the internal-peer half (quoted above). §3: "In case of
        // BGP Confederation, the whole confederation is considered as one AS
        // for the purpose of supporting the AS-wide Unique BGP Identifier", so
        // a fellow Member-AS counts as internal here. An external peer may
        // share our identifier; §2.3 breaks the collision tie by AS number.
        let internal = peer_as == self.config.local_as || self.config.confederation_member;
        if internal && peer.bgp_id == self.config.local_bgp_id {
            return Err((
                NotificationError::OpenMessage(OpenMsgError::BadBgpIdentifier),
                vec![],
            ));
        }

        if let Some(expected) = self.config.peer_as
            && peer_as != expected
        {
            return Err(bad_peer_as());
        }

        // RFC 4271 §6.2: hold time values 1 and 2 are unacceptable.
        if peer.hold_time == 1 || peer.hold_time == 2 {
            return Err((
                NotificationError::OpenMessage(OpenMsgError::UnacceptableHoldTime),
                vec![],
            ));
        }

        // RFC 5492 §3: if we require a capability the peer did not advertise,
        // send NOTIFICATION code 2 subcode 7; §5: "The Data field in the
        // NOTIFICATION message MUST list the set of capabilities that causes
        // the speaker to send the message." A missing Role is reported below.
        let mut unsupported: Vec<Capability> = Vec::new();
        for required in &self.config.required_capabilities {
            if !required.is_met_by(&peer.capabilities)
                && let Some(capability) =
                    required.reported(&self.config.capabilities, self.config.public_as)
                && !unsupported.contains(&capability)
            {
                unsupported.push(capability);
            }
        }
        if !unsupported.is_empty() {
            let data = encode_unsupported_capabilities(&unsupported.iter().collect::<Vec<_>>());
            return Err((
                NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability),
                data,
            ));
        }

        // RFC 9234 §4.2: "If the BGP Role Capability is advertised, and one
        // is also received from the peer, the Roles MUST correspond to the
        // relationships in Table 2. If the Roles do not correspond, the BGP
        // speaker MUST reject the connection using the Role Mismatch
        // Notification." Under the non-strict default, a side that advertises
        // no Role is not a mismatch; only a pair outside Table 2 is.
        let local_role = self.config.capabilities.iter().find_map(|c| match c {
            Capability::Role(r) => Some(*r),
            _ => None,
        });
        // RFC 9234 §4.2: "If an eBGP speaker receives multiple but identical
        // BGP Role Capabilities with the same value in each, then the
        // speaker considers them to be a single BGP Role Capability and
        // proceeds [RFC5492]. If multiple BGP Role Capabilities are received
        // and not all of them have the same value, then the BGP speaker MUST
        // reject the connection using the Role Mismatch Notification."
        //
        // Every code-9 capability counts, including one whose value is
        // unassigned (5-255): it is still a BGP Role Capability. The rule
        // compares values, so it applies whether or not we advertise a Role,
        // and before the Table 2 check below.
        let received: Vec<u8> = peer
            .capabilities
            .iter()
            .filter_map(Capability::received_role_value)
            .collect();
        let peer_role = match received.split_first() {
            None => None,
            Some((&first, rest)) if rest.iter().all(|&r| r == first) => Some(first),
            Some(_) => return Err(role_mismatch("conflicting", local_role, &received)),
        };
        // RFC 9234 §4.2, strict mode: "the connection is rejected using the
        // Role Mismatch Notification" if no Role is received.
        if peer_role.is_none()
            && self
                .config
                .required_capabilities
                .contains(&RequiredCapability::Role)
        {
            return Err(role_mismatch("missing", local_role, &received));
        }
        // Table 2 lists only assigned Roles, so an unassigned received value
        // corresponds to none of ours.
        if let (Some(local), Some(peer_value)) = (local_role, peer_role) {
            match Role::from_wire_value(peer_value) {
                None => return Err(role_mismatch("unassigned", local_role, &received)),
                Some(peer) if !local.is_compatible_with(peer) => {
                    return Err(role_mismatch("pair", local_role, &received));
                }
                Some(_) => {}
            }
        }

        // If either side proposes 0, the result is 0 (timer disabled).
        let negotiated = if self.config.hold_time == 0 || peer.hold_time == 0 {
            0
        } else {
            self.config.hold_time.min(peer.hold_time)
        };

        Ok(negotiated)
    }

    /// Construct `SessionInfo` from the stored peer OPEN.
    fn build_session_info(&self) -> Option<SessionInfo> {
        let peer = self.peer_open.as_ref()?;
        let peer_as = resolve_as(peer);
        let peer_type = if peer_as == self.config.local_as {
            PeerType::Internal
        } else if self.config.confederation_member {
            PeerType::ConfedMember
        } else {
            PeerType::External
        };
        Some(SessionInfo {
            peer_as,
            peer_bgp_id: peer.bgp_id,
            hold_time: self.negotiated_hold_time,
            peer_capabilities: peer.capabilities.clone(),
            peer_type,
            local_addr: None,
            updates: None,
        })
    }
}

// ── Free helpers ──────────────────────────────────────────────────────────────

/// The Role Mismatch refusal (RFC 9234 §4.2, code 2 subcode 11), logged with
/// why: `reason` is `conflicting` (received values differ), `missing` (strict
/// mode, none received), `unassigned` (a value outside Table 1) or `pair` (a
/// pair outside Table 2). The line is in the session's span, which names the
/// peer; a refused peer is retried only after the Idle hold time, which backs
/// off, so the line repeats at most once per attempt.
fn role_mismatch(
    reason: &'static str,
    local: Option<Role>,
    received: &[u8],
) -> (NotificationError, Vec<u8>) {
    tracing::warn!(
        target: crate::transport::SESSION_LOG_TARGET,
        reason,
        local_role = local.map(Role::as_wire_value),
        received_roles = ?received,
        "BGP Role Mismatch: refusing the peer's OPEN (RFC 9234 section 4.2)"
    );
    (
        NotificationError::OpenMessage(OpenMsgError::RoleMismatch),
        vec![],
    )
}

/// Whether the session starts again by itself after rejecting the peer's OPEN
/// with `error`.
///
/// RFC 5492 §3, on terminating because the peer lacks a capability: "If
/// terminated, such peering SHOULD NOT be re-established automatically." No
/// other OPEN Message Error carries such a restriction.
fn restarts_after_rejecting_open(error: &NotificationError) -> bool {
    *error != NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability)
}

/// Encode a list of capabilities as NOTIFICATION data for Unsupported Capability
/// (RFC 5492 §5): "Each such capability is encoded in the same way as it
/// would be encoded in the OPEN message" — a full code(1) + length(1) + value
/// TLV, not merely the code. Reuses the OPEN message's own value encoder so
/// the two paths can't drift apart.
fn encode_unsupported_capabilities(caps: &[&Capability]) -> Vec<u8> {
    let mut data = Vec::new();
    for cap in caps {
        let value = encode_capability_value(cap);
        // A value its length octet cannot state is left out: a wrapped length
        // would garble every capability after it.
        let Ok(length) = u8::try_from(value.len()) else {
            continue;
        };
        data.push(cap.code());
        data.push(length);
        data.extend(value);
    }
    data
}

/// Extract the effective AS number from an OPEN message.
///
/// Prefers [`Capability::FourByteAsn`] (RFC 6793) over the two-byte `my_as`
/// field, which may carry `AS_TRANS` when the real ASN exceeds 16 bits.
fn resolve_as(open: &OpenMessage) -> u32 {
    four_octet_as(&open.capabilities).unwrap_or_else(|| u32::from(open.my_as))
}

/// The first [`Capability::FourByteAsn`] value among `capabilities`, the one
/// [`resolve_as`] uses.
fn four_octet_as(capabilities: &[Capability]) -> Option<u32> {
    capabilities.iter().find_map(|cap| match cap {
        Capability::FourByteAsn(n) => Some(*n),
        _ => None,
    })
}

/// The AS number the peer's OPEN claims, refusing AS 0 (RFC 7607 §2).
///
/// RFC 6793 §4.1 puts it in the [`Capability::FourByteAsn`] value "in lieu of"
/// `my_as`. Nothing says which of several differing instances counts, so a
/// zero in any of them is refused.
fn peer_speaker_as(open: &OpenMessage) -> Result<SpeakerAsn, ReservedAsZero> {
    if open.capabilities.contains(&Capability::FourByteAsn(0)) {
        return Err(ReservedAsZero);
    }
    SpeakerAsn::try_from(resolve_as(open))
}

/// The AS number to claim in our OPEN, or [`ReservedAsZero`] if any part of
/// the configured identity is AS 0: `local_as`, `public_as` or a
/// [`Capability::FourByteAsn`] value (RFC 7607 §2).
fn local_speaker_as(config: &FsmConfig) -> Result<SpeakerAsn, ReservedAsZero> {
    if config.capabilities.contains(&Capability::FourByteAsn(0)) {
        return Err(ReservedAsZero);
    }
    SpeakerAsn::try_from(config.local_as)?;
    SpeakerAsn::try_from(config.public_as)
}

/// A Finite State Machine Error NOTIFICATION for an unexpected message.
///
/// RFC 6608 §4: "The Data field is a 1-octet, unsigned integer that indicates
/// the type of the unexpected message." — for `OpenSent`, `OpenConfirm` and
/// `Established` alike. A malformed UPDATE is an UPDATE (type 2).
fn fsm_error(error: NotificationError, unexpected: &FsmInput) -> FsmOutput {
    let type_code = match unexpected {
        FsmInput::MessageReceived(m) => m.type_code(),
        FsmInput::MalformedUpdate(_) => 2,
        other => unreachable!("not a received message: {other:?}"),
    };
    FsmOutput::SendMessage(BgpMessage::Notification(NotificationMessage {
        error,
        data: vec![type_code],
    }))
}

/// RFC 4271 §8.1.5: Event 24 (`NotifMsgVerErr`) is a NOTIFICATION "with
/// \"version error\"" — OPEN Message Error, Unsupported Version Number
/// (§6.2); every other received NOTIFICATION is Event 25 (`NotifMsg`).
pub(crate) fn is_version_error(notification: &NotificationMessage) -> bool {
    notification.error == NotificationError::OpenMessage(OpenMsgError::UnsupportedVersionNumber)
}

fn send_notification(notification: NotificationMessage) -> FsmOutput {
    FsmOutput::SendMessage(BgpMessage::Notification(notification))
}

fn hold_duration(hold_time: u16) -> Duration {
    Duration::from_secs(u64::from(hold_time))
}

fn keepalive_interval(hold_time: u16) -> Duration {
    Duration::from_secs(u64::from(hold_time) / 3)
}

/// Append hold-timer and keepalive-timer start/stop actions based on the
/// negotiated hold time.
fn push_timer_actions(out: &mut Vec<FsmOutput>, negotiated: u16) {
    if negotiated > 0 {
        out.push(FsmOutput::StartHoldTimer(hold_duration(negotiated)));
        out.push(FsmOutput::StartKeepaliveTimer(keepalive_interval(
            negotiated,
        )));
    } else {
        out.push(FsmOutput::StopHoldTimer);
        out.push(FsmOutput::StopKeepaliveTimer);
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod decode_failure_tests;

#[cfg(test)]
mod hard_reset_tests;

#[cfg(test)]
mod stop_for_restart_tests;

#[cfg(test)]
mod reconnect_capabilities_tests;

#[cfg(test)]
mod prop_tests;

#[cfg(test)]
mod update_error_tests;

#[cfg(test)]
mod notification_received_tests;

#[cfg(test)]
mod send_hold_tests;

#[cfg(test)]
mod restart_tests;

#[cfg(test)]
mod route_refresh_tests;

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ironbgp_types::{AsPath, Asn, Nlri, Origin};

    use super::*;
    use crate::message::{PathAttribute, UpdateMessage};

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn default_config() -> FsmConfig {
        FsmConfig {
            local_as: 65001,
            local_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            hold_time: 90,
            capabilities: vec![Capability::FourByteAsn(65001)],
            required_capabilities: vec![],
            peer_as: Some(65002),
            confederation_member: false,
            public_as: 65001,
            send_hold_time: crate::fsm::SendHoldTime::default(),
        }
    }

    fn peer_open(as_: u32, hold_time: u16) -> BgpMessage {
        BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(as_).unwrap_or(AS_TRANS),
            hold_time,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourByteAsn(as_)],
        })
    }

    fn has_output(outputs: &[FsmOutput], pred: impl Fn(&FsmOutput) -> bool) -> bool {
        outputs.iter().any(pred)
    }

    fn find_send(outputs: &[FsmOutput]) -> Option<&BgpMessage> {
        outputs.iter().find_map(|o| {
            if let FsmOutput::SendMessage(m) = o {
                Some(m)
            } else {
                None
            }
        })
    }

    fn find_notification(outputs: &[FsmOutput]) -> Option<&NotificationMessage> {
        outputs.iter().find_map(|o| {
            if let FsmOutput::SendMessage(BgpMessage::Notification(n)) = o {
                Some(n)
            } else {
                None
            }
        })
    }

    #[test]
    fn test_find_notification_returns_none_when_no_notification_in_outputs() {
        let outputs = vec![FsmOutput::StopHoldTimer, FsmOutput::InitiateTcpConnect];
        assert!(find_notification(&outputs).is_none());
    }

    /// Drive the FSM through the happy path up to Established and return it.
    fn establish(config: FsmConfig) -> (Fsm, SessionInfo) {
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished in outputs");
        (fsm, info)
    }

    // ── Happy path ────────────────────────────────────────────────────────────

    #[test]
    fn test_manual_start_enters_connect() {
        let mut fsm = Fsm::new(default_config());
        let out = fsm.process(FsmInput::ManualStart);
        assert_eq!(fsm.state(), State::Connect);
        assert!(has_output(&out, |o| *o == FsmOutput::InitiateTcpConnect));
        assert!(has_output(&out, |o| {
            matches!(o, FsmOutput::StartConnectRetryTimer(_))
        }));
    }

    #[test]
    fn test_tcp_connected_sends_open() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        let out = fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(has_output(&out, |o| *o == FsmOutput::StopConnectRetryTimer));
        assert!(matches!(find_send(&out), Some(BgpMessage::Open(_))));
        assert!(has_output(&out, |o| {
            matches!(o, FsmOutput::StartHoldTimer(d) if *d == OPEN_HOLD_TIMER)
        }));
    }

    #[test]
    fn test_sent_open_has_correct_fields() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        let out = fsm.process(FsmInput::TcpConnected);
        let Some(BgpMessage::Open(open)) = find_send(&out) else {
            panic!("expected OPEN message")
        };
        assert_eq!(open.my_as, 65001);
        assert_eq!(open.bgp_id, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(open.hold_time, 90);
    }

    #[test]
    fn test_sent_open_uses_public_as_not_local_as() {
        // RFC 5065 §4: "A member of a BGP confederation MUST use its AS
        // Confederation Identifier in all transactions with peers that are
        // not members of its confederation... this number is used in OPEN
        // messages." `my_as` must follow `public_as` (the Confederation
        // Identifier resolved by the caller), not the Member-AS `local_as` —
        // these differ for an External peer under a configured confederation.
        let config = FsmConfig {
            local_as: 65001,  // private Member-AS Number
            public_as: 64512, // AS Confederation Identifier
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        let out = fsm.process(FsmInput::TcpConnected);
        let Some(BgpMessage::Open(open)) = find_send(&out) else {
            panic!("expected OPEN message")
        };
        assert_eq!(open.my_as, 64512);
    }

    #[test]
    fn test_receive_open_sends_keepalive_enters_open_confirm() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartHoldTimer(_)
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartKeepaliveTimer(_)
        )));
    }

    #[test]
    fn test_receive_keepalive_enters_established() {
        let (fsm, info) = establish(default_config());
        assert_eq!(fsm.state(), State::Established);
        assert_eq!(info.peer_as, 65002);
        assert_eq!(info.peer_bgp_id, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(info.hold_time, 90);
    }

    // ── SessionInfo contents ──────────────────────────────────────────────────

    #[test]
    fn test_session_info_peer_capabilities_forwarded() {
        // All capabilities in the peer OPEN must appear in SessionInfo so
        // the rest of the stack can gate behaviour on what was negotiated.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let peer = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::FourByteAsn(65002),
                Capability::RouteRefresh,
                Capability::MultiProtocol(ironbgp_types::AfiSafi::IPV6_UNICAST),
            ],
        });
        fsm.process(FsmInput::MessageReceived(peer));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");

        assert!(
            info.peer_capabilities
                .iter()
                .any(|c| matches!(c, Capability::FourByteAsn(65002)))
        );
        assert!(info.peer_capabilities.contains(&Capability::RouteRefresh));
        assert!(info.peer_capabilities.iter().any(|c| {
            matches!(c, Capability::MultiProtocol(a) if *a == ironbgp_types::AfiSafi::IPV6_UNICAST)
        }));
    }

    #[test]
    fn test_session_info_external_peer_type_when_different_as() {
        // Different local_as (65001) and peer_as (65002) → eBGP → External.
        let (_, info) = establish(default_config());
        assert_eq!(info.peer_type, ironbgp_types::PeerType::External);
    }

    #[test]
    fn test_session_info_internal_peer_type_when_same_as() {
        // Same AS on both sides → iBGP → Internal.
        let config = FsmConfig {
            local_as: 65002,
            peer_as: Some(65002),
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");
        assert_eq!(info.peer_type, ironbgp_types::PeerType::Internal);
    }

    #[test]
    fn test_session_info_confed_member_peer_type_when_configured() {
        // RFC 5065: a peer with confederation_member=true and a different
        // AS must classify as ConfedMember, not External — this is the
        // authoritative classification for live Established sessions
        // (distinct from ironbgpd's config_peer_type, which only covers
        // pre-Established/post-disconnect windows).
        let config = FsmConfig {
            confederation_member: true,
            ..default_config()
        };
        let (_, info) = establish(config);
        assert_eq!(info.peer_type, ironbgp_types::PeerType::ConfedMember);
    }

    #[test]
    fn test_session_info_same_as_wins_over_confed_member() {
        // local_as == peer_as must classify Internal even when
        // confederation_member is also set — matches config_peer_type's
        // precedence in ironbgpd.
        let config = FsmConfig {
            local_as: 65002,
            peer_as: Some(65002),
            confederation_member: true,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");
        assert_eq!(info.peer_type, ironbgp_types::PeerType::Internal);
    }

    #[test]
    fn test_session_info_graceful_restart_capability_forwarded() {
        // RFC 4724: the GracefulRestart capability received from the peer
        // must be preserved in SessionInfo so the caller can decide whether
        // to hold forwarding state during a restart.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let peer = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::FourByteAsn(65002),
                Capability::GracefulRestart {
                    restart_flags: 0x80, // R bit set — forwarding preserved
                    restart_time: 120,
                    families: vec![],
                },
            ],
        });
        fsm.process(FsmInput::MessageReceived(peer));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");

        let gr = info.peer_capabilities.iter().find_map(|c| {
            if let Capability::GracefulRestart {
                restart_flags,
                restart_time,
                ..
            } = c
            {
                Some((*restart_flags, *restart_time))
            } else {
                None
            }
        });
        assert_eq!(
            gr,
            Some((0x80, 120)),
            "GracefulRestart capability must be forwarded in SessionInfo (RFC 4724)"
        );
    }

    // ── Hold timer negotiation ────────────────────────────────────────────────

    #[test]
    fn test_hold_time_negotiated_to_minimum() {
        // Our hold_time=90, peer proposes 30 → negotiated=30.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65002, 30)));
        let hold = out.iter().find_map(|o| {
            if let FsmOutput::StartHoldTimer(d) = o {
                Some(*d)
            } else {
                None
            }
        });
        assert_eq!(hold, Some(Duration::from_secs(30)));
    }

    #[test]
    fn test_hold_time_zero_disables_timers() {
        let config = FsmConfig {
            hold_time: 0,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65002, 0)));
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
    }

    // ── OPEN validation failures ──────────────────────────────────────────────

    #[test]
    fn test_bad_peer_as_sends_notification() {
        let mut fsm = Fsm::new(default_config()); // expects 65002
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65099, 90)));
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::OpenMessage(OpenMsgError::BadPeerAs),
                ..
            }))
        ));
    }

    #[test]
    fn test_unacceptable_hold_time_sends_notification() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65002, 1)));
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::OpenMessage(OpenMsgError::UnacceptableHoldTime),
                ..
            }))
        ));
    }

    #[test]
    fn test_bad_bgp_id_sends_notification() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let bad_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::UNSPECIFIED,
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        let out = fsm.process(FsmInput::MessageReceived(bad_open));
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::OpenMessage(OpenMsgError::BadBgpIdentifier),
                ..
            }))
        ));
    }

    #[test]
    fn test_loopback_bgp_id_accepted() {
        // RFC 4271 §6.2 requires a "valid unicast IPv4 address". Loopback (127.x.x.x)
        // is unicast — RFC does not prohibit it. We must not over-reject.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::LOCALHOST,
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        let out = fsm.process(FsmInput::MessageReceived(open));
        assert_eq!(
            fsm.state(),
            State::OpenConfirm,
            "loopback BGP ID must not be rejected"
        );
        // FSM sends KEEPALIVE on entering OpenConfirm — not a NOTIFICATION.
        assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
    }

    /// RFC 6286 §2.1: "The BGP Identifier is a 4-octet, unsigned, non-zero
    /// integer". §2.2 replaces RFC 4271 §6.2's "valid unicast IP host address"
    /// rule: only zero, or our own identifier from an internal peer, is "Bad
    /// BGP Identifier". So identifiers that read as multicast or broadcast
    /// addresses are accepted (issue #99). These tests used to assert the
    /// RFC 4271-only rejection.
    #[test]
    fn test_multicast_and_broadcast_shaped_bgp_ids_are_accepted() {
        for bgp_id in [
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            let mut fsm = Fsm::new(default_config());
            fsm.process(FsmInput::ManualStart);
            fsm.process(FsmInput::TcpConnected);
            let open = BgpMessage::Open(OpenMessage {
                version: 4,
                my_as: 65002,
                hold_time: 90,
                bgp_id,
                capabilities: vec![Capability::FourByteAsn(65002)],
            });
            let out = fsm.process(FsmInput::MessageReceived(open));
            assert_eq!(
                fsm.state(),
                State::OpenConfirm,
                "RFC 6286 §2.1: {bgp_id} is a non-zero identifier"
            );
            assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
        }
    }

    // ── Hold timer expiry ─────────────────────────────────────────────────────

    #[test]
    fn test_hold_timer_expired_in_open_sent() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::HoldTimerExpired);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::HoldTimerExpired,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect"
        );
    }

    #[test]
    fn test_hold_timer_expired_in_established() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::HoldTimerExpired);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::HoldTimerExpired,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect — a peer that goes \
             silent (detected via hold-timer expiry, not a TCP-level error) must not leave \
             the session stuck forever with no further reconnect attempts"
        );
    }

    // ── Keepalive timer ───────────────────────────────────────────────────────

    #[test]
    fn test_keepalive_timer_expired_in_open_confirm() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        let out = fsm.process(FsmInput::KeepaliveTimerExpired);
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartKeepaliveTimer(_)
        )));
    }

    #[test]
    fn test_keepalive_timer_expired_in_established() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::KeepaliveTimerExpired);
        assert_eq!(fsm.state(), State::Established);
        assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartKeepaliveTimer(_)
        )));
    }

    #[test]
    fn test_keepalive_interval_is_third_of_hold_time() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        let ka = out.iter().find_map(|o| {
            if let FsmOutput::StartKeepaliveTimer(d) = o {
                Some(*d)
            } else {
                None
            }
        });
        assert_eq!(ka, Some(Duration::from_secs(30)));
    }

    // ── UPDATE in Established ─────────────────────────────────────────────────

    #[test]
    fn test_update_emits_route_update_and_resets_hold() {
        let (mut fsm, _) = establish(default_config());
        let update = UpdateMessage {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65002)])),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            announced: vec!["192.0.2.0/24".parse::<Nlri<Ipv4Addr>>().unwrap()],
        };
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Update(
            update.clone(),
        )));
        assert_eq!(fsm.state(), State::Established);
        assert!(has_output(&out, |o| matches!(o, FsmOutput::RouteUpdate(_))));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartHoldTimer(_)
        )));
    }

    // ── NOTIFICATION received ─────────────────────────────────────────────────

    #[test]
    fn test_notification_in_open_sent_goes_idle() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let notif = BgpMessage::Notification(NotificationMessage {
            error: NotificationError::HoldTimerExpired,
            data: vec![],
        });
        let out = fsm.process(FsmInput::MessageReceived(notif));
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
    }

    #[test]
    fn test_notification_in_established_emits_session_terminated() {
        let (mut fsm, _) = establish(default_config());
        let notif = BgpMessage::Notification(NotificationMessage {
            error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
            data: vec![],
        });
        let out = fsm.process(FsmInput::MessageReceived(notif));
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    // ── ManualStop ────────────────────────────────────────────────────────────

    /// RFC 4271 §8.2.2: `ManualStop` leaves an Idle session in Idle. The only
    /// action is cancelling this implementation's pending automatic restart.
    #[test]
    fn test_manual_stop_from_idle_only_cancels_pending_restart() {
        let mut fsm = Fsm::new(default_config());
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert_eq!(out, vec![FsmOutput::StopIdleHoldTimer]);
    }

    #[test]
    fn test_manual_stop_from_connect() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::StopConnectRetryTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
    }

    #[test]
    fn test_manual_stop_from_established_sends_cease() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    // ── TCP failure ───────────────────────────────────────────────────────────

    #[test]
    fn test_tcp_failed_from_connect_enters_active() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        let out = fsm.process(FsmInput::TcpFailed);
        assert_eq!(fsm.state(), State::Active);
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartConnectRetryTimer(_)
        )));
    }

    #[test]
    fn test_connect_retry_from_active_enters_connect() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpFailed);
        let out = fsm.process(FsmInput::ConnectRetryTimerExpired);
        assert_eq!(fsm.state(), State::Connect);
        assert!(has_output(&out, |o| *o == FsmOutput::InitiateTcpConnect));
    }

    #[test]
    fn test_tcp_failed_in_established_terminates_session() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::TcpFailed);
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    // ── 4-byte ASN resolution ─────────────────────────────────────────────────

    #[test]
    fn test_four_byte_asn_preferred_over_my_as() {
        let config = FsmConfig {
            local_as: 131_072, // > 65535
            local_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            hold_time: 90,
            capabilities: vec![Capability::FourByteAsn(131_072)],
            required_capabilities: vec![],
            peer_as: Some(131_073),
            confederation_member: false,
            public_as: 131_072,
            send_hold_time: crate::fsm::SendHoldTime::default(),
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        // Verify we send AS_TRANS in the my_as field.
        let out = fsm.process(FsmInput::TcpConnected);
        let Some(BgpMessage::Open(open)) = find_send(&out) else {
            panic!("expected OPEN")
        };
        assert_eq!(open.my_as, AS_TRANS);
        // Verify we accept a peer with 4-byte ASN via capability.
        fsm.process(FsmInput::MessageReceived(peer_open(131_073, 90)));
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        let info = out.iter().find_map(|o| {
            if let FsmOutput::SessionEstablished(i) = o {
                Some(i.clone())
            } else {
                None
            }
        });
        assert_eq!(info.unwrap().peer_as, 131_073);
    }

    // ── resolve_as: non-FourByteAsn capabilities yield the None branch ───────

    #[test]
    fn test_resolve_as_falls_back_to_my_as_when_no_four_byte_asn_cap() {
        // When the peer sends only RouteRefresh (no FourByteAsn capability),
        // `resolve_as` iterates RouteRefresh, the `else { None }` branch fires,
        // find_map returns None, and the fallback `u32::from(open.my_as)` is used.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let peer = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::RouteRefresh], // no FourByteAsn
        });
        fsm.process(FsmInput::MessageReceived(peer));
        let outputs = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));

        let info = outputs
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");

        // peer_as should be the 2-byte my_as value since there is no FourByteAsn cap.
        assert_eq!(info.peer_as, 65002);
    }

    // ── No configured peer_as → accept any ───────────────────────────────────

    #[test]
    fn test_open_accepted_when_peer_as_unconfigured() {
        let config = FsmConfig {
            peer_as: None,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::MessageReceived(peer_open(99999, 90)));
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert!(matches!(find_send(&out), Some(BgpMessage::Keepalive)));
    }

    // ── Connect / Active state gaps ───────────────────────────────────────────

    #[test]
    fn test_connect_retry_timer_from_connect_reinitiates_tcp() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart); // → Connect
        let out = fsm.process(FsmInput::ConnectRetryTimerExpired);
        assert_eq!(fsm.state(), State::Connect);
        assert!(has_output(&out, |o| *o == FsmOutput::InitiateTcpConnect));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartConnectRetryTimer(_)
        )));
    }

    #[test]
    fn test_tcp_connected_from_active_enters_open_sent() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart); // → Connect
        fsm.process(FsmInput::TcpFailed); // → Active
        let out = fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(matches!(find_send(&out), Some(BgpMessage::Open(_))));
    }

    #[test]
    fn test_manual_stop_from_active() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpFailed); // → Active
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::StopConnectRetryTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
    }

    // ── OpenSent gaps ─────────────────────────────────────────────────────────

    #[test]
    fn test_unexpected_message_in_open_sent_sends_fsm_error_subcode_1() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);

        // KEEPALIVE is not valid in OpenSent — expect FSM Error subcode 1.
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));

        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::FsmErrorOpenSent,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
    }

    #[test]
    fn test_tcp_failed_in_open_sent_enters_active() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::TcpFailed);
        assert_eq!(fsm.state(), State::Active);
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartConnectRetryTimer(_)
        )));
    }

    #[test]
    fn test_manual_stop_from_open_sent_sends_cease() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                ..
            }))
        ));
    }

    // ── OpenConfirm gaps ──────────────────────────────────────────────────────

    #[test]
    fn test_unexpected_message_in_open_confirm_sends_fsm_error_subcode_2() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        assert_eq!(fsm.state(), State::OpenConfirm);

        // UPDATE is not valid in OpenConfirm — expect FSM Error subcode 2.
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Update(
            UpdateMessage {
                withdrawn: vec![],
                attributes: vec![],
                announced: vec![],
            },
        )));

        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::FsmErrorOpenConfirm,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
        // Session never reached Established, so no SessionTerminated.
        assert!(!has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    fn enter_open_confirm() -> Fsm {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        assert_eq!(fsm.state(), State::OpenConfirm);
        fsm
    }

    #[test]
    fn test_keepalive_in_open_confirm_with_missing_peer_open_resets_to_idle() {
        // Exercises the invariant-violation guard added to build_session_info:
        // if peer_open is somehow None in OpenConfirm, the FSM must reset cleanly
        // rather than panic (a panic would leave stale routes in the RIB).
        let mut fsm = enter_open_confirm();
        assert_eq!(fsm.state(), State::OpenConfirm);
        fsm.peer_open = None; // force the invariant violation

        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));

        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
        // Session never reached Established, so SessionEstablished must not appear.
        assert!(!has_output(&out, |o| matches!(
            o,
            FsmOutput::SessionEstablished(_)
        )));
    }

    // Issue #218. These two tests used to require `SessionTerminated` here,
    // though the connection never reached Established. RFC 4724 §4.2: "If the
    // session does not get re-established within the "Restart Time" that the
    // peer advertised previously, the Receiving Speaker MUST delete all the
    // stale routes" — a failed handshake is not a session that ended, and the
    // consumer must not be told one did.

    #[test]
    fn test_notification_in_open_confirm_drops_the_connection_without_terminating_a_session() {
        let mut fsm = enter_open_confirm();
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Notification(
            NotificationMessage {
                error: NotificationError::HoldTimerExpired,
                data: vec![],
            },
        )));
        assert_eq!(fsm.state(), State::Idle);
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
        assert!(!has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    #[test]
    fn test_tcp_failed_in_open_confirm_drops_the_connection_without_terminating_a_session() {
        let mut fsm = enter_open_confirm();
        let out = fsm.process(FsmInput::TcpFailed);
        assert_eq!(fsm.state(), State::Idle);
        assert!(!has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    /// Issue #218: no failure before Established reports a session as ended,
    /// whichever state it happens in, and each one still retries.
    ///
    /// RFC 4724 §4.2 bounds a Graceful Restart peer's retained routes by "If
    /// the session does not get re-established within the "Restart Time" that
    /// the peer advertised previously", and RFC 8538 §2 applies a new OPEN's
    /// Graceful Restart parameters "once the session has transitioned into
    /// ESTABLISHED state". A connection that dies on the way there ended no
    /// BGP session, so it must look the same to the consumer in `Connect`,
    /// `Active`, `OpenSent` and `OpenConfirm`: no `SessionTerminated`.
    #[test]
    fn no_failure_before_established_reports_a_terminated_session() {
        let notification = || {
            FsmInput::MessageReceived(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::Cease(CeaseError::HardReset),
                data: vec![6, 2],
            }))
        };
        let connect = || {
            let mut fsm = Fsm::new(default_config());
            fsm.process(FsmInput::ManualStart);
            assert_eq!(fsm.state(), State::Connect);
            fsm
        };
        let active = || {
            let mut fsm = connect();
            fsm.process(FsmInput::TcpFailed);
            assert_eq!(fsm.state(), State::Active);
            fsm
        };
        let open_sent = || {
            let mut fsm = connect();
            fsm.process(FsmInput::TcpConnected);
            assert_eq!(fsm.state(), State::OpenSent);
            fsm
        };
        let cases: Vec<(&str, Fsm, FsmInput)> = vec![
            ("Connect, TCP failure", connect(), FsmInput::TcpFailed),
            (
                "Active, connect retry expiry",
                active(),
                FsmInput::ConnectRetryTimerExpired,
            ),
            ("OpenSent, TCP failure", open_sent(), FsmInput::TcpFailed),
            ("OpenSent, NOTIFICATION", open_sent(), notification()),
            (
                "OpenSent, Hold Timer",
                open_sent(),
                FsmInput::HoldTimerExpired,
            ),
            (
                "OpenSent, unexpected KEEPALIVE",
                open_sent(),
                FsmInput::MessageReceived(BgpMessage::Keepalive),
            ),
            (
                "OpenConfirm, TCP failure",
                enter_open_confirm(),
                FsmInput::TcpFailed,
            ),
            (
                "OpenConfirm, NOTIFICATION",
                enter_open_confirm(),
                notification(),
            ),
            (
                "OpenConfirm, Hold Timer",
                enter_open_confirm(),
                FsmInput::HoldTimerExpired,
            ),
            (
                "OpenConfirm, unexpected OPEN",
                enter_open_confirm(),
                FsmInput::MessageReceived(peer_open(65002, 90)),
            ),
        ];
        for (case, mut fsm, input) in cases {
            let out = fsm.process(input);
            assert!(
                !has_output(&out, |o| *o == FsmOutput::SessionTerminated),
                "{case}: {out:?}"
            );
            assert!(
                has_output(&out, |o| matches!(
                    o,
                    FsmOutput::StartConnectRetryTimer(_) | FsmOutput::StartIdleHoldTimer
                )),
                "{case}: no retry in {out:?}"
            );
        }
    }

    #[test]
    fn test_hold_timer_expired_in_open_confirm() {
        let mut fsm = enter_open_confirm();
        let out = fsm.process(FsmInput::HoldTimerExpired);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::HoldTimerExpired,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect"
        );
    }

    #[test]
    fn test_manual_stop_from_open_confirm_sends_cease() {
        let mut fsm = enter_open_confirm();
        let out = fsm.process(FsmInput::ManualStop);
        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
    }

    // ── Established gaps ──────────────────────────────────────────────────────

    #[test]
    fn test_unexpected_message_in_established_sends_fsm_error_subcode_3() {
        let (mut fsm, _) = establish(default_config());

        // OPEN is never valid in Established — expect FSM Error subcode 3.
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: std::net::Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![],
        })));

        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::FsmErrorEstablished,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::StopHoldTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::StopKeepaliveTimer));
        assert!(has_output(&out, |o| *o == FsmOutput::CloseTcpConnection));
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    #[test]
    fn test_route_refresh_without_capability_sends_fsm_error_subcode_3() {
        // Neither side advertised RouteRefresh — receiving one is unexpected.
        let (mut fsm, _) = establish(default_config());

        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::RouteRefresh(
            crate::message::RouteRefreshMessage::new(ironbgp_types::AfiSafi::IPV4_UNICAST),
        )));

        assert_eq!(fsm.state(), State::Idle);
        assert!(matches!(
            find_send(&out),
            Some(BgpMessage::Notification(NotificationMessage {
                error: NotificationError::FsmErrorEstablished,
                ..
            }))
        ));
        assert!(has_output(&out, |o| *o == FsmOutput::SessionTerminated));
    }

    #[test]
    fn test_route_refresh_with_capability_is_accepted() {
        // Both sides negotiate RouteRefresh — receiving it must not reset the session.
        let config = FsmConfig {
            capabilities: vec![Capability::RouteRefresh],
            ..default_config()
        };
        let peer_open_msg = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: std::net::Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::RouteRefresh],
        });
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open_msg));
        fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        assert_eq!(fsm.state(), State::Established);

        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::RouteRefresh(
            crate::message::RouteRefreshMessage::new(ironbgp_types::AfiSafi::IPV4_UNICAST),
        )));

        assert_eq!(fsm.state(), State::Established, "session must stay up");
        // RFC 2918 §4: re-advertise the Adj-RIB-Out of the requested family.
        // Our OPEN had no Multiprotocol capability, so it carried IPv4
        // unicast. More cases in `route_refresh_tests.rs`.
        assert_eq!(
            out,
            vec![FsmOutput::RouteRefreshRequested(
                ironbgp_types::AfiSafi::IPV4_UNICAST
            )]
        );
    }

    #[test]
    fn test_keepalive_message_in_established_resets_hold_timer() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        assert_eq!(fsm.state(), State::Established);
        assert!(has_output(&out, |o| matches!(
            o,
            FsmOutput::StartHoldTimer(_)
        )));
    }

    // ── Catch-all _ => vec![] branches ───────────────────────────────────────

    #[test]
    fn test_unhandled_input_in_connect_is_noop() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart); // → Connect
        let out = fsm.process(FsmInput::HoldTimerExpired);
        assert_eq!(fsm.state(), State::Connect);
        assert!(out.is_empty());
    }

    #[test]
    fn test_unhandled_input_in_active_is_noop() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpFailed); // → Active
        let out = fsm.process(FsmInput::HoldTimerExpired);
        assert_eq!(fsm.state(), State::Active);
        assert!(out.is_empty());
    }

    #[test]
    fn test_unhandled_input_in_open_sent_is_noop() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected); // → OpenSent
        let out = fsm.process(FsmInput::KeepaliveTimerExpired);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(out.is_empty());
    }

    #[test]
    fn test_unhandled_input_in_open_confirm_is_noop() {
        let mut fsm = enter_open_confirm();
        let out = fsm.process(FsmInput::ConnectRetryTimerExpired);
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert!(out.is_empty());
    }

    #[test]
    fn test_unhandled_input_in_established_is_noop() {
        let (mut fsm, _) = establish(default_config());
        let out = fsm.process(FsmInput::ConnectRetryTimerExpired);
        assert_eq!(fsm.state(), State::Established);
        assert!(out.is_empty());
    }

    // ── reset_hold_if_active else branch (hold_time == 0) ────────────────────

    #[test]
    fn test_keepalive_in_established_no_hold_timer_when_disabled() {
        let config = FsmConfig {
            hold_time: 0,
            ..default_config()
        };
        let (mut fsm, _) = establish(config);
        // With negotiated_hold_time == 0, a Keepalive in Established returns no outputs.
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        assert_eq!(fsm.state(), State::Established);
        assert!(out.is_empty());
    }

    // ── validate_open: UnsupportedVersionNumber ───────────────────────────────

    #[test]
    fn test_unsupported_version_in_open_sends_notification() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let bad_open = BgpMessage::Open(OpenMessage {
            version: 3,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        let out = fsm.process(FsmInput::MessageReceived(bad_open));
        assert_eq!(fsm.state(), State::Idle);
        // RFC 4271 §6.2: Data is the supported version, in two octets.
        assert_eq!(
            find_send(&out),
            Some(&BgpMessage::Notification(NotificationMessage {
                error: NotificationError::OpenMessage(OpenMsgError::UnsupportedVersionNumber),
                data: vec![0, 4],
            }))
        );
    }

    /// When the peer sends an OPEN with no `FourByteAsn` capability,
    /// `resolve_as` falls back to the 2-byte `my_as` field (line 547).
    #[test]
    fn test_receive_open_without_four_byte_asn_capability_falls_back_to_my_as() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        // Peer sends OPEN with no capabilities at all — resolve_as must use my_as.
        let peer_open_no_cap = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![],
        });
        fsm.process(FsmInput::MessageReceived(peer_open_no_cap));
        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));

        let info = out
            .iter()
            .find_map(|o| {
                if let FsmOutput::SessionEstablished(i) = o {
                    Some(i.clone())
                } else {
                    None
                }
            })
            .expect("SessionEstablished");
        assert_eq!(
            info.peer_as, 65002,
            "peer_as must come from my_as when no FourByteAsn cap"
        );
    }

    // ── RFC 6286 — AS-wide unique BGP identifier ──────────────────────────────

    #[test]
    fn test_ibgp_peer_with_same_bgp_id_is_rejected() {
        // iBGP peer (same AS) sending our own BGP ID — routing loop / misconfiguration.
        let config = FsmConfig {
            local_as: 65001,
            peer_as: Some(65001), // iBGP
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let duplicate_id_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65001,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1), // same as local_bgp_id in default_config
            capabilities: vec![Capability::FourByteAsn(65001)],
        });
        let out = fsm.process(FsmInput::MessageReceived(duplicate_id_open));

        assert_eq!(fsm.state(), State::Idle);
        let n = find_notification(&out).expect("expected BadBgpIdentifier NOTIFICATION");
        assert_eq!(
            n.error,
            NotificationError::OpenMessage(OpenMsgError::BadBgpIdentifier)
        );
    }

    /// RFC 6286 §3: "In case of BGP Confederation, the whole confederation is
    /// considered as one AS for the purpose of supporting the AS-wide Unique
    /// BGP Identifier." A fellow Member-AS is in our AS for §2.2, so our own
    /// identifier in its OPEN is "Bad BGP Identifier", although its Member-AS
    /// number differs from ours.
    #[test]
    fn test_confederation_member_with_same_bgp_id_is_rejected() {
        let config = FsmConfig {
            local_as: 65001,
            peer_as: Some(65002),
            confederation_member: true,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let out = fsm.process(FsmInput::MessageReceived(BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1), // our local_bgp_id
            capabilities: vec![Capability::FourByteAsn(65002)],
        })));

        assert_eq!(fsm.state(), State::Idle);
        let n = find_notification(&out).expect("expected BadBgpIdentifier NOTIFICATION");
        assert_eq!(
            n.error,
            NotificationError::OpenMessage(OpenMsgError::BadBgpIdentifier)
        );
    }

    /// RFC 6286 §2.3: "This extension covers cases in which the 4-octet AS
    /// numbers are involved". RFC 6793 §4.1: with the capability on both sides
    /// the speaker "MUST use the AS number encoded in the Capability Value
    /// field ... in lieu of the "My Autonomous System" field", which for these
    /// two ASes is `AS_TRANS` on both sides and could not break a tie.
    #[test]
    fn collision_as_numbers_are_the_four_octet_ones_when_both_sides_have_them() {
        let fsm = Fsm::new(FsmConfig {
            local_as: 4_200_000_002,
            public_as: 4_200_000_002,
            capabilities: vec![Capability::FourByteAsn(4_200_000_002)],
            peer_as: Some(4_200_000_001),
            ..default_config()
        });
        let peer = OpenMessage {
            version: 4,
            my_as: AS_TRANS,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![Capability::FourByteAsn(4_200_000_001)],
        };
        assert_eq!(
            fsm.collision_as_numbers(&peer),
            (4_200_000_002, 4_200_000_001)
        );
    }

    /// Without the capability from the peer, the four-octet AS is not
    /// negotiated and the peer only knows our `my_as` (RFC 6793 §4.2.1); both
    /// speakers compare the two `my_as` fields.
    #[test]
    fn collision_as_numbers_are_the_two_octet_ones_without_the_capability() {
        let fsm = Fsm::new(default_config()); // 65001, FourByteAsn(65001)
        let peer = OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![],
        };
        assert_eq!(fsm.collision_as_numbers(&peer), (65001, 65002));
    }

    /// AGENTS.md rule 4: the four-octet AS capability can repeat with
    /// conflicting values, and neither RFC 6793 nor RFC 6286 says which counts.
    /// The tie-break uses the first, the instance the expected peer AS was
    /// checked against, so it cannot rank the peer by an AS it was not
    /// validated as.
    #[test]
    fn collision_as_numbers_use_the_validated_instance_of_a_repeated_capability() {
        let mut fsm = Fsm::new(default_config()); // expects peer AS 65002
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let peer = OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![
                Capability::FourByteAsn(65002),
                Capability::FourByteAsn(64999),
            ],
        };
        fsm.process(FsmInput::MessageReceived(BgpMessage::Open(peer.clone())));
        assert_eq!(fsm.state(), State::OpenConfirm, "validated as AS 65002");
        assert_eq!(fsm.collision_as_numbers(&peer), (65001, 65002));
    }

    #[test]
    fn test_ebgp_peer_with_same_bgp_id_is_allowed() {
        // eBGP peer may legitimately share a BGP ID (different AS, different operator).
        let mut fsm = Fsm::new(default_config()); // peer_as = Some(65002) — eBGP
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let ebgp_same_id = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1), // same as our local_bgp_id
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        fsm.process(FsmInput::MessageReceived(ebgp_same_id));
        assert_eq!(
            fsm.state(),
            State::OpenConfirm,
            "eBGP peer with same BGP ID should not be rejected"
        );
    }

    // ── RFC 5492 — Unsupported Capability ─────────────────────────────────────

    #[test]
    fn test_required_capability_missing_sends_unsupported_capability_notification() {
        let config = FsmConfig {
            required_capabilities: vec![RequiredCapability::RouteRefresh],
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        // Peer OPEN has no RouteRefresh capability.
        let peer_open_no_rr = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        let out = fsm.process(FsmInput::MessageReceived(peer_open_no_rr));

        assert_eq!(fsm.state(), State::Idle);
        let n = find_notification(&out).expect("expected UnsupportedCapability NOTIFICATION");
        assert_eq!(
            n.error,
            NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability)
        );
        assert_eq!(
            n.data,
            vec![2, 0],
            "RouteRefresh has an empty capability value, so its TLV is just code(2) + length(0)"
        );
    }

    /// RFC 5492 §5: "Each such capability is encoded in the same way as it
    /// would be encoded in the OPEN message" — a full <code, length, value>
    /// TLV, not merely the capability code. `RouteRefresh` (above) has an
    /// empty value so it can't tell a full TLV apart from a code-only
    /// placeholder; `MultiProtocol` has a real 4-byte value, which can.
    #[test]
    fn test_unsupported_capability_notification_encodes_full_capability_tlv() {
        let afi_safi = ironbgp_types::AfiSafi::IPV6_UNICAST;
        let config = FsmConfig {
            required_capabilities: vec![RequiredCapability::MultiProtocol(afi_safi)],
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        // Peer OPEN has no MultiProtocol capability at all.
        let peer_open_no_mp = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourByteAsn(65002)],
        });
        let out = fsm.process(FsmInput::MessageReceived(peer_open_no_mp));

        let n = find_notification(&out).expect("expected UnsupportedCapability NOTIFICATION");
        assert_eq!(
            n.error,
            NotificationError::OpenMessage(OpenMsgError::UnsupportedCapability)
        );
        let afi = afi_safi.afi.as_u16();
        #[allow(clippy::cast_possible_truncation)]
        let expected = vec![
            1, // MultiProtocol capability code
            4, // Capability Length: AFI(2) + reserved(1) + SAFI(1)
            (afi >> 8) as u8,
            (afi & 0xFF) as u8,
            0, // reserved
            afi_safi.safi.as_u8(),
        ];
        assert_eq!(
            n.data, expected,
            "NOTIFICATION Data field must encode the full capability TLV, \
             not just its code"
        );
    }

    #[test]
    fn test_required_capability_present_allows_session() {
        let config = FsmConfig {
            required_capabilities: vec![RequiredCapability::RouteRefresh],
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        // Peer OPEN includes RouteRefresh.
        let peer_open_with_rr = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourByteAsn(65002), Capability::RouteRefresh],
        });
        fsm.process(FsmInput::MessageReceived(peer_open_with_rr));
        assert_eq!(
            fsm.state(),
            State::OpenConfirm,
            "session should proceed to OpenConfirm"
        );
    }

    // ── RFC 9234 role-pair validation ──────────────────────────────────────────

    /// Drives an FSM configured with `local_role` (in addition to the default
    /// `FourByteAsn` capability) through `ManualStart`/`TcpConnected`, then
    /// feeds a peer OPEN advertising `peer_role` (if `Some`). Returns the
    /// resulting FSM state and outputs for the caller to assert on.
    fn negotiate_role(
        local_role: ironbgp_types::Role,
        peer_role: Option<ironbgp_types::Role>,
    ) -> (State, Vec<FsmOutput>) {
        let mut capabilities = vec![Capability::FourByteAsn(65001)];
        capabilities.push(Capability::Role(local_role));
        let config = FsmConfig {
            capabilities,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let mut peer_capabilities = vec![Capability::FourByteAsn(65002)];
        if let Some(role) = peer_role {
            peer_capabilities.push(Capability::Role(role));
        }
        let peer_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: peer_capabilities,
        });
        let out = fsm.process(FsmInput::MessageReceived(peer_open));
        (fsm.state(), out)
    }

    #[test]
    fn test_role_pair_matrix() {
        use ironbgp_types::Role::{Customer, Peer, Provider, RouteServer, RsClient};

        let roles = [Provider, RouteServer, RsClient, Customer, Peer];
        let compatible = [
            (Provider, Customer),
            (Customer, Provider),
            (RouteServer, RsClient),
            (RsClient, RouteServer),
            (Peer, Peer),
        ];
        for &local in &roles {
            for &peer_role in &roles {
                let (state, out) = negotiate_role(local, Some(peer_role));
                if compatible.contains(&(local, peer_role)) {
                    assert_eq!(
                        state,
                        State::OpenConfirm,
                        "{local:?} vs {peer_role:?} should be compatible"
                    );
                } else {
                    assert_eq!(
                        state,
                        State::Idle,
                        "{local:?} vs {peer_role:?} should be rejected"
                    );
                    let n = find_notification(&out).expect("expected RoleMismatch NOTIFICATION");
                    assert_eq!(
                        n.error,
                        NotificationError::OpenMessage(OpenMsgError::RoleMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn test_role_absent_on_peer_side_is_not_a_mismatch() {
        // RFC 9234's non-strict default: we advertise a Role, the peer
        // advertises none at all — this must NOT be treated as a mismatch.
        let (state, _) = negotiate_role(ironbgp_types::Role::Provider, None);
        assert_eq!(state, State::OpenConfirm);
    }

    #[test]
    fn test_role_absent_locally_is_not_a_mismatch() {
        // Symmetric case: peer advertises a Role, we don't advertise one at
        // all (no Capability::Role in our own config.capabilities).
        let config = FsmConfig {
            capabilities: vec![Capability::FourByteAsn(65001)], // no Role
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let peer_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::FourByteAsn(65002),
                Capability::Role(ironbgp_types::Role::Customer),
            ],
        });
        fsm.process(FsmInput::MessageReceived(peer_open));
        assert_eq!(fsm.state(), State::OpenConfirm);
    }

    /// Like `negotiate_role`, but the peer advertises multiple `Capability::Role`
    /// instances (in the given order) instead of at most one.
    fn negotiate_role_multi(
        local_role: ironbgp_types::Role,
        peer_roles: &[ironbgp_types::Role],
    ) -> (State, Vec<FsmOutput>) {
        let mut capabilities = vec![Capability::FourByteAsn(65001)];
        capabilities.push(Capability::Role(local_role));
        let config = FsmConfig {
            capabilities,
            ..default_config()
        };
        let mut fsm = Fsm::new(config);
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);

        let mut peer_capabilities = vec![Capability::FourByteAsn(65002)];
        for &role in peer_roles {
            peer_capabilities.push(Capability::Role(role));
        }
        let peer_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: peer_capabilities,
        });
        let out = fsm.process(FsmInput::MessageReceived(peer_open));
        (fsm.state(), out)
    }

    /// RFC 9234 §4.2: "If an eBGP speaker receives multiple but identical BGP
    /// Role Capabilities with the same value in each, then the speaker
    /// considers them to be a single BGP Role Capability and proceeds."
    #[test]
    fn test_role_identical_duplicates_are_not_a_mismatch() {
        use ironbgp_types::Role::{Customer, Provider};

        let (state, _) = negotiate_role_multi(Provider, &[Customer, Customer]);
        assert_eq!(
            state,
            State::OpenConfirm,
            "identical duplicate Role capabilities must collapse to one and proceed"
        );
    }

    /// RFC 9234 §4.2: "If multiple BGP Role Capabilities are received and not
    /// all of them have the same value, then the BGP speaker MUST reject the
    /// connection using the Role Mismatch Notification." This must hold even
    /// when the *first* advertised value alone would have been compatible —
    /// a first-instance-wins implementation would proceed to `OpenConfirm`
    /// here, never noticing the peer also sent a conflicting second value.
    #[test]
    fn test_role_differing_duplicates_are_a_mismatch_even_if_first_is_compatible() {
        use ironbgp_types::Role::{Customer, Peer, Provider};

        // Customer is compatible with our Provider; Peer is not. A
        // first-wins bug would see only Customer and proceed.
        let (state, out) = negotiate_role_multi(Provider, &[Customer, Peer]);
        assert_eq!(
            state,
            State::Idle,
            "differing Role capability values must be rejected regardless of \
             whether the first one alone would have been compatible"
        );
        let n = find_notification(&out).expect("expected RoleMismatch NOTIFICATION");
        assert_eq!(
            n.error,
            NotificationError::OpenMessage(OpenMsgError::RoleMismatch)
        );
    }

    // ── RFC 4271 §6.8 collision detection ─────────────────────────────────────

    fn open_sent_fsm(local_bgp_id: Ipv4Addr) -> Fsm {
        let mut fsm = Fsm::new(FsmConfig {
            local_bgp_id,
            ..default_config()
        });
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        fsm
    }

    fn open_confirm_fsm(local_bgp_id: Ipv4Addr, peer_bgp_id: Ipv4Addr) -> Fsm {
        let mut fsm = open_sent_fsm(local_bgp_id);
        fsm.process(FsmInput::MessageReceived(BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: peer_bgp_id,
            capabilities: vec![],
        })));
        assert_eq!(fsm.state(), State::OpenConfirm);
        fsm
    }

    #[test]
    fn test_peer_bgp_id_none_before_open_received() {
        let fsm = open_sent_fsm(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(fsm.peer_bgp_id(), None);
    }

    #[test]
    fn test_peer_bgp_id_set_after_open_received() {
        let fsm = open_confirm_fsm(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(fsm.peer_bgp_id(), Some(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn test_collision_detected_in_open_sent_resets_to_active() {
        // RFC 4271 §8.2.2 OpenSent/Event 19: a connection dropped due to
        // collision "sends a NOTIFICATION with a Cease" before closing.
        let mut fsm = open_sent_fsm(Ipv4Addr::new(10, 0, 0, 2));
        let outputs = fsm.process(FsmInput::CollisionDetected);
        assert_eq!(fsm.state(), State::Active);
        assert!(fsm.peer_bgp_id().is_none());
        // Must stop hold timer and close connection — must NOT emit SessionTerminated.
        assert!(outputs.contains(&FsmOutput::StopHoldTimer));
        assert!(outputs.contains(&FsmOutput::CloseTcpConnection));
        assert!(!outputs.contains(&FsmOutput::SessionTerminated));
        let n = find_notification(&outputs)
            .expect("collision resolution must send a Cease NOTIFICATION (RFC 4271 §8.2.2)");
        assert_eq!(
            n.error,
            NotificationError::Cease(CeaseError::ConnectionCollisionResolution)
        );
    }

    #[test]
    fn test_collision_detected_in_open_confirm_resets_to_active() {
        // RFC 4271 §8.2.2 OpenConfirm/Event 23 (OpenCollisionDump): "sends a
        // NOTIFICATION with a Cease" before dropping the connection.
        let mut fsm = open_confirm_fsm(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let outputs = fsm.process(FsmInput::CollisionDetected);
        assert_eq!(fsm.state(), State::Active);
        assert!(fsm.peer_bgp_id().is_none());
        assert!(outputs.contains(&FsmOutput::StopHoldTimer));
        assert!(outputs.contains(&FsmOutput::StopKeepaliveTimer));
        assert!(outputs.contains(&FsmOutput::CloseTcpConnection));
        assert!(!outputs.contains(&FsmOutput::SessionTerminated));
        let n = find_notification(&outputs)
            .expect("collision resolution must send a Cease NOTIFICATION (RFC 4271 §8.2.2)");
        assert_eq!(
            n.error,
            NotificationError::Cease(CeaseError::ConnectionCollisionResolution)
        );
    }

    #[test]
    fn test_collision_detected_followed_by_tcp_connected_reaches_open_sent() {
        // After CollisionDetected → Active, TcpConnected must be valid and send OPEN.
        let mut fsm = open_confirm_fsm(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        fsm.process(FsmInput::CollisionDetected);
        assert_eq!(fsm.state(), State::Active);
        let outputs = fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, FsmOutput::SendMessage(BgpMessage::Open(_))))
        );
    }

    // ── RFC 4724 §4.2 — Established-state collision override ──────────────────

    /// Establish a session where the peer's OPEN advertised the Graceful
    /// Restart capability.
    fn established_fsm_with_gr() -> Fsm {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let peer = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::FourByteAsn(65002),
                Capability::GracefulRestart {
                    restart_flags: 0,
                    restart_time: 120,
                    families: vec![],
                },
            ],
        });
        fsm.process(FsmInput::MessageReceived(peer));
        fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        assert_eq!(fsm.state(), State::Established);
        fsm
    }

    #[test]
    fn test_peer_has_graceful_restart_false_without_capability() {
        let (fsm, _info) = establish(default_config());
        assert!(!fsm.peer_has_graceful_restart());
    }

    #[test]
    fn test_peer_has_graceful_restart_true_with_capability() {
        let fsm = established_fsm_with_gr();
        assert!(fsm.peer_has_graceful_restart());
    }

    #[test]
    fn test_collision_detected_in_established_with_gr_moves_to_connect_no_notification() {
        // RFC 4724 §4.2: "the previous TCP session MUST be closed, and the
        // new one retained... Since the previous connection is considered to
        // be terminated, no NOTIFICATION message should be sent -- the
        // previous TCP session is simply closed." And from the FSM-text
        // replacement in the same section: "...changes its state to Connect."
        let mut fsm = established_fsm_with_gr();
        let outputs = fsm.process(FsmInput::CollisionDetected);
        assert_eq!(fsm.state(), State::Connect);
        assert!(fsm.peer_bgp_id().is_none());
        assert!(
            find_notification(&outputs).is_none(),
            "RFC 4724 §4.2 requires no NOTIFICATION on this path, got {outputs:?}"
        );
        assert!(outputs.contains(&FsmOutput::StopHoldTimer));
        assert!(outputs.contains(&FsmOutput::StopKeepaliveTimer));
        assert!(outputs.contains(&FsmOutput::CloseTcpConnection));
        assert!(outputs.contains(&FsmOutput::SessionTerminated));
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, FsmOutput::StartConnectRetryTimer(_)))
        );
    }

    #[test]
    fn test_collision_detected_in_established_with_gr_followed_by_tcp_connected_reaches_open_sent()
    {
        // Mirrors test_collision_detected_followed_by_tcp_connected_reaches_open_sent
        // for the Established/GR path: after moving to Connect, the adopted
        // incoming connection's TcpConnected must drive the FSM forward.
        let mut fsm = established_fsm_with_gr();
        fsm.process(FsmInput::CollisionDetected);
        assert_eq!(fsm.state(), State::Connect);
        let outputs = fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, FsmOutput::SendMessage(BgpMessage::Open(_))))
        );
    }

    #[test]
    fn test_empty_required_capabilities_never_rejects() {
        // Default config has required_capabilities: vec![] — any peer OPEN is accepted.
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        let peer_open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![],
        });
        fsm.process(FsmInput::MessageReceived(peer_open));
        assert_eq!(fsm.state(), State::OpenConfirm);
    }

    // ── Automatic reconnect after session termination ─────────────────────────

    fn reach_established(fsm: &mut Fsm) {
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        fsm.process(FsmInput::MessageReceived(peer_open(65002, 90)));
        fsm.process(FsmInput::MessageReceived(BgpMessage::Keepalive));
        assert_eq!(fsm.state(), State::Established);
    }

    #[test]
    fn test_established_tcp_failed_schedules_reconnect() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);

        let out = fsm.process(FsmInput::TcpFailed);
        assert_eq!(fsm.state(), State::Idle);
        assert!(
            out.contains(&FsmOutput::SessionTerminated),
            "must emit SessionTerminated"
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect"
        );
    }

    #[test]
    fn test_established_notification_schedules_reconnect() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);

        let notif = BgpMessage::Notification(NotificationMessage {
            error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
            data: vec![],
        });
        let out = fsm.process(FsmInput::MessageReceived(notif));
        assert_eq!(fsm.state(), State::Idle);
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect"
        );
    }

    /// RFC 4271 §8.2.2 Event 28 (`UpdateMsgErr`): a locally detected protocol
    /// error (e.g. RFC 7606 §3(g)'s duplicated `MP_REACH_NLRI`) must send the
    /// NOTIFICATION, tear down, AND schedule an automatic reconnect — unlike
    /// `NotificationToSend` (administrative/operator-initiated shutdown,
    /// which must NOT auto-reconnect). A prior version of this fix routed
    /// protocol errors through `NotificationToSend` and silently lost the
    /// reconnect, leaving a misbehaving-but-still-configured peer stuck in
    /// Idle forever.
    #[test]
    fn test_established_automatic_stop_schedules_reconnect() {
        use crate::message::UpdateMsgError;

        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);

        let notif = NotificationMessage {
            error: NotificationError::UpdateMessage(UpdateMsgError::MalformedAttributeList),
            data: vec![],
        };
        let out = fsm.process(FsmInput::AutomaticStop(notif.clone()));
        assert_eq!(fsm.state(), State::Idle);
        assert!(
            out.contains(&FsmOutput::SendMessage(BgpMessage::Notification(notif))),
            "must send the given NOTIFICATION"
        );
        assert!(
            out.contains(&FsmOutput::CloseTcpConnection),
            "must close the TCP connection"
        );
        assert!(
            out.contains(&FsmOutput::SessionTerminated),
            "must emit SessionTerminated"
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartIdleHoldTimer)),
            "must schedule the IdleHoldTimer for automatic reconnect — unlike \
             NotificationToSend, a reset the local system decided on must not \
             leave the peer stuck in Idle indefinitely"
        );
    }

    /// A second reset arriving after the first (or a stale one) must not
    /// cancel the restart the first one scheduled. RFC 4271 §8.2.2 Idle:
    /// "The `ManualStop` event (Event 2) and `AutomaticStop` (Event 8) event
    /// are ignored in the Idle state."
    #[test]
    fn test_idle_ignores_automatic_stop() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);
        fsm.process(FsmInput::TcpFailed); // → Idle with IdleHoldTimer

        let out = fsm.process(FsmInput::AutomaticStop(NotificationMessage {
            error: NotificationError::Cease(CeaseError::OutOfResources),
            data: vec![],
        }));
        assert_eq!(fsm.state(), State::Idle);
        assert!(out.is_empty());
    }

    /// An operator stop carrying a NOTIFICATION cancels a pending restart,
    /// like `ManualStop`.
    #[test]
    fn test_idle_notification_to_send_cancels_pending_restart() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);
        fsm.process(FsmInput::TcpFailed); // → Idle with IdleHoldTimer

        let out = fsm.process(FsmInput::NotificationToSend(NotificationMessage {
            error: NotificationError::Cease(CeaseError::AdministrativeShutdown),
            data: vec![],
        }));
        assert_eq!(fsm.state(), State::Idle);
        assert_eq!(out, vec![FsmOutput::StopIdleHoldTimer]);
    }

    /// `NotificationToSend` stops the session from every state, not only
    /// Established. RFC 4271 §8.2.2 ends in Idle from each of them on a stop
    /// event; the NOTIFICATION is sent once an OPEN has gone out.
    #[test]
    fn test_notification_to_send_stops_every_state() {
        let notif = NotificationMessage {
            error: NotificationError::Cease(CeaseError::MaximumNumberOfPrefixesReached),
            data: vec![],
        };
        let cases: [(&[FsmInput], State, bool); 4] = [
            (&[FsmInput::ManualStart], State::Connect, false),
            (
                &[FsmInput::ManualStart, FsmInput::TcpFailed],
                State::Active,
                false,
            ),
            (
                &[FsmInput::ManualStart, FsmInput::TcpConnected],
                State::OpenSent,
                true,
            ),
            (
                &[
                    FsmInput::ManualStart,
                    FsmInput::TcpConnected,
                    FsmInput::MessageReceived(peer_open(65002, 90)),
                ],
                State::OpenConfirm,
                true,
            ),
        ];
        for (inputs, state, sends) in cases {
            let mut fsm = Fsm::new(default_config());
            for input in inputs {
                fsm.process(input.clone());
            }
            assert_eq!(fsm.state(), state, "precondition");

            let out = fsm.process(FsmInput::NotificationToSend(notif.clone()));

            assert_eq!(fsm.state(), State::Idle, "from {state:?}");
            assert!(
                out.contains(&FsmOutput::CloseTcpConnection),
                "from {state:?}"
            );
            assert_eq!(
                out.contains(&FsmOutput::SendMessage(BgpMessage::Notification(
                    notif.clone()
                ))),
                sends,
                "from {state:?}"
            );
            assert!(
                !out.iter()
                    .any(|o| matches!(o, FsmOutput::StartConnectRetryTimer(_))),
                "from {state:?}"
            );
        }
    }

    #[test]
    fn test_idle_hold_timer_restarts_connect() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);
        fsm.process(FsmInput::TcpFailed); // → Idle with IdleHoldTimer

        let out = fsm.process(FsmInput::IdleHoldTimerExpired);
        assert_eq!(fsm.state(), State::Connect);
        assert!(
            out.contains(&FsmOutput::InitiateTcpConnect),
            "must re-initiate TCP connect on timer expiry"
        );
    }

    /// RFC 4271 §8.2.2 Idle, Event 5
    /// (`AutomaticStart_with_PassiveTcpEstablishment`): "starts the
    /// `ConnectRetryTimer` with the initial value, listens for a connection
    /// that may be initiated by the remote peer, and changes its state to
    /// Active" — no TCP connection is initiated (that is Event 3's). Active
    /// then takes Event 17: "sends the OPEN message to its peer ... changes its
    /// state to `OpenSent`".
    #[test]
    fn passive_automatic_start_moves_idle_to_active_without_dialling() {
        let mut fsm = Fsm::new(default_config());
        reach_established(&mut fsm);
        fsm.process(FsmInput::TcpFailed); // → Idle with IdleHoldTimer

        let out = fsm.process(FsmInput::AutomaticStartPassive);
        assert_eq!(fsm.state(), State::Active);
        assert!(
            !out.contains(&FsmOutput::InitiateTcpConnect),
            "Event 5 listens, it does not dial: {out:?}"
        );
        assert!(out.contains(&FsmOutput::StopIdleHoldTimer), "{out:?}");
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::StartConnectRetryTimer(_))),
            "{out:?}"
        );

        let out = fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(
            out.iter()
                .any(|o| matches!(o, FsmOutput::SendMessage(BgpMessage::Open(_)))),
            "{out:?}"
        );
    }

    /// Event 5 is an Idle event; §8.2.2 lists no transition for it elsewhere.
    #[test]
    fn passive_automatic_start_is_ignored_outside_idle() {
        let mut fsm = Fsm::new(default_config());
        fsm.process(FsmInput::ManualStart);
        fsm.process(FsmInput::TcpConnected);
        assert_eq!(fsm.state(), State::OpenSent);
        assert!(fsm.process(FsmInput::AutomaticStartPassive).is_empty());
        assert_eq!(fsm.state(), State::OpenSent);
    }

    #[test]
    fn unencodable_capability_is_left_out_of_notification_data() {
        let oversized = Capability::Unknown {
            code: 200,
            value: vec![0; 256],
        };
        let data = encode_unsupported_capabilities(&[&oversized, &Capability::RouteRefresh]);
        assert_eq!(data, [2, 0]);
    }
}
