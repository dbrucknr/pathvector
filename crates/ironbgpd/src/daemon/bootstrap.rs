//! Composition root: builds [`DaemonState`], starts every adapter around it
//! and hands control to the event loop.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use ironbgp_session::{
    message::UpdateMessage,
    transport::{
        self, CloseDrains, SessionCommand, SessionConfig, SessionEvent, SessionHandle,
        listener::ListenerKeys, tcp_md5::Md5Enforcement,
    },
};
use ironbgp_sys::{FibWrite, SnapshotHealth};
use tokio::{
    net::TcpListener,
    sync::{RwLock, mpsc, oneshot, watch},
    task::JoinHandle,
};

use super::{
    DaemonCommand, DaemonState,
    capabilities::{
        Md5Keys, SpawnConfig, build_local_capabilities, peer_session, session_tcp_md5,
        set_listener_key, warn_if_md5_best_effort,
    },
    deferral::SelectionDeferral,
    event_loop::{forward_events, run_event_loop_quiescable},
    gr_local::{ForwardingState, LocalRestartBits, SessionHistory},
    peer::{bind_bgp_listener, run_command_processor, serve_bgp_listener},
    peering::policy_defaults,
    rpki_feed::install_rpki,
    shutdown::{DaemonSessions, KernelRoutes},
    startup_gate::StartupGate,
};
use crate::metrics_endpoint::MetricsEndpoint;
use crate::persistence::{DynamicPeerStore, PeerPersistence};
use crate::{
    config, fib as crate_fib, grpc,
    management::ManagementListener,
    planned_restart,
    shutdown::{self, ShutdownDeadline, ShutdownMessage, ShutdownMode, Signal, StopRequests},
    supervision::{
        FatalFailure, Startup, Supervisor, Task,
        health::{Condition, Health, ListenerFamily, Need, Requirements},
        http, startup_failed, task_failed,
    },
};

/// Why the daemon returned.
pub(crate) enum Exit {
    /// Startup failed or something required was lost.
    Failed(FatalFailure),
    /// A signal asked it to stop, and it did.
    Stopped(Stopped),
}

/// A requested stop, carried out.
pub(crate) struct Stopped {
    pub(crate) signal: Signal,
    pub(crate) outcome: StopOutcome,
}

/// How far a requested stop got.
pub(crate) enum StopOutcome {
    /// Asked during startup, before any session started: nothing to undo.
    BeforeStart,
    /// The shutdown sequence ran.
    Done(shutdown::coordinator::Report),
    /// A second request cut it short.
    Abandoned,
}

/// Runs the daemon until a failure or a SIGINT or SIGTERM, and returns why.
/// The caller exits the process.
pub(crate) async fn run(
    cfg: config::Config,
    management: ManagementListener,
    stop: StopRequests,
) -> Exit {
    let kernel = open_kernel_fib(
        cfg.daemon
            .fib_tables()
            .expect("main refuses a config without usable tables"),
        cfg.daemon.fib_metric,
        RouteInstall::configured(&cfg.daemon),
        requirements(&cfg).fib,
    );
    run_until(
        cfg,
        management,
        transport::spawn,
        Health::new(),
        kernel,
        stop,
    )
    .await
}

/// The exit status of a `withdraw` stop that was otherwise complete, but in
/// which a peer had not ended its side of the connection by the deadline, so
/// that its NOTIFICATION may not have been read (ADR-075). Distinct from `1`,
/// which means something was not done.
pub(crate) const EXIT_UNCONFIRMED_WITHDRAWAL: i32 = 3;

impl Stopped {
    /// 0 if everything was done within the deadline, which a service manager
    /// takes for a clean stop; 1 if not, so that an incomplete shutdown is
    /// seen as one; [`EXIT_UNCONFIRMED_WITHDRAWAL`] if everything was done but a
    /// peer may not have read the NOTIFICATION that tells it to withdraw.
    pub(crate) fn exit_code(&self) -> i32 {
        match &self.outcome {
            StopOutcome::BeforeStart => {
                tracing::info!(signal = %self.signal, "stopped before starting any session");
                0
            }
            StopOutcome::Abandoned => {
                tracing::error!(signal = %self.signal, "shutdown abandoned by a second request");
                1
            }
            // ADR-075. To revert to exit 0, delete this arm.
            StopOutcome::Done(report) if report.complete() && report.unconfirmed_withdrawal() => {
                tracing::error!(
                    signal = %self.signal,
                    sessions = ?report.sessions,
                    kernel = ?report.kernel,
                    elapsed_ms = report.elapsed.as_millis(),
                    "ironbgpd stopped, but NOTIFICATION delivery not confirmed: a peer had \
                     not ended its connection by the shutdown deadline and may not have read its \
                     Cease; a Graceful Restart peer that sees a reset instead keeps our routes as \
                     stale until its restart timer ends. Exit status 3"
                );
                EXIT_UNCONFIRMED_WITHDRAWAL
            }
            StopOutcome::Done(report) if report.complete() => {
                tracing::info!(
                    signal = %self.signal,
                    sessions = ?report.sessions,
                    kernel = ?report.kernel,
                    elapsed_ms = report.elapsed.as_millis(),
                    "ironbgpd stopped"
                );
                0
            }
            StopOutcome::Done(report) => {
                tracing::error!(
                    signal = %self.signal,
                    sessions = ?report.sessions,
                    kernel = ?report.kernel,
                    elapsed_ms = report.elapsed.as_millis(),
                    "ironbgpd stopped without finishing within the deadline"
                );
                1
            }
        }
    }
}

/// What the configuration makes necessary for readiness.
fn requirements(cfg: &config::Config) -> Requirements {
    let need = |required| {
        if required {
            Need::Required
        } else {
            Need::Optional
        }
    };
    Requirements {
        fib: need(cfg.daemon.fib_required),
        rpki: need(cfg.daemon.rpki.as_ref().is_some_and(|r| r.reject_invalid)),
    }
}

/// [`run`] with the session factory, health record and kernel supplied by the
/// caller. `kernel` is not polled before the health listener is up.
///
/// Startup binds everything the daemon must listen on before it starts a
/// session, so a failure at any of them leaves nobody dialled. A request to
/// stop that arrives meanwhile is answered before any session starts.
pub(super) async fn run_until<H, F, W>(
    cfg: config::Config,
    management: ManagementListener,
    spawn_fn: F,
    health: Health,
    kernel: impl Future<Output = KernelFibParts<W>>,
    mut stop: StopRequests,
) -> Exit
where
    H: SessionHandle + 'static,
    F: Fn(SessionConfig) -> H + Clone + Send + Sync + 'static,
    W: FibWrite + Send + Sync + 'static,
{
    let mut cfg = cfg;
    // Before any session exists, and whatever the configuration: a record of
    // a planned restart is used by this start or by none (ADR-027).
    if let Some(record) = &cfg.planned_restart_record {
        let restart_time =
            std::time::Duration::from_secs(u64::from(cfg.daemon.graceful_restart_time.min(4095)));
        let taken = planned_restart::take(record, restart_time);
        cfg.previous_stop = taken.previous_stop();
        // F stays 0 (above) and the start goes on: only the claim of
        // preserved forwarding depends on the record (ADR-027).
        if let planned_restart::Taken::Stuck { error, taint } = &taken {
            tracing::error!(
                reason = Condition::PlannedRestartRecordStuck.code(),
                path = %record.display(),
                %error,
                %taint,
                "the planned-restart record cannot be removed: this start clears the \
                 Forwarding State bit; `taint` says whether a later start could still \
                 believe it. Make its directory writable by the daemon's user"
            );
            health.degrade(
                Condition::PlannedRestartRecordStuck,
                format!("{}: cannot be removed: {error}; {taint}", record.display()),
            );
        }
        if let planned_restart::Taken::NotAFile { kind } = &taken {
            tracing::error!(
                reason = Condition::PlannedRestartRecordNotAFile.code(),
                path = %record.display(),
                kind,
                "the planned-restart record path is not a regular file, so it is not a \
                 record: it is left as it is, and this start clears the Forwarding State \
                 bit. Remove it, or set [daemon] planned_restart_record to a plain path"
            );
            health.degrade(
                Condition::PlannedRestartRecordNotAFile,
                format!("{} is {kind}; left untouched", record.display()),
            );
        }
        if let planned_restart::Taken::NotDurable { error } = &taken {
            tracing::error!(
                reason = Condition::PlannedRestartRecordNotDurable.code(),
                path = %record.display(),
                %error,
                "the planned-restart record was removed but its directory could not be \
                 flushed, so it could come back after a power loss: this start clears the \
                 Forwarding State bit"
            );
            health.degrade(
                Condition::PlannedRestartRecordNotDurable,
                format!(
                    "{}: removed, but the directory could not be flushed: {error}",
                    record.display()
                ),
            );
        }
    }
    // Said now, not found after the next restart: a record the stop cannot
    // write turns the setting into a no-op (ADR-027).
    if let Some(record) = cfg
        .planned_restart_record
        .as_ref()
        .filter(|_| cfg.daemon.forwarding_state_after_restart)
        && let Err(e) = planned_restart::probe(record)
    {
        tracing::warn!(
            path = %record.display(),
            error = %e,
            "the planned-restart record cannot be written: forwarding_state_after_restart \
             has no effect, and every restart clears the Forwarding State bit. Make the \
             directory writable or set [daemon] planned_restart_record"
        );
        health.degrade(
            Condition::PlannedRestartRecordUnwritable,
            format!("{}: {e}", record.display()),
        );
    }
    // Also before any session exists: whether the first OPENs may claim
    // preserved forwarding state after a crash (ADR-073).
    set_up_originated_store(&mut cfg, &health).await;
    let policy = ShutdownPolicy {
        deadline: cfg.daemon.shutdown_deadline,
        mode: cfg.daemon.shutdown_mode,
        message: cfg.daemon.shutdown_message.clone(),
        planned_restart_record: cfg.planned_restart_record.clone().filter(|_| {
            cfg.daemon.forwarding_state_after_restart
                && cfg.daemon.shutdown_mode == ShutdownMode::Retain
        }),
    };
    let booted = match boot(cfg, management, spawn_fn, &health, kernel, &mut stop).await {
        Ok(booted) => booted,
        Err(exit) => return exit,
    };
    let Booted {
        supervisor,
        lifecycle,
        sessions,
        kernel,
    } = booted;

    let signal = tokio::select! {
        failure = supervisor.run() => return Exit::Failed(failure),
        signal = stop.next() => signal,
    };
    // Supervision ends with the selection above: from here every task is
    // stopped on purpose.
    tracing::info!(
        %signal,
        mode = %policy.mode,
        deadline_secs = policy.deadline.total().as_secs(),
        "stop requested: shutting down"
    );
    health.stopping();

    // A second request is an operator who will not wait.
    let outcome = tokio::select! {
        report = shutdown::coordinator::shut_down(
            policy.deadline,
            policy.mode,
            policy.message.as_ref(),
            &lifecycle,
            &sessions,
            &kernel,
        ) => StopOutcome::Done(report),
        again = stop.next() => {
            tracing::error!(%again, "second request to stop: exiting now");
            StopOutcome::Abandoned
        }
    };
    // A `retain` stop that ran is a planned restart: the next start may set
    // the Forwarding State bit (ADR-027). An abandoned one is not recorded.
    if let (StopOutcome::Done(_), Some(record)) = (&outcome, &policy.planned_restart_record) {
        match planned_restart::record(record) {
            Ok(()) => tracing::info!(
                path = %record.display(),
                "planned restart recorded: the next start sets the Forwarding State bit"
            ),
            Err(e) => tracing::error!(
                path = %record.display(),
                error = %e,
                "cannot record the planned restart: the next start clears the \
                 Forwarding State bit, and peers remove our routes when the sessions return"
            ),
        }
    }
    Exit::Stopped(Stopped { signal, outcome })
}

/// Reads the originated-route store before any session exists, and decides
/// whether the first OPEN to each peer may set the Forwarding State bit on
/// its account (ADR-073). With the setting off, a store left at the path is
/// invalidated, so that a later start with it on does not believe routes
/// this process changes without it.
async fn set_up_originated_store(cfg: &mut config::Config, health: &Health) {
    use crate::originated_store::{Invalidation, Opened, OriginatedStore};

    let Some(path) = cfg.originated_store.path.clone() else {
        return;
    };
    if !cfg.daemon.forwarding_state_after_crash {
        let invalidated = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || crate::originated_store::invalidate(&path))
                .await
                .unwrap_or_else(|e| Invalidation::Failed(io_error(&e), io_error(&e)))
        };
        match invalidated {
            Invalidation::Absent => {}
            Invalidation::Removed | Invalidation::Truncated(_) => tracing::info!(
                path = %path.display(),
                %invalidated,
                "forwarding_state_after_crash is off: the originated-route store a previous \
                 process left is no longer kept up to date"
            ),
            Invalidation::Failed(..) => {
                tracing::error!(
                    reason = Condition::OriginatedStoreUnusable.code(),
                    path = %path.display(),
                    %invalidated,
                    "forwarding_state_after_crash is off, and the originated-route store a \
                     previous process left could not be removed: remove it by hand before \
                     turning the setting on again"
                );
                health.degrade(
                    Condition::OriginatedStoreUnusable,
                    format!("{}: {invalidated}", path.display()),
                );
            }
        }
        return;
    }
    let on_failure = {
        let health = health.clone();
        let path = path.clone();
        std::sync::Arc::new(move |failed: &crate::originated_store::Failed| {
            tracing::error!(
                reason = Condition::OriginatedStoreFailed.code(),
                path = %path.display(),
                %failed,
                "a write to the originated-route store failed: the change is applied anyway, \
                 the store is off until the next start, and that start clears the Forwarding \
                 State bit"
            );
            health.degrade(
                Condition::OriginatedStoreFailed,
                format!("{}: {failed}", path.display()),
            );
        })
    };
    let opened = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || OriginatedStore::open(&path, on_failure)).await
    };
    let (store, opened) = match opened {
        Ok(opened) => opened,
        // The open did not finish, so nothing keeps the file up to date:
        // the next start must not believe it.
        Err(e) => {
            let invalidated = {
                let path = path.clone();
                tokio::task::spawn_blocking(move || crate::originated_store::invalidate(&path))
                    .await
                    .unwrap_or_else(|j| Invalidation::Failed(io_error(&j), io_error(&j)))
            };
            (
                None,
                Opened::Unusable {
                    error: io_error(&e),
                    invalidated,
                },
            )
        }
    };
    match &opened {
        Opened::Intact(contents) => tracing::info!(
            path = %path.display(),
            originations = contents.originations,
            withdrawals = contents.withdrawals,
            earlier_starts = contents.marks,
            torn = contents.torn,
            "the originated-route store was read intact: the routes the previous process \
             originated are kept as stale forwarding state until CompleteReplay, and the first \
             OPEN to each peer sets the Forwarding State bit"
        ),
        Opened::Unconfirmed(contents) => tracing::warn!(
            path = %path.display(),
            originations = contents.originations,
            withdrawals = contents.withdrawals,
            earlier_starts = contents.marks,
            "the originated-route store was begun by a start that did not believe the store \
             before it, and was never confirmed (not every configured peer had a session with \
             that process whose first OPEN cleared the Forwarding State bit): a peer may still \
             hold routes the store does not, so this start clears the Forwarding State bit, and \
             peers remove the routes they kept when the sessions return"
        ),
        Opened::Missing => tracing::warn!(
            path = %path.display(),
            "forwarding_state_after_crash is on but there is no originated-route store (a \
             first start, or it was lost): this start clears the Forwarding State bit, and \
             peers remove the routes they kept when the sessions return"
        ),
        Opened::Corrupt { damage, aside } => {
            let aside = match aside {
                Ok(aside) => format!("moved to {}", aside.display()),
                Err(e) => format!("could not be moved aside: {e}"),
            };
            tracing::error!(
                reason = Condition::OriginatedStoreCorrupt.code(),
                path = %path.display(),
                %damage,
                %aside,
                "the originated-route store is damaged: this start clears the Forwarding State \
                 bit, and peers remove the routes they kept when the sessions return"
            );
            health.degrade(
                Condition::OriginatedStoreCorrupt,
                format!("{}: {damage}; {aside}", path.display()),
            );
        }
        Opened::Unusable { error, invalidated } => {
            tracing::error!(
                reason = Condition::OriginatedStoreUnusable.code(),
                path = %path.display(),
                %error,
                %invalidated,
                "the originated-route store cannot be used: this start clears the Forwarding \
                 State bit, and peers remove the routes they kept when the sessions return"
            );
            health.degrade(
                Condition::OriginatedStoreUnusable,
                format!("{}: {error}; {invalidated}", path.display()),
            );
        }
    }
    if store.is_none() && !matches!(opened, Opened::Unusable { .. }) {
        health.degrade(
            Condition::OriginatedStoreUnusable,
            format!(
                "{}: cannot be written; the next start clears the Forwarding State bit",
                path.display()
            ),
        );
    }
    cfg.originated_store.preserved = opened.preserved();
    cfg.originated_store.store = store;
}

fn io_error(e: &impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// What the daemon says about how it is to be stopped, kept from the config.
struct ShutdownPolicy {
    deadline: ShutdownDeadline,
    mode: ShutdownMode,
    message: Option<ShutdownMessage>,
    /// Where a finished stop records a planned restart: set only with
    /// `forwarding_state_after_restart` and `shutdown_mode = "retain"`.
    planned_restart_record: Option<std::path::PathBuf>,
}

/// A started daemon: what watches it, and what stops it.
struct Booted {
    supervisor: Supervisor,
    lifecycle: crate::management::Lifecycle,
    sessions: DaemonSessions,
    kernel: KernelRoutes,
}

/// Starts everything, and the sessions last.
async fn boot<H, F, W>(
    cfg: config::Config,
    management: ManagementListener,
    spawn_fn: F,
    health: &Health,
    kernel: impl Future<Output = KernelFibParts<W>>,
    stop: &mut StopRequests,
) -> Result<Booted, Exit>
where
    H: SessionHandle + 'static,
    F: Fn(SessionConfig) -> H + Clone + Send + Sync + 'static,
    W: FibWrite + Send + Sync + 'static,
{
    let health = health.clone();
    let lifecycle = management.lifecycle.clone();
    let daemon_start = std::time::Instant::now();
    let bgp_port = cfg.daemon.bgp_port;
    let metrics = cfg.daemon.metrics_endpoint();
    let local_as = cfg.daemon.local_as;
    let local_bgp_id = cfg.daemon.bgp_id;
    let hold_time = cfg.daemon.hold_time;
    let needs = requirements(&cfg);
    health.require(needs);
    let mut supervisor = Supervisor::new(health.clone());

    // First, so that probes get an answer for the rest of startup.
    if let Some(port) = cfg.daemon.health_port {
        let addr = SocketAddr::new(cfg.daemon.health_address, port);
        if let Err(failure) = start_health_listener(addr, &health, &mut supervisor).await {
            return Err(Exit::Failed(failure));
        }
    }
    // Before any session exists, so none of its events go unrecorded.
    start_metrics(metrics, &cfg.peers, &health, &mut supervisor);

    // Also before any session exists: a required FIB that cannot be had stops
    // startup with nothing dialled.
    let kernel = kernel.await;
    // Routes that cannot be recorded are not installed, and a daemon asked to
    // install them does not run without.
    if let Some(why) = kernel.journal_unusable {
        return Err(Exit::Failed(startup_failed(
            &health,
            Startup::FibJournal,
            why,
        )));
    }
    if let Some(failure) = kernel.journal_failure {
        health.probe(
            Condition::KernelFibJournalUnwritable,
            Need::Required,
            failure,
        );
    }
    let fib_writer = match kernel.writer {
        _ if kernel.disabled => {
            tracing::info!("fib_install = false: no route is installed into the kernel");
            None
        }
        Ok(writer) => Some(writer),
        Err(e) if needs.fib == Need::Required => {
            return Err(Exit::Failed(startup_failed(
                &health,
                Startup::FibWriter,
                e.to_string(),
            )));
        }
        Err(e) => {
            tracing::warn!(
                "FIB integration unavailable: {e} — running without kernel route install"
            );
            health.degrade(Condition::KernelFibUnavailable, e.to_string());
            None
        }
    };
    if let Some(snapshot) = kernel.snapshot {
        probe_snapshot(snapshot, needs.fib, &health);
    }
    if let Some(tracker) = kernel.tracker {
        supervisor.watch(Task::KernelFibTracking, tracker);
    }
    let fib_change_rx = kernel.changes;

    let (state, event_rx, event_tx, stop_senders, incoming_senders, md5_passwords) =
        build_daemon(&cfg, spawn_fn.clone()).await;
    // Held so that neither channel closes, ending its reader, merely because
    // the task that writes to it was lost: the supervisor must name the task
    // that actually failed.
    let _event_tx = event_tx.clone();

    // What shutdown finishes: the kernel routes' only writer.
    let mut fib_manager = None;
    // Wire the live oracle and FIB writer into the daemon state now that
    // KernelFib is initialised.  No session event has been handled yet, so no
    // best-path recomputes are in flight — the update is safe.
    {
        let mut guard = state.write().await;
        if let Some((v4, v6)) = kernel.oracles {
            guard.set_oracles(v4, v6);
        }
        if let Some(writer) = fib_writer {
            fib_manager = Some(install_fib_writer(
                writer,
                kernel.resolver,
                needs.fib,
                &mut guard,
                &health,
                &mut supervisor,
            ));
        }
        // Read without the state lock when health is reported.
        let dead_sessions = guard.dead_sessions.subscribe();
        health.probe(Condition::PeerSessionTaskDead, Need::Optional, move || {
            let dead = dead_sessions.borrow();
            (!dead.is_empty()).then(|| {
                let peers: Vec<String> = dead.iter().map(ToString::to_string).collect();
                peers.join(",")
            })
        });
        // ADR-062: after the replay timeout, until `CompleteReplay`.
        let replay_timed_out = guard.replay_timed_out.subscribe();
        health.probe(Condition::ReplayIncomplete, Need::Optional, move || {
            replay_timed_out.borrow().map(|at| {
                format!(
                    "the replay timeout started the BGP sessions {} s ago and CompleteReplay has \
                     not come: End-of-RIB is withheld, so peers keep stale routes until it comes \
                     or their own timers end them",
                    at.elapsed().as_secs()
                )
            })
        });
        guard.selection_deferral = if guard.startup_gate.is_holding() {
            SelectionDeferral::held(cfg.daemon.selection_deferral_time)
        } else {
            SelectionDeferral::new(daemon_start, cfg.daemon.selection_deferral_time)
        };
    }

    // Channel for gRPC → event-loop command injection (AddPeer / RemovePeer).
    let (cmd_tx, cmd_rx) = mpsc::channel::<DaemonCommand>(32);

    // Spawn the gRPC management API server alongside the BGP event loop.
    let management_address = management.address;
    let grpc_state = Arc::clone(&state);
    let grpc_stop_senders = Arc::clone(&stop_senders);
    let _cmd_tx = cmd_tx.clone(); // See `_event_tx` above.
    let cmd_tx_for_shutdown = cmd_tx.clone();
    let (quiesce_loop, loop_quiesce) = oneshot::channel();
    let mut server = Box::pin(async move {
        grpc::serve(grpc_state, management, cmd_tx, grpc_stop_senders).await;
    });
    // `grpc::serve` binds before it first suspends and returns if it cannot, so
    // one poll tells whether it could, before anything can call the daemon ready.
    if futures::poll!(server.as_mut()).is_ready() {
        let detail = format!("cannot serve on {management_address}; see the gRPC server's error");
        return Err(Exit::Failed(startup_failed(
            &health,
            Startup::ManagementServer,
            detail,
        )));
    }
    supervisor.watch(Task::ManagementApi, tokio::spawn(server));
    // A handler's panic can leave the state half-changed: it ends the daemon
    // as the loss of a required task would (ADR-087).
    let handler_panics = state.read().await.handler_panics.clone();
    supervisor.watch(
        Task::ManagementHandler,
        tokio::spawn(handler_panics.first()),
    );

    start_rpki(
        cfg.daemon.rpki.clone(),
        needs.rpki,
        &state,
        &health,
        &mut supervisor,
    )
    .await;
    if let Err(failure) = start_bgp_listeners(
        bgp_port,
        &incoming_senders,
        &md5_passwords,
        &health,
        &mut supervisor,
    ) {
        return Err(Exit::Failed(failure));
    }

    // Spawn the command processor that handles AddPeer / RemovePeer at runtime.
    {
        let state_cmd = Arc::clone(&state);
        let stop_cmd = Arc::clone(&stop_senders);
        let incoming_cmd = Arc::clone(&incoming_senders);
        let keys_cmd = Arc::clone(&md5_passwords);
        // The same store as the policy RPCs use: one write lock.
        let peer_store = state.read().await.sidecar.clone().map(Arc::new);
        let close_drains = state.read().await.close_drains.clone();
        let processor = tokio::spawn(run_command_processor(
            cmd_rx,
            state_cmd,
            stop_cmd,
            incoming_cmd,
            keys_cmd,
            event_tx,
            spawn_fn,
            SpawnConfig {
                local_as,
                local_bgp_id,
                hold_time,
                graceful_restart_time: cfg.daemon.graceful_restart_time,
                configured_restarting: cfg.daemon.restarting,
                confederation_id: cfg.daemon.confederation_id,
                startup_instant: daemon_start, // R-bit expires after graceful_restart_time secs
                first_open_forwarding: SpawnConfig::first_open_forwarding(&cfg),
                md5_enforcement: cfg.daemon.tcp_md5_enforcement.into(),
                close_drains,
            },
            peer_store,
        ));
        supervisor.watch(Task::CommandProcessor, processor);
    }

    let sessions = DaemonSessions {
        state: Arc::clone(&state),
        sessions: Arc::clone(&stop_senders),
        incoming: Arc::clone(&incoming_senders),
        commands: cmd_tx_for_shutdown,
        event_loop: Mutex::new(Some(quiesce_loop)),
        events: tokio::sync::Mutex::new(None),
        close_drains: state.read().await.close_drains.clone(),
    };
    let state_for_start = Arc::clone(&state);
    let stop_for_start = Arc::clone(&stop_senders);
    supervisor.watch(
        Task::EventLoop,
        tokio::spawn(run_event_loop_quiescable(
            event_rx,
            state,
            stop_senders,
            Some(fib_change_rx),
            health.heartbeat(),
            Some(loop_quiesce),
        )),
    );
    // Asked to stop while starting: nothing has been dialled, so nothing is
    // owed to a peer and no route has been installed.
    if let Some(signal) = stop.pending() {
        tracing::info!(%signal, "stop requested during startup: exiting before any session starts");
        return Err(Exit::Stopped(Stopped {
            signal,
            outcome: StopOutcome::BeforeStart,
        }));
    }
    // Last: everything the daemon must listen on is bound, so a failure above
    // never follows a first dial.
    super::replay::start_initial(&state_for_start, &stop_for_start).await;
    health.startup_complete();
    Ok(Booted {
        supervisor,
        lifecycle,
        sessions,
        kernel: KernelRoutes(fib_manager),
    })
}

/// Starts the FIB writer task under supervision and hands `state` its input.
/// The manager is also returned, for shutdown to finish.
pub(super) fn install_fib_writer<W>(
    writer: W,
    resolver: Option<crate_fib::KernelResolver>,
    need: Need,
    state: &mut DaemonState,
    health: &Health,
    supervisor: &mut Supervisor,
) -> Arc<crate_fib::FibManager>
where
    W: FibWrite + Send + Sync + 'static,
{
    let (manager, task) = crate_fib::FibManager::spawn(writer, resolver);
    let failures = manager.failures();
    supervisor.watch(Task::FibWriter, task);
    health.probe(Condition::KernelFibRoutesNotApplied, need, move || {
        failures.describe()
    });
    let manager = Arc::new(manager);
    state.fib_manager = Some(Arc::clone(&manager) as _);
    manager
}

/// Binds and serves `/livez` and `/readyz`. Failing to is a startup failure:
/// whatever was configured to probe them would otherwise get no answer, or
/// another process's.
async fn start_health_listener(
    addr: SocketAddr,
    health: &Health,
    supervisor: &mut Supervisor,
) -> Result<(), FatalFailure> {
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            tracing::info!(%addr, "health endpoints listening");
            supervisor.watch(
                Task::HealthListener,
                tokio::spawn(http::serve(listener, health.clone())),
            );
            Ok(())
        }
        Err(e) => Err(startup_failed(
            health,
            Startup::HealthListener,
            format!("cannot bind {addr}: {e}"),
        )),
    }
}

/// Whether the kernel route snapshot can be trusted now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SnapshotState {
    /// The first dump has not finished.
    Loading,
    Current,
    /// Resynchronizing after a netlink failure.
    Stale(String),
}

/// What the kernel route table gives the daemon.
pub(super) struct KernelFibParts<W> {
    /// Next-hop oracles; `None` keeps every next hop reachable.
    pub(super) oracles: Option<(crate_fib::DaemonOracle, crate_fib::DaemonOracle)>,
    /// Finds the immediate next hop of each route the writer installs; `None`
    /// hands `NEXT_HOP` to the writer as it is.
    pub(super) resolver: Option<crate_fib::KernelResolver>,
    /// The route writer, or why it cannot be opened.
    pub(super) writer: std::io::Result<W>,
    /// `fib_install = false`: `writer` is not to be used.
    pub(super) disabled: bool,
    /// Why routes cannot be recorded, where they were to be installed.
    pub(super) journal_unusable: Option<String>,
    /// Reports a journal that has stopped being writable.
    pub(super) journal_failure: Option<Box<dyn Fn() -> Option<String> + Send + Sync>>,
    pub(super) changes: watch::Receiver<()>,
    /// The tracking task, where there is one to watch.
    pub(super) tracker: Option<JoinHandle<Result<(), String>>>,
    pub(super) snapshot: Option<Box<dyn Fn() -> SnapshotState + Send + Sync>>,
}

/// Reports a snapshot that cannot be trusted. A first dump still running only
/// matters where the FIB is required.
fn probe_snapshot(
    snapshot: Box<dyn Fn() -> SnapshotState + Send + Sync>,
    need: Need,
    health: &Health,
) {
    health.probe(
        Condition::KernelFibTrackingUnavailable,
        need,
        move || match snapshot() {
            SnapshotState::Current => None,
            SnapshotState::Stale(reason) => Some(reason),
            SnapshotState::Loading => {
                (need == Need::Required).then(|| "initial route dump not finished".to_string())
            }
        },
    );
}

/// Whether routes are to be installed, and where their record is kept.
pub(super) enum RouteInstall {
    /// `fib_install = false`.
    Disabled,
    Recorded(Option<std::path::PathBuf>),
}

impl RouteInstall {
    fn configured(daemon: &config::DaemonConfig) -> Self {
        if daemon.fib_install {
            Self::Recorded(daemon.fib_journal.clone())
        } else {
            Self::Disabled
        }
    }
}

/// Starts kernel FIB tracking and opens the route writer, after removing the
/// routes a previous run recorded as its own and left behind.
async fn open_kernel_fib(
    tables: config::FibTables,
    fib_metric: u32,
    install: RouteInstall,
    need: Need,
) -> KernelFibParts<ironbgp_sys::FibWriter> {
    // Spawn the kernel FIB tracker and install the FibManager.
    //
    // KernelFib dumps the initial routing table and then tracks RTM_NEWROUTE /
    // RTM_DELROUTE events; KernelOracle exposes the snapshot for next-hop
    // reachability queries.  FibWriter handles the write side (route install /
    // remove).  On non-Linux platforms both are no-ops.
    //
    // The tracker follows the table next hops are resolved against; the writer
    // owns the one routes are installed into (issue #300).
    tracing::info!(
        fib_table = tables.install,
        next_hop_table = tables.next_hop,
        "kernel routing tables"
    );
    let (kernel_fib, fib_change_rx) = ironbgp_sys::KernelFib::new(tables.next_hop);
    // oracle() takes &self; build oracles before spawn() moves kernel_fib into
    // the background task.  Only on Linux, where spawn() actually populates the
    // FIB snapshot via rtnetlink — on non-Linux the snapshot stays empty (stub
    // spawn is a no-op), so wiring DaemonOracle would mark every next-hop
    // unreachable and silently drop all peer routes from best-path selection.
    // AlwaysReachable (the DaemonState default) is correct there.
    let disabled = matches!(install, RouteInstall::Disabled);
    let slot = (!disabled).then_some(crate_fib::InstallSlot {
        table: tables.install,
        metric: fib_metric,
        resolving_table: tables.next_hop,
    });
    let oracles = cfg!(target_os = "linux").then(|| {
        (
            crate_fib::DaemonOracle(kernel_fib.oracle(), slot),
            crate_fib::DaemonOracle(kernel_fib.oracle(), slot),
        )
    });
    let resolver =
        slot.filter(|_| cfg!(target_os = "linux"))
            .map(|slot| crate_fib::KernelResolver {
                oracle: kernel_fib.oracle(),
                slot,
            });

    // Elsewhere the writer does nothing, which is no forwarding to require.
    let mut writer = if disabled {
        Err(std::io::Error::other("fib_install = false"))
    } else if need == Need::Required && !cfg!(target_os = "linux") {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "kernel FIB integration is only available on Linux",
        ))
    } else {
        ironbgp_sys::FibWriter::new(tables.install, fib_metric)
    };

    // Gap 4: remove what a previous run left behind, before the event loop
    // starts. Only on Linux is there anything to record or remove.
    let mut journal_unusable = None;
    let mut journal_failure: Option<Box<dyn Fn() -> Option<String> + Send + Sync>> = None;
    if cfg!(target_os = "linux")
        && let RouteInstall::Recorded(path) = &install
        && let Ok(unrecorded) = writer
    {
        match crate_fib::adopt_record(unrecorded, path.as_deref()).await {
            Ok((recorded, journal)) => {
                writer = Ok(recorded);
                journal_failure = Some(Box::new(move || {
                    ironbgp_sys::RouteLedger::failure(&*journal)
                }));
            }
            Err(why) => {
                writer = Err(std::io::Error::other(why.clone()));
                journal_unusable = Some(why);
            }
        }
    }

    let mut tracker = None;
    let mut snapshot: Option<Box<dyn Fn() -> SnapshotState + Send + Sync>> = None;
    // The table is tracked wherever next hops are resolved, installing or not.
    if writer.is_ok() || disabled {
        // The supervisor recovers from netlink loss on its own and reports
        // through the status channel; it returns only if no netlink socket
        // can be opened at all.
        tokio::spawn(crate_fib::log_fib_status(kernel_fib.status()));
        // Elsewhere `spawn` is a stub that returns at once.
        if cfg!(target_os = "linux") {
            let status = kernel_fib.status();
            snapshot = Some(Box::new(move || match status.borrow().health() {
                SnapshotHealth::Ready { .. } => SnapshotState::Current,
                SnapshotHealth::Degraded { cause, .. } => {
                    SnapshotState::Stale(format!("resynchronizing: {cause}"))
                }
                _ => SnapshotState::Loading,
            }));
            tracker = Some(tokio::spawn(async move {
                kernel_fib.spawn().await.map_err(|e| {
                    format!("{e}; next-hop reachability will not reflect the kernel routing table")
                })
            }));
        }
    }

    KernelFibParts {
        disabled,
        journal_unusable,
        journal_failure,
        oracles,
        resolver,
        writer,
        changes: fib_change_rx,
        tracker,
        snapshot,
    }
}

/// Starts the Prometheus endpoint when a port is configured, and publishes
/// the series that must exist before any event has happened.
fn start_metrics(
    metrics: Option<MetricsEndpoint>,
    peers: &[config::PeerConfig],
    health: &Health,
    supervisor: &mut Supervisor,
) {
    // Install Prometheus metrics endpoint when configured.  A bind failure
    // (e.g. port already in use) degrades observability only — BGP session
    // management and route propagation do not depend on it — so the daemon
    // continues, degraded.
    if let Some(endpoint) = metrics {
        match crate::metrics::install(endpoint) {
            Ok(exporter) => {
                supervisor.watch(
                    Task::MetricsExporter,
                    tokio::spawn(async move { exporter.await.map_err(|e| format!("{e:?}")) }),
                );
                crate::metrics::init_task_failures();
                // Pre-register every statically-configured peer so a peer
                // that never reaches Established (misconfigured, unreachable)
                // is still visible as "down" rather than having no metrics
                // series at all — see metrics.rs's `register_peer` doc comment.
                for peer in peers {
                    crate::metrics::register_peer(peer.address);
                }
                // Same reasoning for the global Loc-RIB gauges: they are set
                // by `flush_pending`, so a daemon that has changed nothing yet
                // would otherwise show no Loc-RIB size at all instead of a
                // real 0.
                crate::metrics::set_loc_rib_sizes(0, 0);
                // Same reasoning again for self-originated routes: only
                // touched by origination.rs's event-driven functions, so a
                // daemon that has not yet originated anything would
                // otherwise show no series at all instead of a real 0.
                crate::metrics::update_originated_routes(0, 0);
                // Same reasoning again for the kernel FIB gauge: only touched
                // by fib::process_batch's event-driven success arms, so a
                // daemon that has not yet written anything to the kernel
                // would otherwise show no series at all instead of a real 0.
                crate::metrics::init_fib_routes_installed();
            }
            Err(e) => {
                task_failed(
                    health,
                    Task::MetricsExporter,
                    &format!(
                        "metrics endpoint on port {} unavailable: {e}",
                        endpoint.port()
                    ),
                );
            }
        }
    }
}

/// Spawns the RPKI RTR client when configured.
async fn start_rpki(
    rpki: Option<config::RpkiConfig>,
    need: Need,
    state: &Arc<RwLock<DaemonState>>,
    health: &Health,
    supervisor: &mut Supervisor,
) {
    // Spawn the RPKI RTR client when configured. Unlike FibWriter::new (sync,
    // fails fast), this is async-forever — there's no Result to match at
    // spawn time. "Failure" (connect refused, version mismatch, etc.)
    // surfaces later via RtrStatus.connected == false, which is why the
    // read-only gRPC/CLI status surface matters for operator visibility.
    if let Some(rpki_cfg) = rpki {
        let (handle, client) = ironbgp_rpki::RtrClient::spawn(ironbgp_rpki::RtrConfig {
            host: rpki_cfg.host.clone(),
            port: rpki_cfg.port,
            max_answer_records: rpki_cfg.max_answer_records,
            ..Default::default()
        });
        supervisor.watch(Task::RpkiClient, client);
        // Rejecting Invalid routes needs data to judge them by; a lost
        // connection with data still usable (RFC 8210 §6) does not.
        let cache = handle.clone();
        health.probe(Condition::RpkiDataUnavailable, need, move || {
            unusable_validation_data(&cache.status())
        });
        let cache = handle.clone();
        health.probe(
            Condition::RpkiCacheDisconnected,
            Need::Optional,
            move || {
                let status = cache.status();
                (!status.connected).then(|| {
                    status
                        .last_error
                        .unwrap_or_else(|| "not connected yet".to_string())
                })
            },
        );
        if let Some(reeval) = install_rpki(handle, rpki_cfg.reject_invalid, state).await {
            supervisor.watch(Task::RpkiReevaluation, reeval);
        }
        tracing::info!(
            host = %rpki_cfg.host,
            port = rpki_cfg.port,
            reject_invalid = rpki_cfg.reject_invalid,
            "RPKI RTR client started"
        );
    }
}

/// RFC 4724 §4.2: "If the session does not get re-established within the
/// "Restart Time" that the peer advertised previously, the Receiving Speaker
/// MUST delete all the stale routes". A replay timeout that long cannot open
/// the sessions in time by itself.
fn warn_if_replay_timeout_outlasts_restart_time(daemon: &config::DaemonConfig) {
    if daemon.graceful_restart_time > 0 && daemon.replay_timeout >= daemon.graceful_restart_time {
        tracing::warn!(
            replay_timeout = daemon.replay_timeout,
            graceful_restart_time = daemon.graceful_restart_time,
            "replay_timeout is not less than graceful_restart_time: unless CompleteReplay \
             comes sooner, peers delete the routes they retained before the sessions start"
        );
    }
}

/// Why the cache holds nothing to validate with, or `None` while it holds
/// data that RFC 8210 §6 still allows to be used.
fn unusable_validation_data(status: &ironbgp_rpki::RtrStatus) -> Option<String> {
    if status
        .expires_at
        .is_some_and(|at| at > std::time::Instant::now())
    {
        return None;
    }
    Some(if status.expired {
        "cache data expired".to_string()
    } else {
        match &status.last_error {
            Some(error) => format!("no validation data: {error}"),
            None => "not synchronized yet".to_string(),
        }
    })
}

/// Binds and spawns the IPv4 and IPv6 BGP listeners. At least one must bind.
fn start_bgp_listeners(
    bgp_port: u16,
    incoming_senders: &Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    md5_passwords: &Md5Keys,
    health: &Health,
    supervisor: &mut Supervisor,
) -> Result<(), FatalFailure> {
    // Spawn the BGP TCP listeners for inbound connections (RFC 4271 §6.8).
    // Two independent listeners (IPv4 and IPv6) rather than one dual-stack
    // socket — see serve_bgp_listener's doc comment for why. Each family's
    // bind failure is independent, so e.g. an environment with IPv6 disabled
    // still gets a working IPv4 listener (dial-only for v6 in that case).
    let mut bound = Vec::new();
    let mut failed = Vec::new();
    for (family, ip) in [
        (ListenerFamily::Ipv4, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        (ListenerFamily::Ipv6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    ] {
        let addr = SocketAddr::new(ip, bgp_port);
        match bind_bgp_listener(addr, Arc::clone(md5_passwords)) {
            Ok(listener) => bound.push((family, listener)),
            Err(e) => failed.push((family, format!("cannot bind {addr}: {e}"))),
        }
    }
    if bound.is_empty() {
        let details: Vec<String> = failed.into_iter().map(|(_, detail)| detail).collect();
        return Err(startup_failed(
            health,
            Startup::NoBgpListener,
            details.join("; "),
        ));
    }
    for (family, detail) in failed {
        tracing::error!(
            detail,
            "BGP listener failed; dial-only for this address family"
        );
        crate::metrics::on_task_failure(Task::BgpListener(family));
        health.degrade(Condition::BgpListenerDown(family), detail);
    }
    // All recorded before any is watched: losing the last one is fatal.
    for (family, _) in &bound {
        health.listener_bound(*family);
    }
    for (family, listener) in bound {
        supervisor.watch(
            Task::BgpListener(family),
            tokio::spawn(serve_bgp_listener(listener, Arc::clone(incoming_senders))),
        );
    }
    Ok(())
}

/// Sets up BGP sessions for every configured peer and constructs the initial
/// [`DaemonState`].
///
/// `spawn_fn` is called once per peer to create a [`SessionHandle`]. No
/// session is started: it neither dials nor accepts until
/// [`start_sessions`](super::replay::start_initial) sends it `Start`, which
/// `run_with` does once every required listener is bound. The returned tuple
/// contains:
///
/// - The shared daemon state (pre-populated with per-peer RIBs and policies).
/// - The event receiver that drains `(peer_ip, SessionEvent)` messages from
///   the per-peer forwarding tasks, and a sender for it.
/// - The stop-sender map, through which the event loop and the command
///   processor stop or reset sessions.
/// - The incoming-sender map the BGP listeners use to hand inbound
///   connections to sessions.
/// - The TCP MD5 key table for inbound connections, holding every static
///   peer's key. No listener is bound yet; each installs its family's keys
///   when it binds, before it listens.
///
/// Extracted from `run_with()` so it can be driven in tests by supplying a
/// mock `spawn_fn` — no real TCP sockets needed.
pub(crate) async fn build_daemon<H, F>(
    cfg: &config::Config,
    spawn_fn: F,
) -> (
    Arc<RwLock<DaemonState>>,
    mpsc::Receiver<(IpAddr, SessionEvent)>,
    mpsc::Sender<(IpAddr, SessionEvent)>, // kept alive for AddPeer forwarding
    Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    Md5Keys, // RFC 2385 keys for inbound connections
)
where
    H: SessionHandle,
    F: Fn(SessionConfig) -> H,
{
    let local_as = cfg.daemon.local_as;
    let local_bgp_id = cfg.daemon.bgp_id;

    let (event_tx, event_rx) = mpsc::channel::<(IpAddr, SessionEvent)>(256);
    let mut update_senders: HashMap<IpAddr, mpsc::Sender<UpdateMessage>> = HashMap::new();
    // stop_senders: shared with the command processor so AddPeer/RemovePeer can
    // insert/remove without touching the event loop directly.
    let stop_senders: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // incoming_senders: shared with the BGP listener so AddPeer immediately
    // accepts inbound connections from newly configured peers.
    let incoming_senders: Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    // md5_passwords: TCP MD5 keys for inbound connections. The listeners
    // install them on their sockets when they bind, before listening.
    let md5_passwords: Md5Keys = Arc::new(ListenerKeys::default());
    let md5_enforcement = Md5Enforcement::from(cfg.daemon.tcp_md5_enforcement);
    warn_if_md5_best_effort(md5_enforcement, &cfg.peers);

    let close_drains = CloseDrains::new();
    let spawn_config = SpawnConfig {
        close_drains: close_drains.clone(),
        local_as,
        local_bgp_id,
        hold_time: cfg.daemon.hold_time,
        graceful_restart_time: cfg.daemon.graceful_restart_time,
        configured_restarting: cfg.daemon.restarting,
        confederation_id: cfg.daemon.confederation_id,
        startup_instant: std::time::Instant::now(),
        first_open_forwarding: SpawnConfig::first_open_forwarding(cfg),
        md5_enforcement,
    };

    // Held sessions are spawned and registered but not started: the command
    // processor starts them on `CompleteReplay` or the replay timeout.
    let startup_gate = StartupGate::new(cfg.daemon.replay_timeout);
    warn_if_replay_timeout_outlasts_restart_time(&cfg.daemon);

    for peer in &cfg.peers {
        // No peer has had a session with a process that is only now starting.
        let (session_cfg, reconnect) =
            peer_session(peer, &spawn_config, SessionHistory::NeverEstablished);

        // The listener key is configured before the peer can appear in
        // incoming_senders.
        if let Some(auth) = session_tcp_md5(peer, md5_enforcement) {
            set_listener_key(&md5_passwords, peer.address, auth);
        }

        // Not started here: nothing dials out until everything the daemon
        // must listen on is bound (see `start_sessions`).
        let handle = spawn_fn(session_cfg);
        handle.set_reconnect_capabilities(reconnect).await;

        update_senders.insert(peer.address, super::pump::no_session_queue());
        stop_senders
            .lock()
            .unwrap()
            .insert(peer.address, handle.stop_sender());
        incoming_senders
            .write()
            .await
            .insert(peer.address, handle.incoming_sender());
        tokio::spawn(forward_events(handle, peer.address, event_tx.clone()));
    }
    // Keep a clone of event_tx alive; the caller returns it so the command
    // processor can forward events from dynamically added sessions.  The
    // channel closes when every forwarding task exits AND this clone is dropped.

    // Build a reference capability set for DaemonState.config_capabilities.
    // This is used to check whether we advertise GR (for the "peer doesn't
    // support GR" warning in on_established) — not for per-session OPENs.
    // The R and F bits are not read from it.
    let config_capabilities = build_local_capabilities(
        local_as,
        cfg.daemon.graceful_restart_time,
        LocalRestartBits::RE_ESTABLISHING,
        None,
    );
    let mut state = DaemonState::new(
        local_as,
        local_bgp_id,
        cfg.daemon.local_ipv6,
        cfg.daemon.cluster_id,
        cfg.daemon.confederation_id,
        &cfg.peers,
        update_senders,
        config_capabilities,
    );
    state.startup_gate = startup_gate;
    state.close_drains = close_drains;
    state.peer_context = crate::validation::PeerContext::of(&cfg.daemon);
    state
        .originated_store
        .clone_from(&cfg.originated_store.store);
    // A store this start did not believe is confirmed once every peer has
    // been told F = 0; with F = 1 on another account (ADR-027), a peer keeps
    // routes the store does not hold, and it is not (#501).
    state.store_awaits_confirmation = state.originated_store.is_some()
        && !cfg.originated_store.preserved
        && spawn_config.first_open_forwarding == ForwardingState::NotPreserved;
    if let Some(path) = &cfg.sidecar_path {
        state.sidecar = Some(DynamicPeerStore::new(path.clone()));
        state.peer_persistence =
            PeerPersistence::with_sidecar(&cfg.peers, &cfg.restored.dynamic_peers);
        // `cfg.peers` holds the policy in force; the restored ledger holds the
        // definitions it came from.
        let mut ledger = cfg.restored.policies.clone();
        for peer in &cfg.peers {
            if ledger.definition(peer.address).is_none() {
                ledger.define_from_file(peer.address, policy_defaults(peer, local_as));
            }
        }
        state.policy_ledger = ledger;
    }
    let state = Arc::new(RwLock::new(state));

    (
        state,
        event_rx,
        event_tx,
        stop_senders,
        incoming_senders,
        md5_passwords,
    )
}

/// [`build_daemon`], then the start that `run_with` makes once it has bound
/// what it listens on, for the suites that drive sessions without it.
#[cfg(test)]
pub(crate) async fn build_started_daemon<H, F>(
    cfg: &config::Config,
    spawn_fn: F,
) -> (
    Arc<RwLock<DaemonState>>,
    mpsc::Receiver<(IpAddr, SessionEvent)>,
    mpsc::Sender<(IpAddr, SessionEvent)>,
    Arc<Mutex<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    Arc<RwLock<HashMap<IpAddr, mpsc::Sender<SessionCommand>>>>,
    Md5Keys,
)
where
    H: SessionHandle,
    F: Fn(SessionConfig) -> H,
{
    let built = build_daemon(cfg, spawn_fn).await;
    super::replay::start_initial(&built.0, &built.3).await;
    built
}

#[cfg(test)]
mod exit_code_tests {
    //! The exit status of a stop that ran to its end (ADR-075, amending
    //! ADR-058): an unconfirmed NOTIFICATION on a `withdraw` stop has a status
    //! of its own, below anything left undone.

    use std::time::Duration;

    use super::{EXIT_UNCONFIRMED_WITHDRAWAL, StopOutcome, Stopped};
    use crate::shutdown::{
        ShutdownMode, Signal,
        coordinator::{Closed, KernelOutcome, Report},
    };

    fn exit_code(mode: ShutdownMode, undelivered: usize, unconfirmed: usize) -> i32 {
        let kernel = match mode {
            ShutdownMode::Withdraw => KernelOutcome::Withdrawn {
                removed: 1,
                failed: 0,
            },
            ShutdownMode::Retain => KernelOutcome::Retained {
                routes: 1,
                unapplied: 0,
            },
        };
        Stopped {
            signal: Signal::Terminate,
            outcome: StopOutcome::Done(Report {
                mode,
                sessions: Some(Closed {
                    clean: 2 - undelivered,
                    undelivered,
                    outstanding: 0,
                    unconfirmed,
                }),
                kernel: Some(kernel),
                elapsed: Duration::ZERO,
            }),
        }
        .exit_code()
    }

    #[test]
    fn an_unconfirmed_withdrawal_exits_with_its_own_status() {
        assert_eq!(EXIT_UNCONFIRMED_WITHDRAWAL, 3);
        assert_eq!(exit_code(ShutdownMode::Withdraw, 0, 1), 3);
        assert_eq!(exit_code(ShutdownMode::Withdraw, 0, 2), 3);
    }

    /// Controls: every peer confirmed is 0; in `retain` mode the peer keeps or
    /// drops our routes the same with or without the NOTIFICATION, so it is 0;
    /// a NOTIFICATION not written at all is 1, whatever else.
    #[test]
    fn the_other_outcomes_keep_their_status() {
        assert_eq!(exit_code(ShutdownMode::Withdraw, 0, 0), 0);
        assert_eq!(exit_code(ShutdownMode::Retain, 0, 1), 0);
        assert_eq!(exit_code(ShutdownMode::Withdraw, 1, 1), 1);
        assert_eq!(exit_code(ShutdownMode::Retain, 1, 0), 1);
    }
}
