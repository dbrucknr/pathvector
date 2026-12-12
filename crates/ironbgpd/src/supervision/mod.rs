//! Task supervision: which long-lived tasks exist, what the loss of each
//! means, and the watch over them.
//!
//! Failures come in three classes:
//!
//! | Class | Result |
//! |---|---|
//! | Startup failure ([`Startup`]) | the process exits before it is ever ready |
//! | A task ends while running, by panic, return or cancellation | a required task: the process exits. An optional one: degraded |
//! | A task is alive but its backend is failing | never exits. Required: not ready until it recovers. Optional: degraded |
//!
//! Nothing is restarted here. Retrying a BGP session after a protocol failure
//! belongs to the session task itself.
//!
//! - [`health`] — the model: liveness, readiness and conditions.
//! - [`fib`] — notices kernel route writes that fail.
//! - [`http`] — serves the model as `/livez` and `/readyz`.

pub(crate) mod fib;
pub(crate) mod health;
pub(crate) mod http;

use std::{any::Any, fmt};

use tokio::{
    task::{JoinError, JoinHandle, JoinSet},
    time::MissedTickBehavior,
};

use health::{Condition, HEARTBEAT_INTERVAL, Health, ListenerFamily, Need, Requirements};

/// A long-lived task of the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    EventLoop,
    CommandProcessor,
    ManagementApi,
    /// A management handler panicked (ADR-087): not a task of its own, but
    /// the report of [`HandlerPanics`](crate::management::HandlerPanics),
    /// watched as one.
    ManagementHandler,
    FibWriter,
    HealthListener,
    BgpListener(ListenerFamily),
    RpkiClient,
    RpkiReevaluation,
    KernelFibTracking,
    MetricsExporter,
    PeerSession,
}

/// What losing a task does to the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailurePolicy {
    /// The process exits with a failure status. The code names the loss in
    /// the health report.
    Exit(&'static str),
    /// The daemon carries on, impaired.
    Degrade(Condition),
}

impl Task {
    /// Every task, so that each has a failure counter from the start.
    pub(crate) const ALL: [Self; 13] = [
        Self::EventLoop,
        Self::CommandProcessor,
        Self::ManagementApi,
        Self::ManagementHandler,
        Self::FibWriter,
        Self::HealthListener,
        Self::BgpListener(ListenerFamily::Ipv4),
        Self::BgpListener(ListenerFamily::Ipv6),
        Self::RpkiClient,
        Self::RpkiReevaluation,
        Self::KernelFibTracking,
        Self::MetricsExporter,
        Self::PeerSession,
    ];

    /// The `task` label of `ironbgpd_task_failures_total`.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::EventLoop => "event_loop",
            Self::CommandProcessor => "command_processor",
            Self::ManagementApi => "management_api",
            Self::ManagementHandler => "management_handler",
            Self::FibWriter => "fib_writer",
            Self::HealthListener => "health_listener",
            Self::BgpListener(ListenerFamily::Ipv4) => "bgp_listener_ipv4",
            Self::BgpListener(ListenerFamily::Ipv6) => "bgp_listener_ipv6",
            Self::RpkiClient => "rpki_client",
            Self::RpkiReevaluation => "rpki_reevaluation",
            Self::KernelFibTracking => "kernel_fib_tracking",
            Self::MetricsExporter => "metrics_exporter",
            Self::PeerSession => "peer_session",
        }
    }

    /// The failure policy, given what the configuration requires and whether
    /// another BGP listener is still accepting. `ARCHITECTURE.md` documents
    /// the same table.
    pub(crate) fn policy(self, needs: Requirements, other_listener: bool) -> FailurePolicy {
        use FailurePolicy::{Degrade, Exit};
        let unless_required = |need, code, condition| match need {
            Need::Required => Exit(code),
            Need::Optional => Degrade(condition),
        };
        match self {
            Self::EventLoop => Exit("event_loop_stopped"),
            Self::CommandProcessor => Exit("command_processor_stopped"),
            Self::ManagementApi => Exit("management_api_stopped"),
            // The daemon's state may be half-changed: a handler's write guard
            // is released, not poisoned, when it unwinds (ADR-087).
            Self::ManagementHandler => Exit("management_handler_panicked"),
            // In either mode: routes already installed could no longer be
            // withdrawn.
            Self::FibWriter => Exit("fib_writer_stopped"),
            Self::HealthListener => Exit("health_listener_stopped"),
            // At least one listener is required.
            Self::BgpListener(family) if other_listener => {
                Degrade(Condition::BgpListenerDown(family))
            }
            Self::BgpListener(_) => Exit("bgp_listeners_stopped"),
            Self::RpkiClient => unless_required(
                needs.rpki,
                "rpki_client_stopped",
                Condition::RpkiClientStopped,
            ),
            Self::RpkiReevaluation => unless_required(
                needs.rpki,
                "rpki_reevaluation_stopped",
                Condition::RpkiReevaluationStopped,
            ),
            Self::KernelFibTracking => unless_required(
                needs.fib,
                "kernel_fib_tracking_stopped",
                Condition::KernelFibTrackingUnavailable,
            ),
            Self::MetricsExporter => Degrade(Condition::MetricsExporterDown),
            // The event loop tears it down and the command processor
            // replaces it (ADR-032); degraded until the replacement is
            // Established.
            Self::PeerSession => Degrade(Condition::PeerSessionTaskDead),
        }
    }
}

/// Records that `task` is gone: logs it, counts it and applies its policy to
/// the health record.
pub(crate) fn task_failed(health: &Health, task: Task, detail: &str) -> FailurePolicy {
    crate::metrics::on_task_failure(task);
    let policy = health.lose(task, detail);
    match policy {
        FailurePolicy::Exit(_) => {
            tracing::error!(task = task.label(), detail, "required task lost");
        }
        FailurePolicy::Degrade(condition) => {
            tracing::error!(
                task = task.label(),
                detail,
                reason = condition.code(),
                "task lost — running degraded"
            );
        }
    }
    policy
}

/// What a task hands back when it ends, as text for the health report.
pub(crate) trait TaskExit: Send + 'static {
    fn detail(self) -> String;
}

impl TaskExit for () {
    fn detail(self) -> String {
        "returned".to_string()
    }
}

impl<E: fmt::Display + Send + 'static> TaskExit for Result<(), E> {
    fn detail(self) -> String {
        match self {
            Ok(()) => "returned".to_string(),
            Err(e) => e.to_string(),
        }
    }
}

fn describe<T: TaskExit>(outcome: Result<T, JoinError>) -> String {
    match outcome {
        Ok(value) => value.detail(),
        Err(e) if e.is_panic() => format!("panicked: {}", panic_message(e.into_panic())),
        Err(e) => e.to_string(),
    }
}

pub(crate) fn panic_message(payload: Box<dyn Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload
            .downcast_ref::<&str>()
            .map_or_else(|| "(no message)".to_string(), ToString::to_string),
    }
}

/// What stops the daemon from starting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Startup {
    ManagementServer,
    HealthListener,
    /// Neither address family could be listened on.
    NoBgpListener,
    /// `fib_required` is set and the kernel route writer cannot be opened.
    FibWriter,
    /// Routes are to be installed and the kernel route journal cannot be used.
    FibJournal,
}

impl Startup {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::ManagementServer => "management_server_bind_failed",
            Self::HealthListener => "health_listener_bind_failed",
            Self::NoBgpListener => "no_bgp_listener",
            Self::FibWriter => "fib_writer_unavailable",
            Self::FibJournal => "fib_journal_unusable",
        }
    }
}

/// Which class of failure is ending the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    Startup(Startup),
    TaskLost(Task),
}

/// Why the daemon is exiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FatalFailure {
    pub(crate) cause: Cause,
    pub(crate) detail: String,
}

impl fmt::Display for FatalFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cause {
            Cause::Startup(what) => {
                write!(f, "startup failed ({}): {}", what.code(), self.detail)
            }
            Cause::TaskLost(task) => {
                write!(f, "required task {} lost: {}", task.label(), self.detail)
            }
        }
    }
}

/// Records a startup failure. The caller returns it instead of carrying on,
/// so the daemon is never ready.
pub(crate) fn startup_failed(health: &Health, what: Startup, detail: String) -> FatalFailure {
    tracing::error!(reason = what.code(), detail, "startup failed");
    health.fail(what.code(), detail.clone());
    FatalFailure {
        cause: Cause::Startup(what),
        detail,
    }
}

/// Watches the daemon's tasks.
pub(crate) struct Supervisor {
    health: Health,
    /// One watcher per task, yielding the failure if its loss is fatal.
    watchers: JoinSet<Option<FatalFailure>>,
}

impl Supervisor {
    pub(crate) fn new(health: Health) -> Self {
        Self {
            health,
            watchers: JoinSet::new(),
        }
    }

    /// Watches `handle`, applying `task`'s policy when it ends.
    ///
    /// The failure is recorded as soon as the task ends, whether or not
    /// [`run`](Self::run) has been reached.
    pub(crate) fn watch<T: TaskExit>(&mut self, task: Task, handle: JoinHandle<T>) {
        #[cfg(test)]
        self.health.record_watched(task, handle.abort_handle());
        let health = self.health.clone();
        self.watchers.spawn(async move {
            let detail = describe(handle.await);
            match task_failed(&health, task, &detail) {
                FailurePolicy::Exit(_) => Some(FatalFailure {
                    cause: Cause::TaskLost(task),
                    detail,
                }),
                FailurePolicy::Degrade(_) => None,
            }
        });
    }

    /// Waits for the loss of a required task, publishing the health gauges
    /// while it does. The caller exits the process.
    pub(crate) async fn run(mut self) -> FatalFailure {
        let mut tick = tokio::time::interval(HEARTBEAT_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut was_ready = false;
        loop {
            tokio::select! {
                Some(ended) = self.watchers.join_next() => {
                    // A watcher cannot panic: it only logs and records.
                    if let Some(failure) = ended.expect("task watcher") {
                        return failure;
                    }
                }
                _ = tick.tick() => {
                    let report = self.health.report();
                    crate::metrics::publish_health(&report);
                    if report.ready != was_ready {
                        was_ready = report.ready;
                        if was_ready {
                            tracing::info!("daemon ready");
                        } else {
                            tracing::warn!(reasons = ?report.not_ready, "daemon not ready");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const OPTIONAL: Requirements = Requirements {
        fib: Need::Optional,
        rpki: Need::Optional,
    };
    const REQUIRED: Requirements = Requirements {
        fib: Need::Required,
        rpki: Need::Required,
    };
    const V4: Task = Task::BgpListener(ListenerFamily::Ipv4);
    const V6: Task = Task::BgpListener(ListenerFamily::Ipv6);

    /// What each task's loss must lead to with everything optional and with
    /// everything required, written out from the contract on GH #235 rather
    /// than derived from `Task::policy`. `Ok` is a degradation, `Err` an
    /// exit. Both BGP listeners are up.
    type Expected = Result<&'static str, &'static str>;
    const TABLE: [(Task, Expected, Expected); 12] = [
        (
            Task::EventLoop,
            Err("event_loop_stopped"),
            Err("event_loop_stopped"),
        ),
        (
            Task::CommandProcessor,
            Err("command_processor_stopped"),
            Err("command_processor_stopped"),
        ),
        (
            Task::ManagementApi,
            Err("management_api_stopped"),
            Err("management_api_stopped"),
        ),
        // #528: a handler's panic can leave the state half-changed.
        (
            Task::ManagementHandler,
            Err("management_handler_panicked"),
            Err("management_handler_panicked"),
        ),
        (
            Task::FibWriter,
            Err("fib_writer_stopped"),
            Err("fib_writer_stopped"),
        ),
        (
            Task::HealthListener,
            Err("health_listener_stopped"),
            Err("health_listener_stopped"),
        ),
        (
            V4,
            Ok("bgp_listener_ipv4_down"),
            Ok("bgp_listener_ipv4_down"),
        ),
        (
            V6,
            Ok("bgp_listener_ipv6_down"),
            Ok("bgp_listener_ipv6_down"),
        ),
        (
            Task::RpkiClient,
            Ok("rpki_client_stopped"),
            Err("rpki_client_stopped"),
        ),
        (
            Task::RpkiReevaluation,
            Ok("rpki_reevaluation_stopped"),
            Err("rpki_reevaluation_stopped"),
        ),
        (
            Task::KernelFibTracking,
            Ok("kernel_fib_tracking_unavailable"),
            Err("kernel_fib_tracking_stopped"),
        ),
        (
            Task::MetricsExporter,
            Ok("metrics_exporter_down"),
            Ok("metrics_exporter_down"),
        ),
    ];

    fn supervised(needs: Requirements) -> (Health, Supervisor) {
        let health = Health::new();
        health.require(needs);
        health.listener_bound(ListenerFamily::Ipv4);
        health.listener_bound(ListenerFamily::Ipv6);
        (health.clone(), Supervisor::new(health))
    }

    async fn lost(supervisor: Supervisor) -> FatalFailure {
        tokio::time::timeout(Duration::from_secs(5), supervisor.run())
            .await
            .expect("no failure surfaced")
    }

    /// Every task but the peer sessions, which are noticed by their event
    /// streams ending (`daemon/supervision_tests.rs`).
    #[test]
    fn the_table_covers_every_watched_task() {
        for task in Task::ALL {
            assert_eq!(
                TABLE.iter().any(|(t, ..)| *t == task),
                task != Task::PeerSession,
                "{task:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_return_and_a_panic_are_both_observed_for_every_task() {
        for (task, optional, required) in TABLE {
            for (needs, expected) in [(OPTIONAL, optional), (REQUIRED, required)] {
                for panics in [false, true] {
                    let (health, mut supervisor) = supervised(needs);
                    let handle = tokio::spawn(async move {
                        assert!(!panics, "boom");
                    });
                    supervisor.watch(task, handle);
                    let case = format!("{task:?} {needs:?} panics={panics}");
                    let detail = if panics { "panicked: boom" } else { "returned" };

                    match expected {
                        Err(code) => {
                            let failure = lost(supervisor).await;
                            assert_eq!(failure.cause, Cause::TaskLost(task), "{case}");
                            assert_eq!(failure.detail, detail, "{case}");
                            let report = health.report();
                            assert!(!report.live, "{case}");
                            assert_eq!(report.failed[0].reason, code, "{case}");
                        }
                        Ok(code) => {
                            let run =
                                tokio::time::timeout(Duration::from_millis(20), supervisor.run());
                            assert!(run.await.is_err(), "exited: {case}");
                            let report = health.report();
                            assert!(report.live, "{case}");
                            assert_eq!(report.degraded_codes(), [code], "{case}");
                            assert_eq!(report.degraded[0].detail.as_deref(), Some(detail));
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn an_error_return_carries_its_reason() {
        let (health, mut supervisor) = supervised(OPTIONAL);
        supervisor.watch(
            Task::MetricsExporter,
            tokio::spawn(async { Err::<(), _>("accept failed") }),
        );
        let run = tokio::time::timeout(Duration::from_millis(20), supervisor.run());
        assert!(run.await.is_err());
        assert_eq!(
            health.report().degraded[0].detail.as_deref(),
            Some("accept failed")
        );
    }

    #[tokio::test]
    async fn losing_the_last_listener_is_fatal() {
        let (health, mut supervisor) = supervised(OPTIONAL);
        supervisor.watch(V4, tokio::spawn(async {}));
        supervisor.watch(V6, tokio::spawn(async {}));
        let failure = lost(supervisor).await;
        assert!(matches!(
            failure.cause,
            Cause::TaskLost(Task::BgpListener(_))
        ));
        assert_eq!(health.report().failed[0].reason, "bgp_listeners_stopped");
    }

    #[test]
    fn a_startup_failure_is_never_ready() {
        let health = Health::new();
        let failure = startup_failed(&health, Startup::NoBgpListener, "in use".into());
        assert_eq!(
            failure.to_string(),
            "startup failed (no_bgp_listener): in use"
        );
        let report = health.report();
        assert!(!report.live);
        assert!(!report.ready);
        assert_eq!(report.not_ready_codes(), ["starting"]);
    }

    #[test]
    fn failures_are_counted_per_task() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let (_, mut supervisor) = supervised(OPTIONAL);
                supervisor.watch(Task::FibWriter, tokio::spawn(async {}));
                lost(supervisor).await;
            });
        });
        let counted = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .any(|(key, _, _, value)| {
                key.key().name() == "ironbgpd_task_failures_total"
                    && key.key().labels().any(|l| l.value() == "fib_writer")
                    && value == DebugValue::Counter(1)
            });
        assert!(counted);
    }
}
