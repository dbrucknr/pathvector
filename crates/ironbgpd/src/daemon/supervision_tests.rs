//! Issue #235: the three failure classes (startup failure, a task ending while
//! the daemon runs, and a failing backend) and what each does to readiness.
//!
//! The tests drive the real composition root (`run_until`) with mock sessions,
//! a scripted kernel and real sockets. That a supervisor notices both a return
//! and a panic of each task is proved in `supervision/mod.rs`; here, ending
//! each task of a running daemon proves that it is watched.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use ironbgp_client::{DaemonClient, IronbgpClient, types::AddPeerParams};
use ironbgp_session::{
    fsm::{SessionInfo, UpdateSender},
    message::{
        Capability, CeaseError, NotificationError, NotificationMessage, PathAttribute,
        RouteRefreshMessage, UpdateMessage, decode_shutdown_message,
    },
    transport::{SessionCommand, SessionConfig, SessionEvent, SessionHandle},
};
use ironbgp_sys::FibWrite;
use ironbgp_sys::fib::ImmediateNextHop;
use ironbgp_types::{AsPath, Asn, Nlri, Origin, PeerType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

use super::{
    bootstrap::{
        Exit, KernelFibParts, SnapshotState, StopOutcome, Stopped, build_daemon, run_until,
    },
    event_loop::run_event_loop_with_heartbeat,
};
use crate::{
    config,
    management::ManagementListener,
    shutdown::{
        Signal, StopRequests,
        coordinator::{Closed, KernelOutcome},
    },
    supervision::{
        Cause, FatalFailure, Startup, Task,
        health::{Health, ListenerFamily, Report, Status},
    },
};

const PEER: &str = "192.0.2.1";
const DOOMED_PEER: &str = "192.0.2.99";
/// A peer whose session never reports that it has finished closing.
const STUCK_PEER: &str = "192.0.2.77";
/// A peer whose session reports that its NOTIFICATION could not be written.
const MUTE_PEER: &str = "192.0.2.78";
const V4: Task = Task::BgpListener(ListenerFamily::Ipv4);
const V6: Task = Task::BgpListener(ListenerFamily::Ipv6);

// ── Sessions ─────────────────────────────────────────────────────────────

/// What a mock session task is told to do.
enum Script {
    Emit(SessionEvent),
    Panic,
}

/// One real task per session. Dropping its script sender makes it return.
type Sessions = Arc<Mutex<Vec<mpsc::Sender<Script>>>>;

struct MockSession {
    events: mpsc::Receiver<SessionEvent>,
    updates: mpsc::Sender<UpdateMessage>,
    commands: mpsc::Sender<SessionCommand>,
    starts: Arc<AtomicUsize>,
}

impl SessionHandle for MockSession {
    async fn start(&self) {
        self.starts.fetch_add(1, Ordering::SeqCst);
    }
    /// Like a real session, attaches the session's UPDATE queue to
    /// `Established`.
    async fn next_event(&mut self) -> Option<SessionEvent> {
        let mut event = self.events.recv().await?;
        if let SessionEvent::Established(info) = &mut event {
            info.updates
                .get_or_insert_with(|| UpdateSender(self.updates.clone()));
        }
        Some(event)
    }
    fn stop_sender(&self) -> mpsc::Sender<SessionCommand> {
        self.commands.clone()
    }
    fn incoming_sender(&self) -> mpsc::Sender<SessionCommand> {
        self.commands.clone()
    }
    async fn send_route_refresh(&self, _: RouteRefreshMessage) {}
    async fn set_reconnect_capabilities(&self, _: Vec<Capability>) {}
}

fn mock_sessions() -> (
    impl Fn(SessionConfig) -> MockSession + Clone + Send + Sync + 'static,
    Sessions,
) {
    let (spawn, sessions, _) = mock_sessions_counting();
    (spawn, sessions)
}

/// [`mock_sessions`], and how many times a session has been started, by
/// `start()` or by `SessionCommand::Start`.
fn mock_sessions_counting() -> (
    impl Fn(SessionConfig) -> MockSession + Clone + Send + Sync + 'static,
    Sessions,
    Arc<AtomicUsize>,
) {
    let (spawn, sessions, starts, _) = mock_sessions_recording();
    (spawn, sessions, starts)
}

/// What a mock session was told, other than to start.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Told {
    /// `SessionCommand::Notification`.
    Notification(NotificationMessage),
    /// `SessionCommand::HardStop`.
    HardStop(NotificationMessage),
    /// `SessionCommand::StopForRestart`.
    StopForRestart(NotificationMessage),
    Retire,
    Other,
}

type CommandLog = Arc<Mutex<Vec<(IpAddr, Told)>>>;

/// [`mock_sessions_counting`], also recording what each session is told. A
/// session answers `SessionCommand::Retire` as a real one does, with
/// `SessionEvent::Retired`, except one to [`STUCK_PEER`], and one to
/// [`MUTE_PEER`] says its NOTIFICATION was not written.
fn mock_sessions_recording() -> (
    impl Fn(SessionConfig) -> MockSession + Clone + Send + Sync + 'static,
    Sessions,
    Arc<AtomicUsize>,
    CommandLog,
) {
    let sessions = Sessions::default();
    let scripts = Arc::clone(&sessions);
    let starts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&starts);
    let log = CommandLog::default();
    let logged = Arc::clone(&log);
    let spawn = move |cfg: SessionConfig| {
        let peer = cfg.peer_addr.ip();
        let stuck = peer.to_string() == STUCK_PEER;
        let delivery = if peer.to_string() == MUTE_PEER {
            ironbgp_session::transport::NotificationDelivery::NotWritten
        } else {
            ironbgp_session::transport::NotificationDelivery::Written
        };
        assert_ne!(
            cfg.peer_addr.ip().to_string(),
            DOOMED_PEER,
            "injected session spawn failure"
        );
        let (event_tx, events) = mpsc::channel(8);
        let (updates, mut update_rx) = mpsc::channel(8);
        let (commands, mut command_rx) = mpsc::channel(8);
        let started = Arc::clone(&counted);
        let log = Arc::clone(&logged);
        // Weak: the session's event stream must end when its script does.
        let retired = event_tx.downgrade();
        tokio::spawn(async move {
            while let Some(command) = command_rx.recv().await {
                let told = match command {
                    SessionCommand::Start => {
                        started.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    SessionCommand::Notification(n) => Told::Notification(n),
                    SessionCommand::HardStop(n) => Told::HardStop(n),
                    SessionCommand::StopForRestart(n) => Told::StopForRestart(n),
                    SessionCommand::Retire => Told::Retire,
                    _ => Told::Other,
                };
                let is_retire = told == Told::Retire;
                log.lock().unwrap().push((peer, told));
                if let (true, Some(events)) = (is_retire && !stuck, retired.upgrade()) {
                    let _ = events.send(SessionEvent::Retired(delivery)).await;
                }
            }
        });
        let (script_tx, mut script_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(step) = script_rx.recv().await {
                match step {
                    Script::Emit(event) => event_tx.send(event).await.unwrap(),
                    Script::Panic => panic!("injected session task panic"),
                }
            }
        });
        tokio::spawn(async move { while update_rx.recv().await.is_some() {} });
        scripts.lock().unwrap().push(script_tx);
        MockSession {
            events,
            updates,
            commands,
            starts: Arc::clone(&counted),
        }
    };
    (spawn, sessions, starts, log)
}

fn established() -> SessionEvent {
    SessionEvent::Established(SessionInfo {
        peer_as: 65002,
        peer_bgp_id: Ipv4Addr::new(10, 0, 0, 2),
        hold_time: 90,
        peer_capabilities: vec![Capability::FourByteAsn(65002)],
        peer_type: PeerType::External,
        local_addr: None,
        updates: None,
    })
}

fn route() -> Nlri<Ipv4Addr> {
    "203.0.113.0/24".parse().unwrap()
}

fn announce() -> SessionEvent {
    SessionEvent::RouteUpdate(UpdateMessage {
        withdrawn: vec![],
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(65002)])),
            PathAttribute::NextHop(PEER.parse().unwrap()),
        ],
        announced: vec![route()],
    })
}

fn withdraw() -> SessionEvent {
    SessionEvent::RouteUpdate(UpdateMessage {
        withdrawn: vec![route()],
        attributes: vec![],
        announced: vec![],
    })
}

// ── Kernel ───────────────────────────────────────────────────────────────

/// The kernel as the daemon sees it, under the test's control.
#[derive(Clone)]
struct Kernel {
    writer_missing: bool,
    writes_fail: Arc<AtomicBool>,
    writer_panics: Arc<AtomicBool>,
    snapshot: Arc<Mutex<SnapshotState>>,
    /// The routes written and not removed.
    routes: Arc<Mutex<std::collections::BTreeSet<(IpAddr, u8)>>>,
}

impl Kernel {
    fn healthy() -> Self {
        Self {
            writer_missing: false,
            writes_fail: Arc::default(),
            writer_panics: Arc::default(),
            snapshot: Arc::new(Mutex::new(SnapshotState::Current)),
            routes: Arc::default(),
        }
    }

    fn routes(&self) -> Vec<(IpAddr, u8)> {
        self.routes.lock().unwrap().iter().copied().collect()
    }

    /// A write: it fails or not as the test says, and is recorded if it
    /// succeeds.
    fn put(&self, destination: impl Into<IpAddr>, len: u8, present: bool) -> io::Result<()> {
        self.write()?;
        let mut routes = self.routes.lock().unwrap();
        if present {
            routes.insert((destination.into(), len));
        } else {
            routes.remove(&(destination.into(), len));
        }
        Ok(())
    }

    fn without_writer() -> Self {
        Self {
            writer_missing: true,
            ..Self::healthy()
        }
    }

    fn set_snapshot(&self, state: SnapshotState) {
        *self.snapshot.lock().unwrap() = state;
    }

    fn write(&self) -> io::Result<()> {
        assert!(
            !self.writer_panics.load(Ordering::SeqCst),
            "injected FIB writer failure"
        );
        if self.writes_fail.load(Ordering::SeqCst) {
            Err(io::Error::other("injected netlink error"))
        } else {
            Ok(())
        }
    }

    fn parts(self) -> KernelFibParts<Kernel> {
        let snapshot = Arc::clone(&self.snapshot);
        KernelFibParts {
            resolver: None,
            disabled: false,
            journal_unusable: None,
            journal_failure: None,
            oracles: None,
            writer: if self.writer_missing {
                Err(io::Error::other("injected: no netlink socket"))
            } else {
                Ok(self.clone())
            },
            changes: watch::channel(()).1,
            tracker: (!self.writer_missing).then(|| tokio::spawn(std::future::pending())),
            snapshot: Some(Box::new(move || snapshot.lock().unwrap().clone())),
        }
    }
}

impl FibWrite for Kernel {
    fn held_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.routes()
    }
    async fn install_v4(&self, d: Ipv4Addr, l: u8, _: ImmediateNextHop) -> io::Result<()> {
        self.put(d, l, true)
    }
    async fn withdraw_v4(&self, d: Ipv4Addr, l: u8) -> io::Result<()> {
        self.put(d, l, false)
    }
    async fn install_v6(&self, d: Ipv6Addr, l: u8, _: ImmediateNextHop) -> io::Result<()> {
        self.put(d, l, true)
    }
    async fn withdraw_v6(&self, d: Ipv6Addr, l: u8) -> io::Result<()> {
        self.put(d, l, false)
    }
    async fn install_blackhole_v4(&self, d: Ipv4Addr, l: u8) -> io::Result<()> {
        self.put(d, l, true)
    }
    async fn withdraw_blackhole_v4(&self, d: Ipv4Addr, l: u8) -> io::Result<()> {
        self.put(d, l, false)
    }
    async fn install_blackhole_v6(&self, d: Ipv6Addr, l: u8) -> io::Result<()> {
        self.put(d, l, true)
    }
    async fn withdraw_blackhole_v6(&self, d: Ipv6Addr, l: u8) -> io::Result<()> {
        self.put(d, l, false)
    }
}

// ── A daemon ─────────────────────────────────────────────────────────────

/// The ports a daemon is given. `health`, `metrics` and `rtr` are used only
/// by a test whose config says so.
struct Ports {
    grpc: u16,
    bgp: u16,
    health: u16,
    metrics: u16,
    /// Where an RTR cache would be, with nothing listening.
    rtr: u16,
}

/// Ports nothing is listening on now, and distinct: each is held until all are
/// chosen, since two separate requests for a free port can be given the same
/// one. They are then released, so another process can take one before the
/// daemon binds it: use [`start_free`], which starts the daemon again on other
/// ports when that happens.
fn ports() -> Ports {
    let held: Vec<TcpListener> = (0..5)
        .map(|_| TcpListener::bind("0.0.0.0:0").unwrap())
        .collect();
    let port = |i: usize| held[i].local_addr().unwrap().port();
    Ports {
        grpc: port(0),
        bgp: port(1),
        health: port(2),
        metrics: port(3),
        rtr: port(4),
    }
}

/// `daemon` is extra lines for the `[daemon]` table.
fn config_with(ports: &Ports, daemon: &str) -> config::Config {
    toml::from_str(&format!(
        r#"
[daemon]
local_as  = 65001
bgp_id    = "10.0.0.1"
grpc_port = {}
bgp_port  = {}
{daemon}

[[peers]]
address        = "{PEER}"
remote_as      = 65002
import_default = "accept"
"#,
        ports.grpc, ports.bgp
    ))
    .unwrap()
}

fn rpki(port: u16, reject_invalid: bool) -> String {
    format!("[daemon.rpki]\nhost = \"127.0.0.1\"\nport = {port}\nreject_invalid = {reject_invalid}")
}

struct Daemon {
    health: Health,
    run: JoinHandle<Exit>,
    sessions: Sessions,
    /// How many sessions the daemon has started.
    starts: Arc<AtomicUsize>,
    /// What each session has been told.
    told: CommandLog,
    /// A SIGINT or SIGTERM sent here reaches the daemon as one would.
    stop: mpsc::UnboundedSender<Signal>,
    kernel: Kernel,
}

fn start_with(cfg: config::Config, kernel: Kernel) -> Daemon {
    let (spawn, sessions, starts, told) = mock_sessions_recording();
    let health = Health::new();
    let stopped = StopRequests::none();
    let stop = stopped.sender();
    let table = kernel.clone();
    let kernel = std::future::ready(kernel.parts());
    let management =
        ManagementListener::load(&cfg.daemon.management, cfg.daemon.grpc_port, Path::new("."))
            .unwrap();
    let run = tokio::spawn(run_until(
        cfg,
        management,
        spawn,
        health.clone(),
        kernel,
        stopped,
    ));
    Daemon {
        health,
        run,
        sessions,
        starts,
        told,
        stop,
        kernel: table,
    }
}

fn start(cfg: config::Config) -> Daemon {
    start_with(cfg, Kernel::healthy())
}

/// How many times [`start_free_with`] gives the daemon other ports.
const START_ATTEMPTS: usize = 8;

/// [`start`] on free ports, which `extra` (lines for `[daemon]`) may use.
async fn start_free(extra: impl Fn(&Ports) -> String) -> (Daemon, Ports) {
    start_free_with(extra, Kernel::healthy()).await
}

/// [`start_with`] on free ports.
async fn start_free_with(extra: impl Fn(&Ports) -> String, kernel: Kernel) -> (Daemon, Ports) {
    start_free_after(Vec::new(), extra, kernel).await
}

/// [`start_free_with`], trying `first` before any free ports: to test that a
/// taken one is replaced.
///
/// A port that is free when it is chosen can be taken before the daemon binds
/// it, by another test or process. The daemon says so: it does not start, or
/// it starts without a listener, which it reports as degraded. Either is
/// answered by starting it again on others, so a collision does not fail a
/// test that has nothing to do with ports.
async fn start_free_after(
    first: Vec<Ports>,
    extra: impl Fn(&Ports) -> String,
    kernel: Kernel,
) -> (Daemon, Ports) {
    let mut first = first.into_iter();
    let mut conflicts = Vec::new();
    for attempt in 1..=START_ATTEMPTS {
        let ports = first.next().unwrap_or_else(ports);
        assert!(
            !extra(&ports).contains("metrics_port"),
            "a metrics exporter installs the process's only recorder: see `in_fresh_process`"
        );
        match start_once(ports, &extra, kernel.clone()).await {
            Ok(started) => return started,
            Err(conflict) => {
                eprintln!("start {attempt}: {conflict}; trying other ports");
                conflicts.push(conflict);
            }
        }
    }
    panic!(
        "the daemon could not bind its ports in {START_ATTEMPTS} tries:\n{}",
        conflicts.join("\n")
    );
}

/// One start on `ports`; `Err` says which could not be bound, and the daemon
/// has been stopped.
async fn start_once(
    ports: Ports,
    extra: &impl Fn(&Ports) -> String,
    kernel: Kernel,
) -> Result<(Daemon, Ports), String> {
    let lines = extra(&ports);
    let daemon = start_with(config_with(&ports, &lines), kernel);
    let report = daemon.settled().await;
    match port_conflict(&report, lines.contains("metrics_port")) {
        None => Ok((daemon, ports)),
        Some(conflict) => {
            daemon.run.abort();
            Err(conflict)
        }
    }
}

/// What the report says about a port that the daemon could not bind.
///
/// `with_metrics` also counts a metrics exporter that is down: the start is
/// then given up on in a process of its own, never this one (see
/// [`in_fresh_process`]).
fn port_conflict(report: &Report, with_metrics: bool) -> Option<String> {
    const FAILURES: [&str; 3] = [
        "management_server_bind_failed",
        "health_listener_bind_failed",
        "no_bgp_listener",
    ];
    const DEGRADED: [&str; 3] = [
        "bgp_listener_ipv4_down",
        "bgp_listener_ipv6_down",
        "metrics_exporter_down",
    ];
    let failed = report.failed.iter().find(|r| FAILURES.contains(&r.reason));
    let degraded = report.degraded.iter().find(|r| {
        DEGRADED.contains(&r.reason) && (with_metrics || r.reason != "metrics_exporter_down")
    });
    failed
        .or(degraded)
        .map(|r| format!("{}: {}", r.reason, r.detail.as_deref().unwrap_or("")))
}

impl Daemon {
    async fn wait_for(&self, what: &str, holds: impl Fn(&Report) -> bool) -> Report {
        let wait = async {
            loop {
                let report = self.health.report();
                if holds(&report) {
                    return report;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .unwrap_or_else(|_| panic!("never {what}: {:?}", self.health.report()))
    }

    async fn ready(&self) -> Report {
        self.wait_for("ready", |r| r.ready).await
    }

    /// Startup is over, one way or the other: every port is bound or not.
    async fn settled(&self) -> Report {
        self.wait_for("settled", |r| {
            !r.failed.is_empty() || !r.not_ready_codes().contains(&"starting")
        })
        .await
    }

    /// Startup is over, whether or not the daemon is ready.
    async fn started(&self) -> Report {
        self.wait_for("started", |r| !r.not_ready_codes().contains(&"starting"))
            .await
    }

    async fn fatal(self) -> (FatalFailure, Report) {
        let failure = tokio::time::timeout(Duration::from_secs(10), self.run)
            .await
            .expect("the daemon kept running")
            .expect("run_until panicked");
        let Exit::Failed(failure) = failure else {
            panic!("the daemon was stopped, not failed");
        };
        (failure, self.health.report())
    }

    async fn emit(&self, event: SessionEvent) {
        let session = self.sessions.lock().unwrap()[0].clone();
        session.send(Script::Emit(event)).await.unwrap();
    }

    /// Establishes the peer and has it announce a route.
    async fn learn_a_route(&self) {
        self.emit(established()).await;
        self.emit(announce()).await;
    }
}

/// A port that stays taken while the listener lives.
fn taken_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// A port that stays taken, on the loopback address the health listener binds.
fn taken_loopback_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Listens on `[::]:port`, IPv6 only; port 0 lets the system choose.
fn try_hold_v6(port: u16) -> std::io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)?;
    socket.set_only_v6(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    socket.listen(1)?;
    Ok(socket)
}

/// A port that stays taken on IPv6 only, chosen by the system so that it is
/// free there (a port free on IPv4 can be in use on IPv6, by another test).
fn taken_v6_port() -> (socket2::Socket, u16) {
    let socket = try_hold_v6(0).unwrap();
    let port = socket.local_addr().unwrap().as_socket().unwrap().port();
    (socket, port)
}

/// A port that stays taken on both IPv4 and IPv6. The system chooses it on
/// IPv4; if another process holds it on IPv6, another one is chosen.
fn taken_dual_port() -> (TcpListener, socket2::Socket, u16) {
    for _ in 0..64 {
        let (v4, port) = taken_port();
        if let Ok(v6) = try_hold_v6(port) {
            return (v4, v6, port);
        }
    }
    panic!("no port free on both IPv4 and IPv6 in 64 tries");
}

fn degraded(report: &Report, reason: &str) -> bool {
    report.degraded_codes().contains(&reason)
}

fn unmet(report: &Report, reason: &str) -> bool {
    report.not_ready_codes().contains(&reason)
}

async fn http_get(port: u16, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

fn client(ports: &Ports) -> IronbgpClient {
    IronbgpClient::connect(format!("http://127.0.0.1:{}", ports.grpc)).unwrap()
}

// ── Startup ──────────────────────────────────────────────────────────────

/// Its one peer never establishes: that alone does not make it unready.
#[tokio::test]
async fn a_started_daemon_is_ready_with_no_established_peer() {
    let (daemon, ports) = start_free(|p| format!("health_port = {}", p.health)).await;
    let report = daemon.ready().await;
    for reason in [
        "bgp_listener_ipv4_down",
        "bgp_listener_ipv6_down",
        "peer_session_task_dead",
    ] {
        assert!(!degraded(&report, reason), "{report:?}");
    }
    let readyz = http_get(ports.health, "/readyz").await;
    assert!(readyz.starts_with("HTTP/1.1 200 "), "{readyz}");
    assert!(!daemon.run.is_finished());
}

/// Exits, with the reason, having never been ready.
///
/// And having started no session: a daemon that fails to start must not have
/// dialled a peer first (issue #233). Every start failure below goes through
/// here, so each is checked for it.
async fn assert_startup_failure(daemon: Daemon, what: Startup) {
    let starts = Arc::clone(&daemon.starts);
    let (failure, report) = daemon.fatal().await;
    assert_eq!(
        starts.load(Ordering::SeqCst),
        0,
        "a session was started by a daemon that then failed to start"
    );
    assert_eq!(failure.cause, Cause::Startup(what), "{failure}");
    assert!(!report.live, "{report:?}");
    assert!(!report.ready, "{report:?}");
    assert!(unmet(&report, "starting"), "{report:?}");
    assert_eq!(report.failed[0].reason, what.code());
}

/// The other half of the ordering: once everything is bound, each configured
/// session is started, once.
#[tokio::test]
async fn sessions_start_once_everything_is_bound() {
    let (daemon, _) = start_free(|_| String::new()).await;
    daemon.ready().await;
    // Started by a command to the session task, a moment after readiness.
    for _ in 0..200 {
        if daemon.starts.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(daemon.starts.load(Ordering::SeqCst), 1);
}

/// A daemon asked to hold its sessions for the controller's replay starts none
/// of them by itself.
#[tokio::test]
async fn held_sessions_are_not_started_by_startup() {
    let (daemon, _) = start_free(|_| "replay_timeout = 600".to_string()).await;
    daemon.ready().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(daemon.starts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_health_port_that_cannot_be_bound_fails_startup() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let daemon = start(config_with(&ports(), &format!("health_port = {port}")));
    assert_startup_failure(daemon, Startup::HealthListener).await;
}

#[tokio::test]
async fn a_management_port_that_cannot_be_bound_fails_startup() {
    // The management API's default address. A wildcard holder would not do:
    // macOS lets a loopback bind succeed beside it.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let grpc = taken.local_addr().unwrap().port();
    let ports = Ports { grpc, ..ports() };
    let daemon = start(config_with(&ports, ""));
    assert_startup_failure(daemon, Startup::ManagementServer).await;
}

/// The bind check follows the configured address, not only the port.
#[tokio::test]
async fn a_management_address_that_cannot_be_bound_fails_startup() {
    // TEST-NET-2 (RFC 5737) is assigned to no interface.
    let daemon = start(config_with(
        &ports(),
        r#"management = { address = "198.51.100.1", allow_insecure = true }"#,
    ));
    assert_startup_failure(daemon, Startup::ManagementServer).await;
}

#[tokio::test]
async fn no_bindable_bgp_listener_fails_startup() {
    let (_v4, _v6, bgp) = taken_dual_port();
    let ports = Ports { bgp, ..ports() };
    let daemon = start(config_with(&ports, ""));
    assert_startup_failure(daemon, Startup::NoBgpListener).await;
}

#[tokio::test]
async fn a_required_fib_without_a_writer_fails_startup() {
    let daemon = start_with(
        config_with(&ports(), "fib_required = true"),
        Kernel::without_writer(),
    );
    assert_startup_failure(daemon, Startup::FibWriter).await;
}

#[tokio::test]
async fn an_optional_fib_without_a_writer_is_degraded() {
    let (daemon, _) = start_free_with(|_| String::new(), Kernel::without_writer()).await;
    let report = daemon.ready().await;
    assert!(degraded(&report, "kernel_fib_unavailable"), "{report:?}");
}

#[tokio::test]
async fn one_listener_down_is_degraded() {
    let (_taken, bgp) = taken_port();
    let ports = Ports { bgp, ..ports() };
    let daemon = start(config_with(&ports, ""));
    let report = daemon.ready().await;
    assert!(degraded(&report, "bgp_listener_ipv4_down"), "{report:?}");
    assert!(!degraded(&report, "bgp_listener_ipv6_down"), "{report:?}");
    assert_eq!(report.status, Status::Degraded);
}

#[tokio::test]
async fn a_metrics_listener_that_cannot_be_bound_is_degraded() {
    let (_taken, port) = taken_loopback_port();
    let daemon = start(config_with(&ports(), &format!("metrics_port = {port}")));
    let report = daemon.ready().await;
    assert!(degraded(&report, "metrics_exporter_down"), "{report:?}");
    assert!(report.live);
}

/// A port that is free when chosen can be taken before the daemon binds it
/// (seen in CI as `left: Degraded` in `a_stale_kernel_snapshot_holds_back_
/// readiness_only_when_required`: a BGP listener lost to a port another test
/// had taken). Each start below is given one taken port, and the daemon that
/// is returned has none of them.
#[tokio::test]
async fn a_port_taken_before_the_daemon_binds_it_is_replaced() {
    let (_grpc, grpc) = taken_loopback_port();
    let (_v4, bgp_v4) = taken_port();
    let (_v6, bgp_v6) = taken_v6_port();
    let (_both, _both_v6, bgp_both) = taken_dual_port();
    let (_health, health) = taken_loopback_port();
    let first = vec![
        Ports { grpc, ..ports() },
        Ports {
            bgp: bgp_v4,
            ..ports()
        },
        // The IPv6 listener alone is lost, which leaves the daemon degraded.
        Ports {
            bgp: bgp_v6,
            ..ports()
        },
        // Neither listener, which is fatal.
        Ports {
            bgp: bgp_both,
            ..ports()
        },
        Ports { health, ..ports() },
    ];

    let (daemon, ports) = start_free_after(
        first,
        |p| format!("health_port = {}", p.health),
        Kernel::healthy(),
    )
    .await;

    let report = daemon.ready().await;
    assert_eq!(report.status, Status::Ok, "{report:?}");
    assert_ne!(ports.grpc, grpc);
    assert!(![bgp_v4, bgp_v6, bgp_both].contains(&ports.bgp));
    assert_ne!(ports.health, health);
    assert!(!daemon.run.is_finished());
}

// ── A task ends while running ────────────────────────────────────────────

/// What ending a task of a running daemon must do.
#[derive(Debug, Clone, Copy)]
enum Ends {
    Process,
    Degraded(&'static str),
}

/// A daemon with every task it can have, bar the metrics exporter.
async fn fully_configured(fib_required: bool, reject_invalid: bool) -> Daemon {
    let (daemon, _) = start_free(|p| {
        format!(
            "health_port = {}\nfib_required = {fib_required}\n{}",
            p.health,
            rpki(p.rtr, reject_invalid)
        )
    })
    .await;
    daemon.started().await;
    daemon
}

async fn end_each_task(fib_required: bool, reject_invalid: bool, expected: &[(Task, Ends)]) {
    let daemon = fully_configured(fib_required, reject_invalid).await;
    let watched = daemon.health.watched();
    assert_eq!(watched.len(), expected.len(), "{watched:?}");
    for (task, _) in expected {
        assert!(watched.contains(task), "{task:?} is not watched");
    }
    drop(daemon);

    for &(task, ends) in expected {
        let daemon = fully_configured(fib_required, reject_invalid).await;
        daemon.health.abort(task);
        match ends {
            Ends::Process => {
                let (failure, report) = daemon.fatal().await;
                assert_eq!(failure.cause, Cause::TaskLost(task), "{failure}");
                assert!(!report.live, "{task:?}: {report:?}");
            }
            Ends::Degraded(reason) => {
                let report = daemon.wait_for("degraded", |r| degraded(r, reason)).await;
                assert!(report.live, "{task:?}: {report:?}");
                assert!(!daemon.run.is_finished(), "{task:?}");
            }
        }
    }
}

#[tokio::test]
async fn every_task_is_watched_with_everything_required() {
    use Ends::{Degraded, Process};
    end_each_task(
        true,
        true,
        &[
            (Task::HealthListener, Process),
            (Task::KernelFibTracking, Process),
            (Task::FibWriter, Process),
            (Task::ManagementApi, Process),
            (Task::RpkiClient, Process),
            (Task::RpkiReevaluation, Process),
            (V4, Degraded("bgp_listener_ipv4_down")),
            (V6, Degraded("bgp_listener_ipv6_down")),
            (Task::CommandProcessor, Process),
            (Task::EventLoop, Process),
        ],
    )
    .await;
}

/// Without rejection there is no re-evaluation task.
#[tokio::test]
async fn every_task_is_watched_with_nothing_optional_required() {
    use Ends::{Degraded, Process};
    end_each_task(
        false,
        false,
        &[
            (Task::HealthListener, Process),
            (
                Task::KernelFibTracking,
                Degraded("kernel_fib_tracking_unavailable"),
            ),
            (Task::FibWriter, Process),
            (Task::ManagementApi, Process),
            (Task::RpkiClient, Degraded("rpki_client_stopped")),
            (V4, Degraded("bgp_listener_ipv4_down")),
            (V6, Degraded("bgp_listener_ipv6_down")),
            (Task::CommandProcessor, Process),
            (Task::EventLoop, Process),
        ],
    )
    .await;
}

#[tokio::test]
async fn losing_both_listeners_at_run_time_is_fatal() {
    let (daemon, _) = start_free(|_| String::new()).await;
    daemon.ready().await;
    daemon.health.abort(V4);
    daemon
        .wait_for("degraded", |r| degraded(r, "bgp_listener_ipv4_down"))
        .await;
    daemon.health.abort(V6);
    let (failure, report) = daemon.fatal().await;
    assert_eq!(failure.cause, Cause::TaskLost(V6));
    assert_eq!(report.failed[0].reason, "bgp_listeners_stopped");
}

// A metrics exporter installs the process's only metrics recorder, before the
// management API binds. A start that is given up on because a port was taken
// leaves it installed, and the next start in the process cannot install its
// own: it is degraded from the first moment, which would satisfy a test that
// waits for the exporter to be lost. So a start with metrics is never repeated
// in the same process. The test runs in a process of its own (`in_fresh_process`),
// and when that process finds a port taken it says so and exits, and another
// is started.

const FRESH_PROCESS: &str = "IRONBGPD_TEST_FRESH_PROCESS";
/// A management port for the first process to find taken, to test the retry.
const TAKEN_MANAGEMENT_PORT: &str = "IRONBGPD_TEST_TAKEN_MANAGEMENT_PORT";
const PORT_CONFLICT: &str = "PORT_CONFLICT";
const METRICS_TEST: &str =
    "daemon::supervision_tests::losing_a_running_metrics_exporter_is_degraded";

/// Runs `test` in processes of its own until one does not find a port taken.
/// Returns how many it took. `taken_management_port` is what the first is
/// told to use for the management API.
fn in_fresh_process(test: &str, taken_management_port: Option<u16>) -> usize {
    let exe = std::env::current_exe().unwrap();
    for attempt in 1..=START_ATTEMPTS {
        let mut command = std::process::Command::new(&exe);
        command
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(FRESH_PROCESS, "1")
            .env_remove(TAKEN_MANAGEMENT_PORT);
        if let Some(port) = taken_management_port.filter(|_| attempt == 1) {
            command.env(TAKEN_MANAGEMENT_PORT, port.to_string());
        }
        let output = command.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            assert!(text.contains("1 passed"), "{test} did not run:\n{text}");
            return attempt;
        }
        assert!(
            text.contains(PORT_CONFLICT) && attempt < START_ATTEMPTS,
            "{test}, try {attempt}:\n{text}"
        );
        eprintln!("start {attempt}: a port was taken; trying again in a new process");
    }
    unreachable!("the last try returns or fails")
}

/// A daemon with a metrics exporter, started once: the test panics with
/// [`PORT_CONFLICT`] when a port it was given is taken.
async fn start_with_metrics() -> Daemon {
    let first = std::env::var(TAKEN_MANAGEMENT_PORT)
        .ok()
        .map(|port| port.parse().unwrap());
    let mut ports = ports();
    if let Some(taken) = first {
        ports.grpc = taken;
    }
    let lines = |p: &Ports| format!("metrics_port = {}", p.metrics);
    match start_once(ports, &lines, Kernel::healthy()).await {
        Ok((daemon, _)) => daemon,
        Err(conflict) => panic!("{PORT_CONFLICT}: {conflict}"),
    }
}

/// The only test that installs the process-wide metrics recorder.
#[tokio::test]
async fn losing_a_running_metrics_exporter_is_degraded() {
    if std::env::var_os(FRESH_PROCESS).is_none() {
        in_fresh_process(METRICS_TEST, None);
        return;
    }
    let daemon = start_with_metrics().await;
    let report = daemon.ready().await;
    // The exporter is running, so that its loss is what degrades the daemon.
    assert!(!degraded(&report, "metrics_exporter_down"), "{report:?}");
    assert_eq!(report.status, Status::Ok, "{report:?}");
    daemon.health.abort(Task::MetricsExporter);
    let report = daemon
        .wait_for("degraded", |r| degraded(r, "metrics_exporter_down"))
        .await;
    assert!(report.ready);
}

#[tokio::test]
async fn a_metrics_start_that_found_a_port_taken_runs_again_in_a_new_process() {
    let (_taken, port) = taken_loopback_port();
    assert_eq!(in_fresh_process(METRICS_TEST, Some(port)), 2);
}

#[tokio::test]
async fn a_command_processor_panic_is_fatal_and_named() {
    let (daemon, ports) = start_free(|_| String::new()).await;
    daemon.ready().await;
    let mut client = client(&ports);
    // The session factory panics for this peer, inside the processor.
    let doomed = AddPeerParams {
        address: DOOMED_PEER.parse().unwrap(),
        remote_as: 65099,
        port: None,
        import_default: None,
        export_default: None,
        md5_password: None,
        originated_next_hop_v4: Default::default(),
        originated_next_hop_v6: Default::default(),
    };
    // Retried while the server is still starting to accept.
    while client.add_peer(doomed.clone()).await.is_err() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (failure, _) = daemon.fatal().await;
    assert_eq!(failure.cause, Cause::TaskLost(Task::CommandProcessor));
    assert!(failure.detail.contains("injected"), "{}", failure.detail);
}

/// In either mode: installed routes could no longer be withdrawn.
#[tokio::test]
async fn a_fib_writer_panic_is_fatal_whether_or_not_the_fib_is_required() {
    for fib_required in [false, true] {
        let kernel = Kernel::healthy();
        let (daemon, _) =
            start_free_with(|_| format!("fib_required = {fib_required}"), kernel.clone()).await;
        daemon.ready().await;
        kernel.writer_panics.store(true, Ordering::SeqCst);
        daemon.learn_a_route().await;

        let (failure, report) = daemon.fatal().await;
        assert_eq!(failure.cause, Cause::TaskLost(Task::FibWriter));
        assert_eq!(report.failed[0].reason, "fib_writer_stopped");
    }
}

/// GH #223, ADR-032: a dead session task is reported, through `/readyz`'s
/// degraded reasons, until its replacement is Established. The daemon stays
/// ready: the reason is optional.
#[tokio::test]
async fn a_dead_session_task_is_reported_until_its_replacement_is_established() {
    for panics in [false, true] {
        let (daemon, _ports) = start_free(|_| String::new()).await;
        daemon.ready().await;
        assert_eq!(daemon.starts.load(Ordering::SeqCst), 1);

        let session = daemon.sessions.lock().unwrap().pop().unwrap();
        if panics {
            session.send(Script::Panic).await.unwrap();
        }
        drop(session); // Otherwise the task returns.

        let report = daemon
            .wait_for("degraded", |r| degraded(r, "peer_session_task_dead"))
            .await;
        assert!(report.ready, "panics={panics}: {report:?}");
        let dead = report
            .degraded
            .iter()
            .find(|r| r.reason == "peer_session_task_dead")
            .unwrap();
        assert_eq!(dead.detail.as_deref(), Some(PEER));

        // The replacement is spawned and started...
        daemon
            .wait_for("replaced", |_| {
                daemon.starts.load(Ordering::SeqCst) == 2
                    && daemon.sessions.lock().unwrap().len() == 1
            })
            .await;
        // ...and the peer is still reported until it is Established.
        assert!(
            degraded(&daemon.health.report(), "peer_session_task_dead"),
            "panics={panics}: cleared before the replacement was Established"
        );
        daemon.emit(established()).await;
        daemon
            .wait_for("cleared", |r| !degraded(r, "peer_session_task_dead"))
            .await;
    }
}

/// A dead session task's peer removed before its replacement is due is no
/// longer reported.
#[tokio::test]
async fn removing_a_peer_whose_session_task_died_clears_the_report() {
    let (daemon, ports) = start_free(|_| String::new()).await;
    daemon.ready().await;
    drop(daemon.sessions.lock().unwrap().pop().unwrap());
    daemon
        .wait_for("degraded", |r| degraded(r, "peer_session_task_dead"))
        .await;

    let mut client = client(&ports);
    let peer: IpAddr = PEER.parse().unwrap();
    while client.remove_peer(peer).await.is_err() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    daemon
        .wait_for("cleared", |r| !degraded(r, "peer_session_task_dead"))
        .await;
}

// ── A backend fails ──────────────────────────────────────────────────────

#[tokio::test]
async fn a_stale_kernel_snapshot_holds_back_readiness_only_when_required() {
    const REASON: &str = "kernel_fib_tracking_unavailable";
    for fib_required in [true, false] {
        let kernel = Kernel::healthy();
        let (daemon, _) =
            start_free_with(|_| format!("fib_required = {fib_required}"), kernel.clone()).await;
        daemon.ready().await;

        kernel.set_snapshot(SnapshotState::Stale("resynchronizing".into()));
        let report = daemon.health.report();
        assert_eq!(unmet(&report, REASON), fib_required, "{report:?}");
        assert_eq!(degraded(&report, REASON), !fib_required, "{report:?}");
        assert_eq!(report.ready, !fib_required);
        assert!(report.live);

        kernel.set_snapshot(SnapshotState::Current);
        let report = daemon.health.report();
        assert_eq!(report.status, Status::Ok, "{report:?}");
        assert!(!daemon.run.is_finished(), "a backend failure never exits");
    }
}

#[tokio::test]
async fn a_first_route_dump_is_waited_for_only_when_the_fib_is_required() {
    for fib_required in [true, false] {
        let kernel = Kernel::healthy();
        kernel.set_snapshot(SnapshotState::Loading);
        let (daemon, _) =
            start_free_with(|_| format!("fib_required = {fib_required}"), kernel.clone()).await;
        let report = daemon.started().await;
        assert_eq!(report.ready, !fib_required, "{report:?}");
        assert!(report.degraded.is_empty(), "{report:?}");
    }
}

#[tokio::test]
async fn failed_kernel_writes_are_reported_until_a_later_write_succeeds() {
    const REASON: &str = "kernel_fib_routes_not_applied";
    for fib_required in [true, false] {
        let kernel = Kernel::healthy();
        let (daemon, _) =
            start_free_with(|_| format!("fib_required = {fib_required}"), kernel.clone()).await;
        daemon.ready().await;

        kernel.writes_fail.store(true, Ordering::SeqCst);
        daemon.learn_a_route().await;
        let report = daemon
            .wait_for("reported", |r| {
                if fib_required {
                    unmet(r, REASON)
                } else {
                    degraded(r, REASON)
                }
            })
            .await;
        assert_eq!(report.ready, !fib_required, "{report:?}");

        kernel.writes_fail.store(false, Ordering::SeqCst);
        daemon.emit(withdraw()).await;
        daemon
            .wait_for("recovered", |r| r.status == Status::Ok)
            .await;
        assert!(!daemon.run.is_finished());
    }
}

// ── RPKI ─────────────────────────────────────────────────────────────────

enum CacheAction {
    /// Close the connection and stop listening.
    Close,
    /// Send a Serial Notify for another session, which obliges the router to
    /// flush everything learned from this cache (RFC 8210 §5.1).
    ChangeSession,
}

/// An RTR cache that completes one empty synchronization (RFC 8210 §5.5,
/// §5.8) and then does as it is told.
async fn rtr_cache() -> (u16, oneshot::Sender<CacheAction>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tell, told) = oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reset_query = [0; 8];
        stream.read_exact(&mut reset_query).await.unwrap();
        // Version 1, Cache Response (3), Session ID 7, length 8.
        let mut reply = vec![1, 3, 0, 7, 0, 0, 0, 8];
        // Version 1, End of Data (7), Session ID 7, length 24, then serial
        // number and the refresh, retry and expire intervals.
        reply.extend([1, 7, 0, 7, 0, 0, 0, 24]);
        for word in [1_u32, 3600, 600, 7200] {
            reply.extend(word.to_be_bytes());
        }
        stream.write_all(&reply).await.unwrap();
        match told.await {
            Ok(CacheAction::ChangeSession) => {
                // Version 1, Serial Notify (0), Session ID 8, length 12,
                // serial number (§5.2).
                stream
                    .write_all(&[1, 0, 0, 8, 0, 0, 0, 12, 0, 0, 0, 2])
                    .await
                    .unwrap();
                let _ = stream.read_to_end(&mut Vec::new()).await;
            }
            Ok(CacheAction::Close) | Err(_) => {}
        }
    });
    (port, tell)
}

async fn synchronized(daemon: &Daemon) {
    daemon
        .wait_for("synchronized", |r| r.status == Status::Ok)
        .await;
}

#[tokio::test]
async fn rejecting_invalid_routes_waits_for_validation_data() {
    let (daemon, _) = start_free(|p| rpki(p.rtr, true)).await;
    let report = daemon
        .wait_for("refused", |r| degraded(r, "rpki_cache_disconnected"))
        .await;
    assert!(unmet(&report, "rpki_data_unavailable"), "{report:?}");
    assert!(!report.ready);
    assert!(report.live);
    assert!(!daemon.run.is_finished(), "a backend failure never exits");
}

#[tokio::test]
async fn without_rejection_an_unreachable_cache_is_only_degraded() {
    let (daemon, _) = start_free(|p| rpki(p.rtr, false)).await;
    let report = daemon
        .wait_for("ready and refused", |r| {
            r.ready && degraded(r, "rpki_cache_disconnected")
        })
        .await;
    assert!(degraded(&report, "rpki_data_unavailable"), "{report:?}");
    assert!(report.not_ready.is_empty());
}

#[tokio::test]
async fn a_disconnect_with_data_still_usable_is_only_degraded() {
    let (port, tell) = rtr_cache().await;
    let (daemon, _) = start_free(|_| rpki(port, true)).await;
    synchronized(&daemon).await;

    assert!(tell.send(CacheAction::Close).is_ok());
    let report = daemon
        .wait_for("disconnected", |r| degraded(r, "rpki_cache_disconnected"))
        .await;
    assert!(report.ready, "{report:?}");
    assert!(!unmet(&report, "rpki_data_unavailable"));
}

#[tokio::test]
async fn flushed_validation_data_makes_the_daemon_unready_again() {
    let (port, tell) = rtr_cache().await;
    let (daemon, _) = start_free(|_| rpki(port, true)).await;
    synchronized(&daemon).await;

    assert!(tell.send(CacheAction::ChangeSession).is_ok());
    let report = daemon
        .wait_for("flushed", |r| unmet(r, "rpki_data_unavailable"))
        .await;
    assert!(!report.ready);
    assert!(report.live);
    assert!(!daemon.run.is_finished());
}

// ── Event loop ───────────────────────────────────────────────────────────

/// A loop that cannot take the state lock can process nothing, though its
/// task and every socket are still there.
#[tokio::test(start_paused = true)]
async fn an_event_loop_that_cannot_progress_is_not_ready() {
    let (spawn, _sessions) = mock_sessions();
    let cfg = config_with(&ports(), "");
    let (state, event_rx, _event_tx, stop_senders, _, _) = build_daemon(&cfg, spawn).await;
    let health = Health::new();
    health.startup_complete();
    tokio::spawn(run_event_loop_with_heartbeat(
        event_rx,
        Arc::clone(&state),
        stop_senders,
        None,
        health.heartbeat(),
    ));
    // Just after the MRAI tick at 60 s. The next is at 75 s, so for the
    // window below no timer handler wants the lock: only the loop's own check
    // can notice that it cannot be had.
    tokio::time::sleep(Duration::from_millis(60_500)).await;
    assert!(health.report().ready, "an idle loop is responsive");

    let stuck = state.write().await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    let report = health.report();
    assert_eq!(report.not_ready_codes(), ["event_loop_unresponsive"]);
    assert!(report.live);

    drop(stuck);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(health.report().ready);
}

// ── Shutdown (issue #233) ────────────────────────────────────────────────

/// A daemon on free ports, its one peer changed by `tune`.
async fn start_tuned(extra: &str, tune: impl Fn(&mut config::Config)) -> (Daemon, Ports) {
    for attempt in 1..=START_ATTEMPTS {
        let ports = ports();
        let mut cfg = config_with(&ports, extra);
        tune(&mut cfg);
        let daemon = start_with(cfg, Kernel::healthy());
        let report = daemon.settled().await;
        match port_conflict(&report, false) {
            None => return (daemon, ports),
            Some(conflict) => {
                eprintln!("start {attempt}: {conflict}; trying other ports");
                daemon.run.abort();
            }
        }
    }
    panic!("the daemon could not bind its ports in {START_ATTEMPTS} tries");
}

impl Daemon {
    /// A SIGTERM, and what the daemon did about it.
    async fn terminated(self) -> Stopped {
        self.stop.send(Signal::Terminate).unwrap();
        self.stopped().await
    }

    async fn stopped(self) -> Stopped {
        let exit = tokio::time::timeout(Duration::from_secs(10), self.run)
            .await
            .expect("the daemon kept running")
            .expect("run_until panicked");
        match exit {
            Exit::Stopped(stopped) => stopped,
            Exit::Failed(failure) => panic!("the daemon failed instead: {failure}"),
        }
    }

    /// Establishes the peer, has it announce a route and waits for the kernel
    /// to hold it.
    async fn installed_a_route(&self) {
        self.ready().await;
        self.learn_a_route().await;
        for _ in 0..500 {
            if !self.kernel.routes().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the route never reached the kernel");
    }

    fn told(&self) -> Vec<(IpAddr, Told)> {
        self.told.lock().unwrap().clone()
    }

    async fn told_something(&self, what: &str) {
        for _ in 0..500 {
            if !self.told().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}: no session was told anything");
    }
}

/// RFC 4486 §4: Cease / Administrative Shutdown, with RFC 9003's message.
fn administrative_shutdown(told: &Told) -> Option<(bool, Option<String>)> {
    let (hard, n) = match told {
        Told::HardStop(n) => (true, n),
        Told::Notification(n) | Told::StopForRestart(n) => (false, n),
        _ => return None,
    };
    (n.error == NotificationError::Cease(CeaseError::AdministrativeShutdown))
        .then(|| (hard, decode_shutdown_message(&n.data)))
}

fn done(stopped: &Stopped) -> &crate::shutdown::coordinator::Report {
    match &stopped.outcome {
        StopOutcome::Done(report) => report,
        _ => panic!("shutdown did not run to its end"),
    }
}

/// RFC 4486 §4: an administrative shutdown is a Cease with subcode 2, and
/// RFC 9003 §2 puts the reason in it. The peer's own reason beats the
/// daemon's. By default the kernel's routes are withdrawn, after the sessions
/// close, so that a peer is not still sending traffic to a router that has
/// stopped forwarding for it.
#[tokio::test]
async fn sigterm_closes_each_session_with_administrative_shutdown_and_withdraws_routes() {
    let (daemon, _) = start_tuned("shutdown_message = \"upgrade at 02:00\"", |_| {}).await;
    daemon.installed_a_route().await;
    assert_eq!(daemon.kernel.routes().len(), 1);
    let peer: IpAddr = PEER.parse().unwrap();
    let kernel = daemon.kernel.clone();
    let told = Arc::clone(&daemon.told);

    let stopped = daemon.terminated().await;

    assert_eq!(stopped.signal, Signal::Terminate);
    let report = done(&stopped);
    assert!(report.complete(), "{report:?}");
    assert_eq!(
        report.sessions,
        Some(Closed {
            clean: 1,
            undelivered: 0,
            outstanding: 0,
            unconfirmed: 0,
        })
    );
    assert_eq!(
        report.kernel,
        Some(KernelOutcome::Withdrawn {
            removed: 1,
            failed: 0
        })
    );
    assert_eq!(stopped.exit_code(), 0);
    assert!(kernel.routes().is_empty());
    let told = told.lock().unwrap().clone();
    assert_eq!(told.len(), 2, "{told:?}");
    assert_eq!(told[0].0, peer);
    assert_eq!(
        administrative_shutdown(&told[0].1),
        Some((true, Some("upgrade at 02:00".to_string()))),
        "{told:?}"
    );
    assert_eq!(told[1], (peer, Told::Retire));
}

#[tokio::test]
async fn a_peers_own_reason_is_sent_in_place_of_the_daemons() {
    let (daemon, _) = start_tuned("shutdown_message = \"daemon wide\"", |cfg| {
        cfg.peers[0].shutdown_message =
            Some(crate::shutdown::ShutdownMessage::try_from("just this peer".to_owned()).unwrap());
    })
    .await;
    daemon.ready().await;
    let told = Arc::clone(&daemon.told);
    daemon.terminated().await;
    let told = told.lock().unwrap().clone();
    assert_eq!(
        administrative_shutdown(&told[0].1),
        Some((true, Some("just this peer".to_string())))
    );
}

/// With nothing configured there is no message to send: RFC 9003 makes it
/// optional.
#[tokio::test]
async fn no_reason_is_sent_unless_one_is_configured() {
    let (daemon, _) = start_tuned("", |_| {}).await;
    daemon.ready().await;
    let told = Arc::clone(&daemon.told);
    daemon.terminated().await;
    let told = told.lock().unwrap().clone();
    assert_eq!(administrative_shutdown(&told[0].1), Some((true, None)));
}

/// SIGINT is the same stop, and says so.
#[tokio::test]
async fn sigint_stops_the_daemon_like_sigterm() {
    let (daemon, _) = start_tuned("", |_| {}).await;
    daemon.ready().await;
    daemon.stop.send(Signal::Interrupt).unwrap();
    let stopped = daemon.stopped().await;
    assert_eq!(stopped.signal, Signal::Interrupt);
    assert!(done(&stopped).complete());
}

/// `retain`: the daemon leaves the kernel as it is and stops the session for
/// a restart. RFC 8538 §3.1: only a Hard Reset makes a peer that exchanged "N"
/// flush, so a plain Cease leaves its routes to be retained; the session
/// itself closes without any NOTIFICATION where Graceful Restart was
/// negotiated without "N" (RFC 4724 §4, §4.2; issue #340).
#[tokio::test]
async fn retain_mode_keeps_the_kernel_routes_and_sends_no_hard_reset() {
    let (daemon, _) = start_tuned("shutdown_mode = \"retain\"", |_| {}).await;
    daemon.installed_a_route().await;
    let kernel = daemon.kernel.clone();
    let told = Arc::clone(&daemon.told);

    let stopped = daemon.terminated().await;

    let report = done(&stopped);
    assert!(report.complete(), "{report:?}");
    assert_eq!(
        report.kernel,
        Some(KernelOutcome::Retained {
            routes: 1,
            unapplied: 0
        })
    );
    assert_eq!(kernel.routes().len(), 1);
    let told = told.lock().unwrap().clone();
    assert!(
        matches!(told[0].1, Told::StopForRestart(_)),
        "{:?}",
        told[0].1
    );
    assert_eq!(administrative_shutdown(&told[0].1), Some((false, None)));
    assert_eq!(told[1].1, Told::Retire);
}

/// PR #349 review: a session that could not write its NOTIFICATION leaves
/// its peer to take the lost connection for a restart (RFC 4724 §4.2), so the
/// shutdown is not clean, though the session ended in time.
#[tokio::test]
async fn a_notification_not_written_makes_the_exit_unclean() {
    let (daemon, _) = start_tuned("", |cfg| {
        cfg.peers[0].address = MUTE_PEER.parse().unwrap();
    })
    .await;
    daemon.ready().await;
    let stopped = daemon.terminated().await;
    let report = done(&stopped);
    assert_eq!(
        report.sessions,
        Some(Closed {
            clean: 0,
            undelivered: 1,
            outstanding: 0,
            unconfirmed: 0,
        })
    );
    assert!(!report.complete(), "{report:?}");
    assert_eq!(stopped.exit_code(), 1);
}

/// PR #349 review: `retain` promises the kernel what the Loc-RIB last chose.
/// A write that failed breaks that promise, so the exit is not clean.
#[tokio::test]
async fn retain_with_a_failed_kernel_write_exits_unclean() {
    let (daemon, _) = start_tuned("shutdown_mode = \"retain\"", |_| {}).await;
    daemon.ready().await;
    daemon.kernel.writes_fail.store(true, Ordering::SeqCst);
    daemon.learn_a_route().await;
    daemon
        .wait_for("reported", |r| degraded(r, "kernel_fib_routes_not_applied"))
        .await;

    let stopped = daemon.terminated().await;
    let report = done(&stopped);
    assert!(
        matches!(
            report.kernel,
            Some(KernelOutcome::Retained { unapplied: 1, .. })
        ),
        "{report:?}"
    );
    assert!(!report.complete(), "{report:?}");
    assert_eq!(stopped.exit_code(), 1);
}

/// Asked before any session has started, the daemon starts none.
#[tokio::test]
async fn a_stop_requested_during_startup_starts_no_session() {
    for attempt in 1..=START_ATTEMPTS {
        let ports = ports();
        let daemon = start_with(config_with(&ports, ""), Kernel::healthy());
        // The runtime has not yet run the daemon: this is queued before it
        // binds anything.
        daemon.stop.send(Signal::Terminate).unwrap();
        let starts = Arc::clone(&daemon.starts);
        let exit = tokio::time::timeout(Duration::from_secs(10), daemon.run)
            .await
            .expect("the daemon kept running")
            .expect("run_until panicked");
        match exit {
            Exit::Stopped(stopped) => {
                assert!(matches!(stopped.outcome, StopOutcome::BeforeStart));
                assert_eq!(stopped.exit_code(), 0);
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(starts.load(Ordering::SeqCst), 0);
                return;
            }
            // A port was taken by someone else: try others.
            Exit::Failed(failure) => eprintln!("start {attempt}: {failure}"),
        }
    }
    panic!("the daemon could not bind its ports in {START_ATTEMPTS} tries");
}

/// The shutdown has a deadline: a session that never reports it is closed is
/// reported, the exit is not clean, and the daemon does not wait for it.
/// Meanwhile it is alive but not ready, and refuses to change.
#[tokio::test]
async fn a_session_that_never_closes_is_reported_at_the_deadline() {
    let (daemon, ports) = start_tuned("shutdown_deadline = 1", |cfg| {
        cfg.peers[0].address = STUCK_PEER.parse().unwrap();
    })
    .await;
    daemon.ready().await;
    daemon.stop.send(Signal::Terminate).unwrap();
    let began = std::time::Instant::now();

    // While it waits.
    daemon.told_something("closing").await;
    let report = daemon.health.report();
    assert!(report.live, "{report:?}");
    assert!(!report.ready, "{report:?}");
    assert!(unmet(&report, "shutting_down"), "{report:?}");
    let mut client = client(&ports);
    let refused = client
        .add_peer(AddPeerParams {
            address: "192.0.2.50".parse().unwrap(),
            remote_as: 65050,
            port: None,
            import_default: None,
            export_default: None,
            md5_password: None,
            originated_next_hop_v4: Default::default(),
            originated_next_hop_v6: Default::default(),
        })
        .await
        .expect_err("a change was accepted during shutdown");
    assert!(refused.to_string().contains("shutting down"), "{refused}");
    // Reading still works.
    client.list_peers().await.expect("reads are still served");

    let stopped = daemon.stopped().await;
    let report = done(&stopped);
    assert!(!report.complete(), "{report:?}");
    assert_eq!(
        report.sessions,
        Some(Closed {
            clean: 0,
            undelivered: 0,
            outstanding: 1,
            unconfirmed: 0,
        })
    );
    assert_eq!(stopped.exit_code(), 1);
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "took {:?}",
        began.elapsed()
    );
}

/// A second SIGTERM or SIGINT is an operator who will not wait.
#[tokio::test]
async fn a_second_request_abandons_the_shutdown() {
    let (daemon, _) = start_tuned("shutdown_deadline = 60", |cfg| {
        cfg.peers[0].address = STUCK_PEER.parse().unwrap();
    })
    .await;
    daemon.ready().await;
    daemon.stop.send(Signal::Terminate).unwrap();
    daemon.told_something("closing").await;
    daemon.stop.send(Signal::Interrupt).unwrap();
    let stopped = daemon.stopped().await;
    assert!(matches!(stopped.outcome, StopOutcome::Abandoned));
    assert_eq!(stopped.exit_code(), 1);
}

// ── A panicking management handler (#528, ADR-087) ───────────────────────

const ORIGINATE_ROUTES: &str = "/ironbgp.v1.OriginationService/OriginateRoutes";
const BATCH_PANIC: &str = "injected panic in a batch hold after one run (#528)";

/// A batch of three routes, through the real gRPC server.
async fn originate_a_batch(ports: &Ports) -> bool {
    let route = |prefix: &str| ironbgp_client::types::OriginateRouteParams {
        prefix: prefix.to_owned(),
        next_hop: "192.0.2.1".to_owned(),
        origin: ironbgp_client::types::Origin::Igp,
        communities: vec![],
        large_communities: vec![],
        extended_communities: vec![],
        local_pref: None,
        med: None,
        next_hop_requirement: Default::default(),
    };
    let batch = ["198.51.100.0/24", "203.0.113.0/24", "192.0.2.128/25"]
        .map(route)
        .to_vec();
    client(ports).originate_routes(batch).await.is_ok()
}

/// The value of `ironbgpd_task_failures_total{task}` in `snapshot`.
fn task_failures(
    snapshot: metrics_util::debugging::Snapshot,
    task: &str,
) -> Option<metrics_util::debugging::DebugValue> {
    snapshot
        .into_vec()
        .into_iter()
        .find(|(key, ..)| {
            key.key().name() == "ironbgpd_task_failures_total"
                && key.key().labels().any(|l| l.value() == task)
        })
        .map(|(.., value)| value)
}

/// A batch handler that panics with its first run applied ends the daemon as
/// the loss of a required task: the supervisor returns a `FatalFailure`
/// naming the method and the panic, `/readyz` says why, and the failure is
/// counted. Before #528 the panic unwound only the connection's task, and the
/// daemon ran on with the state half-changed: `fatal` timed out.
#[test]
fn a_management_handler_panic_is_fatal_named_and_counted() {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (failure, report) = metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let (daemon, ports) = start_free(|_| String::new()).await;
            daemon.ready().await;
            crate::metrics::init_task_failures();
            assert_eq!(
                task_failures(snapshotter.snapshot(), "management_handler"),
                Some(DebugValue::Counter(0)),
                "the counter exists before the failure"
            );
            // The handlers run on this thread (a current-thread runtime), so
            // the mutant reaches them.
            let _panics = super::mutants::activate(super::mutants::Mutant::BatchPanicsAfterARun);
            assert!(!originate_a_batch(&ports).await, "the batch succeeded");
            daemon.fatal().await
        })
    });
    assert_eq!(failure.cause, Cause::TaskLost(Task::ManagementHandler));
    assert!(
        failure.detail.contains(ORIGINATE_ROUTES),
        "{}",
        failure.detail
    );
    assert!(failure.detail.contains(BATCH_PANIC), "{}", failure.detail);
    assert_eq!(report.failed[0].reason, "management_handler_panicked");
    assert!(!report.live);
    assert_eq!(
        task_failures(snapshotter.snapshot(), "management_handler"),
        Some(DebugValue::Counter(1))
    );
}

/// Negative control: without the catch-panic layer (`Mutant::PanicsUncaught`,
/// which is the server before #528) the same panic goes unnoticed, and the
/// daemon is still running and ready after the wait `fatal` allows.
#[tokio::test]
async fn without_the_layer_the_panic_goes_unnoticed() {
    let _uncaught = super::mutants::activate(super::mutants::Mutant::PanicsUncaught);
    let (daemon, ports) = start_free(|_| String::new()).await;
    daemon.ready().await;
    let _panics = super::mutants::activate(super::mutants::Mutant::BatchPanicsAfterARun);
    assert!(!originate_a_batch(&ports).await, "the batch succeeded");
    let run = tokio::time::timeout(Duration::from_secs(3), daemon.run).await;
    assert!(run.is_err(), "the daemon ended");
    let report = daemon.health.report();
    assert!(report.live && report.ready, "{report:?}");
}

/// ADR-032's control: a session task's panic is still recovered, not fatal.
/// A panic strategy of `abort` would end the process instead, so no profile
/// may set one.
#[test]
fn no_profile_aborts_on_panic() {
    let workspace =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml")).unwrap();
    let crate_manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    for (name, text) in [("workspace", workspace), ("ironbgpd", crate_manifest)] {
        let aborts = text
            .lines()
            .map(|line| line.split('#').next().unwrap_or("").replace(' ', ""))
            .any(|line| line == "panic=\"abort\"");
        assert!(!aborts, "the {name} manifest sets panic = \"abort\"");
    }
}

const HANDLER_PANIC_CHILD: &str = "IRONBGPD_TEST_HANDLER_PANIC_CHILD";
const HANDLER_PANIC_TEST: &str =
    "daemon::supervision_tests::a_management_handler_panic_exits_the_process_with_an_error_line";

/// The process: a handler's panic ends it with status 1 and an ERROR line
/// that names the method and the panic, through `exit_status`, the function
/// `main` ends with. The test runs itself in a child process, since the
/// daemon's exit is the end of that process; the injected panic is a test
/// build's mutant, so the child is this test binary, not `ironbgpd`.
#[test]
fn a_management_handler_panic_exits_the_process_with_an_error_line() {
    if std::env::var_os(HANDLER_PANIC_CHILD).is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(crate::log_filter_for(None))
            .with_ansi(false)
            .init();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let exit = runtime.block_on(async {
            let (daemon, ports) = start_free(|_| String::new()).await;
            daemon.ready().await;
            let _panics = super::mutants::activate(super::mutants::Mutant::BatchPanicsAfterARun);
            originate_a_batch(&ports).await;
            tokio::time::timeout(Duration::from_secs(10), daemon.run)
                .await
                .expect("the daemon kept running")
                .expect("run_until panicked")
        });
        std::process::exit(crate::exit_status(exit));
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            HANDLER_PANIC_TEST,
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HANDLER_PANIC_CHILD, "1")
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "{text}");
    let exiting = text
        .lines()
        .find(|line| line.contains("ironbgpd exiting"))
        .unwrap_or_else(|| panic!("no exit line:\n{text}"));
    assert!(exiting.contains("ERROR"), "{exiting}");
    assert!(exiting.contains("management_handler"), "{exiting}");
    assert!(exiting.contains(ORIGINATE_ROUTES), "{exiting}");
    assert!(exiting.contains(BATCH_PANIC), "{exiting}");
    let caught = text
        .lines()
        .find(|line| line.contains("management handler panicked"))
        .unwrap_or_else(|| panic!("no line for the panic:\n{text}"));
    assert!(
        caught.contains("ERROR") && caught.contains(ORIGINATE_ROUTES),
        "{caught}"
    );
}
