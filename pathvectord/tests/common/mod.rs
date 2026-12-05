//! The real `pathvectord` binary and a BGP peer on loopback, for the tests that
//! start, change, kill and restart it.
//!
//! Tests in which the peer is sent originated routes use a [`RoutePeer`], at
//! [`ROUTE_PEER`]. macOS has no such address until it is added (until the next
//! restart of the machine):
//!
//! ```text
//! sudo ifconfig lo0 alias 127.0.0.2 up
//! ```
// Each test binary uses its own part of this.
#![allow(dead_code)]

use std::{
    collections::{BTreeSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use futures::{SinkExt as _, StreamExt as _};
use pathvector_client::{
    DaemonClient as _, PathvectorClient,
    types::{AddPeerParams, DaemonInstanceId, Origin, OriginateRouteParams},
};
use pathvector_session::{
    framing::BgpCodec,
    message::{
        BgpMessage, Capability, GracefulRestartFamily, NotificationMessage, OpenMessage,
        PathAttribute, Prefix, UpdateMessage,
    },
};
use pathvector_types::{AfiSafi, AsPath, Asn};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, tcp::OwnedReadHalf, tcp::OwnedWriteHalf},
    sync::Mutex,
};
use tokio_util::codec::{FramedRead, FramedWrite};

pub const TIMEOUT: Duration = Duration::from_secs(20);
/// How long to listen when asserting that nothing arrives.
pub const QUIET: Duration = Duration::from_millis(1500);
/// How long a [`RoutePeer`] waits for the daemon's OPEN before dialling again.
const SILENCE: Duration = Duration::from_millis(500);
pub const PEER_AS: u16 = 65002;
pub const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The address of a [`RoutePeer`]. Not [`LOOPBACK`], which is the daemon's end
/// of its session.
pub const ROUTE_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// How many times [`Site::start`] gives the daemon a different port when it
/// could not bind the one it was given.
const START_ATTEMPTS: usize = 8;

mod ports;
/// A port nothing is listening on now. Another process can take it before the
/// daemon binds it, so [`Site::start`] chooses the daemon's ports itself and
/// tries others when the daemon reports that it could not bind them.
#[allow(unused_imports)]
pub use ports::{ClosedPort, free_port, free_ports};

// ── The daemon under test ────────────────────────────────────────────────────

/// Whether `text` has `address`, a socket address, not as the start of a longer
/// port.
fn mentions(text: &str, address: &str) -> bool {
    text.match_indices(address).any(|(at, _)| {
        !text[at + address.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })
}

/// The kernel table the daemon is given.
///
/// On Linux pathvectord resolves next hops against this table alone, and does
/// not advertise a route whose next hop it cannot resolve, so the table has to
/// hold routes to the tests' next hops: the main table. The daemon also
/// installs and removes BGP routes there, which it cannot do without
/// `CAP_NET_ADMIN`, so the tests refuse to run with it.
fn fib_table() -> u32 {
    const CAP_NET_ADMIN: u64 = 1 << 12;
    if !cfg!(target_os = "linux") {
        // No kernel table is read or written.
        return 254;
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let capabilities = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .expect("/proc/self/status lists the effective capabilities");
    assert!(
        capabilities & CAP_NET_ADMIN == 0,
        "run these tests without CAP_NET_ADMIN: the daemon would write to the main routing table"
    );
    254
}

/// A directory holding one daemon's config file and sidecar.
pub struct Site {
    pub dir: tempfile::TempDir,
    /// The `[[peers]]` tables of the config file.
    pub peers: String,
    /// More lines for `[daemon]`.
    pub daemon_lines: String,
    pub graceful_restart_time: u16,
    /// `0` lets the system choose one, which the test then cannot learn. A
    /// port the test chose itself is not replaced if the daemon cannot bind it:
    /// `start` panics, saying so. Use [`Site::choose_bgp_port`] to have it
    /// replaced.
    pub bgp_port: u16,
    /// Gives each start a free BGP port of the daemon's, as
    /// [`Daemon::bgp_port`], and another if the daemon cannot bind it.
    pub choose_bgp_port: bool,
    /// The same for `metrics_port`, as [`Daemon::metrics_port`].
    pub choose_metrics_port: bool,
    /// `[daemon] metrics_address`; `None` leaves it out, which is loopback.
    /// `start` checks that the endpoint answers at this address.
    pub metrics_address: Option<IpAddr>,
    /// The same for `health_port`, as [`Daemon::health_port`].
    pub choose_health_port: bool,
    /// The daemon's `RUST_LOG`. `start` reads the daemon's `info` lines about
    /// its listeners, so the filter has to let them through.
    pub log_filter: &'static str,
    /// Ports to try before any free one, to test the retry.
    offers: std::sync::Mutex<VecDeque<u16>>,
}

impl Site {
    pub fn new(peers: impl Into<String>) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            peers: peers.into(),
            daemon_lines: String::new(),
            graceful_restart_time: 120,
            bgp_port: 0,
            choose_bgp_port: false,
            choose_metrics_port: false,
            metrics_address: None,
            choose_health_port: false,
            log_filter: "info",
            offers: std::sync::Mutex::default(),
        }
    }

    /// Makes the next ports `start` chooses these, in the order it chooses
    /// them: management, then BGP, metrics and health if asked for.
    pub fn offer_first(&self, ports: impl IntoIterator<Item = u16>) {
        self.offers.lock().unwrap().extend(ports);
    }

    /// The next offered port, or a free one that is not in `chosen`: the
    /// ports of one start are chosen one at a time, and two requests for a
    /// free port can be given the same one.
    fn choose_port(&self, chosen: &mut Vec<u16>) -> u16 {
        let offered = self.offers.lock().unwrap().pop_front();
        let port = offered.unwrap_or_else(|| {
            std::iter::repeat_with(free_port)
                .find(|p| !chosen.contains(p))
                .unwrap()
        });
        chosen.push(port);
        port
    }

    pub fn config(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    pub fn sidecar(&self) -> PathBuf {
        self.dir.path().join("dynamic_peers.toml")
    }

    pub fn sidecar_text(&self) -> String {
        std::fs::read_to_string(self.sidecar()).unwrap_or_default()
    }

    /// Waits until the sidecar satisfies `done`: the RPC that changes it
    /// answers before it is written.
    pub async fn wait_for_sidecar(&self, done: impl Fn(&str) -> bool) {
        let deadline = Instant::now() + TIMEOUT;
        while !done(&self.sidecar_text()) {
            assert!(
                Instant::now() < deadline,
                "sidecar never got there:\n{}",
                self.sidecar_text()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Writes the config file. Only the ports differ between starts.
    pub fn write_config(&self, grpc_port: u16) {
        self.write_config_with(grpc_port, self.bgp_port, None, None);
    }

    fn write_config_with(
        &self,
        grpc_port: u16,
        bgp_port: u16,
        metrics_port: Option<u16>,
        health_port: Option<u16>,
    ) {
        let metrics = metrics_port.map_or_else(String::new, |p| format!("metrics_port = {p}\n"));
        let metrics_address = self
            .metrics_address
            .map_or_else(String::new, |a| format!("metrics_address = \"{a}\"\n"));
        let health = health_port.map_or_else(String::new, |p| format!("health_port = {p}\n"));
        let text = format!(
            "[daemon]\nlocal_as = 65001\nbgp_id = \"10.0.0.1\"\nlocal_ipv6 = \"2001:db8::1\"\n\
             grpc_port = {grpc_port}\nbgp_port = {bgp_port}\nfib_table = {}\n\
             graceful_restart_time = {}\n{metrics}{metrics_address}{health}{}\n{}",
            fib_table(),
            self.graceful_restart_time,
            self.daemon_lines,
            self.peers
        );
        std::fs::write(self.config(), text).unwrap();
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pathvectord"));
        command.arg(self.config()).env("RUST_LOG", self.log_filter);
        command
    }

    /// Starts the daemon and waits until its management API answers.
    ///
    /// The ports are chosen by looking for free ones, and another process can
    /// take one before the daemon binds it. When the daemon says it could not
    /// bind a port it was given, it is stopped and started again on others.
    pub async fn start(&self) -> Daemon {
        self.start_checking(true).await
    }

    /// [`Site::start`] for a daemon whose management API this test does not
    /// call (it may need TLS, or be left alone): it is started once the daemon
    /// says it listens.
    pub async fn start_unattended(&self) -> Daemon {
        self.start_checking(false).await
    }

    async fn start_checking(&self, call_api: bool) -> Daemon {
        let mut conflicts = Vec::new();
        for attempt in 1..=START_ATTEMPTS {
            match self.try_start(call_api).await {
                Ok(daemon) => return daemon,
                Err(conflict) => {
                    eprintln!("start {attempt}: {conflict}; trying other ports");
                    conflicts.push(conflict);
                    // That daemon has been stopped; what it dialled is not
                    // this start's.
                    discard_connections_to(&self.peers);
                }
            }
        }
        panic!(
            "the daemon could not bind its ports in {START_ATTEMPTS} tries:\n{}",
            conflicts.join("\n")
        );
    }

    /// One start. `Err` says which port the daemon could not bind.
    async fn try_start(&self, call_api: bool) -> Result<Daemon, String> {
        let mut chosen = vec![self.bgp_port];
        let grpc_port = self.choose_port(&mut chosen);
        let bgp_port = if self.choose_bgp_port {
            self.choose_port(&mut chosen)
        } else {
            self.bgp_port
        };
        let metrics_port = self
            .choose_metrics_port
            .then(|| self.choose_port(&mut chosen));
        let health_port = self
            .choose_health_port
            .then(|| self.choose_port(&mut chosen));
        self.write_config_with(grpc_port, bgp_port, metrics_port, health_port);
        let log = self.dir.path().join("daemon.log");
        let out = std::fs::File::create(&log).unwrap();
        let child = self
            .command()
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        let client = PathvectorClient::connect(format!("http://127.0.0.1:{grpc_port}")).unwrap();
        let mut daemon = Daemon {
            child,
            client,
            grpc_port,
            bgp_port,
            metrics_port: metrics_port.unwrap_or(0),
            health_port: health_port.unwrap_or(0),
            log,
        };

        // Only a daemon that says it listens is the one that answers: if
        // something else holds the port, it is that which would.
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let exited = daemon.child.try_wait().unwrap();
            let text = daemon.log_text();
            if exited.is_none()
                && text.contains("gRPC management API listening")
                && (!call_api || daemon.client.list_peers().await.is_ok())
            {
                break;
            }
            if exited.is_some() && text.contains("management_server_bind_failed") {
                return Err(format!("management port {grpc_port} was taken"));
            }
            if exited.is_some() && text.contains("health_listener_bind_failed") {
                return Err(format!("health port {health_port:?} was taken"));
            }
            // Neither BGP listener could be made: the port is taken on both
            // families, and the daemon exits before it listens on anything.
            if exited.is_some() && text.contains("no_bgp_listener") {
                assert!(
                    self.choose_bgp_port,
                    "the daemon could not bind the BGP port {bgp_port} the test chose:\n{text}"
                );
                return Err(format!("BGP port {bgp_port} was taken on both families"));
            }
            assert!(
                exited.is_none() && Instant::now() < deadline,
                "the daemon did not come up ({exited:?}):\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Bound before the management API starts.
        if let Some(port) = metrics_port
            && daemon
                .log_text()
                .contains(&format!("metrics endpoint on port {port} unavailable"))
        {
            return Err(format!("metrics port {port} was taken"));
        }
        // On macOS a loopback listener can share a port with a wildcard one:
        // the bind succeeds, and a scrape can reach the other listener if the
        // daemon was told a wildcard or another address.
        if let Some(port) = metrics_port
            && !serves_metrics(self.metrics_address.unwrap_or(LOOPBACK), port).await
        {
            return Err(format!("metrics port {port} is another listener's"));
        }
        // Bound after it, IPv4 and then IPv6. Not binding either is not fatal
        // to the daemon (it is then dial-only for that family), so what it
        // says is the only sign. An IPv6 listener that cannot be made for
        // another reason (no IPv6 here) is not a collision.
        if bgp_port != 0 {
            for family in ["0.0.0.0", "[::]"] {
                let bound = format!("{family}:{bgp_port}");
                let text = loop {
                    let text = daemon.log_text();
                    if mentions(&text, &bound) {
                        break text;
                    }
                    assert!(
                        daemon.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                        "no word of the BGP listener on {bound}:\n{text}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                };
                let taken = if family == "[::]" {
                    format!("cannot bind {bound}: Address already in use")
                } else {
                    format!("cannot bind {bound}")
                };
                if mentions(&text, &taken) {
                    assert!(
                        self.choose_bgp_port,
                        "the daemon could not bind the BGP port {bgp_port} the test chose:\n{text}"
                    );
                    return Err(format!("BGP port {bound} was taken"));
                }
            }
        }
        Ok(daemon)
    }

    /// Runs the daemon expecting it to give up at startup.
    pub fn run_to_exit(&self) -> Output {
        self.write_config(0);
        let mut child = self
            .command()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                panic!("the daemon kept running");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }

    /// `pathvectord sidecar <command> <config> [backup]`.
    pub fn sidecar_command(&self, command: &str, backup: Option<&Path>) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pathvectord"))
            .args(["sidecar", command])
            .arg(self.config())
            .args(backup)
            .output()
            .unwrap()
    }
}

/// Whether the HTTP listener at `address:port` answers a scrape. A wildcard
/// address is asked over loopback.
pub async fn serves_metrics(address: IpAddr, port: u16) -> bool {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let address = if address.is_unspecified() {
        LOOPBACK
    } else {
        address
    };

    let scrape = async {
        let mut stream = TcpStream::connect((address, port)).await.ok()?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut text = String::new();
        stream.read_to_string(&mut text).await.ok()?;
        Some(text.starts_with("HTTP/1.1 200 "))
    };
    tokio::time::timeout(TIMEOUT, scrape)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

pub struct Daemon {
    pub child: Child,
    pub client: PathvectorClient,
    pub grpc_port: u16,
    /// What the daemon was told to listen on: `0` if the system chose.
    pub bgp_port: u16,
    /// `0` unless [`Site::choose_metrics_port`].
    pub metrics_port: u16,
    /// `0` unless [`Site::choose_health_port`].
    pub health_port: u16,
    pub log: PathBuf,
}

impl Daemon {
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Sends the process `signal` (`TERM` or `INT`), as an operator or a
    /// service manager would. The tests cannot call `kill(2)`: the crate
    /// forbids `unsafe`.
    pub fn signal(&self, signal: &str) {
        let status = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success(), "kill -{signal} failed");
    }

    /// Waits for the daemon to exit, and panics if it has not within `within`.
    pub async fn exit_status(&mut self, within: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the daemon was still running {within:?} after it was told to stop:\n{}",
                self.log_text()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// SIGKILL: the daemon gets no chance to write anything on the way out.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// The peers the daemon has, with their remote AS.
    pub async fn peers(&mut self) -> BTreeSet<(IpAddr, u32)> {
        self.client
            .list_peers()
            .await
            .unwrap()
            .into_iter()
            .map(|p| (p.address, p.remote_as))
            .collect()
    }

    /// Waits until the daemon has, or no longer has, `address`.
    pub async fn wait_for_peer(&mut self, address: IpAddr, present: bool) {
        let deadline = Instant::now() + TIMEOUT;
        while self.peers().await.iter().any(|p| p.0 == address) != present {
            assert!(Instant::now() < deadline, "{address}: present != {present}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn originated(&mut self) -> (DaemonInstanceId, Vec<String>) {
        let originated = self.client.originated_routes().await.unwrap();
        let mut prefixes: Vec<String> = originated
            .routes
            .into_iter()
            .map(|r| r.prefix.into())
            .collect();
        prefixes.sort();
        (originated.daemon_instance_id.unwrap(), prefixes)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ── The peer on loopback ─────────────────────────────────────────────────────

/// The listeners of the [`FakePeer`]s that are alive, so that a start of the
/// daemon that is given up on can have the connections it made discarded.
static FAKE_PEERS: std::sync::Mutex<Vec<std::sync::Weak<TcpListener>>> =
    std::sync::Mutex::new(Vec::new());

pub struct FakePeer(pub std::sync::Arc<TcpListener>);

impl FakePeer {
    fn new(listener: TcpListener) -> Self {
        let listener = std::sync::Arc::new(listener);
        FAKE_PEERS
            .lock()
            .unwrap()
            .push(std::sync::Arc::downgrade(&listener));
        Self(listener)
    }

    pub async fn bind() -> Self {
        Self::new(TcpListener::bind("127.0.0.1:0").await.unwrap())
    }

    /// A second peer, at the IPv6 loopback address.
    pub async fn bind_v6() -> Self {
        Self::new(TcpListener::bind("[::1]:0").await.unwrap())
    }

    /// A `[[peers]]` table for this peer, with `extra` lines.
    pub fn table(&self, extra: &str) -> String {
        self.table_as(u32::from(PEER_AS), extra)
    }

    /// [`FakePeer::table`] for a peer in `remote_as`: the daemon's own AS makes
    /// it an iBGP peer.
    pub fn table_as(&self, remote_as: u32, extra: &str) -> String {
        format!(
            "[[peers]]\naddress = \"{}\"\nport = {}\nremote_as = {remote_as}\n{extra}\n",
            self.0.local_addr().unwrap().ip(),
            self.0.local_addr().unwrap().port()
        )
    }

    /// Accepts the daemon's next connection and completes the handshake.
    pub async fn accept(&self) -> Session {
        self.accept_as_with(PEER_AS, 0).await
    }

    /// [`FakePeer::accept`] for a peer that opens with `my_as`.
    pub async fn accept_as(&self, my_as: u16) -> Session {
        self.accept_as_with(my_as, 0).await
    }

    /// [`FakePeer::accept`], with these Restart Flags in the peer's Graceful
    /// Restart capability ([`Session::establish_with`]).
    pub async fn accept_with(&self, restart_flags: u8) -> Session {
        self.accept_as_with(PEER_AS, restart_flags).await
    }

    /// [`FakePeer::accept`] for a peer that opens with `my_as` and these
    /// Restart Flags ([`Session::establish_as_with`]).
    pub async fn accept_as_with(&self, my_as: u16, restart_flags: u8) -> Session {
        let stream = self.accepted().await;
        Session::establish_as_with(stream, my_as, restart_flags).await
    }

    /// [`FakePeer::accept`] for a peer whose OPEN has no Graceful Restart
    /// capability.
    pub async fn accept_without_graceful_restart(&self) -> Session {
        let stream = self.accepted().await;
        Session::establish_open(stream, PEER_AS, None).await
    }

    async fn accepted(&self) -> TcpStream {
        let (stream, _) = tokio::time::timeout(TIMEOUT, self.0.accept())
            .await
            .expect("the daemon never dialled the peer")
            .unwrap();
        stream
    }

    /// Whether the daemon dials within `wait`, however soon it closes the
    /// connection.
    pub async fn is_dialled_within(&self, wait: Duration) -> bool {
        tokio::time::timeout(wait, self.0.accept()).await.is_ok()
    }
}

/// Discards the connections that daemons made to the peers `tables` (`[[peers]]`
/// tables) name and that nobody has accepted.
///
/// The daemon dials its peers before it binds the management port, so a start
/// that [`Site::start`] gives up on and repeats has left connections that the
/// daemon behind them closed. They are queued at the peer before the start that
/// is kept begins, and would be taken for its dials.
fn discard_connections_to(tables: &str) {
    use futures::FutureExt as _;

    let ports: Vec<u16> = tables
        .lines()
        .filter_map(|line| {
            let value = line.trim().strip_prefix("port")?.trim().strip_prefix('=')?;
            value.trim().parse().ok()
        })
        .collect();
    let peers = FAKE_PEERS.lock().unwrap();
    for listener in peers.iter().filter_map(std::sync::Weak::upgrade) {
        if ports.contains(&listener.local_addr().unwrap().port()) {
            while let Some(Ok(_)) = listener.accept().now_or_never() {}
        }
    }
}

// ── A peer that is sent originated routes ────────────────────────────────────

/// A peer at an address that is not the daemon's end of the session.
///
/// RFC 4271 §5.1.3: "A route originated by a BGP speaker SHALL NOT be
/// advertised to a peer using an address of that peer as NEXT_HOP." Toward an
/// external peer the daemon's next hop is its own end of the session, so a
/// [`FakePeer`] at that same address is sent no originated IPv4 route.
///
/// The daemon dials this peer, but the session is the peer's connection back.
/// macOS gives a dialled loopback address to both ends of the connection, and
/// the daemon cannot choose its source address, so only a connection the peer
/// dials from [`ROUTE_PEER`] to [`LOOPBACK`] has two addresses.
pub struct RoutePeer {
    /// Where the daemon dials. It listens for as long as the peer lives, so
    /// that no other socket can be given its port; while
    /// [`RoutePeer::take_over`] runs, what the daemon dials is closed at once
    /// instead (#327).
    listener: Arc<TcpListener>,
    /// Held by whatever is accepting on `listener`.
    accepting: Mutex<()>,
    port: u16,
}

impl RoutePeer {
    pub async fn bind() -> Self {
        let listener = TcpListener::bind((ROUTE_PEER, 0))
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "cannot listen on {ROUTE_PEER}: {e}\n\
                 On macOS add it first: sudo ifconfig lo0 alias {ROUTE_PEER} up"
                )
            });
        Self {
            port: listener.local_addr().unwrap().port(),
            listener: Arc::new(listener),
            accepting: Mutex::new(()),
        }
    }

    /// The port the daemon dials.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// A `[[peers]]` table for this peer, with `extra` lines.
    pub fn table(&self, extra: &str) -> String {
        format!(
            "[[peers]]\naddress = \"{ROUTE_PEER}\"\nport = {}\nremote_as = {PEER_AS}\n{extra}\n",
            self.port
        )
    }

    /// A site with this peer in its config file.
    pub fn site(&self, extra: &str) -> Site {
        let mut site = Site::new(self.table(extra));
        Self::listen_for(&mut site);
        site
    }

    /// Has `site`'s daemon listen on a port the peer can dial: the
    /// [`Daemon::bgp_port`] of the daemon that starts, which [`RoutePeer::accept`]
    /// is given.
    pub fn listen_for(site: &mut Site) {
        site.choose_bgp_port = true;
    }

    pub async fn assert_not_dialled(&self) {
        let _accepting = self.accepting.lock().await;
        assert!(
            tokio::time::timeout(QUIET, self.listener.accept())
                .await
                .is_err(),
            "the daemon dialled a held peer"
        );
    }

    /// Waits for the daemon to dial.
    pub async fn dialled(&self) -> TcpStream {
        let _accepting = self.accepting.lock().await;
        tokio::time::timeout(TIMEOUT, self.listener.accept())
            .await
            .expect("the daemon never dialled the peer")
            .unwrap()
            .0
    }

    /// Drops the daemon's connection and completes the handshake on one the
    /// peer dials to `daemon` instead.
    pub async fn take_over(&self, dialled: TcpStream, daemon: &Daemon) -> Session {
        self.take_over_with(dialled, daemon, || {}).await
    }

    /// [`RoutePeer::take_over`], calling `meanwhile` once the daemon's
    /// connection is dropped and before the peer dials: a test of this
    /// harness takes the peer's port there.
    pub async fn take_over_with(
        &self,
        dialled: TcpStream,
        daemon: &Daemon,
        meanwhile: impl FnOnce(),
    ) -> Session {
        let _accepting = self.accepting.lock().await;
        // The daemon's dials are closed as they arrive, so that it cannot keep
        // one open beside the peer's own connection. The listener itself stays
        // open: closing it and binding the port again afterwards let another
        // socket take the port in between, and the peer could not listen for
        // the daemon's next start (#327).
        let refuser = tokio::spawn({
            let listener = Arc::clone(&self.listener);
            async move {
                loop {
                    if let Ok((stream, _)) = listener.accept().await {
                        drop(stream);
                    }
                }
            }
        });
        drop(dialled);
        meanwhile();

        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, daemon.bgp_port));
        let deadline = Instant::now() + TIMEOUT;
        let stream = loop {
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind((ROUTE_PEER, 0).into()).unwrap();
            if let Ok(stream) = socket.connect(to).await {
                // Take a connection only once the daemon sends its OPEN on it.
                // It closes one it will not have yet. One that arrives while
                // its own dial is still open it holds as a collision candidate
                // (RFC 4271 §6.8) and sends its OPEN on it at once; it adopts
                // that candidate once its dial is closed above. Silence is
                // given up on quickly and the peer dials again.
                let first = tokio::time::timeout(SILENCE, stream.peek(&mut [0])).await;
                if matches!(first, Ok(Ok(1..))) {
                    break stream;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the daemon never took the peer's connection"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let session = Session::establish(stream).await;
        refuser.abort();
        // A dial the refuser accepted as it was stopped has been dropped with
        // it; any later one waits for the next `dialled`.
        let _ = refuser.await;
        session
    }

    /// Waits for the daemon to dial, then establishes the session.
    pub async fn accept(&self, daemon: &Daemon) -> Session {
        let dialled = self.dialled().await;
        self.take_over(dialled, daemon).await
    }
}

/// What the daemon announced, by family.
pub type Announced = BTreeSet<String>;

pub struct Session {
    pub daemon_open: OpenMessage,
    pub reader: FramedRead<OwnedReadHalf, BgpCodec>,
    pub writer: FramedWrite<OwnedWriteHalf, BgpCodec>,
}

impl Session {
    pub async fn establish(stream: TcpStream) -> Self {
        Self::establish_as_with(stream, PEER_AS, 0).await
    }

    /// [`Session::establish`] for a peer that opens with `my_as`.
    pub async fn establish_as(stream: TcpStream, my_as: u16) -> Self {
        Self::establish_as_with(stream, my_as, 0).await
    }

    /// [`Session::establish`], with these Restart Flags in the peer's Graceful
    /// Restart capability: `0b0100` is RFC 8538's "N" bit.
    pub async fn establish_with(stream: TcpStream, restart_flags: u8) -> Self {
        Self::establish_as_with(stream, PEER_AS, restart_flags).await
    }

    /// [`Session::establish`] for a peer that opens with `my_as` and these
    /// Restart Flags in its Graceful Restart capability.
    pub async fn establish_as_with(stream: TcpStream, my_as: u16, restart_flags: u8) -> Self {
        Self::establish_open(stream, my_as, Some(restart_flags)).await
    }

    /// The handshake, with a Graceful Restart capability carrying these
    /// Restart Flags, or none.
    async fn establish_open(stream: TcpStream, my_as: u16, restart_flags: Option<u8>) -> Self {
        let (r, w) = stream.into_split();
        let mut reader = FramedRead::new(r, BgpCodec::new());
        let mut writer = FramedWrite::new(w, BgpCodec::new());
        let Some(Ok(BgpMessage::Open(daemon_open))) =
            tokio::time::timeout(TIMEOUT, reader.next()).await.unwrap()
        else {
            panic!("expected an OPEN from the daemon");
        };
        let families = [AfiSafi::IPV4_UNICAST, AfiSafi::IPV6_UNICAST];
        let mut capabilities = vec![
            Capability::MultiProtocol(AfiSafi::IPV4_UNICAST),
            Capability::MultiProtocol(AfiSafi::IPV6_UNICAST),
            Capability::FourByteAsn(u32::from(my_as)),
            Capability::RouteRefresh,
        ];
        if let Some(restart_flags) = restart_flags {
            capabilities.push(Capability::GracefulRestart {
                restart_flags,
                restart_time: 120,
                families: families
                    .into_iter()
                    .map(|afi_safi| GracefulRestartFamily {
                        afi_safi,
                        forwarding_preserved: true,
                    })
                    .collect(),
            });
        }
        writer
            .send(BgpMessage::Open(OpenMessage {
                version: 4,
                my_as,
                hold_time: 90,
                bgp_id: Ipv4Addr::new(10, 0, 0, 2),
                capabilities,
            }))
            .await
            .unwrap();
        writer.send(BgpMessage::Keepalive).await.unwrap();
        let mut session = Self {
            daemon_open,
            reader,
            writer,
        };
        assert!(matches!(session.recv().await, BgpMessage::Keepalive));
        session
    }

    pub async fn recv(&mut self) -> BgpMessage {
        tokio::time::timeout(TIMEOUT, self.reader.next())
            .await
            .expect("timed out waiting for the daemon")
            .expect("the daemon closed the connection")
            .expect("decode error")
    }

    /// Reads until the daemon's NOTIFICATION, skipping what it sends before.
    pub async fn notification(&mut self) -> NotificationMessage {
        loop {
            match self.recv().await {
                BgpMessage::Notification(notification) => return notification,
                BgpMessage::Update(_) | BgpMessage::Keepalive | BgpMessage::RouteRefresh(_) => {}
                other => panic!("expected a NOTIFICATION, got {other:?}"),
            }
        }
    }

    /// Every message other than a KEEPALIVE that the daemon sends until it
    /// closes the connection.
    pub async fn messages_until_closed(&mut self) -> Vec<BgpMessage> {
        let mut messages = vec![];
        loop {
            match tokio::time::timeout(TIMEOUT, self.reader.next())
                .await
                .expect("the daemon did not close the connection")
            {
                None => return messages,
                Some(Ok(BgpMessage::Keepalive)) => {}
                Some(Ok(message)) => messages.push(message),
                Some(Err(e)) => panic!("decode error: {e}"),
            }
        }
    }

    /// Whether the daemon has closed the connection, after anything it had
    /// left to send.
    pub async fn closed_by_daemon(&mut self) -> bool {
        loop {
            match tokio::time::timeout(TIMEOUT, self.reader.next()).await {
                Err(_) => return false,
                Ok(None | Some(Err(_))) => return true,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    pub async fn next_update(&mut self) -> UpdateMessage {
        loop {
            match self.recv().await {
                BgpMessage::Update(update) => return update,
                BgpMessage::Keepalive | BgpMessage::RouteRefresh(_) => {}
                other => panic!("expected an UPDATE, got {other:?}"),
            }
        }
    }

    /// Reads the initial update: what was announced before both families'
    /// End-of-RIB markers.
    pub async fn initial_update(&mut self) -> Announced {
        let mut announced = Announced::new();
        let (mut v4_done, mut v6_done) = (false, false);
        while !(v4_done && v6_done) {
            let update = self.next_update().await;
            let v6_end = matches!(
                &update.attributes[..],
                [PathAttribute::MpUnreachNlri(u)]
                    if u.afi_safi == AfiSafi::IPV6_UNICAST && u.prefixes.is_empty()
            );
            if update.withdrawn.is_empty()
                && update.attributes.is_empty()
                && update.announced.is_empty()
            {
                v4_done = true;
            } else if v6_end {
                v6_done = true;
            } else {
                collect(&update, &mut announced);
            }
        }
        announced
    }

    /// Reads until all of `expected` has been announced.
    pub async fn expect_announced(&mut self, expected: &[&str]) {
        let mut announced = Announced::new();
        while !expected.iter().all(|p| announced.contains(*p)) {
            let update = self.next_update().await;
            collect(&update, &mut announced);
        }
    }

    /// Everything announced in the next [`QUIET`] period.
    pub async fn announced_while_quiet(&mut self) -> Announced {
        let mut announced = Announced::new();
        let deadline = tokio::time::Instant::now() + QUIET;
        while let Ok(message) = tokio::time::timeout_at(deadline, self.reader.next()).await {
            match message.expect("the daemon closed the connection").unwrap() {
                BgpMessage::Update(update) => collect(&update, &mut announced),
                BgpMessage::Keepalive | BgpMessage::RouteRefresh(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        announced
    }

    pub async fn announce(&mut self, prefix: &str) {
        self.writer
            .send(BgpMessage::Update(UpdateMessage {
                withdrawn: vec![],
                attributes: vec![
                    PathAttribute::Origin(pathvector_types::Origin::Igp),
                    PathAttribute::AsPath(AsPath::from_sequence(vec![Asn::new(u32::from(
                        PEER_AS,
                    ))])),
                    PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
                ],
                announced: vec![prefix.parse().unwrap()],
            }))
            .await
            .unwrap();
    }

    /// The Restart Flags of the daemon's Graceful Restart capability.
    pub fn restart_flags(&self) -> u8 {
        self.daemon_open
            .capabilities
            .iter()
            .find_map(|c| match c {
                Capability::GracefulRestart { restart_flags, .. } => Some(*restart_flags),
                _ => None,
            })
            .expect("the daemon's OPEN has a Graceful Restart capability")
    }

    /// The F bit of each family the daemon's OPEN lists.
    pub fn forwarding_state_bits(&self) -> Vec<bool> {
        self.daemon_open
            .capabilities
            .iter()
            .find_map(|c| match c {
                Capability::GracefulRestart { families, .. } => {
                    Some(families.iter().map(|f| f.forwarding_preserved).collect())
                }
                _ => None,
            })
            .expect("the daemon's OPEN has a Graceful Restart capability")
    }
}

pub fn collect(update: &UpdateMessage, announced: &mut Announced) {
    announced.extend(update.announced.iter().map(ToString::to_string));
    for attribute in &update.attributes {
        if let PathAttribute::MpReachNlri(reach) = attribute {
            announced.extend(reach.prefixes.iter().map(|p| match p {
                Prefix::V4(n) => n.to_string(),
                Prefix::V6(n) => n.to_string(),
            }));
        }
    }
}

pub fn route(prefix: &str) -> OriginateRouteParams {
    // An IPv6 route asks for this speaker (the configured `local_ipv6`), which
    // needs no route to resolve it on the host running the test.
    let next_hop = if prefix.contains(':') {
        "::"
    } else {
        "192.0.2.1"
    };
    OriginateRouteParams {
        prefix: prefix.to_owned(),
        next_hop: next_hop.to_owned(),
        origin: Origin::Igp,
        communities: vec![],
        large_communities: vec![],
        extended_communities: vec![],
        local_pref: None,
        med: None,
        next_hop_requirement: Default::default(),
    }
}

pub fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

pub fn dynamic_peer(address: &str, remote_as: u32) -> AddPeerParams {
    AddPeerParams {
        address: ip(address),
        remote_as,
        port: None,
        import_default: None,
        export_default: None,
        md5_password: None,
        originated_next_hop_v4: Default::default(),
        originated_next_hop_v6: Default::default(),
    }
}

pub fn static_peer(address: &str, remote_as: u32) -> String {
    format!("[[peers]]\naddress = \"{address}\"\nremote_as = {remote_as}\n")
}
