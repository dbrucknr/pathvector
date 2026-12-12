//! `[daemon] forwarding_state_after_restart` (ADR-027) against BIRD, a
//! Graceful Restart helper that reads the Forwarding State (F) bit.
//!
//! The daemon originates three blocks, BIRD learns them, and the daemon is
//! restarted. While it is down the controller withdraws one block
//! ([`WITHDRAWN_WHILE_DOWN`]): after the restart only [`KEPT`] is replayed.
//! A sampler reads BIRD's table throughout. Expectations, from the RFC text:
//!
//! - RFC 4724 §4.2, while the daemon is down: BIRD "MUST retain the routes
//!   received from the peer ... and MUST mark them as stale".
//! - RFC 4724 §4.2, at reconnection: "if the "Forwarding State" bit for a
//!   specific address family is not set in the newly received Graceful
//!   Restart Capability ... the Receiving Speaker MUST immediately remove all
//!   the stale routes". With F set the kept blocks must never go missing.
//! - RFC 4724 §4.2, with F set: "Once the End-of-RIB marker for an address
//!   family is received from the peer, it MUST immediately remove any routes
//!   from the peer that are still marked as stale". So the withdrawn block is
//!   gone by End-of-RIB at the latest, not kept to the Restart Time.
//!
//! What decides each case is the F bit BIRD received, so that is what each
//! test asserts, from two of BIRD's own records:
//!
//! - the bit itself: `birdc show protocols all` lists the address families
//!   the neighbor's Graceful Restart Capability marked preserved
//!   ("AF preserved:");
//! - what BIRD did with it: BIRD ends the restart ("Neighbor graceful restart
//!   done", which ends the stale-route refresh) when the session is
//!   established if F is clear, and only at End-of-RIB if F is set
//!   (`bgp_conn_enter_established` and `bgp_rx_end_mark` in BIRD's
//!   `proto/bgp`). So with F clear the restart ends before "Got END-OF-RIB",
//!   and with F set after it.
//!
//! Whether a kept block is logged as removed with F clear is not asserted.
//! BIRD removes the stale routes in a table prune that runs after the
//! refresh ends. If the daemon's updates for the kept blocks arrive first,
//! they replace the stale copies and nothing is removed. Which one wins
//! depends on scheduling, not on the daemon.
//!
//! Each run prints the two bounds ADR-027 defines, measured at BIRD: how long
//! a kept block was missing, and how long the withdrawn block lingered after
//! the stop.

use std::{
    collections::BTreeSet,
    io::Write as _,
    net::Ipv4Addr,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ironbgp_client::{
    DaemonClient as _, IronbgpClient,
    types::{Origin, OriginateRouteParams, ReplayOutcome},
};
use ironbgp_e2e::{
    BIRD_IMAGE, ContainerGuard, DockerNetwork, IRONBGPD_GRPC_PORT, IRONBGPD_IMAGE, SubnetPool,
    alloc_grpc_port, alloc_test_id, bird_ip, bird_ironbgpd_ip, docker_start, image_reference,
    wait_container_healthy, wait_for_established,
};
use tempfile::NamedTempFile;

const KEPT: [&str; 2] = ["198.51.100.0/24", "192.0.2.128/25"];
const WITHDRAWN_WHILE_DOWN: &str = "203.0.113.0/24";
/// The Restart Time the daemon advertises.
const RESTART_TIME: u16 = 120;
/// How long the daemon stays down.
const DOWN: Duration = Duration::from_secs(2);

/// The ironbgpd image, as `ironbgp_e2e::images` resolves it.
fn daemon_image() -> String {
    image_reference(IRONBGPD_IMAGE)
}

fn bird_config(ironbgpd_ip: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    write!(
        f,
        r"
log stderr all;
router id 1.0.0.1;
protocol device {{}}
protocol bgp ironbgpd {{
    local as 65001;
    neighbor {ironbgpd_ip} as 65002;
    passive;
    # RFC 4724 receiving speaker (BIRD's default, stated).
    graceful restart aware;
    # packets: for the Got END-OF-RIB line.
    debug {{ states, routes, events, packets }};
    ipv4 {{ import all; export none; }};
}}
"
    )
    .unwrap();
    f
}

fn daemon_config(bird_ip: &str, setting: bool) -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    write!(
        f,
        r#"
[daemon]
local_as  = 65002
bgp_id    = "10.0.0.2"
hold_time = 9
grpc_port = {IRONBGPD_GRPC_PORT}
management = {{ address = "0.0.0.0", allow_insecure = true }}
fib_install = false
graceful_restart_time = {RESTART_TIME}
replay_timeout = 60
shutdown_mode = "retain"
forwarding_state_after_restart = {setting}

[[peers]]
address = "{bird_ip}"
port = 179
remote_as = 65001
export_default = "accept"
import_default = "reject"
connect_retry_time = 1
"#
    )
    .unwrap();
    f
}

fn docker(args: &[&str]) {
    let status = Command::new("docker")
        .args(args)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "docker {args:?}: {status}");
}

/// The blocks BIRD has from the daemon, or `None` if it could not be read.
fn bird_blocks(bird: &str) -> Option<BTreeSet<String>> {
    let out = Command::new("docker")
        .args([
            "exec", bird, "birdc", "show", "route", "protocol", "ironbgpd",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(
        [KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN]
            .into_iter()
            .filter(|p| text.contains(p))
            .map(str::to_owned)
            .collect(),
    )
}

/// One reading of BIRD's table, at a time since the stop.
struct Sample {
    at: Duration,
    blocks: BTreeSet<String>,
}

/// What a restart looked like at BIRD.
struct Observed {
    samples: Vec<Sample>,
    /// BIRD's log from the stop on.
    log: String,
    /// Whether the Graceful Restart Capability of the reconnection's OPEN, as
    /// BIRD received it, had F set for IPv4.
    forwarding_preserved: bool,
}

impl Observed {
    /// The longest run of readings in which some kept block was missing:
    /// from the first such reading to the next one that had them all. A
    /// lower bound on the true gap (it can fall between two readings).
    fn longest_kept_gap(&self) -> Duration {
        let mut longest = Duration::ZERO;
        let mut since: Option<Duration> = None;
        for s in &self.samples {
            let complete = KEPT.iter().all(|k| s.blocks.contains(*k));
            match (complete, since) {
                (false, None) => since = Some(s.at),
                (true, Some(start)) => {
                    longest = longest.max(s.at.saturating_sub(start));
                    since = None;
                }
                _ => {}
            }
        }
        if let (Some(start), Some(last)) = (since, self.samples.last()) {
            longest = longest.max(last.at.saturating_sub(start));
        }
        longest
    }

    fn kept_ever_missing(&self) -> bool {
        self.samples
            .iter()
            .any(|s| !KEPT.iter().all(|k| s.blocks.contains(*k)))
    }

    /// When the withdrawn block was first seen gone, since the stop.
    fn withdrawn_gone_at(&self) -> Option<Duration> {
        self.samples
            .iter()
            .find(|s| !s.blocks.contains(WITHDRAWN_WHILE_DOWN))
            .map(|s| s.at)
    }

    /// The longest a kept block was missing by BIRD's own log: from the line
    /// that removed it to the next that added it back. `docker logs
    /// --timestamps` prefixes each line with the time Docker received it,
    /// which is closer than a reading of the table can get.
    fn kept_gap_from_log(&self) -> Duration {
        let mut removed_at = std::collections::BTreeMap::<&str, f64>::new();
        let mut longest = 0.0_f64;
        for line in self.log.lines() {
            let Some(at) = seconds_of_day(line) else {
                continue;
            };
            for kept in KEPT {
                if !line.contains(kept) {
                    continue;
                }
                if line.contains("removed") {
                    removed_at.entry(kept).or_insert(at);
                } else if line.contains("added")
                    && let Some(from) = removed_at.remove(kept)
                {
                    longest = longest.max(at - from);
                }
            }
        }
        Duration::from_secs_f64(longest.max(0.0))
    }

    /// Fails the test unless the log covers the whole restart; see
    /// [`window`].
    fn assert_window_retrieved(&self) {
        if let Err(missing) = window(&self.log) {
            panic!(
                "BIRD's log does not show {missing}; it does not cover the restart:\n{}",
                self.log
            );
        }
    }

    /// Whether BIRD ended the restart before it received End-of-RIB: at
    /// establishment, as it does when F is clear, rather than at End-of-RIB,
    /// as when F is set. Call after [`Self::assert_window_retrieved`].
    fn restart_ended_before_end_of_rib(&self) -> bool {
        let lines: Vec<&str> = self.log.lines().collect();
        let established = established_again(&lines).expect("the window was retrieved");
        let done = find(&lines, established, &[RESTART_DONE]).expect("the window was retrieved");
        let end_of_rib =
            find(&lines, established, &[END_OF_RIB]).expect("the window was retrieved");
        done < end_of_rib
    }

    /// BIRD's log lines that remove a kept block. BIRD logs every route it
    /// removes from the protocol's table (`debug { routes }`), so this sees a
    /// removal the sampler could miss between two readings.
    fn kept_removals(&self) -> Vec<&str> {
        self.log
            .lines()
            .filter(|l| l.contains("removed") && KEPT.iter().any(|k| l.contains(k)))
            .collect()
    }
}

/// BIRD's line for the end of a neighbor's restart, which ends the
/// stale-route refresh (`bgp_graceful_restart_done`).
const RESTART_DONE: &str = "ironbgpd: Neighbor graceful restart done";
/// BIRD's line for an End-of-RIB from the daemon (`debug { packets }`).
const END_OF_RIB: &str = "ironbgpd: Got END-OF-RIB";

/// The first line at or after `from` that contains all of `needles`.
fn find(lines: &[&str], from: usize, needles: &[&str]) -> Option<usize> {
    lines[from..]
        .iter()
        .position(|l| needles.iter().all(|n| l.contains(n)))
        .map(|at| from + at)
}

/// The line on which the session was established again after it closed.
fn established_again(lines: &[&str]) -> Option<usize> {
    let closed = find(lines, 0, &["ironbgpd: BGP session closed"])?;
    find(lines, closed, &["ironbgpd: BGP session established"])
}

/// Checks that `log` covers the whole restart, or names the first thing it
/// lacks. In order: BIRD detecting the restart, the session closing, and the
/// session established again. After that: the end of the restart, the
/// End-of-RIB (in either order, which is what the tests compare), the
/// removal of the block withdrawn while the daemon was down, and the end of
/// the table prune that removes stale routes. Only a log that covers all of
/// it is evidence; one cut short, empty or never read must not pass as "no
/// gap" or as either order.
fn window(log: &str) -> Result<(), &'static str> {
    let lines: Vec<&str> = log.lines().collect();
    let detected = find(&lines, 0, &["ironbgpd: Neighbor graceful restart detected"])
        .ok_or("BIRD detecting the restart")?;
    find(&lines, detected, &["ironbgpd: BGP session closed"])
        .ok_or("the session closing after BIRD detected the restart")?;
    let established = established_again(&lines).ok_or("the session established again")?;
    find(&lines, established, &[RESTART_DONE]).ok_or("the end of the restart")?;
    find(&lines, established, &[END_OF_RIB]).ok_or("End-of-RIB from the daemon")?;
    let removed = find(&lines, established, &["removed", WITHDRAWN_WHILE_DOWN])
        .ok_or("the removal of the block withdrawn while down")?;
    find(&lines, removed, &["table prune after refresh end"])
        .ok_or("the end of the prune that removed it")?;
    Ok(())
}

/// How the daemon is stopped.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// SIGTERM: a `retain` stop, the planned restart.
    Planned,
    /// SIGKILL: a crash.
    Crash,
}

async fn connect(port: u16) -> IronbgpClient {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut client = IronbgpClient::connect(format!("http://127.0.0.1:{port}")).unwrap();
        if client.originated_routes().await.is_ok() {
            return client;
        }
        assert!(Instant::now() < deadline, "the daemon's API never answered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn route(prefix: &str) -> OriginateRouteParams {
    OriginateRouteParams {
        prefix: prefix.to_owned(),
        next_hop: "10.0.0.1".parse().unwrap(),
        origin: Origin::Igp,
        communities: vec![],
        large_communities: vec![],
        extended_communities: vec![],
        local_pref: None,
        med: None,
        next_hop_requirement: ironbgp_client::types::NextHopRequirement::default(),
    }
}

async fn replay(client: &mut IronbgpClient, prefixes: &[&str]) {
    client
        .originate_routes(prefixes.iter().map(|p| route(p)).collect())
        .await
        .unwrap();
    let instance = client
        .originated_routes()
        .await
        .unwrap()
        .daemon_instance_id
        .unwrap();
    assert_eq!(
        client.complete_replay(&instance).await.unwrap(),
        ReplayOutcome::Released
    );
}

async fn wait_for_bird(bird: &str, done: impl Fn(&BTreeSet<String>) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !bird_blocks(bird).is_some_and(|b| done(&b)) {
        assert!(Instant::now() < deadline, "BIRD never got there: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Whether the neighbor's Graceful Restart Capability, as BIRD received it on
/// the current session, has F set for IPv4: `birdc show protocols all`
/// lists the families under "AF preserved:" (`bgp_show_capabilities`).
/// `None` until BIRD shows the session up with the capability.
fn received_forwarding_state(bird: &str) -> Option<bool> {
    let out = Command::new("docker")
        .args([
            "exec",
            bird,
            "birdc",
            "show",
            "protocols",
            "all",
            "ironbgpd",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let neighbor = text.split_once("Neighbor capabilities")?.1;
    let neighbor = neighbor.split_once("Session:")?.0;
    let afs = |label: &str| {
        neighbor
            .lines()
            .find_map(|l| l.trim_start().strip_prefix(label))
            .map(|rest| rest.split_whitespace().any(|af| af == "ipv4"))
    };
    if afs("AF supported:")? {
        afs("AF preserved:")
    } else {
        None
    }
}

async fn wait_for_received_forwarding_state(bird: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(preserved) = received_forwarding_state(bird) {
            return preserved;
        }
        assert!(
            Instant::now() < deadline,
            "BIRD never showed the session's Graceful Restart Capability"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// BIRD's log since `since`, once it covers the whole restart ([`window`]),
/// or as it is at the deadline (the test then fails on it).
async fn wait_for_window(bird: &str, since: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let log = bird_log(bird, since);
        if window(&log).is_ok() || Instant::now() >= deadline {
            return log;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Runs the scenario and returns what BIRD showed.
async fn restart(setting: bool, stop: Stop) -> Observed {
    let test_id = alloc_test_id();
    let grpc_port = alloc_grpc_port();
    let network =
        DockerNetwork::create_in(format!("ironbgp-fstate-{test_id}"), SubnetPool::INTEROP);
    let bird_addr = bird_ip(network.subnet());
    let ironbgp_addr = bird_ironbgpd_ip(network.subnet());

    let bird_cfg = bird_config(&ironbgp_addr);
    let bird = docker_start(
        &format!("bird-fstate-{test_id}"),
        BIRD_IMAGE,
        &network_name(&network),
        Some(&bird_addr),
        false,
        bird_cfg.path().to_str().unwrap(),
        "/etc/bird/bird.conf",
        None,
        None,
    );
    wait_container_healthy(&bird.0, Duration::from_secs(30));

    let ironbgp_cfg = daemon_config(&bird_addr, setting);
    let ironbgp = start_daemon(test_id, &network, &ironbgp_addr, &ironbgp_cfg, grpc_port);

    let bird_peer: Ipv4Addr = bird_addr.parse().unwrap();
    let mut client = connect(grpc_port).await;
    replay(&mut client, &[KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN]).await;
    wait_for_established(&mut client, bird_peer, Duration::from_secs(30))
        .await
        .unwrap();
    wait_for_bird(&bird.0, |b| b.len() == 3, "all three blocks").await;

    // Sample BIRD from just before the stop until told to finish.
    let stopped = Instant::now();
    let log_since = chrono_now(&bird.0);
    let done = Arc::new(AtomicBool::new(false));
    let sampler = spawn_sampler(bird.0.clone(), stopped, Arc::clone(&done));

    match stop {
        Stop::Planned => docker(&["stop", "-t", "10", &ironbgp.0]),
        Stop::Crash => docker(&["kill", &ironbgp.0]),
    }
    tokio::time::sleep(DOWN).await;
    docker(&["start", &ironbgp.0]);
    let mut client = connect(grpc_port).await;
    // The controller replays what it still wants: not the withdrawn block.
    replay(&mut client, &KEPT).await;
    wait_for_established(&mut client, bird_peer, Duration::from_secs(30))
        .await
        .unwrap();
    // End-of-RIB at the latest, so well before the Restart Time.
    wait_for_bird(
        &bird.0,
        |b| !b.contains(WITHDRAWN_WHILE_DOWN) && KEPT.iter().all(|k| b.contains(*k)),
        "the withdrawn block gone and the kept ones present",
    )
    .await;
    let forwarding_preserved = wait_for_received_forwarding_state(&bird.0).await;
    // Sample until BIRD has logged the end of the prune that removes stale
    // routes: no kept block can be removed by the restart after it.
    let log = wait_for_window(&bird.0, &log_since).await;
    done.store(true, Ordering::Relaxed);
    let readings = sampler.join().unwrap();

    drop((ironbgp, bird, network));
    let observed = Observed {
        samples: readings,
        log,
        forwarding_preserved,
    };
    eprintln!(
        "setting = {setting}, stop = {stop:?}: F received {}; {} samples; longest kept gap \
         {:?} sampled, {:?} by BIRD's log; withdrawn block gone {:?} after the stop; kept \
         removals logged: {}",
        observed.forwarding_preserved,
        observed.samples.len(),
        observed.longest_kept_gap(),
        observed.kept_gap_from_log(),
        observed.withdrawn_gone_at(),
        observed.kept_removals().len()
    );
    observed
}

/// Starts ironbgpd with the config at `cfg` mounted, on `address`.
fn start_daemon(
    test_id: u32,
    network: &DockerNetwork,
    address: &str,
    cfg: &NamedTempFile,
    grpc_port: u16,
) -> ContainerGuard {
    let out = Command::new("docker")
        .args([
            "run",
            "--detach",
            &format!("--name=ironbgpd-fstate-{test_id}"),
            &format!("--network={}", network.name()),
            &format!("--ip={address}"),
            &format!(
                "--volume={}:/etc/ironbgpd.toml",
                cfg.path().to_str().unwrap()
            ),
            &format!("--publish={grpc_port}:{IRONBGPD_GRPC_PORT}"),
            &daemon_image(),
            "/etc/ironbgpd.toml",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "docker run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ContainerGuard(String::from_utf8(out.stdout).unwrap().trim().to_owned())
}

/// Reads BIRD's table as fast as `docker exec` allows until `done`.
fn spawn_sampler(
    bird: String,
    since: Instant,
    done: Arc<AtomicBool>,
) -> std::thread::JoinHandle<Vec<Sample>> {
    std::thread::spawn(move || {
        let mut samples = vec![];
        while !done.load(Ordering::Relaxed) {
            if let Some(blocks) = bird_blocks(&bird) {
                samples.push(Sample {
                    at: since.elapsed(),
                    blocks,
                });
            }
        }
        samples
    })
}

/// BIRD's log since `since` (its own clock).
/// BIRD's log since `since`. A failed `docker logs` fails the test: an empty
/// or error-text log would read as "no kept block was removed".
fn bird_log(bird: &str, since: &str) -> String {
    let log = Command::new("docker")
        .args(["logs", "--timestamps", "--since", since, bird])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&log.stdout).into_owned() + &String::from_utf8_lossy(&log.stderr);
    assert!(
        log.status.success(),
        "docker logs {bird}: {}\n{text}",
        log.status
    );
    text
}

fn network_name(network: &DockerNetwork) -> String {
    network.name().to_owned()
}

/// The time of day of a `docker logs --timestamps` line
/// (`2026-12-04T15:20:40.123456789Z ...`), in seconds.
fn seconds_of_day(line: &str) -> Option<f64> {
    let time = line.split_once('T')?.1.split_once('Z')?.0;
    let mut parts = time.split(':');
    let h: f64 = parts.next()?.parse().ok()?;
    let m: f64 = parts.next()?.parse().ok()?;
    let s: f64 = parts.next()?.parse().ok()?;
    Some(h * 3600.0 + m * 60.0 + s)
}

/// The container's clock, for `docker logs --since`.
fn chrono_now(container: &str) -> String {
    let out = Command::new("docker")
        .args(["exec", container, "date", "-u", "+%Y-%m-%dT%H:%M:%S.%NZ"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// The planned restart with the setting: F is set, so BIRD ends the restart
/// only at End-of-RIB, keeps the kept blocks throughout (none is ever
/// missing, and BIRD never logs removing one), and removes the withdrawn
/// block at End-of-RIB.
#[tokio::test]
async fn with_the_setting_a_planned_restart_leaves_no_gap_at_bird() {
    let observed = restart(true, Stop::Planned).await;
    observed.assert_window_retrieved();
    assert!(
        observed.forwarding_preserved,
        "BIRD received F clear after a planned restart with the setting"
    );
    assert!(
        !observed.restart_ended_before_end_of_rib(),
        "BIRD ended the restart before End-of-RIB:\n{}",
        observed.log
    );
    assert!(
        observed.kept_removals().is_empty(),
        "BIRD removed a kept block:\n{}",
        observed.kept_removals().join("\n")
    );
    assert!(
        !observed.kept_ever_missing(),
        "a kept block was missing for {:?}",
        observed.longest_kept_gap()
    );
    let gone = observed
        .withdrawn_gone_at()
        .expect("the withdrawn block was never removed");
    assert!(
        gone < Duration::from_secs(u64::from(RESTART_TIME)),
        "the withdrawn block lingered {gone:?}, as long as the Restart Time"
    );
}

/// The same restart without the setting, unchanged from before ADR-027: F is
/// clear, so BIRD ends the restart when the session is established, before
/// End-of-RIB, which is its immediate removal of the stale routes (RFC 4724
/// §4.2). Also the negative control for both oracles of the test above.
#[tokio::test]
async fn without_the_setting_a_planned_restart_flushes_at_bird() {
    let observed = restart(false, Stop::Planned).await;
    assert_flushed(&observed);
}

/// What F clear looks like at BIRD.
fn assert_flushed(observed: &Observed) {
    observed.assert_window_retrieved();
    assert!(!observed.forwarding_preserved, "BIRD received F set");
    assert!(
        observed.restart_ended_before_end_of_rib(),
        "BIRD did not end the restart before End-of-RIB:\n{}",
        observed.log
    );
    assert!(observed.withdrawn_gone_at().is_some());
}

/// A crash with the setting on: no planned restart was recorded, so F is
/// clear and BIRD flushes at reconnection, as without the setting (RFC 4724
/// §4.1: F "to 0 in all other cases").
#[tokio::test]
async fn with_the_setting_a_crash_still_flushes_at_bird() {
    let observed = restart(true, Stop::Crash).await;
    assert_flushed(&observed);
}
