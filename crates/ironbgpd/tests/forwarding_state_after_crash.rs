//! `[daemon] forwarding_state_after_crash` (ADR-073), on the real binary, seen
//! from a peer on loopback: the Forwarding State (F) bit of the first OPEN
//! after a crash (SIGKILL), for each state the originated-route store can be
//! left in, and what precedes End-of-RIB.
//!
//! The expectations come from the RFC text, not from the implementation:
//!
//! - RFC 4724 §4.1: "Unless allowed via configuration, the "Forwarding State"
//!   bit ... can be set only if the forwarding state has indeed been
//!   preserved for that address family during the restart." The setting is
//!   the configuration; the store read back intact before any session is
//!   the preservation. Anything else, F = 0.
//! - RFC 4724 §4.1: "prior to route selection, the speaker has no routes to
//!   advertise to its peers", and after it "any previously marked stale
//!   information MUST be removed". The routes read from the store are not
//!   advertised: what precedes End-of-RIB is the controller's replay only.
//! - RFC 4724 §4.2: with F set the peer keeps what it retained and "Once the
//!   End-of-RIB marker ... is received ... immediately remove any routes from
//!   the peer that are still marked as stale". A block the controller did not
//!   replay is absent from what precedes End-of-RIB, and the peer's sweep is
//!   what withdraws it.
//!
//! - RFC 4724 §3: F says whether the forwarding state "has indeed been
//!   preserved during the previous BGP restart", and §4.2 has a peer that
//!   is sent F = 0 "immediately remove all the stale routes from the peer
//!   that it is retaining". A store begun by a start that did not believe
//!   its predecessor holds none of the predecessor's routes, which a peer
//!   still retains until it is sent F = 0: no later start may believe that
//!   store until every peer has had a session with the process that began
//!   it (#501).
//!
//! What a real Graceful Restart peer does with the bit is in
//! `tools/ironbgp-e2e/tests/forwarding_state_bird.rs` (BIRD, planned
//! restart; the bit means the same after a crash) and, against IOS-XR, the
//! `lab/xrd-restart` scenarios (#283).

mod common;

use common::*;
use ironbgp_client::{DaemonClient as _, types::ReplayOutcome};

/// Replayed after the restart.
const KEPT: [&str; 2] = ["192.0.2.128/25", "198.51.100.0/24"];
/// Originated before the crash and not replayed: the controller withdrew it
/// while the daemon was down.
const WITHDRAWN_WHILE_DOWN: &str = "203.0.113.0/24";

const EXPORTING: &str = "export_default = \"accept\"\nconnect_retry_time = 1\n";

/// A daemon with every condition validation asks for; `setting` turns
/// `forwarding_state_after_crash` itself on or off. The planned-restart
/// setting stays off, so a claim can only come from the store.
fn site(peer: &RoutePeer, setting: bool) -> Site {
    let mut site = Site::new(peer.table(EXPORTING));
    site.graceful_restart_time = 300;
    site.daemon_lines = format!(
        "replay_timeout = 60\nfib_install = false\nshutdown_mode = \"retain\"\n\
         forwarding_state_after_crash = {setting}\n"
    );
    RoutePeer::listen_for(&mut site);
    site
}

/// Where the daemon keeps the store: by default the configuration file's
/// path with `.originated` appended.
fn store(site: &Site) -> std::path::PathBuf {
    site.originated_store()
}

fn corrupt(site: &Site) -> std::path::PathBuf {
    let mut path = store(site).into_os_string();
    path.push(".corrupt");
    path.into()
}

fn set(prefixes: &[&str]) -> Announced {
    prefixes.iter().map(|p| (*p).to_owned()).collect()
}

/// Originates `prefixes`, completes the replay and establishes the session.
async fn replay_and_accept(daemon: &mut Daemon, peer: &RoutePeer, prefixes: &[&str]) -> Session {
    daemon
        .client
        .originate_routes(prefixes.iter().map(|p| route(p)).collect())
        .await
        .unwrap();
    let (instance, _) = daemon.originated().await;
    assert_eq!(
        daemon.client.complete_replay(&instance).await.unwrap(),
        ReplayOutcome::Released
    );
    peer.accept(daemon).await
}

/// The first process, then a crash. F is 0 on the first start (there was no
/// previous process, and no store), and the peer learns all three blocks.
async fn run_then_crash(site: &Site, peer: &RoutePeer) {
    let mut daemon = site.start().await;
    let all = [KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN];
    let mut session = replay_and_accept(&mut daemon, peer, &all).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "first start"
    );
    assert_eq!(session.initial_update().await, set(&all));
    // Each origination was written before it was applied: the store holds
    // every block a peer could have been sent (its payload is the route,
    // prefix included).
    for prefix in all {
        assert!(holds(site, prefix), "{prefix} is in the store");
    }
    // The only peer was told F = 0: it retains nothing from before this
    // process, and the next start may believe the store.
    wait_for_confirmation(&daemon).await;
    daemon.kill();
}

/// Waits until `daemon` says its store is confirmed: every configured peer
/// has had a session whose first OPEN cleared F (#501). Written in the
/// background after the session is Established, so a test that crashes the
/// daemon next waits for it.
async fn wait_for_confirmation(daemon: &Daemon) {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while !daemon
        .log_text()
        .contains("the originated-route store is confirmed")
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the store was never confirmed:\n{}",
            daemon.log_text()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Whether the store's bytes hold `prefix`, as the route payload spells it.
fn holds(site: &Site, prefix: &str) -> bool {
    let bytes = std::fs::read(store(site)).unwrap_or_default();
    bytes
        .windows(prefix.len())
        .any(|window| window == prefix.as_bytes())
}

/// Issue #282, the owner's decision of 2026-12-08: after a crash, with the
/// setting on and the store intact, the first OPEN claims preserved
/// forwarding for both families, and End-of-RIB follows exactly the
/// replayed set. Fails before ADR-073: the setting did not exist, and every
/// first OPEN after a crash had F = 0.
#[tokio::test]
async fn after_a_crash_with_an_intact_store_the_first_open_claims_preserved_forwarding() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    assert!(store(&site).exists(), "the store outlives the crash");

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [true, true],
        "RFC 4724 §4.1: F after a crash, when configuration allows it and the state was \
         preserved"
    );
    // R stays as `restarting` says (false here): the setting does not touch it.
    assert_eq!(session.restart_flags() & 0b1000, 0, "R");
    assert_eq!(
        session.initial_update().await,
        set(&KEPT),
        "End-of-RIB follows the replayed set, and only it: the stored routes are not \
         advertised"
    );
    let log = daemon.log_text();
    assert!(log.contains("read intact"), "{log}");
}

/// The negative control: the same crash with the setting off gives F = 0,
/// and the start removes the store a previous process left, so that a later
/// start with the setting on cannot believe routes changed without it.
#[tokio::test]
async fn with_the_setting_off_a_crash_claims_nothing_and_the_store_is_removed() {
    let peer = RoutePeer::bind().await;
    let mut site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    assert!(store(&site).exists());

    site.daemon_lines = site.daemon_lines.replace(
        "forwarding_state_after_crash = true",
        "forwarding_state_after_crash = false",
    );
    let mut daemon = site.start().await;
    assert!(!store(&site).exists(), "the start removed it");
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "RFC 4724 §4.1: without the configuration, F only if preserved, and nothing is"
    );
    drop(session);
    daemon.kill();

    // On again: there is nothing to believe.
    site.daemon_lines = site.daemon_lines.replace(
        "forwarding_state_after_crash = false",
        "forwarding_state_after_crash = true",
    );
    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert!(
        daemon
            .log_text()
            .contains("there is no originated-route store"),
        "the start says why"
    );
}

/// A damaged store is not believed: F = 0, the file is kept aside for
/// inspection, an error is logged and `/readyz` reports
/// `originated_store_corrupt`, degraded, not unready.
#[tokio::test]
async fn a_damaged_store_claims_nothing() {
    let peer = RoutePeer::bind().await;
    let mut site = site(&peer, true);
    site.choose_health_port = true;
    run_then_crash(&site, &peer).await;
    let mut bytes = std::fs::read(store(&site)).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x20;
    std::fs::write(store(&site), &bytes).unwrap();

    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert_eq!(
        std::fs::read(corrupt(&site)).unwrap(),
        bytes,
        "kept aside as it was"
    );
    // A harness retry after a port conflict finds the damaged store too: the
    // harness puts back what the failed attempt moved aside
    // (`StoreBeforeStart`).
    let health = readyz_with(daemon.health_port, "originated_store_corrupt")
        .await
        .expect("reported on /readyz");
    assert!(health.starts_with("HTTP/1.1 200"), "degraded: {health}");
}

/// A planned restart (SIGTERM, `retain`) with only the crash setting on: the
/// store is just as intact, so F = 1 on its account. The planned-restart
/// record is not written (that setting is off) and plays no part.
#[tokio::test]
async fn a_planned_restart_is_covered_by_the_store_too() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    let mut daemon = site.start().await;
    let all = [KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN];
    let mut session = replay_and_accept(&mut daemon, &peer, &all).await;
    assert_eq!(session.initial_update().await, set(&all));
    wait_for_confirmation(&daemon).await;
    daemon.signal("TERM");
    let status = daemon.exit_status(TIMEOUT).await;
    assert!(status.success(), "{status}:\n{}", daemon.log_text());
    assert!(!site.planned_restart_record().exists());

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [true, true]);
    assert_eq!(session.initial_update().await, set(&KEPT));
}

/// A store that cannot be read (mode 000) is not believed, and is removed so
/// that a later start, which might read it, does not believe it either.
#[cfg(unix)]
#[tokio::test]
async fn an_unreadable_store_claims_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    std::fs::set_permissions(store(&site), std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(store(&site)).is_ok() {
        eprintln!("skipped: permission bits do not bind for this user");
        return;
    }

    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert!(
        std::fs::read(store(&site)).is_ok(),
        "the unreadable file was replaced by a new store"
    );
}

/// A second crash after a completed replay: the store now holds what this
/// process originated, the replay's routes, and they are what is preserved.
/// F = 1 again, and End-of-RIB follows the new replay only.
#[tokio::test]
async fn consecutive_crashes_each_claim_preserved_forwarding() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [true, true]);
    assert_eq!(session.initial_update().await, set(&KEPT));
    // `CompleteReplay` drops what the crashed process originated and this
    // one did not (RFC 4724 §4.1, "any previously marked stale information
    // MUST be removed"); it is done in the background.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while holds(&site, WITHDRAWN_WHILE_DOWN) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stale block was never dropped from the store"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        KEPT.iter().all(|p| holds(&site, p)),
        "the replayed blocks stay"
    );
    daemon.kill();

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT[..1]).await;
    assert_eq!(session.forwarding_state_bits(), [true, true]);
    assert_eq!(session.initial_update().await, set(&KEPT[..1]));
}

/// Makes the next start's first attempt find its management port taken, as
/// another process can at any time: the port is held on loopback and offered
/// to the harness first. Returns the holder, to be kept for the start.
fn take_the_next_management_port(site: &Site) -> std::net::TcpListener {
    let held = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    site.offer_first([held.local_addr().unwrap().port()]);
    held
}

/// A harness retry on other ports, after a first start that could not bind
/// its management port, is still a first start: there was no previous
/// process, so nothing was preserved (RFC 4724 §4.1) and F = 0. The failed
/// attempt began a store before it gave up; unless the harness puts back what
/// was at the path (`StoreBeforeStart`), the retry reads that store intact
/// and claims preserved forwarding.
#[tokio::test]
async fn a_first_start_claims_nothing_after_a_harness_port_retry() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    let _held = take_the_next_management_port(&site);
    let mut daemon = site.start().await;
    assert!(
        daemon
            .log_text()
            .contains("there is no originated-route store"),
        "the start that came up found no store:\n{}",
        daemon.log_text()
    );
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "RFC 4724 §4.1: a first start, a harness port retry notwithstanding"
    );
}

/// The same for a damaged store: the start that comes up after a harness
/// retry finds the damage, not the new store the failed attempt began.
#[tokio::test]
async fn a_damaged_store_claims_nothing_after_a_harness_port_retry() {
    let peer = RoutePeer::bind().await;
    let mut site = site(&peer, true);
    site.choose_health_port = true;
    run_then_crash(&site, &peer).await;
    let mut bytes = std::fs::read(store(&site)).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x20;
    std::fs::write(store(&site), &bytes).unwrap();

    let _held = take_the_next_management_port(&site);
    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert_eq!(std::fs::read(corrupt(&site)).unwrap(), bytes);
    let health = readyz_with(daemon.health_port, "originated_store_corrupt")
        .await
        .expect("reported on /readyz by the start that came up");
    assert!(health.starts_with("HTTP/1.1 200"), "degraded: {health}");
}

/// Damages the store the last process left, as a crash can.
fn damage(site: &Site) {
    let mut bytes = std::fs::read(store(site)).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x20;
    std::fs::write(store(site), &bytes).unwrap();
}

/// One start that sets up the store and then dies: its management port is
/// held by another socket, and the daemon exits when it cannot bind it, after
/// the store is set up. Started by hand: `Site::start` would retry on other
/// ports and put back the store this start leaves (`StoreBeforeStart`).
async fn a_start_that_dies_at_its_management_port(site: &Site) {
    let held = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    site.write_config(held.local_addr().unwrap().port());
    let log = site.dir.path().join("dies.log");
    let out = std::fs::File::create(&log).unwrap();
    let mut child = site
        .command()
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .spawn()
        .unwrap();
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if tokio::time::Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("the start with a held management port kept running");
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(!status.success(), "{status}:\n{text}");
    assert!(text.contains("management_server_bind_failed"), "{text}");
    assert!(
        text.contains("the originated-route store is damaged"),
        "the start that died found the damage:\n{text}"
    );
    drop(held);
}

/// Issue #501, a start that dies at a port. A crash leaves a damaged store;
/// the next start sets it aside, begins a new one and dies before any
/// session. The peer still retains the first process's routes, which the new
/// store does not hold: the start after must not claim they were preserved
/// (RFC 4724 §3, §4.1; ADR-073). Fails before the fix: the new store was
/// read intact and F was 1.
#[tokio::test]
async fn a_store_begun_by_a_start_that_died_at_a_port_claims_nothing() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    damage(&site);

    a_start_that_dies_at_its_management_port(&site).await;
    assert!(corrupt(&site).exists(), "the damaged store was set aside");
    assert!(store(&site).exists(), "and a new one begun");

    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "RFC 4724 §4.1: the first process's routes, which the peer retains, were not \
         preserved"
    );
    let log = daemon.log_text();
    assert!(log.contains("did not believe the store before it"), "{log}");
}

/// Issue #501, the same with SIGKILL, after `CompleteReplay` and after the
/// daemon dialled the peer, but before any session: a completed replay says
/// nothing about what the peer retains. Fails before the fix.
#[tokio::test]
async fn a_store_begun_by_a_start_killed_before_any_session_claims_nothing() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    damage(&site);

    let mut daemon = site.start().await;
    assert!(
        daemon
            .log_text()
            .contains("the originated-route store is damaged"),
        "{}",
        daemon.log_text()
    );
    daemon
        .client
        .originate_routes(KEPT.iter().map(|p| route(p)).collect())
        .await
        .unwrap();
    let (instance, _) = daemon.originated().await;
    assert_eq!(
        daemon.client.complete_replay(&instance).await.unwrap(),
        ReplayOutcome::Released
    );
    // The daemon dials; the peer answers nothing, so no session.
    let dialled = peer.dialled().await;
    daemon.kill();
    drop(dialled);

    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "RFC 4724 §4.1: the first process's routes, which the peer retains, were not \
         preserved"
    );
}

/// Issue #501, the other side: once the start that began the new store has
/// had a session with its only peer, begun with F = 0, the peer retains
/// nothing from before it (RFC 4724 §4.2), and the store holds every route it
/// originated. A crash then is like any other with an intact store: F = 1.
#[tokio::test]
async fn a_store_begun_after_damage_is_believed_once_the_peer_was_told() {
    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    run_then_crash(&site, &peer).await;
    damage(&site);

    let mut daemon = site.start().await;
    let all = [KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN];
    let mut session = replay_and_accept(&mut daemon, &peer, &all).await;
    assert_eq!(session.forwarding_state_bits(), [false, false]);
    assert_eq!(session.initial_update().await, set(&all));
    wait_for_confirmation(&daemon).await;
    daemon.kill();

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(session.forwarding_state_bits(), [true, true]);
    assert_eq!(session.initial_update().await, set(&KEPT));
}

/// Issue #501, a store begun after damage at a planned restart, whose first
/// OPEN claimed F = 1 on that account (`forwarding_state_after_restart`,
/// ADR-027). The peer kept the routes it retained, so the session tells it
/// nothing, and the store is never confirmed: the crash after has F = 0.
#[tokio::test]
async fn a_store_begun_at_a_planned_restart_is_not_confirmed_by_a_session_with_f_1() {
    let peer = RoutePeer::bind().await;
    let mut site = site(&peer, true);
    site.daemon_lines
        .push_str("forwarding_state_after_restart = true\n");
    let mut daemon = site.start().await;
    let all = [KEPT[0], KEPT[1], WITHDRAWN_WHILE_DOWN];
    let mut session = replay_and_accept(&mut daemon, &peer, &all).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "first start"
    );
    assert_eq!(session.initial_update().await, set(&all));
    wait_for_confirmation(&daemon).await;
    daemon.signal("TERM");
    let status = daemon.exit_status(TIMEOUT).await;
    assert!(status.success(), "{status}:\n{}", daemon.log_text());
    assert!(site.planned_restart_record().exists());
    damage(&site);

    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [true, true],
        "ADR-027: a planned restart"
    );
    assert_eq!(session.initial_update().await, set(&KEPT));
    assert!(
        !daemon
            .log_text()
            .contains("the originated-route store is confirmed"),
        "{}",
        daemon.log_text()
    );
    daemon.kill();

    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [false, false],
        "the peer may retain routes of the process before the planned restart"
    );
}

/// `/readyz`'s status line and body, or `None` if nothing answered.
fn readyz(port: u16) -> Option<String> {
    use std::io::{Read as _, Write as _};
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream =
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200))
            .ok()?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .ok()?;
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

/// `/readyz` once it answers and holds `code`, or `None` if it never does.
async fn readyz_with(port: u16, code: &str) -> Option<String> {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if let Some(r) = readyz(port).filter(|r| r.contains(code)) {
            return Some(r);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

/// What the store file says each prefix holds, by this test's own reading of
/// the format (ADR-073, "Records"): records in file order, the last for a
/// prefix wins, a withdrawal removes it, a mark changes nothing. A torn last
/// record (an append the crash cut short, never flushed) is ignored, as a
/// start cuts it off.
fn store_prefixes(site: &Site) -> std::collections::BTreeSet<String> {
    const HEADER_LEN: usize = 15;
    let bytes = std::fs::read(store(site)).unwrap();
    let mut held = std::collections::BTreeSet::new();
    let mut at = HEADER_LEN;
    while at + 3 <= bytes.len() {
        let (kind, family, len) = (bytes[at], bytes[at + 1], bytes[at + 2]);
        let addr = match family {
            4 => 4,
            6 => 16,
            _ => 0,
        };
        let p = at + 3 + addr;
        if p + 4 > bytes.len() {
            break;
        }
        let n = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
        let end = p + 4 + n + 4;
        if end > bytes.len() {
            break;
        }
        let a = &bytes[at + 3..p];
        let key = match family {
            4 => format!("{}/{len}", std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3])),
            6 => format!(
                "{}/{len}",
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap())
            ),
            _ => String::new(),
        };
        match kind {
            1 => {
                held.insert(key);
            }
            2 => {
                held.remove(&key);
            }
            _ => {}
        }
        at = end;
    }
    held
}

/// #523 with ADR-073, on the real binary: a SIGKILL while a large batch is
/// being applied in holds, and single changes are being made between its
/// holds. "What is acknowledged survives the crash": for each prefix only the
/// single changes touch (203.0.113.0/24's /32s, toggled one after another),
/// the store says what the last acknowledged change said, except the one
/// change in flight at the kill, which may have gone either way. The next
/// start reads the store intact and claims preserved forwarding (F = 1).
///
/// The batch alternately originates and withdraws 10.0.0.0/32 up, 20,000
/// routes, so that it is many holds long; the kill comes once a whole batch
/// has been answered and 100 single changes have been, both observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_during_a_batch_with_single_changes_keeps_every_acknowledged_change() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    let peer = RoutePeer::bind().await;
    let site = site(&peer, true);
    let mut daemon = site.start().await;
    let mut session = replay_and_accept(&mut daemon, &peer, &[KEPT[0]]).await;
    assert_eq!(session.initial_update().await, set(&[KEPT[0]]));
    wait_for_confirmation(&daemon).await;
    // Keep reading what the daemon sends, so that nothing waits on the peer.
    let reader = tokio::spawn(async move {
        use futures::StreamExt as _;
        while let Some(Ok(_)) = session.reader.next().await {}
        drop(session);
    });

    let url = format!("http://127.0.0.1:{}", daemon.grpc_port);
    let batches = Arc::new(AtomicU64::new(0));
    let (progress, mut seen) = tokio::sync::watch::channel((0_u64, 0_usize));
    let batch = {
        let mut client = ironbgp_client::IronbgpClient::connect(url.clone()).unwrap();
        let (batches, progress) = (Arc::clone(&batches), progress.clone());
        tokio::spawn(async move {
            let prefixes: Vec<String> = (0..20_000_u32)
                .map(|i| format!("{}/32", std::net::Ipv4Addr::from(0x0a00_0000 + i)))
                .collect();
            for round in 0_u64.. {
                let done = if round % 2 == 0 {
                    client
                        .originate_routes(prefixes.iter().map(|p| route(p)).collect())
                        .await
                        .map(drop)
                } else {
                    client
                        .withdraw_originated_routes(prefixes.clone())
                        .await
                        .map(drop)
                };
                if done.is_err() {
                    return;
                }
                let n = batches.fetch_add(1, Ordering::SeqCst) + 1;
                progress.send_modify(|p| p.0 = n);
            }
        })
    };
    // The single changes, one after another: (prefix, originated?) of each
    // acknowledged one, and the one in flight.
    let acked = Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
    let in_flight = Arc::new(std::sync::Mutex::new(None::<String>));
    let singles = {
        let mut client = ironbgp_client::IronbgpClient::connect(url).unwrap();
        let (acked, in_flight) = (Arc::clone(&acked), Arc::clone(&in_flight));
        tokio::spawn(async move {
            for i in 0_usize.. {
                let prefix = format!("203.0.113.{}/32", i % 64);
                let originate = (i / 64) % 2 == 0;
                *in_flight.lock().unwrap() = Some(prefix.clone());
                let done = if originate {
                    client.originate_route(route(&prefix)).await.map(drop)
                } else {
                    client.withdraw_originated_route(&prefix).await
                };
                if done.is_err() {
                    return;
                }
                let n = {
                    let mut acked = acked.lock().unwrap();
                    acked.push((prefix, originate));
                    acked.len()
                };
                progress.send_modify(|p| p.1 = n);
            }
        })
    };
    tokio::time::timeout(TIMEOUT * 4, seen.wait_for(|&(b, s)| b >= 1 && s >= 100))
        .await
        .expect("a batch and 100 single changes were answered")
        .unwrap();
    // The kill comes with a batch under way (they follow each other with no
    // pause) and single changes going on.
    daemon.kill();
    let _ = tokio::join!(batch, singles, reader);

    let held = store_prefixes(&site);
    let in_flight = in_flight.lock().unwrap().clone();
    let mut last = std::collections::BTreeMap::new();
    for (prefix, originated) in acked.lock().unwrap().iter() {
        last.insert(prefix.clone(), *originated);
    }
    let wrong: Vec<_> = last
        .iter()
        .filter(|(p, originated)| {
            held.contains(*p) != **originated && in_flight.as_ref() != Some(*p)
        })
        .collect();
    eprintln!(
        "killed after {} batches and {} single changes; the store holds {} prefixes",
        batches.load(Ordering::SeqCst),
        acked.lock().unwrap().len(),
        held.len()
    );
    assert!(
        wrong.is_empty(),
        "acknowledged single changes the store does not reflect (prefix, originated): {wrong:?}"
    );
    assert!(held.contains(KEPT[0]), "the replayed block is kept");

    // The next start believes it.
    let mut daemon = site.start().await;
    let session = replay_and_accept(&mut daemon, &peer, &KEPT).await;
    assert_eq!(
        session.forwarding_state_bits(),
        [true, true],
        "the store read back intact after a crash during a batch"
    );
    assert!(daemon.log_text().contains("read intact"));
}
