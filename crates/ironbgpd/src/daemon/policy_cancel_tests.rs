//! A policy call that its caller abandons (a client deadline, a reset stream)
//! must not leave the sidecar and the running daemon saying different things,
//! nor let a later change be lost.

use std::{fs, path::Path, sync::Arc, time::Duration};

use super::*;
use crate::{
    owner_only_file::{Disk, OsDisk, OwnerOnlyFile},
    persistence::{
        Action::{self, Reject},
        PeerPersistence,
        held_disk::{Held, gate, gate_after_rename},
        restore,
    },
};

const PEER: &str = "10.0.0.2";

fn peer() -> IpAddr {
    PEER.parse().unwrap()
}

/// A daemon with one peer that accepts both ways, saving to `path` over `disk`.
fn daemon(path: &Path, disk: Arc<dyn Disk>) -> Arc<RwLock<DaemonState>> {
    let mut cfg: config::Config = toml::from_str(&format!(
        "[daemon]\nlocal_as = 65001\nbgp_id = \"10.0.0.1\"\n\
         [[peers]]\naddress = \"{PEER}\"\nremote_as = 65002\n\
         import_default = \"accept\"\nexport_default = \"accept\"\n"
    ))
    .unwrap();
    let store = DynamicPeerStore::on(OwnerOnlyFile::on(path.to_path_buf(), disk));
    restore(&mut cfg, store.load().unwrap());
    let senders = cfg
        .peers
        .iter()
        .map(|p| (p.address, mpsc::channel(64).0))
        .collect();
    let mut state = DaemonState::new(
        65001,
        cfg.daemon.bgp_id,
        None,
        None,
        None,
        &cfg.peers,
        senders,
        vec![],
    );
    state.sidecar = Some(store);
    state.policy_ledger = cfg.restored.policies.clone();
    Arc::new(RwLock::new(state))
}

/// What the sidecar says was stored, and what the running daemon holds.
async fn on_disk_and_running(
    state: &RwLock<DaemonState>,
    path: &Path,
) -> (Vec<(Direction, Action)>, Vec<(Direction, Action)>) {
    let on_disk = DynamicPeerStore::new(path.to_path_buf())
        .load()
        .unwrap()
        .policies
        .iter()
        .map(|p| (p.direction, p.action))
        .collect();
    let running = state
        .read()
        .await
        .stored_policies()
        .iter()
        .map(|v| (v.stored.direction, v.stored.action))
        .collect();
    (on_disk, running)
}

/// Waits for anything still working on a change to finish with it.
async fn settle(state: &RwLock<DaemonState>) {
    let store = state.read().await.sidecar.clone().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(store.writer().await);
}

fn call(
    state: &Arc<RwLock<DaemonState>>,
    direction: Direction,
    action: Action,
) -> impl Future<Output = Result<crate::persistence::Persistence, PolicyChangeError>> + use<> {
    let state = Arc::clone(state);
    async move { change_policy(&state, peer(), direction, PolicyChange::Set(action)).await }
}

/// Abandoned while the sidecar is being written.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_abandoned_during_the_write_still_applies_what_it_saves() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let (disk, held) = gate();
    let state = daemon(&path, disk);

    let mut first = Box::pin(call(&state, Direction::Export, Reject));
    tokio::select! {
        _ = &mut first => panic!("the write is held"),
        () = held.reached() => {}
    }
    drop(first);
    held.release();
    settle(&state).await;

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert_eq!(on_disk, running, "sidecar and running policy differ");
}

/// A change acknowledged after an abandoned one is not lost to it.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_write_cannot_undo_a_later_acknowledged_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let (disk, held) = gate();
    let state = daemon(&path, disk);

    let mut first = Box::pin(call(&state, Direction::Export, Reject));
    tokio::select! {
        _ = &mut first => panic!("the write is held"),
        () = held.reached() => {}
    }
    drop(first);
    let second = tokio::spawn(call(&state, Direction::Import, Reject));
    // Long enough for the second call to finish, if nothing makes it wait.
    tokio::time::sleep(Duration::from_millis(300)).await;
    held.release();
    second
        .await
        .unwrap()
        .expect("the second change is acknowledged");
    settle(&state).await;

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert!(
        on_disk.contains(&(Direction::Import, Reject)),
        "the acknowledged change is gone from the sidecar: {on_disk:?}"
    );
    assert_eq!(on_disk, running, "sidecar and running policy differ");
}

/// Abandoned after the write, while waiting for the daemon state.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_abandoned_while_waiting_for_the_state_still_applies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let (disk, held) = gate();
    let state = daemon(&path, disk);

    let mut first = Box::pin(call(&state, Direction::Export, Reject));
    tokio::select! {
        _ = &mut first => panic!("the write is held"),
        () = held.reached() => {}
    }
    // The call holds no lock on the state now. Take it, as a busy daemon would.
    let busy = state.write().await;
    held.release();
    while !fs::read_to_string(&path).is_ok_and(|s| s.contains("reject")) {
        let waiting = tokio::time::timeout(Duration::from_millis(10), &mut first).await;
        assert!(waiting.is_err(), "the state is held");
    }
    // The write is done; let the call get as far as it can.
    let waiting = tokio::time::timeout(Duration::from_millis(100), &mut first).await;
    assert!(waiting.is_err(), "the state is held");
    drop(first);
    drop(busy);
    settle(&state).await;

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert_eq!(on_disk, running, "sidecar and running policy differ");
}

/// A clear is made the same way as a set.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_clear_is_still_made_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    call(&daemon(&path, Arc::new(OsDisk)), Direction::Export, Reject)
        .await
        .unwrap();
    let (disk, held) = gate();
    let state = daemon(&path, disk);

    let mut clear = Box::pin(change_policy(
        &state,
        peer(),
        Direction::Export,
        PolicyChange::Clear,
    ));
    tokio::select! {
        _ = &mut clear => panic!("the write is held"),
        () = held.reached() => {}
    }
    drop(clear);
    held.release();
    settle(&state).await;

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert_eq!((on_disk, running), (vec![], vec![]));
}

/// Abandoned while another change holds the sidecar, so before its own write:
/// it is not made later.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_abandoned_before_its_write_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let state = daemon(&path, Arc::new(OsDisk));
    let store = state.read().await.sidecar.clone().unwrap();
    let other = store.writer().await;

    let waiting = tokio::time::timeout(
        Duration::from_millis(50),
        call(&state, Direction::Export, Reject),
    )
    .await;
    assert!(waiting.is_err());
    drop(other);
    settle(&state).await;

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert_eq!((on_disk, running), (vec![], vec![]));
}

/// The check `an_aborted_request_leaves_what_a_restart_would_give` waits on
/// before its abort: with a reader holding the state, a read is refused once
/// a writer is queued behind it, and not before (tokio's `RwLock` gives a
/// queued writer every free permit). Both directions, so the wait can
/// neither end early nor never.
#[tokio::test]
async fn a_read_is_refused_exactly_when_a_writer_is_queued() {
    let lock = Arc::new(RwLock::new(()));
    let reader = lock.read().await;
    assert!(
        lock.try_read().is_ok(),
        "no writer queued: a read is allowed"
    );
    let writer = tokio::spawn({
        let lock = Arc::clone(&lock);
        async move { drop(lock.write().await) }
    });
    // On this single-threaded runtime one yield polls the writer once,
    // which queues it behind `reader`.
    tokio::task::yield_now().await;
    assert!(!writer.is_finished(), "precondition: the writer is waiting");
    assert!(
        lock.try_read().is_err(),
        "a writer is queued: a read is refused"
    );
    drop(reader);
    writer.await.unwrap();
    assert!(
        lock.try_read().is_ok(),
        "the writer is done: a read is allowed"
    );
}

/// The same with a reader holding the state and the request's task aborted:
/// what runs must be what a restart on the same sidecar would give.
#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_request_leaves_what_a_restart_would_give() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let state = daemon(&path, Arc::new(OsDisk));

    let reader = state.read().await;
    let request = tokio::spawn(call(&state, Direction::Export, Reject));
    while !fs::read_to_string(&path).is_ok_and(|s| s.contains("reject")) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Until the request is waiting for the state: tokio's `RwLock` gives a
    // queued writer every permit it can, so a read is refused once one is
    // queued behind `reader`. Not a fixed sleep: on a loaded machine the
    // request could still be short of the lock, and the abort would test
    // another interleaving (#253).
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.try_read().is_ok() {
        assert!(
            Instant::now() < deadline,
            "the request never waited for the state"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Stated again where the abort is, so a change to the wait above that
    // aborts too early fails here instead of testing another interleaving.
    assert!(
        state.try_read().is_err(),
        "precondition: the request is waiting for the state when aborted"
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    drop(reader);
    settle(&state).await;

    let restarted = daemon(&path, Arc::new(OsDisk));
    let (_, running) = on_disk_and_running(&state, &path).await;
    let (_, after_restart) = on_disk_and_running(&restarted, &path).await;
    assert_eq!(running, after_restart);
    assert_eq!(running, vec![(Direction::Export, Reject)]);
}

// ── Listing while a write is in progress ────────────────────────────────────

/// What `ListStoredPolicies` answers while the sidecar already holds a change
/// that the call writing it has not finished with. The write is let go after
/// the listing has either answered or been seen to wait.
async fn listed_during(state: &Arc<RwLock<DaemonState>>, held: Held) -> Vec<(Direction, Action)> {
    held.reached().await;
    let mut listing = std::pin::pin!(list_stored_policies(state));
    let early = tokio::time::timeout(Duration::from_millis(200), &mut listing).await;
    held.release();
    let listed = match early {
        Ok(listed) => listed,
        Err(_) => listing.await,
    };
    listed
        .iter()
        .map(|v| (v.stored.direction, v.stored.action))
        .collect()
}

/// `RemovePeer` of a dynamic peer: once the sidecar has dropped its stored
/// policy, the listing must not still show it.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_does_not_show_what_a_removal_has_already_deleted() {
    const DYNAMIC: &str = "10.0.0.3";
    let dynamic: IpAddr = DYNAMIC.parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    fs::write(
        &path,
        format!(
            "version = 1\n\
             [[peers]]\naddress = \"{DYNAMIC}\"\nport = 179\nremote_as = 65003\n\
             [[policy]]\naddress = \"{DYNAMIC}\"\ndirection = \"export\"\n\
             action = \"reject\"\nbase_ipv4 = \"accept\"\nbase_ipv6 = \"accept\"\n"
        ),
    )
    .unwrap();
    let (disk, held) = gate_after_rename();
    let state = daemon(&path, disk);
    state.write().await.peer_persistence = PeerPersistence::with_sidecar(&[], &[dynamic].into());
    assert_eq!(state.read().await.stored_policies().len(), 1);

    let removal = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            let store = state.read().await.sidecar.clone().unwrap();
            forget_removed_peer(&state, &store, dynamic).await;
        }
    });
    let listed = listed_during(&state, held).await;
    removal.await.unwrap();

    let (on_disk, running) = on_disk_and_running(&state, &path).await;
    assert_eq!((on_disk, running), (vec![], vec![]));
    assert_eq!(listed, [], "listed what the sidecar no longer holds");
}

/// A change: once the sidecar holds it, the listing must show it.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_shows_a_change_the_sidecar_already_holds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic_peers.toml");
    let (disk, held) = gate_after_rename();
    let state = daemon(&path, disk);

    let change = tokio::spawn(call(&state, Direction::Export, Reject));
    let listed = listed_during(&state, held).await;
    change.await.unwrap().unwrap();

    assert_eq!(
        listed,
        [(Direction::Export, Reject)],
        "the sidecar held a change the listing did not"
    );
}

// ── A panic part way (#528, ADR-087) ──────────────────────────────────────

/// What a policy change's panic is reported as, within a second.
async fn reported(state: &RwLock<DaemonState>) -> String {
    let panics = state.read().await.handler_panics.clone();
    tokio::time::timeout(Duration::from_secs(1), panics.first())
        .await
        .expect("the panic was not reported")
        .expect_err("`first` ends only with a report")
}

/// A change that panics after the sidecar is written and the ledger changed,
/// with its caller waiting: the caller is told it was interrupted, and the
/// panic is reported to the supervisor, which ends the daemon
/// (`supervision_tests`). The test runtime is current-thread, so the mutant
/// reaches the change's own task.
#[tokio::test]
async fn a_policy_change_that_panics_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let state = daemon(&dir.path().join("dynamic_peers.toml"), Arc::new(OsDisk));
    let changed = {
        let _panics =
            super::super::mutants::activate(super::super::mutants::Mutant::PolicyChangePanics);
        call(&state, Direction::Export, Reject).await
    };
    assert!(
        matches!(&changed, Err(PolicyChangeError::Interrupted(why)) if why.contains("injected")),
        "{changed:?}"
    );
    let report = reported(&state).await;
    assert!(report.starts_with("policy change (export"), "{report}");
    assert!(report.contains(PEER), "{report}");
    assert!(
        report.contains("injected panic in a policy change (#528)"),
        "{report}"
    );
}

/// The same with the caller gone before the change runs: no one awaits the
/// task, and the panic is still reported. Before #528 a `JoinError` was the
/// only trace of it, and only a caller that was still waiting saw that.
#[tokio::test]
async fn a_policy_change_that_panics_after_its_caller_left_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let state = daemon(&dir.path().join("dynamic_peers.toml"), Arc::new(OsDisk));
    let _panics =
        super::super::mutants::activate(super::super::mutants::Mutant::PolicyChangePanics);
    let mut abandoned = Box::pin(call(&state, Direction::Export, Reject));
    // One poll takes the call to its task, which it then waits for.
    assert!(futures::poll!(&mut abandoned).is_pending());
    drop(abandoned);
    let report = reported(&state).await;
    assert!(
        report.contains("injected panic in a policy change (#528)"),
        "{report}"
    );
}

/// Control: a change that does not panic reports nothing.
#[tokio::test]
async fn a_policy_change_that_finishes_reports_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let state = daemon(&dir.path().join("dynamic_peers.toml"), Arc::new(OsDisk));
    call(&state, Direction::Export, Reject).await.unwrap();
    assert_eq!(state.read().await.handler_panics.reported(), None);
}
