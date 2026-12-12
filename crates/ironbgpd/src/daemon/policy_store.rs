// daemon/policy_store.rs — Policy changes that outlive the process.
//
// The sidecar is written first, then the running daemon is changed, with the
// sidecar's write lock held across both. `AddPeer` and `RemovePeer` take the
// same lock, so neither can interleave with a policy change, and so does the
// listing, so that it never sees one of the two without the other.
//
// A management call's future is dropped when its client gives up. Once the
// write starts, the rest therefore runs in a task of its own.

use std::panic::AssertUnwindSafe;

use futures::FutureExt as _;

#[allow(clippy::wildcard_imports)]
use super::*;
use crate::persistence::{
    Action, Direction, PerFamily, Persistence, Removal, StoreError, StoredPolicy, Writer,
    apply_stored,
};

/// What to do with one peer's stored change in one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyChange {
    /// Set both address families' default action.
    Set(Action),
    /// Forget the stored change and return to the peer's definition.
    Clear,
}

#[derive(Debug)]
pub(crate) enum PolicyChangeError {
    UnknownPeer,
    NothingStored,
    /// The sidecar could not be written. Nothing has changed.
    NotSaved(StoreError),
    /// The task making the change ended early, so how far it got is unknown.
    Interrupted(String),
}

/// A stored change and what it amounts to now.
#[derive(Debug)]
pub(crate) struct StoredPolicyView {
    pub(crate) stored: StoredPolicy,
    /// `None` when nothing defines the peer.
    pub(crate) in_force: Option<PerFamily>,
    pub(crate) definition_changed: bool,
}

/// Every stored policy change, each as the sidecar holds it and the daemon
/// uses it.
///
/// The file is replaced before the running state follows, so this waits for a
/// write in progress rather than answer from between the two.
pub(crate) async fn list_stored_policies(state: &RwLock<DaemonState>) -> Vec<StoredPolicyView> {
    let store = state.read().await.sidecar.clone();
    // Taken before the state lock, as every writer does.
    let _no_write = match &store {
        Some(store) => Some(store.writer().await),
        None => None,
    };
    state.read().await.stored_policies()
}

/// Makes `change` for `peer`. When this returns `Ok`, a durable change is on
/// disk and in force; when it returns an error other than `Interrupted`,
/// neither has happened.
///
/// Dropping the future leaves both as they were, or, once the write has
/// started, still makes the whole change.
pub(crate) async fn change_policy(
    state: &Arc<RwLock<DaemonState>>,
    peer: IpAddr,
    direction: Direction,
    change: PolicyChange,
) -> Result<Persistence, PolicyChangeError> {
    let store = state.read().await.sidecar.clone();
    let writer = match &store {
        Some(store) => Some(store.writer().await),
        None => None,
    };

    let stored = {
        let s = state.read().await;
        match change {
            PolicyChange::Set(action) => {
                if !s.import_policies.contains_key(&peer) || s.pending_removal.contains(&peer) {
                    return Err(PolicyChangeError::UnknownPeer);
                }
                let definition = s
                    .policy_ledger
                    .definition(peer)
                    .ok_or(PolicyChangeError::UnknownPeer)?;
                Some(StoredPolicy::new(
                    peer,
                    direction,
                    action,
                    definition.of(direction),
                ))
            }
            PolicyChange::Clear => {
                if s.policy_ledger.stored(peer, direction).is_none() {
                    return Err(PolicyChangeError::NothingStored);
                }
                None
            }
        }
    };

    // Nothing has changed yet, so being dropped up to here does no harm.
    let saved_then_applied =
        save_and_apply(Arc::clone(state), writer, peer, direction, change, stored);
    let panics = state.read().await.handler_panics.clone();
    let handler = format!("policy change ({direction} {change:?} for {peer})");
    // A panic part way leaves the sidecar, the ledger and the peer's defaults
    // in disagreement, and the state lock released rather than poisoned. It
    // is caught in the task, so that it is reported even when the caller has
    // gone, and ends the daemon as a panicking handler does (ADR-087).
    let reporter = panics.clone();
    let named = handler.clone();
    let task = tokio::spawn(async move {
        match AssertUnwindSafe(saved_then_applied).catch_unwind().await {
            Ok(done) => done,
            Err(payload) => {
                let message = crate::supervision::panic_message(payload);
                reporter.report(&named, &message);
                Err(PolicyChangeError::Interrupted(format!(
                    "panicked: {message}"
                )))
            }
        }
    });
    match task.await {
        Ok(done) => done,
        Err(e) if e.is_panic() => {
            let message = crate::supervision::panic_message(e.into_panic());
            panics.report(&handler, &message);
            Err(PolicyChangeError::Interrupted(format!(
                "panicked: {message}"
            )))
        }
        Err(e) => Err(PolicyChangeError::Interrupted(e.to_string())),
    }
}

/// Writes `stored` (the checked form of `change`), then puts it in force,
/// holding `writer` until both are done.
async fn save_and_apply(
    state: Arc<RwLock<DaemonState>>,
    mut writer: Option<Writer>,
    peer: IpAddr,
    direction: Direction,
    change: PolicyChange,
    stored: Option<StoredPolicy>,
) -> Result<Persistence, PolicyChangeError> {
    if let Some(writer) = &mut writer {
        match stored {
            Some(policy) => writer.store_policy(policy).await,
            None => writer.clear_policy(peer, direction).await,
        }
        .map_err(PolicyChangeError::NotSaved)?;
    }

    tracing::info!(%peer, %direction, ?change, "changing default policy");
    let kind = match direction {
        Direction::Import => "grpc_set_import_default",
        Direction::Export => "grpc_set_export_default",
    };
    let mut s = crate::lock_timing::write_timed(&state, kind).await;
    // Without a sidecar there is nothing to keep or to go back to.
    let in_force = if let (PolicyChange::Set(action), None) = (change, &writer) {
        Some(PerFamily::both(action))
    } else {
        match stored {
            Some(policy) => s.policy_ledger.store(policy),
            None => s.policy_ledger.clear(peer, direction),
        }
        s.policy_ledger.effective(peer, direction)
    };
    #[cfg(test)]
    assert!(
        !super::mutants::active(super::mutants::Mutant::PolicyChangePanics),
        "injected panic in a policy change (#528)"
    );
    // A peer can have a stored change and not be configured right now.
    if let Some(in_force) = in_force
        && s.import_policies.contains_key(&peer)
    {
        match direction {
            Direction::Import => s.set_import_defaults(peer, in_force),
            Direction::Export => s.set_export_defaults(peer, in_force),
        }
    }
    Ok(if writer.is_some() {
        Persistence::Durable
    } else {
        Persistence::Ephemeral
    })
}

/// Deletes what is saved for a peer `RemovePeer` is removing. A peer the
/// config file names keeps its stored policy changes: it returns at the next
/// start, and must not return without them.
pub(super) async fn forget_removed_peer(
    state: &RwLock<DaemonState>,
    store: &DynamicPeerStore,
    peer: IpAddr,
) {
    let mut writer = store.writer().await;
    let removal = match state.read().await.peer_persistence.of_peer_change(peer) {
        Persistence::Durable => Removal::PeerAndPolicies,
        Persistence::Ephemeral | Persistence::NoState => Removal::PeerOnly,
    };
    let saved = writer.remove(peer, removal).await;
    if removal == Removal::PeerOnly {
        tracing::warn!(
            %peer,
            "RemovePeer: the config file names this peer, so the removal is NOT saved: \
             the peer returns at the next start, with its stored policy changes"
        );
    } else if saved.is_ok() {
        crate::lock_timing::write_timed(state, "policy_forget")
            .await
            .policy_ledger
            .forget_dynamic(peer);
    }
    report_unsaved_change(peer, saved);
}

impl DaemonState {
    /// Adds a peer as `AddPeer` defines it, with any stored policy change for
    /// its address in force from the start.
    pub(super) fn add_defined_peer(
        &mut self,
        peer: &config::PeerConfig,
        update_sender: mpsc::Sender<UpdateMessage>,
    ) {
        let defaults = policy_defaults(peer, self.rib.local_as);
        self.policy_ledger.define_dynamic(peer.address, defaults);
        let mut in_force = peer.clone();
        apply_stored(&mut in_force, &self.policy_ledger);
        for direction in [Direction::Import, Direction::Export] {
            if self.policy_ledger.stored(peer.address, direction).is_some() {
                tracing::warn!(
                    peer = %peer.address,
                    %direction,
                    "AddPeer: a stored policy change for this address applies \
                     (ClearStoredPolicy removes it)"
                );
            }
        }
        self.add_peer(&in_force, update_sender);
    }

    /// Every stored policy change, ordered by peer and direction.
    pub(crate) fn stored_policies(&self) -> Vec<StoredPolicyView> {
        self.policy_ledger
            .all_stored()
            .map(|&stored| {
                let (peer, direction) = stored.key();
                let definition = self.policy_ledger.definition(peer);
                StoredPolicyView {
                    stored,
                    in_force: self.policy_ledger.effective(peer, direction),
                    definition_changed: definition
                        .is_some_and(|d| stored.definition_changed(d.of(direction))),
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "policy_store_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "policy_cancel_tests.rs"]
mod cancel_tests;
