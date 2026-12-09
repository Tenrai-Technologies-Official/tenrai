//! A provider writes a snapshot package at each epoch end it installs and serves it once a
//! stored bridge reaches its head; the responder is rebuilt after every new package or bridge.

use super::super::work::{Work, start_work};
use super::{RunnerState, WorkQueues};
use crate::chain::snapshot_bridges::is_bridge_target;
use crate::p2p::bootstrap_server::BootstrapPackageResponder;
use crate::p2p::host::NodeHost;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_traidag::{FinalizedHead, RuleSchedule};
use tracing::{info, warn};

pub(in crate::p2p::swarm) struct PackageLane {
    root: Option<PathBuf>,
    exporting: bool,
    refreshing: bool,
    refresh_due: bool,
    retry_after: Option<Instant>,
    export_retry_after: Option<Instant>,
    /// An epoch end that went by while the node caught up or wrote another package.
    passed: Option<FinalizedHead>,
    head_height: u64,
    /// The package of the newest end was looked for once after the start.
    looked_for_written: bool,
}

impl PackageLane {
    /// `root` is the configured package directory; without one the node writes nothing.
    pub(in crate::p2p::swarm) const fn new(root: Option<PathBuf>) -> Self {
        // Verify the existing packages on the first tick.
        let refresh_due = root.is_some();
        Self {
            root,
            exporting: false,
            refreshing: false,
            refresh_due,
            retry_after: None,
            export_retry_after: None,
            passed: None,
            head_height: 0,
            looked_for_written: false,
        }
    }

    /// A bridge was stored, so a package that waited for it can be served now.
    pub(in crate::p2p::swarm) fn bridge_stored(&mut self) {
        if self.root.is_some() {
            self.refresh_due = true;
        }
    }
}

/// Notes an epoch end and writes its package, if the node may do that now.
pub(in crate::p2p::swarm) fn cut_installed(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
    rules: RuleSchedule,
    head: FinalizedHead,
) {
    let lane = &mut state.packages;
    let Some(root) = lane.root.clone() else {
        return;
    };
    // A published package continues to pin its anchors after restart.
    // Retry any export that was still due.
    if !lane.looked_for_written {
        lane.looked_for_written = true;
        if let Some(end) =
            crate::chain::snapshot_bridges::newest_bridge_target(rules, head.height())
            && let Ok(chain) = node.chain_store()
        {
            if crate::chain::snapshot_packages::package_written(&root, end) {
                chain.store().note_package_anchors_read(end);
            } else {
                // A checkpoint taken before the restart holds what the package reads.
                if chain.store().has_export_checkpoint(end) {
                    chain.store().note_package_anchors_read(end);
                }
                lane.passed =
                    crate::chain::snapshot_packages::missed_package_end(&chain, &root, end);
            }
        }
    }
    lane.head_height = head.height();
    if is_bridge_target(rules, head.height()) {
        lane.passed = Some(head);
    }
    export_passed(node, state, work);
}

/// Starts the package of the newest epoch end: one at a time, and none on the way to the head or
/// with a full disk. It stays due until the state of that end is gone.
fn export_passed(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    let lane = &state.packages;
    let (Some(root), Some(end)) = (lane.root.clone(), lane.passed) else {
        return;
    };
    // A checkpoint keeps the files the store replaced since it was taken; with the disk short
    // of room they go first.
    if !lane.exporting
        && node.pauses_optional_background_work()
        && let Ok(chain) = node.chain_store()
        && chain.store().has_export_checkpoint(end.height())
    {
        match chain.store().remove_export_checkpoints_except(None) {
            Ok(()) => warn!(
                height = end.height(),
                "snapshot package checkpoint removed: the disk is short of room"
            ),
            Err(error) => warn!(%error, "snapshot package checkpoint could not be removed"),
        }
    }
    if lane.exporting
        || lane
            .export_retry_after
            .is_some_and(|after| Instant::now() < after)
        || state.advertises_catching_up_at(node, lane.head_height)
        || node.pauses_optional_background_work()
    {
        return;
    }
    let lane = &mut state.packages;
    lane.export_retry_after = None;
    lane.exporting = true;
    start_work(
        node.clone(),
        Work::ExportSnapshotPackage { head: end, root },
        (),
        work.completions.clone(),
    );
}

/// Rebuilds the responder when a package or a bridge arrived since the last time.
pub(in crate::p2p::swarm) fn tick(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    // Schedule exports for epoch ends reached during catch-up.
    export_passed(node, state, work);
    let lane = &mut state.packages;
    let Some(root) = lane.root.clone() else {
        return;
    };
    if !lane.refresh_due || lane.refreshing {
        return;
    }
    if lane.retry_after.is_some_and(|after| Instant::now() < after) {
        return;
    }
    lane.retry_after = None;
    lane.refresh_due = false;
    lane.refreshing = true;
    start_work(
        node.clone(),
        Work::LoadBootstrapResponder { root },
        (),
        work.completions.clone(),
    );
}

pub(in crate::p2p::swarm) fn exported(
    state: &mut RunnerState,
    height: u64,
    result: Result<Option<PathBuf>, String>,
) {
    let lane = &mut state.packages;
    finish_export(lane, height, result.is_ok());
    match result {
        Ok(Some(path)) => {
            info!(height, path = %path.display(), "snapshot package written");
            lane.refresh_due = true;
        }
        Ok(None) => {}
        Err(error) => warn!(height, %error, "snapshot package not written"),
    }
}

fn finish_export(lane: &mut PackageLane, height: u64, succeeded: bool) {
    lane.exporting = false;
    if succeeded {
        if lane.passed.is_some_and(|head| head.height() == height) {
            lane.passed = None;
        }
        lane.export_retry_after = None;
    } else {
        lane.export_retry_after = Some(Instant::now() + Duration::from_secs(30));
    }
}

pub(in crate::p2p::swarm) fn loaded(
    node: &NodeHost,
    state: &mut RunnerState,
    result: std::io::Result<Arc<BootstrapPackageResponder>>,
) {
    state.packages.refreshing = false;
    match result {
        Ok(responder) => {
            if responder.metadata_deferred() {
                state.packages.refresh_due = true;
                state.packages.retry_after = Some(Instant::now() + Duration::from_secs(30));
            }
            if let Some(bootstrap) = state.bootstrap.as_mut() {
                bootstrap.replace_responder(responder.clone());
                if let Err(error) =
                    crate::p2p::swarm::settings::publish_bootstrap_retention_provider(
                        node, &responder,
                    )
                {
                    state.packages.refresh_due = true;
                    warn!(%error, "snapshot responder could not authorize history retirement");
                }
            }
        }
        Err(error) => {
            // The packages are tried again: until a load succeeds, they stay busy or as before.
            state.packages.refresh_due = true;
            state.packages.retry_after = Some(Instant::now() + Duration::from_secs(30));
            warn!(%error, "snapshot packages could not be loaded for serving");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lane_with_packages_checks_them_at_its_first_tick() {
        assert!(PackageLane::new(Some(PathBuf::from("packages"))).refresh_due);
        assert!(!PackageLane::new(None).refresh_due);
    }

    #[test]
    fn a_stored_path_refreshes_packages_without_a_prior_missing_lane() {
        use super::super::completion_tests::{ENGINE_FIXTURE_LOCK, Fixture, queues, state, swarm};
        use crate::p2p::snapshot_bridge_relay::BridgeStep;

        let _lock = ENGINE_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fixture = Fixture::new("package-path-frontier");
        {
            let mut swarm = swarm(&fixture.node);
            let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
            let work = queues();
            let _busy = work.bridges.clone().try_acquire_owned().unwrap();
            state.packages = PackageLane::new(Some(fixture.path.join("packages")));
            state.packages.refresh_due = false;
            // The normal runner constructor starts with no missing bridge lane.
            let tip = fixture.node.produce().unwrap().height();

            for (frontier, expected) in [(tip, true), (tip, false), (0, false)] {
                super::super::bridges::completed(
                    &fixture.node,
                    &mut swarm,
                    &mut state,
                    &work,
                    None,
                    Ok(BridgeStep {
                        stored_path_height: frontier,
                        ..BridgeStep::default()
                    }),
                );
                assert_eq!(state.packages.refresh_due, expected);
                state.packages.refresh_due = false;
            }
        }
        fixture.close();
    }

    #[test]
    fn a_failed_export_remains_due_after_local_memory_pressure_clears() {
        let (_, genesis) = crate::chain::engine::tests::manifest().build().unwrap();
        let head = genesis.descriptor().finalized_head();
        let mut lane = PackageLane::new(Some(PathBuf::from("packages")));
        lane.passed = Some(head);
        lane.exporting = true;
        finish_export(&mut lane, head.height(), false);
        assert_eq!(lane.passed, Some(head));
        assert!(!lane.exporting);
        assert!(lane.export_retry_after.unwrap() > Instant::now());
        finish_export(&mut lane, head.height(), true);
        assert_eq!(lane.passed, None);
        assert!(lane.export_retry_after.is_none());
    }
}
