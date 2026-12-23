//! A provider writes a snapshot package at each epoch end it installs and serves it once a
//! stored bridge reaches its head; the responder is rebuilt after every new package or bridge.

use super::super::work::{ExportFailure, Work, start_work};
use super::{RunnerState, WorkQueues};
use crate::chain::snapshot_bridges::is_bridge_target;
use crate::p2p::bootstrap_server::{BootstrapPackageResponder, PackageCheck};
use crate::p2p::host::NodeHost;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tenrai_traidag::{FinalizedHead, RuleSchedule};
use tracing::{info, warn};

pub(in crate::p2p::swarm) struct PackageLane {
    root: Option<PathBuf>,
    exporting: bool,
    refreshing: bool,
    refresh_due: bool,
    retry_after: Option<Instant>,
    export_retry_after: Option<(u64, Instant)>,
    checking: bool,
    /// Pending package checks.
    waiting: Vec<PathBuf>,
    check_retry_after: BTreeMap<PathBuf, Instant>,
    /// An epoch end that went by while the node caught up or wrote another package.
    passed: Option<FinalizedHead>,
    head_height: u64,
    /// The package of the newest end was looked for once after the start.
    looked_for_written: bool,
    /// A checkpoint an earlier version took for an export, which no export reads any more.
    release: Option<u64>,
    releasing: bool,
    /// Pauses checkpoint cleanup when an export is due.
    release_yields: Arc<AtomicBool>,
}

impl PackageLane {
    fn export_deferred(&self, height: u64, now: Instant) -> bool {
        self.export_retry_after
            .is_some_and(|(failed, after)| failed == height && now < after)
    }

    /// `root` is the configured package directory; without one the node writes nothing.
    pub(in crate::p2p::swarm) fn new(root: Option<PathBuf>) -> Self {
        // Verify the existing packages on the first tick.
        let refresh_due = root.is_some();
        Self {
            root,
            exporting: false,
            refreshing: false,
            refresh_due,
            retry_after: None,
            export_retry_after: None,
            checking: false,
            waiting: Vec::new(),
            check_retry_after: BTreeMap::new(),
            passed: None,
            head_height: 0,
            looked_for_written: false,
            release: None,
            releasing: false,
            release_yields: Arc::default(),
        }
    }

    /// A bridge was stored, so a package that waited for it can be served now.
    pub(in crate::p2p::swarm) fn bridge_stored(&mut self) {
        if self.root.is_some() {
            self.refresh_due = true;
        }
    }

    fn refresh_waiting(&mut self, paths: &[PathBuf]) {
        self.check_retry_after
            .retain(|path, _| paths.contains(path));
        self.waiting = paths.to_vec();
    }

    fn next_check(&self, now: Instant) -> Option<&PathBuf> {
        self.waiting.iter().find(|path| {
            self.check_retry_after
                .get(*path)
                .is_none_or(|after| now >= *after)
        })
    }

    fn defer_check(&mut self, path: PathBuf, now: Instant) {
        if self.waiting.contains(&path) {
            self.check_retry_after.insert(path, now + CHECK_RETRY);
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
            release_earlier_hold(&chain, end);
            if crate::chain::snapshot_packages::package_written(&root, end) {
                chain.store().note_package_anchors_read(end);
            } else {
                // A hold from before the restart keeps what the package reads.
                if holds_export_of(&chain, end) {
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
    let Some(root) = lane.root.clone() else {
        return;
    };
    if !lane.exporting && node.export_short_of_room() {
        give_back_room(node, &root, lane.releasing);
    }
    let Some(end) = lane.passed else {
        return;
    };
    if lane.exporting
        || lane.checking
        || lane.export_deferred(end.height(), Instant::now())
        || state.advertises_catching_up_at(node, lane.head_height)
        || node.export_short_of_room()
    {
        return;
    }
    if lane.releasing {
        // The export comes first; the checkpoint release goes on after it.
        lane.release_yields.store(true, Ordering::Release);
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
    check_waiting(node, state, work);
    release_checkpoint(node, state, work);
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

const CHECK_RETRY: Duration = Duration::from_secs(300);

/// Checks one package when the node is caught up and the export lane is idle.
fn check_waiting(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    let lane = &state.packages;
    let (Some(root), Some(path)) = (&lane.root, lane.next_check(Instant::now())) else {
        return;
    };
    if lane.checking
        || lane.exporting
        || lane.releasing
        || state.advertises_catching_up_at(node, lane.head_height)
        || node.pauses_optional_background_work()
    {
        return;
    }
    let (root, path) = (root.clone(), path.clone());
    let lane = &mut state.packages;
    lane.check_retry_after.remove(&path);
    lane.checking = true;
    info!(path = %path.display(), "checking snapshot package before serving it");
    start_work(
        node.clone(),
        Work::CheckSnapshotPackage { root, path },
        (),
        work.completions.clone(),
    );
}

/// Releases a checkpoint an earlier version left while the package lane is idle.
fn release_checkpoint(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    let lane = &state.packages;
    let Some(height) = lane.release else {
        return;
    };
    if lane.releasing
        || lane.exporting
        || lane.checking
        || state.advertises_catching_up_at(node, lane.head_height)
    {
        return;
    }
    let lane = &mut state.packages;
    lane.releasing = true;
    lane.release_yields.store(false, Ordering::Release);
    start_work(
        node.clone(),
        Work::ReleaseExportCheckpoint {
            height,
            yields: Arc::clone(&lane.release_yields),
        },
        (),
        work.completions.clone(),
    );
}

pub(in crate::p2p::swarm) fn released(
    state: &mut RunnerState,
    height: u64,
    result: std::io::Result<bool>,
) {
    let lane = &mut state.packages;
    lane.releasing = false;
    match result {
        Ok(true) => {
            info!(height, "snapshot package checkpoint let go");
            if lane.release == Some(height) {
                lane.release = None;
            }
        }
        // Stopped or yielded to an export: the rest goes the next time.
        Ok(false) => {}
        Err(error) => {
            warn!(height, %error, "snapshot package checkpoint could not be let go; the next load tries again");
            lane.release = None;
            lane.refresh_due = true;
            lane.retry_after = Some(Instant::now() + Duration::from_secs(30));
        }
    }
}

pub(in crate::p2p::swarm) fn checked(
    state: &mut RunnerState,
    path: PathBuf,
    result: std::io::Result<PackageCheck>,
) {
    let lane = &mut state.packages;
    lane.checking = false;
    match result {
        Ok(PackageCheck::Checked { height, .. }) => {
            info!(
                height,
                path = %path.display(),
                "snapshot package verified and recorded"
            );
            lane.waiting.retain(|waiting| *waiting != path);
            lane.refresh_due = true;
        }
        Ok(PackageCheck::Changed) => {
            lane.waiting.retain(|waiting| *waiting != path);
            lane.refresh_due = true;
        }
        Ok(PackageCheck::Later) => {
            lane.defer_check(path, Instant::now());
        }
        Ok(PackageCheck::Rejected { reason, set_aside }) => {
            warn!(
                path = %path.display(),
                set_aside = %set_aside.display(),
                %reason,
                "snapshot package failed verification and was set aside"
            );
            lane.waiting.retain(|waiting| *waiting != path);
            lane.refresh_due = true;
            // Its epoch end may be due for a package of this node's own again.
            lane.looked_for_written = false;
        }
        Err(error) => {
            warn!(path = %path.display(), %error, "snapshot package check failed; retrying later");
            lane.defer_check(path, Instant::now());
        }
    }
}

pub(in crate::p2p::swarm) fn exported(
    state: &mut RunnerState,
    height: u64,
    result: Result<Option<PathBuf>, ExportFailure>,
) {
    let retry = result.as_ref().err().map(ExportFailure::retry_delay);
    finish_export(&mut state.packages, height, retry);
    match result {
        Ok(Some(path)) => info!(height, path = %path.display(), "snapshot package written"),
        Ok(None) => {}
        Err(ExportFailure::ContinuationRejected(error)) => tracing::error!(
            height,
            %error,
            "snapshot continuation rejected, retry in one hour or at the next epoch end"
        ),
        Err(ExportFailure::Retry(error)) => warn!(height, %error, "snapshot package not written"),
    }
}

impl ExportFailure {
    fn retry_delay(&self) -> Duration {
        match self {
            Self::ContinuationRejected(_) => Duration::from_secs(3600),
            Self::Retry(_) => Duration::from_secs(30),
        }
    }
}

fn finish_export(lane: &mut PackageLane, height: u64, retry: Option<Duration>) {
    lane.exporting = false;
    if let Some(delay) = retry {
        lane.export_retry_after = Some((height, Instant::now() + delay));
    } else {
        // A retry can find the directory already published before its binding was recorded.
        lane.refresh_due = true;
        if lane.passed.is_some_and(|head| head.height() == height) {
            lane.passed = None;
        }
        lane.export_retry_after = None;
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
            // A check may have finished while the registry was being read.
            if !state.packages.refresh_due {
                state.packages.refresh_waiting(responder.waiting_packages());
            }
            if responder.metadata_deferred() {
                state.packages.refresh_due = true;
                state.packages.retry_after = Some(Instant::now() + Duration::from_secs(30));
            }
            if let Some(bootstrap) = state.bootstrap.as_mut() {
                bootstrap.replace_responder(responder.clone());
                match crate::p2p::swarm::settings::publish_bootstrap_retention_provider(
                    node, &responder,
                ) {
                    // What it serves is checked, published and in use, so the hold of the
                    // export of one of those epoch ends has nothing left to keep.
                    Ok(()) => {
                        state.packages.refresh_due |= responder.refresh_after_publish();
                        release_served_hold(node, &responder);
                        state.packages.release = leftover_checkpoint(node);
                    }
                    Err(error) => {
                        state.packages.refresh_due = true;
                        warn!(%error, "snapshot responder could not authorize history retirement");
                    }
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

/// Lets go of the hold of the export whose package is served.
fn release_served_hold(node: &NodeHost, responder: &BootstrapPackageResponder) {
    let Ok(chain) = node.chain_store() else {
        return;
    };
    let Ok(Some(hold)) = chain.store().package_export_hold() else {
        return;
    };
    let height = hold.locator().height();
    if !responder.targets().any(|target| target.height() == height) {
        return;
    }
    match chain.store().release_package_export_hold(height) {
        Ok(()) => info!(
            height,
            "snapshot package hold released: the package of its epoch end is checked, published and served"
        ),
        Err(error) => {
            warn!(height, %error, "snapshot package hold could not be released; the next load tries again")
        }
    }
}

/// The epoch end of a checkpoint an earlier version left beside the store.
fn leftover_checkpoint(node: &NodeHost) -> Option<u64> {
    node.chain_store()
        .ok()?
        .store()
        .leftover_export_checkpoint()
        .ok()
        .flatten()
}

/// With the disk short of room and no export running, the hold an export left lets the store
/// release its old states again, whichever epoch end it binds; a checkpoint an earlier version left
/// goes, and so does what a stopped export staged. Reads the disk only when a hold is in force.
fn give_back_room(node: &NodeHost, root: &std::path::Path, releasing: bool) {
    let Ok(chain) = node.chain_store() else {
        return;
    };
    let store = chain.store();
    if store.holds_package_export() {
        match store.package_export_hold() {
            Ok(Some(hold)) => {
                let height = hold.locator().height();
                match store.release_package_export_hold(height) {
                    Ok(()) => warn!(
                        height,
                        "snapshot package hold released: the disk is short of room"
                    ),
                    Err(error) => {
                        warn!(height, %error, "snapshot package hold could not be released")
                    }
                }
            }
            Ok(None) => {}
            Err(error) => warn!(%error, "snapshot package hold could not be read"),
        }
    }
    if !releasing && let Ok(Some(height)) = store.leftover_export_checkpoint() {
        match store.remove_export_checkpoints_except(None) {
            Ok(()) => warn!(
                height,
                "snapshot package checkpoint removed: the disk is short of room"
            ),
            Err(error) => warn!(%error, "snapshot package checkpoint could not be removed"),
        }
    }
    if let Err(error) = crate::chain::snapshot_packages::remove_staged_package(root) {
        warn!(%error, "a stopped snapshot package export could not be removed");
    }
}

/// Lets go of a hold an export of an epoch end before `end` left, which keeps nothing a package
/// still needs.
fn release_earlier_hold(chain: &crate::chain::bootstrap::ChainStore, end: u64) {
    let Ok(Some(hold)) = chain.store().package_export_hold() else {
        return;
    };
    let height = hold.locator().height();
    if height >= end {
        return;
    }
    match chain.store().release_package_export_hold(height) {
        Ok(()) => info!(
            height,
            end, "snapshot package hold released: a newer epoch end is due"
        ),
        Err(error) => warn!(height, %error, "snapshot package hold could not be released"),
    }
}

/// Whether the store holds the states the export of the epoch end `end` reads.
fn holds_export_of(chain: &crate::chain::bootstrap::ChainStore, end: u64) -> bool {
    chain
        .store()
        .package_export_hold()
        .is_ok_and(|hold| hold.is_some_and(|hold| hold.locator().height() == end))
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
    fn a_deferred_check_does_not_block_other_packages_or_outlive_its_path() {
        let mut lane = PackageLane::new(Some(PathBuf::from("packages")));
        let paths = [PathBuf::from("newer"), PathBuf::from("older")];
        let now = Instant::now();
        lane.refresh_waiting(&paths);
        lane.defer_check(paths[0].clone(), now);
        lane.refresh_waiting(&paths);
        assert_eq!(lane.next_check(now), Some(&paths[1]));
        lane.defer_check(paths[1].clone(), now);
        assert_eq!(lane.next_check(now), None);
        assert_eq!(lane.next_check(now + CHECK_RETRY), Some(&paths[0]));
        lane.refresh_waiting(&paths[1..]);
        lane.defer_check(paths[0].clone(), now);
        assert_eq!(lane.check_retry_after.len(), 1);
        lane.refresh_waiting(&[]);
        assert!(lane.check_retry_after.is_empty());
    }

    #[test]
    fn a_checkpoint_release_runs_alone_and_yields_to_an_export_that_comes_due() {
        use super::super::completion_tests::{ENGINE_FIXTURE_LOCK, Fixture, queues, state, swarm};

        let _lock = ENGINE_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fixture = Fixture::new("package-checkpoint-release");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        {
            let _entered = runtime.enter();
            let swarm = swarm(&fixture.node);
            let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
            let work = queues();
            let head = fixture
                .node
                .chain_store()
                .unwrap()
                .finalized_head()
                .unwrap();
            state.packages = PackageLane::new(Some(fixture.path.join("packages")));
            state.packages.refresh_due = false;
            state.packages.head_height = head.height();
            state.packages.release = Some(7);

            state.packages.exporting = true;
            release_checkpoint(&fixture.node, &mut state, &work);
            assert!(!state.packages.releasing, "no release beside an export");
            state.packages.exporting = false;
            state.packages.checking = true;
            release_checkpoint(&fixture.node, &mut state, &work);
            assert!(!state.packages.releasing, "nor beside a check");
            state.packages.checking = false;
            release_checkpoint(&fixture.node, &mut state, &work);
            assert!(state.packages.releasing);

            state.packages.waiting = vec![fixture.path.join("packages").join("from-elsewhere")];
            check_waiting(&fixture.node, &mut state, &work);
            assert!(!state.packages.checking, "no check beside a release");
            state.packages.passed = Some(head);
            export_passed(&fixture.node, &mut state, &work);
            assert!(
                !state.packages.exporting,
                "the export waits for the release"
            );
            assert!(
                state.packages.release_yields.load(Ordering::Acquire),
                "and ends it early"
            );

            released(&mut state, 7, Ok(false));
            assert!(!state.packages.releasing);
            assert_eq!(state.packages.release, Some(7), "the rest goes later");
            released(&mut state, 7, Ok(true));
            assert_eq!(state.packages.release, None);
            released(&mut state, 8, Err(std::io::Error::other("disk")));
            assert!(state.packages.refresh_due, "the next load looks again");
        }
        drop(runtime);
        fixture.close();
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
    fn continuation_limit_only_defers_the_same_epoch_end() {
        use crate::chain::snapshot_packages::SnapshotPackageExportError;
        use tenrai_traidag::BootstrapContinuationError;
        use tenrai_traidag_storage::{BootstrapContinuationExportError, SnapshotPackageWriteError};
        let failure = |reason| {
            ExportFailure::from(SnapshotPackageExportError::Package(
                SnapshotPackageWriteError::Continuation(
                    BootstrapContinuationExportError::Continuation(reason),
                ),
            ))
        };
        for reason in [
            BootstrapContinuationError::ByteLimit,
            BootstrapContinuationError::RecordLimit,
            BootstrapContinuationError::KeyLimit,
            BootstrapContinuationError::ValueLimit,
        ] {
            let text = reason.to_string();
            let error = failure(reason);
            assert_eq!(error.retry_delay(), Duration::from_secs(3600));
            assert!(
                matches!(error, ExportFailure::ContinuationRejected(message) if message == text)
            );
        }
        let mut lane = PackageLane::new(Some(PathBuf::from("packages")));
        let now = Instant::now();
        finish_export(
            &mut lane,
            7,
            Some(failure(BootstrapContinuationError::ByteLimit).retry_delay()),
        );
        assert!(lane.export_deferred(7, now + Duration::from_secs(60)));
        assert!(!lane.export_deferred(8, now));
        assert!(!lane.export_deferred(7, now + Duration::from_secs(3601)));
        assert_eq!(
            ExportFailure::from(SnapshotPackageExportError::ShortOfRoom).retry_delay(),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn a_failed_export_remains_due_after_local_memory_pressure_clears() {
        let (_, genesis) = crate::chain::engine::tests::manifest().build().unwrap();
        let head = genesis.descriptor().finalized_head();
        let mut lane = PackageLane::new(Some(PathBuf::from("packages")));
        lane.refresh_due = false;
        lane.passed = Some(head);
        lane.exporting = true;
        finish_export(&mut lane, head.height(), Some(Duration::from_secs(30)));
        assert_eq!(lane.passed, Some(head));
        assert!(!lane.exporting);
        let (height, until) = lane.export_retry_after.unwrap();
        assert_eq!(height, head.height());
        assert!(until > Instant::now());
        assert!(!lane.refresh_due);
        finish_export(&mut lane, head.height(), None);
        assert!(lane.refresh_due);
        assert_eq!(lane.passed, None);
        assert!(lane.export_retry_after.is_none());
    }

    #[test]
    fn an_export_short_of_its_room_waits_and_lets_its_hold_go_while_ingress_stays_open() {
        use super::super::completion_tests::{ENGINE_FIXTURE_LOCK, queues, state, swarm};
        use crate::chain::engine::{
            EngineLock,
            tests::{directory, engine},
        };
        use crate::disk_pressure::{
            DiskPressure, DiskPressureConfig, DiskPressureMode, DiskPressureMonitor,
        };

        let _lock = ENGINE_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = directory("package-export-room");
        let monitor = DiskPressureMonitor::new(
            &path,
            DiskPressureConfig::new(
                DiskPressureMode::Enforce,
                100,
                200,
                300,
                Duration::from_secs(1),
            )
            .unwrap(),
        );
        assert_eq!(monitor.observe_probe_result(Ok(220)), DiskPressure::Healthy);
        let node =
            NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine(&path))), monitor.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        {
            let _entered = runtime.enter();
            let swarm = swarm(&node);
            let mut state = state(&node, &path, *swarm.local_peer_id());
            let work = queues();
            let chain = node.chain_store().unwrap();
            let head = chain.finalized_head().unwrap();
            let earlier = head.height().saturating_sub(1);
            // What an export of the epoch end before `head` left: its hold, a checkpoint an earlier
            // version took.
            let left = |chain: &crate::chain::bootstrap::ChainStore| {
                chain.store().write_export_checkpoint(earlier).unwrap();
                let locator = tenrai_traidag_storage::FinalizedStateLocator::new(
                    earlier,
                    tenrai_primitives::Hash384([8; 48]),
                    tenrai_primitives::Hash384([7; 48]),
                );
                chain
                    .store()
                    .hold_package_export(tenrai_traidag_storage::PackageExportHold::new(
                        locator,
                        earlier,
                        tenrai_primitives::Hash384([9; 48]),
                    ))
                    .unwrap();
            };
            let given_back = |chain: &crate::chain::bootstrap::ChainStore, when: &str| {
                assert!(
                    !chain.store().holds_package_export(),
                    "{when}: hold in force"
                );
                assert_eq!(
                    chain.store().package_export_hold().unwrap(),
                    None,
                    "{when}: the store releases the states the export kept"
                );
                assert!(
                    !chain.store().holds_export_checkpoint(earlier),
                    "{when}: the checkpoint an earlier version left goes"
                );
            };
            state.packages = PackageLane::new(Some(path.join("packages")));
            state.packages.refresh_due = false;
            state.packages.head_height = head.height();

            // No end is due: the hold still goes.
            left(&chain);
            export_passed(&node, &mut state, &work);
            assert!(!state.packages.exporting);
            given_back(&chain, "nothing due");

            // A newer end is due and waits for room: the hold of the earlier one goes.
            left(&chain);
            state.packages.passed = Some(head);
            export_passed(&node, &mut state, &work);
            assert!(!state.packages.exporting);
            given_back(&chain, "a newer end due");
            assert_eq!(state.packages.passed, Some(head), "the end stays due");
            assert!(node.require_optional_ingress().is_ok());
        }
        drop(runtime);
        drop(node);
        let _ = std::fs::remove_dir_all(&path);
    }
}
