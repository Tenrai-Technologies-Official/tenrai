//! A provider writes a snapshot package at each epoch end it finalizes and keeps the newest few;
//! a node that starts fresh fetches one whose bridge it can check.

use super::bootstrap::{ChainStore, ChainStoreError};
use super::snapshot_limits::{
    SnapshotLimitsError, bootstrap_package_limits, snapshot_semantic_limits,
};
use crate::StorageMode;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use tenrai_traidag::{FinalizedHead, GenesisDescriptor, RuleSchedule};
use tenrai_traidag_storage::{
    BootstrapBundlePackage, FinalizedStateLocator, SnapshotExportError, SnapshotPackageJob,
    SnapshotPackageWriteError, StateHistoryError, StateHistoryPin, TraiDagStore,
};
use thiserror::Error;

/// Packages kept on disk at most; older ones are deleted once a newer one is written.
pub(crate) const KEPT_PACKAGES: usize = 2;
/// A pruned node keeps only the newest: it is enough to serve and to write the next one beside.
const KEPT_PACKAGES_PRUNED: usize = 1;
const PACKAGE_PREFIX: &str = "height-";

#[cfg(test)]
mod tests;

#[derive(Debug, Error)]
pub(crate) enum SnapshotPackageExportError {
    #[error(transparent)]
    Limits(#[from] SnapshotLimitsError),
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error("the state of height {height} is not complete here any more: {source}")]
    History {
        height: u64,
        #[source]
        source: StateHistoryError,
    },
    #[error(transparent)]
    Package(#[from] SnapshotPackageWriteError),
    #[error("snapshot package directory {0} has no name to stage beside")]
    Root(PathBuf),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] tenrai_traidag_storage::StoreError),
    #[error("the disk ran short of room and the package export stopped")]
    ShortOfRoom,
}

/// How often a running export asks whether the disk guard wants its room back.
const ROOM_CHECK: Duration = Duration::from_millis(250);

/// Publish the epoch package atomically. Return None if it already exists.
/// Stop on low disk space. Keep the checkpoint until a resumed package passes full validation.
pub(crate) fn export_snapshot_package(
    chain: &ChainStore,
    head: FinalizedHead,
    root: &Path,
    short_of_room: &dyn Fn() -> bool,
) -> Result<Option<PathBuf>, SnapshotPackageExportError> {
    let name = package_name(head.height());
    let target = root.join(&name);
    if fs::symlink_metadata(&target).is_ok() {
        return Ok(None);
    }
    fs::create_dir_all(root)?;
    let staging_root = staging_root(root)?;
    let progress_name = progress_name(&name);
    // Only staging data for this epoch can be reused.
    remove_staged_except(&staging_root, &[name.as_str(), progress_name.as_str()])?;
    fs::create_dir_all(&staging_root)?;
    let staging = staging_root.join(&name);
    let scratch = staging_root.join(format!("{name}.nodes"));
    let progress = staging_root.join(&progress_name);

    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let locator = FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
    let history = |source| SnapshotPackageExportError::History {
        height: head.height(),
        source,
    };
    if !store.has_export_checkpoint(head.height()) {
        store.remove_export_checkpoints_except(None)?;
        let Some(kept) = pin_epoch_end(chain, head, locator)? else {
            fs::remove_dir_all(&staging_root)?;
            return Ok(None);
        };
        // From here on the checkpoint holds the epoch end and the cuts below it, also across a
        // restart, so the store lets go of them at its own pace.
        store.write_export_checkpoint(head.height())?;
        drop(kept);
        store.note_package_anchors_read(head.height());
    }
    // A checkpoint that cannot be read goes, so the next attempt starts from the store again.
    let exported = match store.open_export_checkpoint(head.height()) {
        Ok(exported) => exported,
        Err(error) => {
            store.remove_export_checkpoints_except(None)?;
            return Err(error.into());
        }
    };
    let earlier = newest_earlier_package(root, head.height(), chain);
    let job = SnapshotPackageJob {
        limits: snapshot_semantic_limits()?,
        package_limits: bootstrap_package_limits()?,
        earlier: earlier.as_ref(),
        scratch: &scratch,
        root: &staging,
        progress: &progress,
    };
    let outcome = write_from_checkpoint(&exported, genesis, rules, locator, job, short_of_room);
    drop(exported);
    let written = match outcome? {
        FromCheckpoint::Written(written) => (*written).map_err(SnapshotPackageExportError::from),
        FromCheckpoint::ShortOfRoom => Err(SnapshotPackageExportError::ShortOfRoom),
        FromCheckpoint::Unusable(source) => {
            store.remove_export_checkpoints_except(None)?;
            fs::remove_dir_all(&staging_root)?;
            return Err(history(source));
        }
    };
    if let Err(error) = written {
        // Retain the checkpoint and completed segments for the next attempt.
        let stopped = matches!(
            error,
            SnapshotPackageExportError::Package(SnapshotPackageWriteError::Snapshot(
                SnapshotExportError::Stopping
            ))
        );
        let cleaned = if stopped {
            keep_only_resumable(&staging_root)
        } else {
            fs::remove_dir_all(&staging_root)
        };
        if let Err(cleanup) = cleaned {
            tracing::warn!(error = %cleanup, "a failed snapshot package could not be removed");
        }
        return Err(error);
    }
    let _packages = store.retention_package_lifecycle()?;
    tenrai_platform::install_directory_durably(&staging, &target)?;
    let package =
        BootstrapBundlePackage::open(&target, genesis, rules, bootstrap_package_limits()?)
            .map_err(SnapshotPackageWriteError::from)?;
    store.record_retention_package_install(head.height(), package.manifest_commitment())?;
    fs::remove_dir_all(&staging_root)?;
    // Keep the checkpoint until the resumed package passes validation.
    if package.is_checked_for(head) {
        store.remove_export_checkpoints_except(None)?;
    }
    prune_installed_packages(chain, root)?;
    Ok(Some(target))
}

/// What writing a package from a checkpoint came to: the package or the writer's error, an
/// export the disk guard stopped, or a checkpoint that does not hold the epoch end, which then goes.
enum FromCheckpoint {
    Written(Box<Result<BootstrapBundlePackage, SnapshotPackageWriteError>>),
    ShortOfRoom,
    Unusable(StateHistoryError),
}

fn write_from_checkpoint(
    exported: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    locator: FinalizedStateLocator,
    job: SnapshotPackageJob<'_>,
    short_of_room: &dyn Fn() -> bool,
) -> std::io::Result<FromCheckpoint> {
    let kept = match exported
        .snapshot_state_floor(genesis, rules, locator)
        .and_then(|floor| exported.pin_state_history(floor))
    {
        Ok(kept) => kept,
        Err(error) => return Ok(FromCheckpoint::Unusable(error)),
    };
    // Keep epoch-end package export off the cut-installation thread.
    std::thread::scope(|scope| {
        let (done, finished) = mpsc::channel::<()>();
        let writing = std::thread::Builder::new()
            .name("snapshot package".to_owned())
            .spawn_scoped(scope, move || {
                tenrai_platform::step_back_this_thread();
                // Its readers start from this thread and keep its idle disk class.
                tenrai_platform::yield_disk_this_thread();
                let written = exported.write_snapshot_package(genesis, rules, locator, job, kept);
                drop(done);
                written
            })?;
        let mut stopped = false;
        while let Err(mpsc::RecvTimeoutError::Timeout) = finished.recv_timeout(ROOM_CHECK) {
            if !stopped && short_of_room() {
                exported.stop_export();
                stopped = true;
            }
        }
        let written = writing
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        Ok(match written {
            Err(_) if stopped => FromCheckpoint::ShortOfRoom,
            written => FromCheckpoint::Written(Box::new(written)),
        })
    })
}

/// Holds the state of the epoch end `head` and the cuts below it that its package reads, or
/// `None` when this store let go of them already, as after a long catch-up.
fn pin_epoch_end<'store>(
    chain: &'store ChainStore,
    head: FinalizedHead,
    locator: FinalizedStateLocator,
) -> Result<Option<StateHistoryPin<'store>>, SnapshotPackageExportError> {
    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    if let Err(error) = store.finalized_state_at(genesis, rules, locator) {
        tracing::warn!(
            height = head.height(),
            %error,
            "snapshot package skipped: the state of this epoch end is gone here"
        );
        return Ok(None);
    }
    // An epoch-end state can outlast the older cuts needed for its package.
    // A rebuild cannot recover those cuts after release.
    match store
        .snapshot_state_floor(genesis, rules, locator)
        .and_then(|floor| store.pin_state_history(floor))
    {
        Ok(kept) => Ok(Some(kept)),
        Err(error @ StateHistoryError::Released { .. }) => {
            tracing::warn!(
                height = head.height(),
                %error,
                "snapshot package skipped: the cuts below this epoch end are gone here"
            );
            Ok(None)
        }
        Err(source) => Err(SnapshotPackageExportError::History {
            height: head.height(),
            source,
        }),
    }
}

/// Called under the package lifecycle lock after a durably installed export.
fn prune_installed_packages(
    chain: &ChainStore,
    root: &Path,
) -> Result<(), SnapshotPackageExportError> {
    let store = chain.store();
    let kept = if chain.storage_config().mode == StorageMode::Pruned {
        KEPT_PACKAGES_PRUNED
    } else {
        KEPT_PACKAGES
    };
    let usable = store.retained_provider_package()?.map(|(height, _)| height);
    let transfers = store.retained_transfer_packages()?;
    let (kept_heights, removed) = prune_packages_with_transfers(root, kept, usable, &transfers)?;
    for height in removed {
        store.forget_removed_provider_package(height)?;
    }
    store.retain_provider_package_records(&kept_heights)?;
    Ok(())
}

/// Exercises the production cleanup after the responder publishes a newer usable package.
#[cfg(test)]
pub(crate) fn prune_published_packages_for_test(
    chain: &ChainStore,
    root: &Path,
) -> Result<(), SnapshotPackageExportError> {
    let _packages = chain.store().retention_package_lifecycle()?;
    prune_installed_packages(chain, root)
}

/// Keep resumable staging data and discard other temporary files.
pub(crate) fn remove_interrupted_package(root: &Path) -> Result<(), std::io::Error> {
    keep_only_resumable(&staging_root(root).map_err(std::io::Error::other)?)?;
    let checking = crate::p2p::bootstrap_server::check_scratch(root);
    if fs::symlink_metadata(&checking).is_ok() {
        fs::remove_dir_all(&checking)?;
    }
    Ok(())
}

/// Keep only a staged package with matching progress metadata.
fn keep_only_resumable(staging: &Path) -> Result<(), std::io::Error> {
    let resumable = fs::read_dir(staging).ok().and_then(|entries| {
        entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .find_map(|name| {
                let package = name.strip_suffix(PROGRESS_SUFFIX)?;
                package
                    .strip_prefix(PACKAGE_PREFIX)
                    .is_some_and(|height| height.parse::<u64>().is_ok())
                    .then(|| package.to_owned())
            })
    });
    match &resumable {
        Some(package) => {
            let progress = progress_name(package);
            remove_staged_except(staging, &[package.as_str(), progress.as_str()])
        }
        None => remove_staged_except(staging, &[]),
    }
}

/// Discard all staging data, including resumable segments.
pub(crate) fn remove_staged_package(root: &Path) -> Result<(), std::io::Error> {
    let staging = staging_root(root).map_err(std::io::Error::other)?;
    remove_staged_except(&staging, &[])
}

/// Retain only the named entries and remove an empty staging directory.
fn remove_staged_except(staging: &Path, kept: &[&str]) -> Result<(), std::io::Error> {
    let entries = match fs::read_dir(staging) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if kept.is_empty() {
        drop(entries);
        return fs::remove_dir_all(staging);
    }
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| kept.contains(&name))
        {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path)?.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// The newest package below `height` this node can read, to save looking up what it still holds.
fn newest_earlier_package(
    root: &Path,
    height: u64,
    chain: &ChainStore,
) -> Option<BootstrapBundlePackage> {
    let mut names = fs::read_dir(root)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix(PACKAGE_PREFIX)
                .and_then(|digits| digits.parse::<u64>().ok())
                .is_some_and(|earlier| earlier < height)
        })
        .collect::<Vec<_>>();
    names.sort();
    let limits = bootstrap_package_limits().ok()?;
    names.into_iter().rev().find_map(|name| {
        BootstrapBundlePackage::open(root.join(name), chain.genesis(), chain.rules(), limits).ok()
    })
}

/// Deletes all but the newest `kept` packages this node wrote.
#[cfg(test)]
fn prune_packages(
    root: &Path,
    kept: usize,
    usable: Option<u64>,
) -> Result<(Vec<u64>, Vec<u64>), SnapshotPackageExportError> {
    prune_packages_with_transfers(root, kept, usable, &[])
}

fn prune_packages_with_transfers(
    root: &Path,
    kept: usize,
    usable: Option<u64>,
    transfers: &[u64],
) -> Result<(Vec<u64>, Vec<u64>), SnapshotPackageExportError> {
    let mut written = fs::read_dir(root)?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let height = name.strip_prefix(PACKAGE_PREFIX)?.parse::<u64>().ok()?;
            Some((height, entry.path()))
        })
        .collect::<Vec<_>>();
    written.sort_unstable_by_key(|(height, _)| std::cmp::Reverse(*height));
    let mut kept_heights = Vec::new();
    let mut removed = Vec::new();
    for (index, (height, path)) in written.into_iter().enumerate() {
        if index >= kept && Some(height) != usable && !transfers.contains(&height) {
            fs::remove_dir_all(path)?;
            removed.push(height);
        } else {
            kept_heights.push(height);
        }
    }
    Ok((kept_heights, removed))
}

/// A new store from a package of `chain`'s head, as a node that starts fresh makes it.
#[cfg(test)]
pub(crate) fn restored_from_new_package(
    chain: &ChainStore,
    manifest: &tenrai_traidag::GenesisManifest,
    storage: crate::StorageConfig,
    packages: &Path,
    restored: &Path,
) -> ChainStore {
    use tenrai_traidag::TrustedFinalizedCheckpoint;
    use tenrai_traidag_storage::BootstrapBundlePackage;

    let head = chain.finalized_head().unwrap();
    let written = export_snapshot_package(chain, head, packages, &|| false)
        .unwrap()
        .unwrap();
    let package = BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    assert!(
        package.is_checked_for(head),
        "the writer vouches for its own package"
    );
    let checkpoint = TrustedFinalizedCheckpoint::for_test(chain.genesis().genesis_id(), head);
    let recovery = package
        .verify(checkpoint, &[], snapshot_semantic_limits().unwrap())
        .unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    ChainStore::restore_from_verified_snapshot(restored, rules, genesis, storage, recovery).unwrap()
}

fn package_name(height: u64) -> String {
    format!("{PACKAGE_PREFIX}{height:020}")
}

/// Beside a staged package: how far its export came.
const PROGRESS_SUFFIX: &str = ".progress";

fn progress_name(package: &str) -> String {
    format!("{package}{PROGRESS_SUFFIX}")
}

/// Whether `root` holds the finished package of `height`.
pub(crate) fn package_written(root: &Path, height: u64) -> bool {
    fs::symlink_metadata(root.join(package_name(height))).is_ok()
}

/// The epoch end `end` while its package is due: not written, not the one the node started from.
pub(crate) fn missed_package_end(
    chain: &ChainStore,
    root: &Path,
    end: u64,
) -> Option<FinalizedHead> {
    if package_written(root, end)
        || chain
            .recovery_snapshot_anchor()
            .is_some_and(|anchor| anchor.height() >= end)
    {
        return None;
    }
    let candidate = chain
        .store()
        .historical_candidate_at(chain.genesis(), chain.rules(), end)
        .ok()??;
    Some(FinalizedHead::from_candidate(candidate))
}

/// A sibling of `root` on the same file system, so the finished package moves in by a rename.
fn staging_root(root: &Path) -> Result<PathBuf, SnapshotPackageExportError> {
    let name = root
        .file_name()
        .ok_or_else(|| SnapshotPackageExportError::Root(root.to_path_buf()))?;
    let mut staging = name.to_os_string();
    staging.push(".staging");
    Ok(root.with_file_name(staging))
}
