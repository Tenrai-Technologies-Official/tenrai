//! A provider writes a snapshot package at each epoch end it finalizes and keeps the newest few;
//! a node that starts fresh fetches one whose bridge it can check.

use super::bootstrap::{ChainStore, ChainStoreError};
use super::snapshot_limits::{
    SnapshotLimitsError, bootstrap_package_limits, snapshot_semantic_limits,
};
use crate::StorageMode;
use std::fs;
use std::path::{Path, PathBuf};
use tenrai_traidag::FinalizedHead;
use tenrai_traidag_storage::{
    BootstrapBundlePackage, FinalizedStateLocator, SnapshotPackageJob, SnapshotPackageWriteError,
    StateHistoryError,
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
}

/// Writes the package of the epoch end `head` into `root` and returns its path, or `None` when
/// a package for it is there already. It is written beside `root` first and moved in whole, so
/// `root` never holds a partial package.
pub(crate) fn export_snapshot_package(
    chain: &ChainStore,
    head: FinalizedHead,
    root: &Path,
) -> Result<Option<PathBuf>, SnapshotPackageExportError> {
    let name = package_name(head.height());
    let target = root.join(&name);
    if fs::symlink_metadata(&target).is_ok() {
        return Ok(None);
    }
    fs::create_dir_all(root)?;
    let staging_root = staging_root(root)?;
    // Only one export runs. Discard files left by an interrupted export.
    if fs::symlink_metadata(&staging_root).is_ok() {
        fs::remove_dir_all(&staging_root)?;
    }
    fs::create_dir_all(&staging_root)?;
    let staging = staging_root.join(&name);
    let scratch = staging_root.join(format!("{name}.nodes"));

    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let locator = FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
    let history = |source| SnapshotPackageExportError::History {
        height: head.height(),
        source,
    };
    // Skip the package if the epoch-end state has already been released.
    // This can happen after prolonged catch-up or a slow export.
    if let Err(error) = store.finalized_state_at(genesis, rules, locator) {
        tracing::warn!(
            height = head.height(),
            %error,
            "snapshot package skipped: the state of this epoch end is gone here"
        );
        fs::remove_dir_all(&staging_root)?;
        return Ok(None);
    }
    // An epoch-end state can outlast the older cuts needed for its package.
    // A rebuild cannot recover those cuts after release.
    let kept = match store
        .snapshot_state_floor(genesis, rules, locator)
        .and_then(|floor| store.pin_state_history(floor))
    {
        Ok(kept) => kept,
        Err(error @ StateHistoryError::Released { .. }) => {
            tracing::warn!(
                height = head.height(),
                %error,
                "snapshot package skipped: the cuts below this epoch end are gone here"
            );
            fs::remove_dir_all(&staging_root)?;
            return Ok(None);
        }
        Err(source) => return Err(history(source)),
    };
    let earlier = newest_earlier_package(root, head.height(), chain);
    let job = SnapshotPackageJob {
        limits: snapshot_semantic_limits()?,
        package_limits: bootstrap_package_limits()?,
        earlier: earlier.as_ref(),
        scratch: &scratch,
        root: &staging,
    };
    // Keep epoch-end package export off the cut-installation thread.
    let written = std::thread::scope(|scope| {
        let writing = std::thread::Builder::new()
            .name("snapshot package".to_owned())
            .spawn_scoped(scope, || {
                tenrai_platform::step_back_this_thread();
                store.write_snapshot_package(genesis, rules, locator, job, kept)
            })?;
        let written = writing
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        Ok::<_, std::io::Error>(written)
    })?;
    if let Err(error) = written {
        // Discard the unpublished export if it misses the retention window.
        if let Err(cleanup) = fs::remove_dir_all(&staging_root) {
            tracing::warn!(error = %cleanup, "a failed snapshot package could not be removed");
        }
        return Err(error.into());
    }
    let _packages = store.retention_package_lifecycle()?;
    tenrai_platform::install_directory_durably(&staging, &target)?;
    let package =
        BootstrapBundlePackage::open(&target, genesis, rules, bootstrap_package_limits()?)
            .map_err(SnapshotPackageWriteError::from)?;
    store.record_retention_package_install(head.height(), package.manifest_commitment())?;
    fs::remove_dir_all(&staging_root)?;
    prune_installed_packages(chain, root)?;
    Ok(Some(target))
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

/// Removes what an export that broke off left beside `root`. It can be as large as a package.
pub(crate) fn remove_interrupted_package(root: &Path) -> Result<(), std::io::Error> {
    let staging = staging_root(root).map_err(std::io::Error::other)?;
    if fs::symlink_metadata(&staging).is_ok() {
        fs::remove_dir_all(&staging)?;
    }
    let checking = crate::p2p::bootstrap_server::check_scratch(root);
    if fs::symlink_metadata(&checking).is_ok() {
        fs::remove_dir_all(&checking)?;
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
    let written = export_snapshot_package(chain, head, packages)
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
