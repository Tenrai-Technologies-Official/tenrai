use crate::chain::snapshot_packages::KEPT_PACKAGES;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tenrai_traidag::{
    ActiveCommittee, FinalizedHead, GenesisDescriptor, RuleSchedule, SnapshotSemanticLimits,
    StateSnapshotManifest, TrustedFinalizedCheckpoint, require_snapshot_target,
};
use tenrai_traidag_storage::{
    BOOTSTRAP_PACKAGE_FORMAT_FILE, BootstrapBundlePackage, BootstrapBundlePackageLimits,
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkLimits,
};
use thiserror::Error;
use tracing::warn;

pub(crate) const MAX_BOOTSTRAP_PACKAGES: usize = 8;
/// Limit scratch-store writes to leave disk bandwidth for cuts.
const CHECK_WRITE_BYTES_PER_SECOND: u64 = 4 << 20;

/// One package verified against a checkpoint rooted in local finality.
pub(crate) struct VerifiedBootstrapPackage {
    package: BootstrapBundlePackage,
    checkpoint: TrustedFinalizedCheckpoint,
    target: FinalizedHead,
}

#[derive(Debug, Error)]
pub(crate) enum BootstrapPackageRegistryError {
    #[error("bootstrap package registry root is not a directory")]
    NotDirectory,
    #[error("bootstrap package registry path escapes its configured root")]
    PathEscape,
    #[error("bootstrap package registry contains an unexpected entry")]
    UnexpectedEntry,
    #[error("bootstrap package registry exceeds its package limit")]
    PackageLimit,
    #[error("bootstrap package registry has too many trusted bridge anchors")]
    AnchorLimit,
    #[error("bootstrap package registry received an anchor for another genesis identity")]
    AnchorGenesis,
    #[error("bootstrap package target is not rooted in a local checkpoint or verified anchor")]
    UntrustedTarget,
    #[error("bootstrap package registry has more than one package for an exact target")]
    DuplicateTarget,
    #[error("a waiting snapshot package could not be checked: {0}")]
    Check(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl VerifiedBootstrapPackage {
    pub(crate) fn into_parts(
        self,
    ) -> (
        BootstrapBundlePackage,
        TrustedFinalizedCheckpoint,
        FinalizedHead,
    ) {
        (self.package, self.checkpoint, self.target)
    }
}

/// What packages are checked against: the heads a local checkpoint or verified bridges reach,
/// and the committees that signed the cuts a package names.
#[derive(Clone, Copy)]
pub(crate) struct PackageTrust<'a> {
    pub(crate) heads: &'a [TrustedFinalizedCheckpoint],
    pub(crate) committees: &'a [ActiveCommittee],
}

/// The packages of a registry this node wrote or checked, and those still waiting for a check.
pub(crate) struct LoadedPackages {
    pub(crate) verified: Vec<VerifiedBootstrapPackage>,
    pub(crate) metadata_deferred: bool,
    /// Packages from elsewhere whose head a trusted checkpoint reaches, newest first. None is
    /// served before [`check_waiting_package`] found it to be the state of that head.
    pub(crate) waiting: Vec<PathBuf>,
}

/// Loads one package directory or a bounded registry of package directories.
///
/// A registry has only direct package directories. Its names are limited to a portable identifier
/// alphabet so an operator cannot accidentally turn this into a path map. Loading checks no
/// package in full: that takes as long as a fresh node's restore and runs on its own.
pub(crate) fn load_verified_packages(
    root: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    trust: PackageTrust<'_>,
    package_limits: BootstrapBundlePackageLimits,
    protected_heights: &[u64],
) -> Result<LoadedPackages, BootstrapPackageRegistryError> {
    validate_trusted(genesis, trust.heads)?;
    let root = canonical_registry_root(root.as_ref())?;
    let mut package_paths = package_paths(&root)?;
    // Locally owned export names are routing hints only; exact target trust is checked below.
    package_paths.sort_by_key(|path| {
        let protected = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("height-"))
            .and_then(|height| height.parse::<u64>().ok())
            .is_some_and(|height| protected_heights.contains(&height));
        (protected, path.clone())
    });
    let mut verified = Vec::with_capacity(package_paths.len());
    let byte_limit = package_limits
        .maximum_total_bytes()
        // A delayed bridge may leave one older usable package beside newer exports.
        .saturating_mul(u64::try_from(KEPT_PACKAGES.saturating_add(1)).unwrap_or(u64::MAX));
    let mut total_bytes = 0_u64;
    let mut memory_deferred = false;
    let mut waiting = Vec::new();

    // Active final-phase packages first, then the newest; at most two pins share the same budget.
    for path in package_paths.into_iter().rev() {
        let package = match BootstrapBundlePackage::open(&path, genesis, rules, package_limits) {
            Ok(package) => package,
            Err(tenrai_traidag_storage::BootstrapBundlePackageError::MetadataAdmission(
                tenrai_traidag_storage::BootstrapMetadataAdmissionError::Busy,
            )) => {
                memory_deferred = true;
                continue;
            }
            Err(error) => {
                warn!(path = %path.display(), %error, "snapshot package not served: it does not load");
                continue;
            }
        };
        // A package written at an epoch end waits until a verified bridge reaches its head.
        let Some(trusted) = trusted_checkpoint_for(package.manifest(), trust.heads) else {
            continue;
        };
        let target = trusted.head();
        // Packages this node exported or checked are served as they are; clients still verify
        // the complete package.
        if !package.is_checked_for(target) {
            waiting.push(path);
            continue;
        }
        let Some(total) = total_bytes
            .checked_add(package.total_bytes())
            .filter(|total| *total <= byte_limit)
        else {
            warn!(path = %path.display(), "snapshot package not served: newer ones take its bytes");
            continue;
        };
        if verified
            .iter()
            .any(|known: &VerifiedBootstrapPackage| known.target == target)
        {
            return Err(BootstrapPackageRegistryError::DuplicateTarget);
        }
        total_bytes = total;
        verified.push(VerifiedBootstrapPackage {
            package,
            checkpoint: trusted,
            target,
        });
    }
    if memory_deferred {
        if verified
            .iter()
            .any(|package| protected_heights.contains(&package.target.height()))
        {
            verified.retain(|package| protected_heights.contains(&package.target.height()));
        } else {
            verified.truncate(1);
        }
    }
    Ok(LoadedPackages {
        verified,
        metadata_deferred: memory_deferred,
        waiting,
    })
}

/// Package size and semantic verification limits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckLimits {
    pub(crate) package: BootstrapBundlePackageLimits,
    pub(crate) semantic: SnapshotSemanticLimits,
}

#[derive(Debug)]
pub(crate) enum PackageCheck {
    /// The package is verified and eligible to serve.
    Checked {
        height: u64,
        manifest: tenrai_primitives::Hash384,
        continuation: tenrai_primitives::Hash384,
    },
    /// The registry changed while this package was being checked.
    Changed,
    /// Verification could not start or finish yet.
    Later,
    /// Verification failed. The package was moved out of the registry.
    Rejected { reason: String, set_aside: PathBuf },
}

/// Verifies a waiting package against its trusted head before serving it.
pub(crate) fn check_waiting_package(
    root: &Path,
    path: &Path,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    trust: PackageTrust<'_>,
    limits: CheckLimits,
    stop: &Arc<AtomicBool>,
) -> Result<PackageCheck, BootstrapPackageRegistryError> {
    let CheckLimits {
        package: package_limits,
        semantic: semantic_limits,
    } = limits;
    validate_trusted(genesis, trust.heads)?;
    let scratch = check_scratch(root);
    let root = canonical_registry_root(root)?;
    let Ok(path) = path.canonicalize() else {
        return Ok(PackageCheck::Later);
    };
    // A registry of one package is that package's own directory.
    if path != root && path.parent() != Some(root.as_path()) {
        return Err(BootstrapPackageRegistryError::PathEscape);
    }
    let Ok(package) = BootstrapBundlePackage::open(&path, genesis, rules, package_limits) else {
        return Ok(PackageCheck::Later);
    };
    let Some(trusted) = trusted_checkpoint_for(package.manifest(), trust.heads) else {
        return Ok(PackageCheck::Later);
    };
    let target = trusted.head();
    // A check marker alone cannot replace a missing installation record.
    match check_package(
        &scratch,
        &package,
        trusted,
        trust.committees,
        semantic_limits,
        stop,
    ) {
        Ok(()) => Ok(PackageCheck::Checked {
            height: target.height(),
            manifest: package.manifest_commitment(),
            continuation: package.continuation().commitment(),
        }),
        Err(BootstrapPackageCheckError::MetadataBusy | BootstrapPackageCheckError::Stopped) => {
            Ok(PackageCheck::Later)
        }
        Err(error @ (BootstrapPackageCheckError::Head | BootstrapPackageCheckError::Verify(_))) => {
            drop(package);
            Ok(PackageCheck::Rejected {
                reason: error.to_string(),
                set_aside: set_aside(&root, &path)?,
            })
        }
        Err(error) => Err(BootstrapPackageRegistryError::Check(error.to_string())),
    }
}

/// Moves a package that failed its check beside the registry, under a name no later one takes.
fn set_aside(root: &Path, path: &Path) -> Result<PathBuf, BootstrapPackageRegistryError> {
    let mut name = root.file_name().map(ToOwned::to_owned).unwrap_or_default();
    name.push(".rejected");
    let rejected = root.with_file_name(name);
    fs::create_dir_all(&rejected)?;
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut moved = path.file_name().map(ToOwned::to_owned).unwrap_or_default();
    moved.push(format!("-{since_epoch}"));
    let target = rejected.join(moved);
    fs::rename(path, &target)?;
    Ok(target)
}

/// Beside the registry as it was named: RocksDB does not open a canonical Windows path.
pub(crate) fn check_scratch(root: &Path) -> PathBuf {
    let mut name = root.file_name().map(ToOwned::to_owned).unwrap_or_default();
    name.push(".checking");
    root.with_file_name(name)
}

/// Checks a package from elsewhere in full on a temporary store, and keeps the result in the
/// package.
fn check_package(
    scratch: &Path,
    package: &BootstrapBundlePackage,
    trusted: TrustedFinalizedCheckpoint,
    committees: &[ActiveCommittee],
    limits: SnapshotSemanticLimits,
    stop: &Arc<AtomicBool>,
) -> Result<(), BootstrapPackageCheckError> {
    if fs::symlink_metadata(scratch).is_ok() {
        fs::remove_dir_all(scratch)?;
    }
    let sink = RocksSnapshotStateNodeSink::create(
        scratch,
        RocksSnapshotStateNodeSinkLimits::default().writing_at_most(CHECK_WRITE_BYTES_PER_SECOND),
    )?
    .stopping_with(Arc::clone(stop));
    let read_failed = sink.local_read_failure();
    let checked = package.verify_into_sink(trusted, committees, limits, sink);
    let result = match checked {
        result if stop.load(Ordering::Acquire) => {
            drop(result);
            Err(BootstrapPackageCheckError::Stopped)
        }
        result if read_failed.load(Ordering::Acquire) => {
            drop(result);
            Err(tenrai_traidag_storage::RocksSnapshotStateNodeSinkError::LocalReadFailure.into())
        }
        Ok(recovered) if recovered.head() == trusted.head() => package
            .record_checked(trusted.head())
            .map_err(BootstrapPackageCheckError::Record),
        Ok(_) => Err(BootstrapPackageCheckError::Head),
        Err(error)
            if tenrai_traidag_storage::BootstrapMetadataAdmissionError::is_busy_in(&error) =>
        {
            Err(BootstrapPackageCheckError::MetadataBusy)
        }
        Err(error) => Err(verification_error(error)),
    };
    fs::remove_dir_all(scratch)?;
    result
}

fn verification_error(
    error: tenrai_traidag_storage::BootstrapBundlePackageSinkVerificationError<
        tenrai_traidag_storage::RocksSnapshotStateNodeSinkError,
    >,
) -> BootstrapPackageCheckError {
    use tenrai_traidag::{DirectBootstrapSinkError::Snapshot, SnapshotPayloadSinkError::*};
    use tenrai_traidag_storage::{
        BootstrapBundlePackageError::Io, BootstrapBundlePackageSinkVerificationError::*,
        BootstrapRecoveryStreamError::Direct,
    };

    match error {
        Package(Io(error)) => error.into(),
        Recovery(Direct(Snapshot(Insert(error) | BeginClosure(error) | Closure(error))))
            if error.is_local_failure() =>
        {
            error.into()
        }
        error => BootstrapPackageCheckError::Verify(error.to_string()),
    }
}

#[derive(Debug, Error)]
enum BootstrapPackageCheckError {
    #[error("snapshot semantic verification is waiting for memory headroom")]
    MetadataBusy,
    #[error("the node is stopping")]
    Stopped,
    #[error("the package is the state of another head")]
    Head,
    #[error("{0}")]
    Verify(String),
    #[error(transparent)]
    Record(tenrai_traidag_storage::BootstrapBundlePackageError),
    #[error(transparent)]
    Sink(#[from] tenrai_traidag_storage::RocksSnapshotStateNodeSinkError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

fn canonical_registry_root(root: &Path) -> Result<PathBuf, BootstrapPackageRegistryError> {
    let metadata = fs::symlink_metadata(root)?;
    if is_link(&metadata) {
        return Err(BootstrapPackageRegistryError::PathEscape);
    }
    if !metadata.is_dir() {
        return Err(BootstrapPackageRegistryError::NotDirectory);
    }
    Ok(root.canonicalize()?)
}

fn package_paths(root: &Path) -> Result<Vec<PathBuf>, BootstrapPackageRegistryError> {
    if root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE).exists() {
        return Ok(vec![root.to_path_buf()]);
    }

    let mut packages = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BootstrapPackageRegistryError::UnexpectedEntry)?;
        if !valid_package_name(&name) {
            return Err(BootstrapPackageRegistryError::UnexpectedEntry);
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if is_link(&metadata) {
            return Err(BootstrapPackageRegistryError::PathEscape);
        }
        if !metadata.is_dir() {
            return Err(BootstrapPackageRegistryError::UnexpectedEntry);
        }
        let path = path.canonicalize()?;
        if path.parent() != Some(root) {
            return Err(BootstrapPackageRegistryError::PathEscape);
        }
        packages.push(path);
        if packages.len() > MAX_BOOTSTRAP_PACKAGES {
            return Err(BootstrapPackageRegistryError::PackageLimit);
        }
    }
    packages.sort_unstable();
    Ok(packages)
}

fn is_link(metadata: &fs::Metadata) -> bool {
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;

        file_type.is_symlink_file() || file_type.is_symlink_dir()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_'))
}

fn validate_trusted(
    genesis: GenesisDescriptor,
    trusted: &[TrustedFinalizedCheckpoint],
) -> Result<(), BootstrapPackageRegistryError> {
    if trusted.len() > MAX_BOOTSTRAP_PACKAGES {
        return Err(BootstrapPackageRegistryError::AnchorLimit);
    }
    if trusted
        .iter()
        .any(|checkpoint| checkpoint.genesis_id() != genesis.genesis_id())
    {
        return Err(BootstrapPackageRegistryError::AnchorGenesis);
    }
    Ok(())
}

/// The trusted head the package's manifest describes: a local checkpoint or the target of a
/// verified bridge.
fn trusted_checkpoint_for(
    manifest: &StateSnapshotManifest,
    trusted: &[TrustedFinalizedCheckpoint],
) -> Option<TrustedFinalizedCheckpoint> {
    trusted
        .iter()
        .copied()
        .find(|checkpoint| require_snapshot_target(*checkpoint, manifest).is_ok())
}

#[cfg(test)]
#[path = "registry/tests.rs"]
mod tests;
