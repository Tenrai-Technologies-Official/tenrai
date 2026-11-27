use crate::chain::snapshot_packages::KEPT_PACKAGES;
use std::{
    fs,
    path::{Path, PathBuf},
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

/// Loads one package directory or a bounded registry of package directories.
///
/// A registry has only direct package directories. Its names are limited to a portable identifier
/// alphabet so an operator cannot accidentally turn this into a path map.
pub(crate) fn load_verified_packages(
    root: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    trust: PackageTrust<'_>,
    package_limits: BootstrapBundlePackageLimits,
    semantic_limits: SnapshotSemanticLimits,
    protected_heights: &[u64],
) -> Result<(Vec<VerifiedBootstrapPackage>, bool), BootstrapPackageRegistryError> {
    validate_trusted(genesis, trust.heads)?;
    let scratch = check_scratch(root.as_ref());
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
        let Some(total) = total_bytes
            .checked_add(package.total_bytes())
            .filter(|total| *total <= byte_limit)
        else {
            warn!(path = %path.display(), "snapshot package not served: newer ones take its bytes");
            continue;
        };
        let target = trusted.head();
        // Reuse verification for packages this node exported or already checked.
        // Clients still verify the complete package.
        if !package.is_checked_for(target)
            && let Err(error) = check_package(
                &scratch,
                &package,
                trusted,
                trust.committees,
                semantic_limits,
            )
        {
            if matches!(error, BootstrapPackageCheckError::MetadataBusy) {
                memory_deferred = true;
                continue;
            }
            warn!(path = %path.display(), %error, "snapshot package not served: it does not verify");
            continue;
        }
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
    Ok((verified, memory_deferred))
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
) -> Result<(), BootstrapPackageCheckError> {
    if fs::symlink_metadata(scratch).is_ok() {
        fs::remove_dir_all(scratch)?;
    }
    let sink =
        RocksSnapshotStateNodeSink::create(scratch, RocksSnapshotStateNodeSinkLimits::default())?;
    let checked = package.verify_into_sink(trusted, committees, limits, sink);
    let result = match checked {
        Ok(recovered) if recovered.head() == trusted.head() => package
            .record_checked(trusted.head())
            .map_err(BootstrapPackageCheckError::Record),
        Ok(_) => Err(BootstrapPackageCheckError::Head),
        Err(error)
            if tenrai_traidag_storage::BootstrapMetadataAdmissionError::is_busy_in(&error) =>
        {
            Err(BootstrapPackageCheckError::MetadataBusy)
        }
        Err(error) => Err(BootstrapPackageCheckError::Verify(error.to_string())),
    };
    fs::remove_dir_all(scratch)?;
    result
}

#[derive(Debug, Error)]
enum BootstrapPackageCheckError {
    #[error("snapshot semantic verification is waiting for memory headroom")]
    MetadataBusy,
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
