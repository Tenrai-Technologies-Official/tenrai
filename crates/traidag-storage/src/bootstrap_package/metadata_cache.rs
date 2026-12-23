use super::*;
use std::{
    collections::BTreeMap,
    sync::{Mutex, Weak},
    time::{Instant, SystemTime},
};

const ENTRIES: usize = 16;
type Stamp = [(u64, SystemTime); 4];

struct Entry {
    stamp: Stamp,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    manifest: Weak<StateSnapshotManifest>,
    manifest_bytes: Weak<Vec<u8>>,
    continuation: Weak<BootstrapContinuation>,
    continuation_bytes: Weak<crate::ContinuationBlob>,
    admission: Weak<BootstrapMetadataReservation>,
    touched: Instant,
}

fn cache() -> &'static Mutex<BTreeMap<PathBuf, Entry>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, Entry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn stamp(root: &Path) -> Option<Stamp> {
    let names = [
        BOOTSTRAP_PACKAGE_FORMAT_FILE,
        BOOTSTRAP_PACKAGE_MANIFEST_FILE,
        BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
        BOOTSTRAP_PACKAGE_READY_FILE,
    ];
    let mut values = [(0, SystemTime::UNIX_EPOCH); 4];
    for (slot, name) in values.iter_mut().zip(names) {
        let found = fs::symlink_metadata(root.join(name)).ok()?;
        if found.file_type().is_symlink() || !found.is_file() {
            return None;
        }
        *slot = (found.len(), found.modified().ok()?);
    }
    Some(values)
}

/// Immutable package metadata shares physical allocations across responder replacement. Weak
/// entries never keep an unused package or its admission reservation alive.
pub(super) fn get(
    root: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
) -> Result<Option<BootstrapBundlePackage>, BootstrapBundlePackageError> {
    let Some(current) = stamp(root) else {
        return Ok(None);
    };
    let mut entries = cache()
        .lock()
        .map_err(|_| BootstrapMetadataAdmissionError::Poisoned)?;
    let Some(entry) = entries.get_mut(root) else {
        return Ok(None);
    };
    if entry.stamp != current
        || entry.genesis != genesis
        || entry.rules != rules
        || entry.limits != limits
    {
        entries.remove(root);
        return Ok(None);
    }
    // The reservation must outlive every upgraded buffer, including partial failures.
    let Some(admission) = entry.admission.upgrade() else {
        entries.remove(root);
        return Ok(None);
    };
    let Some(manifest) = entry.manifest.upgrade() else {
        entries.remove(root);
        return Ok(None);
    };
    #[cfg(test)]
    invoke_first_buffer_hook(root, entry.admission.clone());
    let Some(manifest_bytes) = entry.manifest_bytes.upgrade() else {
        entries.remove(root);
        return Ok(None);
    };
    let Some(continuation) = entry.continuation.upgrade() else {
        entries.remove(root);
        return Ok(None);
    };
    let Some(continuation_bytes) = entry.continuation_bytes.upgrade() else {
        entries.remove(root);
        return Ok(None);
    };
    entry.touched = Instant::now();
    drop(entries);

    // Recheck layout and physical segment lengths after a cache hit.
    // Delivery and bootstrap each verify the payload commitments.
    require_segment_layout(root, &manifest)?;
    let mut total = current
        .iter()
        .try_fold(0_u64, |bytes, (len, _)| bytes.checked_add(*len))
        .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    for descriptor in manifest.segments() {
        let found = fs::symlink_metadata(segment_path(root, *descriptor))?;
        if found.file_type().is_symlink() || !found.is_file() {
            return Err(BootstrapBundlePackageError::NonRegularFile);
        }
        if found.len() != u64::from(descriptor.encoded_bytes()) {
            return Err(BootstrapBundlePackageError::ArtifactChanged);
        }
        total = total
            .checked_add(found.len())
            .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    }
    let mut budget = PackageBudget::new(limits.maximum_total_bytes());
    budget.include(total)?;
    let ready = read_file(
        root,
        &root.join(BOOTSTRAP_PACKAGE_READY_FILE),
        BOOTSTRAP_PACKAGE_READY_BYTES.len() as u64,
        &mut PackageBudget::new(BOOTSTRAP_PACKAGE_READY_BYTES.len() as u64),
    )?;
    if ready.as_slice() != BOOTSTRAP_PACKAGE_READY_BYTES {
        return Err(BootstrapBundlePackageError::Format);
    }
    Ok(Some(BootstrapBundlePackage {
        root: root.to_owned(),
        genesis,
        rules,
        manifest,
        manifest_bytes,
        continuation,
        continuation_bytes,
        total_bytes: total,
        _metadata_reservation: admission,
    }))
}

pub(super) fn remember(package: &BootstrapBundlePackage, limits: BootstrapBundlePackageLimits) {
    let Some(stamp) = stamp(&package.root) else {
        return;
    };
    let Ok(mut entries) = cache().lock() else {
        return;
    };
    entries.retain(|_, entry| entry.admission.strong_count() != 0);
    #[cfg(test)]
    let protected = first_buffer_hook()
        .lock()
        .unwrap()
        .as_ref()
        .map(|(path, _)| path.clone());
    if entries.len() >= ENTRIES
        && !entries.contains_key(&package.root)
        && let Some(oldest) = entries
            .iter()
            .filter(|(path, _)| {
                #[cfg(test)]
                {
                    protected.as_ref() != Some(*path)
                }
                #[cfg(not(test))]
                {
                    let _ = path;
                    true
                }
            })
            .min_by_key(|(_, entry)| entry.touched)
            .map(|(path, _)| path.clone())
    {
        entries.remove(&oldest);
    }
    entries.insert(
        package.root.clone(),
        Entry {
            stamp,
            genesis: package.genesis,
            rules: package.rules,
            limits,
            manifest: Arc::downgrade(&package.manifest),
            manifest_bytes: Arc::downgrade(&package.manifest_bytes),
            continuation: Arc::downgrade(&package.continuation),
            continuation_bytes: Arc::downgrade(&package.continuation_bytes),
            admission: Arc::downgrade(&package._metadata_reservation),
            touched: Instant::now(),
        },
    );
}
#[cfg(test)]
type FirstBufferHook = (
    PathBuf,
    Box<dyn FnOnce(Weak<BootstrapMetadataReservation>) + Send>,
);

#[cfg(test)]
fn first_buffer_hook() -> &'static Mutex<Option<FirstBufferHook>> {
    static HOOK: OnceLock<Mutex<Option<FirstBufferHook>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

#[cfg(test)]
pub(crate) fn test_after_first_buffer(
    root: PathBuf,
    hook: impl FnOnce(Weak<BootstrapMetadataReservation>) + Send + 'static,
) {
    *first_buffer_hook().lock().unwrap() = Some((root, Box::new(hook)));
}

#[cfg(test)]
fn invoke_first_buffer_hook(root: &Path, admission: Weak<BootstrapMetadataReservation>) {
    let mut pending = first_buffer_hook().lock().unwrap();
    if pending.as_ref().is_some_and(|(target, _)| target == root) {
        let (_, hook) = pending.take().unwrap();
        drop(pending);
        hook(admission);
    }
}
