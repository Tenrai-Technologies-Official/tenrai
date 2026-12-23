use super::{
    BOOTSTRAP_PACKAGE_CHECKED_FILE, BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
    BOOTSTRAP_PACKAGE_FORMAT_FILE, BOOTSTRAP_PACKAGE_MANIFEST_FILE, BOOTSTRAP_PACKAGE_READY_FILE,
    BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY, BootstrapBundlePackageError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tenrai_traidag::{
    SegmentDescriptor, SnapshotNamespace, SnapshotSegment, StateSnapshotManifest,
};

pub(super) fn canonical_package_root(root: &Path) -> Result<PathBuf, BootstrapBundlePackageError> {
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    if !metadata.is_dir() {
        return Err(BootstrapBundlePackageError::NotDirectory);
    }
    Ok(root.canonicalize()?)
}

pub(super) fn require_root_layout(root: &Path) -> Result<(), BootstrapBundlePackageError> {
    let expected: BTreeSet<String> = [
        BOOTSTRAP_PACKAGE_FORMAT_FILE,
        BOOTSTRAP_PACKAGE_MANIFEST_FILE,
        BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
        BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY,
        BOOTSTRAP_PACKAGE_READY_FILE,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut names = directory_entries(root)?;
    names.remove(BOOTSTRAP_PACKAGE_CHECKED_FILE);
    if !expected.is_subset(&names) {
        return Err(BootstrapBundlePackageError::MissingArtifact);
    }
    if names != expected {
        return Err(BootstrapBundlePackageError::UnexpectedEntry);
    }
    require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    Ok(())
}

/// Checks the durable layout used before a staged package is sealed.
pub(super) fn require_staging_layout(root: &Path) -> Result<(), BootstrapBundlePackageError> {
    let expected: BTreeSet<String> = [
        BOOTSTRAP_PACKAGE_FORMAT_FILE,
        BOOTSTRAP_PACKAGE_MANIFEST_FILE,
        BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
        BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let names = directory_entries(root)?;
    if !expected.is_subset(&names) {
        return Err(BootstrapBundlePackageError::MissingArtifact);
    }
    if names != expected {
        return Err(BootstrapBundlePackageError::UnexpectedEntry);
    }
    require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    Ok(())
}

pub(super) fn require_segment_layout(
    root: &Path,
    manifest: &StateSnapshotManifest,
) -> Result<(), BootstrapBundlePackageError> {
    let directory = require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    let expected: BTreeSet<String> = manifest
        .segments()
        .iter()
        .map(|descriptor| segment_file_name(*descriptor))
        .collect();
    let names = directory_entries(&directory)?;
    if !expected.is_subset(&names) {
        return Err(BootstrapBundlePackageError::MissingArtifact);
    }
    if names != expected {
        return Err(BootstrapBundlePackageError::SegmentLayout);
    }
    Ok(())
}

/// Rechecks every completed segment in an incomplete staging directory.
///
/// A completed file is the durable completion bitmap. Temporary files are
/// never reused and are removed before the next write.
pub(super) fn staged_segments(
    root: &Path,
    manifest: &StateSnapshotManifest,
    budget: &mut PackageBudget,
) -> Result<BTreeSet<(SnapshotNamespace, u32)>, BootstrapBundlePackageError> {
    let directory = require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    let expected = manifest
        .segments()
        .iter()
        .copied()
        .map(|descriptor| (segment_file_name(descriptor), descriptor))
        .collect::<BTreeMap<_, _>>();
    let mut present = BTreeSet::new();

    for name in directory_entries(&directory)? {
        let path = directory.join(&name);
        if let Some(descriptor) = expected.get(&name).copied() {
            let bytes = read_file(root, &path, u64::from(descriptor.encoded_bytes()), budget)?;
            let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)?;
            segment.require_descriptor(descriptor)?;
            present.insert((descriptor.namespace(), descriptor.index()));
            continue;
        }

        let Some(name) = name.strip_prefix('.') else {
            return Err(BootstrapBundlePackageError::SegmentLayout);
        };
        let Some(name) = name.strip_suffix(".part") else {
            return Err(BootstrapBundlePackageError::SegmentLayout);
        };
        if !expected.contains_key(name) {
            return Err(BootstrapBundlePackageError::SegmentLayout);
        }
        remove_temporary_segment(&path)?;
    }

    Ok(present)
}

pub(super) fn read_file(
    root: &Path,
    path: &Path,
    maximum_bytes: u64,
    budget: &mut PackageBudget,
) -> Result<Vec<u8>, BootstrapBundlePackageError> {
    let (mut file, expected) = open_regular_file(root, path)?;
    if expected > maximum_bytes {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit);
    }
    budget.include(expected)?;
    let capacity =
        usize::try_from(expected).map_err(|_| BootstrapBundlePackageError::ArtifactByteLimit)?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file)
        .take(expected.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_err(|_| BootstrapBundlePackageError::ByteOverflow)?
        != expected
        || file.metadata()?.len() != expected
    {
        return Err(BootstrapBundlePackageError::ArtifactChanged);
    }
    Ok(bytes)
}

pub(super) fn read_file_range(
    root: &Path,
    path: &Path,
    expected: u64,
    offset: u64,
    encoded_bytes: u64,
) -> Result<Vec<u8>, BootstrapBundlePackageError> {
    if encoded_bytes == 0
        || offset
            .checked_add(encoded_bytes)
            .is_none_or(|end| end > expected)
    {
        return Err(BootstrapBundlePackageError::ArtifactRange);
    }
    let (mut file, actual) = open_regular_file(root, path)?;
    if actual != expected {
        return Err(BootstrapBundlePackageError::ArtifactChanged);
    }
    let capacity =
        usize::try_from(encoded_bytes).map_err(|_| BootstrapBundlePackageError::ArtifactRange)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; capacity];
    file.read_exact(&mut bytes)?;
    if file.metadata()?.len() != expected {
        return Err(BootstrapBundlePackageError::ArtifactChanged);
    }
    Ok(bytes)
}

pub(super) fn segment_path(root: &Path, descriptor: SegmentDescriptor) -> PathBuf {
    segment_path_at(root, descriptor.namespace(), descriptor.index())
}

pub(super) fn segment_path_at(root: &Path, namespace: SnapshotNamespace, index: u32) -> PathBuf {
    root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY)
        .join(segment_file_name_at(namespace, index))
}

pub(super) fn create_new_directory(
    root: &Path,
    path: &Path,
) -> Result<(), BootstrapBundlePackageError> {
    let root = canonical_package_root(root)?;
    fs::create_dir(path)?;
    require_directory(&root, path)?;
    Ok(())
}

pub(super) fn write_new_file(
    root: &Path,
    path: &Path,
    bytes: &[u8],
) -> Result<(), BootstrapBundlePackageError> {
    write_stream(root, path, |file| file.write_all(bytes))
}

pub(super) fn write_continuation(
    root: &Path,
    continuation: &tenrai_traidag::BootstrapContinuation,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), BootstrapBundlePackageError> {
    let path = root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE);
    write_stream(root, &path, |file| {
        let mut writer = std::io::BufWriter::with_capacity(128 * 1024, file);
        continuation.write_until(&mut writer, || {
            stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire))
        })?;
        writer.flush()?;
        if writer.get_ref().metadata()?.len() != continuation.encoded_bytes() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(())
    })
}

pub(super) fn write_stream(
    root: &Path,
    path: &Path,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<(), BootstrapBundlePackageError> {
    let root = canonical_package_root(root)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let resolved = path.canonicalize()?;
    if !resolved.starts_with(&root) {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(BootstrapBundlePackageError::NonRegularFile);
    }
    if metadata.len() != 0 {
        return Err(BootstrapBundlePackageError::ArtifactChanged);
    }
    write(&mut file)?;
    file.sync_all()?;
    Ok(())
}

/// Publishes one complete segment without exposing a partially written file.
pub(super) fn write_new_file_atomically(
    root: &Path,
    path: &Path,
    bytes: &[u8],
) -> Result<(), BootstrapBundlePackageError> {
    let root = canonical_package_root(root)?;
    let parent = path
        .parent()
        .ok_or(BootstrapBundlePackageError::PathEscape)?;
    let parent = require_directory(&root, parent)?;
    let name = path
        .file_name()
        .ok_or(BootstrapBundlePackageError::PathEscape)?;
    let destination = parent.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => return Err(BootstrapBundlePackageError::ArtifactChanged),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let temporary = parent.join(format!(".{}.part", name.to_string_lossy()));
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(BootstrapBundlePackageError::PathEscape);
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(BootstrapBundlePackageError::NonRegularFile);
        }
        Ok(_) => fs::remove_file(&temporary)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let resolved = temporary.canonicalize()?;
    if !resolved.starts_with(&root) || resolved.parent() != Some(parent.as_path()) {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    if !file.metadata()?.is_file() {
        return Err(BootstrapBundlePackageError::NonRegularFile);
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    tenrai_platform::install_file_atomically(&temporary, &destination)?;
    sync_directory(&parent)?;
    Ok(())
}

#[derive(Clone)]
pub(super) struct PackageBudget {
    maximum: u64,
    total: u64,
}

impl PackageBudget {
    pub(super) const fn new(maximum: u64) -> Self {
        Self { maximum, total: 0 }
    }

    pub(super) fn include(&mut self, bytes: u64) -> Result<(), BootstrapBundlePackageError> {
        let total = self
            .total
            .checked_add(bytes)
            .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
        if total > self.maximum {
            return Err(BootstrapBundlePackageError::TotalByteLimit);
        }
        self.total = total;
        Ok(())
    }

    pub(super) fn include_len(&mut self, bytes: usize) -> Result<(), BootstrapBundlePackageError> {
        self.include(u64::try_from(bytes).map_err(|_| BootstrapBundlePackageError::ByteOverflow)?)
    }

    pub(super) const fn total(&self) -> u64 {
        self.total
    }
}

pub(super) fn directory_entries(
    path: &Path,
) -> Result<BTreeSet<String>, BootstrapBundlePackageError> {
    let mut entries = BTreeSet::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BootstrapBundlePackageError::UnexpectedEntry)?;
        if !entries.insert(name) {
            return Err(BootstrapBundlePackageError::UnexpectedEntry);
        }
    }
    Ok(entries)
}

pub(super) fn require_directory(
    root: &Path,
    path: &Path,
) -> Result<PathBuf, BootstrapBundlePackageError> {
    let metadata = fs::symlink_metadata(path).map_err(missing_artifact)?;
    if metadata.file_type().is_symlink() {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    if !metadata.is_dir() {
        return Err(BootstrapBundlePackageError::NotDirectory);
    }
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(root) {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    Ok(canonical)
}

pub(super) fn remove_temporary_segment(path: &Path) -> Result<(), BootstrapBundlePackageError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    if !metadata.is_file() {
        return Err(BootstrapBundlePackageError::NonRegularFile);
    }
    fs::remove_file(path)?;
    Ok(())
}

fn regular_file(root: &Path, path: &Path) -> Result<PathBuf, BootstrapBundlePackageError> {
    let metadata = fs::symlink_metadata(path).map_err(missing_artifact)?;
    if metadata.file_type().is_symlink() {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    if !metadata.is_file() {
        return Err(BootstrapBundlePackageError::NonRegularFile);
    }
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(root) {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    Ok(canonical)
}

pub(super) fn open_regular_file(
    root: &Path,
    path: &Path,
) -> Result<(File, u64), BootstrapBundlePackageError> {
    let path = regular_file(root, path)?;
    let file = File::open(&path)?;
    let reopened = path.canonicalize()?;
    if reopened != path || !reopened.starts_with(root) {
        return Err(BootstrapBundlePackageError::PathEscape);
    }
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(BootstrapBundlePackageError::NonRegularFile);
    }
    Ok((file, metadata.len()))
}

fn missing_artifact(error: std::io::Error) -> BootstrapBundlePackageError {
    if error.kind() == std::io::ErrorKind::NotFound {
        BootstrapBundlePackageError::MissingArtifact
    } else {
        error.into()
    }
}

pub(super) fn segment_file_name(descriptor: SegmentDescriptor) -> String {
    segment_file_name_at(descriptor.namespace(), descriptor.index())
}

fn segment_file_name_at(namespace: SnapshotNamespace, index: u32) -> String {
    format!("{:02x}-{index:08x}.bin", namespace.as_byte())
}

#[cfg(unix)]
pub(super) fn sync_directory(path: &Path) -> Result<(), BootstrapBundlePackageError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn sync_directory(_: &Path) -> Result<(), BootstrapBundlePackageError> {
    Ok(())
}
