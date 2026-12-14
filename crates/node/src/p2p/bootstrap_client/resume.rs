use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tenrai_platform::{install_file_atomically, replace_file_atomically};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

const BINDING_FILE: &str = ".traidag-bootstrap-resume.binding";
const TEMPORARY_FILE: &str = ".traidag-bootstrap-resume.binding.tmp";
const STAGING_DIRECTORY: &str = crate::chain::bootstrap::SNAPSHOT_DOWNLOAD_DIRECTORY;
const MAGIC: &[u8] = b"TRAI_BOOTSTRAP_RESUME_V1";
const CHECKSUM_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_RESUME_CHECKSUM_V1";
const RECORD_BYTES: usize = MAGIC.len() + 48 + 48 + 48;

/// Identifies the only offer whose staged bytes may be resumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapResumeBinding {
    checkpoint_id: Hash384,
    package_id: Hash384,
}

impl BootstrapResumeBinding {
    pub(crate) fn new(
        checkpoint_id: Hash384,
        package_id: Hash384,
    ) -> Result<Self, BootstrapResumeError> {
        if checkpoint_id == Hash384::ZERO || package_id == Hash384::ZERO {
            return Err(BootstrapResumeError::Malformed);
        }
        Ok(Self {
            checkpoint_id,
            package_id,
        })
    }
}

/// A single bounded local resume slot for an authenticated peer bootstrap.
pub(crate) struct BootstrapResumeStage {
    root: PathBuf,
}

#[derive(Debug, Error)]
pub(crate) enum BootstrapResumeError {
    #[error("bootstrap resume binding is malformed")]
    Malformed,
    #[error("bootstrap resume binding is corrupt")]
    CorruptBinding,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A download older than this names a package no source still serves.
const STALE_DOWNLOAD: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// Removes a snapshot download that broke off long ago: it can be as large as the package, and only
/// the next attempt soon after it could still go on from it.
pub fn forget_stale_snapshot_download(data_dir: &Path) -> io::Result<()> {
    super::bridge_path::forget_walked_bridges_older_than(data_dir, STALE_DOWNLOAD)?;
    forget_snapshot_download_older_than(data_dir, STALE_DOWNLOAD)
}

fn forget_snapshot_download_older_than(data_dir: &Path, age: Duration) -> io::Result<()> {
    let (root, files) = BootstrapResumeStage::paths(data_dir);
    let binding = match fs::symlink_metadata(&files[0]) {
        Ok(binding) => binding,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if binding
        .modified()?
        .elapsed()
        .is_ok_and(|elapsed| elapsed < age)
    {
        return Ok(());
    }
    discard_previous(data_dir)?;
    match fs::remove_dir_all(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    for file in files {
        match fs::remove_file(file) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) fn discard_previous(data_dir: &Path) -> io::Result<()> {
    let previous = BootstrapResumeStage::previous_path(data_dir);
    match fs::symlink_metadata(&previous) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let key = crate::p2p::persistence_mask::load_or_create_persistence_mask_key(data_dir)
        .map_err(io::Error::other)?;
    tenrai_traidag_storage::LocalMaskedBootstrapBundlePackageStaging::discard_stale(
        previous,
        key.copy_bytes(),
    )
    .map_err(io::Error::other)
}

impl BootstrapResumeStage {
    /// An untrusted local retry hint. Only an independently bridge-verified matching target
    /// may use it, and normal masked-package authentication still precedes every reuse.
    pub(crate) fn checkpoint_with_local_segments(
        data_dir: &Path,
    ) -> Result<Option<Hash384>, BootstrapResumeError> {
        let binding = match read_binding(data_dir) {
            Ok(Some(binding)) => binding,
            Ok(None) | Err(BootstrapResumeError::CorruptBinding) => return Ok(None),
            Err(error) => return Err(error),
        };
        let segments = data_dir
            .join(STAGING_DIRECTORY)
            .join(tenrai_traidag_storage::BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY);
        let metadata = match fs::symlink_metadata(&segments) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(BootstrapResumeError::Malformed);
        }
        for entry in fs::read_dir(segments)?.take(32) {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() > 0
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".masked"))
            {
                return Ok(Some(binding.checkpoint_id));
            }
        }
        Ok(None)
    }

    /// Keeps a long, actively verified download out of stale-cache cleanup after restart.
    pub(crate) fn refresh_progress_binding(
        data_dir: &Path,
        binding: BootstrapResumeBinding,
    ) -> Result<(), BootstrapResumeError> {
        if read_binding(data_dir)? != Some(binding) {
            return Err(BootstrapResumeError::CorruptBinding);
        }
        write_binding(data_dir, binding)
    }

    pub(super) fn previous_path(data_dir: &Path) -> PathBuf {
        data_dir.join(format!("{STAGING_DIRECTORY}.previous"))
    }
    /// Selects the one local stage reserved for this checkpoint and package offer.
    ///
    /// This layer owns only the small binding. The storage layer owns cache
    /// replacement because it can authenticate the local cache before removal.
    pub(crate) fn prepare(
        data_dir: impl AsRef<Path>,
        binding: BootstrapResumeBinding,
    ) -> Result<Self, BootstrapResumeError> {
        let data_dir = require_data_directory(data_dir.as_ref())?;
        let root = data_dir.join(STAGING_DIRECTORY);
        let _previous = match read_binding(&data_dir) {
            Ok(previous) => previous,
            Err(BootstrapResumeError::CorruptBinding) => {
                write_binding(&data_dir, binding)?;
                return Ok(Self { root });
            }
            Err(error) => return Err(error),
        };
        // A new attempt may spend hours checking a large owned cache before new bytes arrive.
        write_binding(&data_dir, binding)?;
        Ok(Self { root })
    }

    /// Every path a stage and its binding take in `data_dir`: the directory, then two files.
    pub(super) fn paths(data_dir: &Path) -> (PathBuf, [PathBuf; 2]) {
        (
            data_dir.join(STAGING_DIRECTORY),
            [data_dir.join(BINDING_FILE), data_dir.join(TEMPORARY_FILE)],
        )
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
}

fn require_data_directory(path: &Path) -> Result<PathBuf, BootstrapResumeError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(BootstrapResumeError::Malformed);
    }
    Ok(path.canonicalize()?)
}

fn read_binding(data_dir: &Path) -> Result<Option<BootstrapResumeBinding>, BootstrapResumeError> {
    let path = data_dir.join(BINDING_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(BootstrapResumeError::Malformed)
        }
        Ok(metadata) if metadata.len() != RECORD_BYTES as u64 => {
            Err(BootstrapResumeError::CorruptBinding)
        }
        Ok(_) => {
            let mut file = OpenOptions::new().read(true).open(&path)?;
            let mut bytes = [0_u8; RECORD_BYTES];
            file.read_exact(&mut bytes)?;
            if file.metadata()?.len() != RECORD_BYTES as u64 {
                return Err(BootstrapResumeError::CorruptBinding);
            }
            decode_binding(&bytes).map(Some)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_binding(
    data_dir: &Path,
    binding: BootstrapResumeBinding,
) -> Result<(), BootstrapResumeError> {
    remove_stale_temporary(data_dir)?;
    let temporary = data_dir.join(TEMPORARY_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&encode_binding(binding))?;
    file.sync_all()?;
    drop(file);

    let destination = data_dir.join(BINDING_FILE);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(BootstrapResumeError::Malformed)
        }
        Ok(_) => replace_file_atomically(&temporary, &destination).map_err(Into::into),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(&temporary, &destination).map_err(Into::into)
        }
        Err(error) => Err(error.into()),
    }
}

fn remove_stale_temporary(data_dir: &Path) -> Result<(), BootstrapResumeError> {
    let path = data_dir.join(TEMPORARY_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(BootstrapResumeError::Malformed)
        }
        Ok(_) => {
            fs::remove_file(path)?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn encode_binding(binding: BootstrapResumeBinding) -> [u8; RECORD_BYTES] {
    let mut bytes = [0_u8; RECORD_BYTES];
    bytes[..MAGIC.len()].copy_from_slice(MAGIC);
    let checkpoint_offset = MAGIC.len();
    let package_offset = checkpoint_offset + 48;
    let checksum_offset = package_offset + 48;
    bytes[checkpoint_offset..package_offset].copy_from_slice(binding.checkpoint_id.as_bytes());
    bytes[package_offset..checksum_offset].copy_from_slice(binding.package_id.as_bytes());
    let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..checksum_offset]]);
    bytes[checksum_offset..].copy_from_slice(checksum.as_bytes());
    bytes
}

fn decode_binding(bytes: &[u8]) -> Result<BootstrapResumeBinding, BootstrapResumeError> {
    if bytes.len() != RECORD_BYTES || !bytes.starts_with(MAGIC) {
        return Err(BootstrapResumeError::CorruptBinding);
    }
    let checkpoint_offset = MAGIC.len();
    let package_offset = checkpoint_offset + 48;
    let checksum_offset = package_offset + 48;
    let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..checksum_offset]]);
    if checksum.as_bytes() != &bytes[checksum_offset..] {
        return Err(BootstrapResumeError::CorruptBinding);
    }
    BootstrapResumeBinding::new(
        Hash384(
            bytes[checkpoint_offset..package_offset]
                .try_into()
                .map_err(|_| BootstrapResumeError::CorruptBinding)?,
        ),
        Hash384(
            bytes[package_offset..checksum_offset]
                .try_into()
                .map_err(|_| BootstrapResumeError::CorruptBinding)?,
        ),
    )
}

#[cfg(test)]
mod tests;
