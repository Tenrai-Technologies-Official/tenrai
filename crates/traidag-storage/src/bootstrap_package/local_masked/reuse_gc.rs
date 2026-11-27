use super::*;

const MARKER: &str = "reuse-complete.bin";
const TEMPORARY: &str = ".reuse-complete.part";
const CONTEXT: &[u8] = b"tenrai/local-bootstrap-package/reuse-gc/v1";
const COMPLETE: &[u8] = b"TRAI_LOCAL_BOOTSTRAP_REUSE_COMPLETE_V1";
const MAXIMUM_MARKER: u64 = 1024;

pub(super) fn complete_cleanup(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<(), LocalMaskedBootstrapBundlePackageStagingError> {
    if !local_owner_matches(root, key)? {
        return Err(LocalMaskedBootstrapBundlePackageError::Mode.into());
    }
    let temporary = root.join(TEMPORARY);
    match fs::symlink_metadata(&temporary) {
        Ok(found) if found.file_type().is_symlink() || !found.is_file() => {
            return Err(BootstrapBundlePackageError::PathEscape.into());
        }
        Ok(_) => fs::remove_file(&temporary).map_err(BootstrapBundlePackageError::from)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
    }
    let bytes = key
        .mask()
        .frame(CONTEXT, COMPLETE)
        .map_err(|_| LocalMaskedBootstrapBundlePackageError::Frame)?;
    write_new_file(root, &temporary, &bytes)?;
    // WRITE_THROUGH on Windows; source files are no longer needed even if cleanup crashes.
    tenrai_platform::install_file_atomically(&temporary, &root.join(MARKER))
        .map_err(BootstrapBundlePackageError::from)?;
    resume_cleanup(root, key)?;
    Ok(())
}

/// A key-authenticated completion record remains usable after old metadata was removed.
/// A completely empty predecessor is safe to remove without asserting ownership of files.
pub(super) fn resume_cleanup(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<bool, LocalMaskedBootstrapBundlePackageStagingError> {
    let root = canonical_package_root(root)?;
    if fs::read_dir(&root)
        .map_err(BootstrapBundlePackageError::from)?
        .next()
        .is_none()
    {
        fs::remove_dir(&root).map_err(BootstrapBundlePackageError::from)?;
        return Ok(true);
    }
    let marker = root.join(MARKER);
    match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let temporary = root.join(TEMPORARY);
            match fs::symlink_metadata(&temporary) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
                Ok(found) => {
                    if found.file_type().is_symlink()
                        || !found.is_file()
                        || !local_owner_matches(&root, key)?
                    {
                        return Err(BootstrapBundlePackageError::PathEscape.into());
                    }
                    // Without a durable completion record, the old metadata is still live.
                    // Remove only the authenticated owner's temporary file.
                    fs::remove_file(temporary).map_err(BootstrapBundlePackageError::from)?;
                }
            }
            return Ok(false);
        }
        Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
        Ok(_) => {}
    }
    let mut budget = PackageBudget::new(MAXIMUM_MARKER);
    let bytes = read_file(&root, &marker, MAXIMUM_MARKER, &mut budget)?;
    let plain = key
        .mask()
        .unframe(CONTEXT, &bytes)
        .map_err(|_| LocalMaskedBootstrapBundlePackageError::Authentication)?;
    if plain.as_slice() != COMPLETE {
        return Err(LocalMaskedBootstrapBundlePackageError::Frame.into());
    }
    for entry in fs::read_dir(&root).map_err(BootstrapBundlePackageError::from)? {
        let entry = entry.map_err(BootstrapBundlePackageError::from)?;
        let name = entry.file_name();
        if name == MARKER {
            continue;
        }
        let path = entry.path();
        let found = fs::symlink_metadata(&path).map_err(BootstrapBundlePackageError::from)?;
        if found.file_type().is_symlink() {
            return Err(BootstrapBundlePackageError::PathEscape.into());
        }
        if name == BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY {
            if !found.is_dir() {
                return Err(BootstrapBundlePackageError::NotDirectory.into());
            }
            for segment in fs::read_dir(&path).map_err(BootstrapBundlePackageError::from)? {
                let segment = segment.map_err(BootstrapBundlePackageError::from)?.path();
                let found =
                    fs::symlink_metadata(&segment).map_err(BootstrapBundlePackageError::from)?;
                if found.file_type().is_symlink() || !found.is_file() {
                    return Err(BootstrapBundlePackageError::PathEscape.into());
                }
                fs::remove_file(segment).map_err(BootstrapBundlePackageError::from)?;
            }
            fs::remove_dir(&path).map_err(BootstrapBundlePackageError::from)?;
        } else {
            if ![
                LOCAL_MASK_OWNER_FILE,
                LOCAL_MASK_MODE_FILE,
                LOCAL_MASK_MANIFEST_FILE,
                LOCAL_MASK_CONTINUATION_FILE,
                BOOTSTRAP_PACKAGE_READY_FILE,
                TEMPORARY,
            ]
            .iter()
            .any(|allowed| name == *allowed)
            {
                return Err(BootstrapBundlePackageError::UnexpectedEntry.into());
            }
            if !found.is_file() {
                return Err(BootstrapBundlePackageError::NonRegularFile.into());
            }
            fs::remove_file(path).map_err(BootstrapBundlePackageError::from)?;
        }
    }
    super::super::layout::sync_directory(&root)?;
    fs::remove_file(marker).map_err(BootstrapBundlePackageError::from)?;
    fs::remove_dir(&root).map_err(BootstrapBundlePackageError::from)?;
    if let Some(parent) = root.parent() {
        super::super::layout::sync_directory(parent)?;
    }
    Ok(true)
}

#[cfg(test)]
#[path = "reuse_gc/tests.rs"]
mod tests;
