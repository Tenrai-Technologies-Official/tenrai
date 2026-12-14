use super::*;

const PACKAGE_RETURN_FILE: &str = "traidag.package-return";
const PACKAGE_RETURN_TEMPORARY_FILE: &str = ".traidag.package-return.tmp";
const PACKAGE_RETURN_MAGIC: &[u8; 22] = b"TRAI_PACKAGE_RETURN_V1";
const PACKAGE_RETURN_BYTES: usize = PACKAGE_RETURN_MAGIC.len() + SLOT_ID_BYTES;

/// The note and its temporary file, for a database reset.
pub(super) fn package_return_paths(data_dir: &Path) -> [PathBuf; 2] {
    [
        data_dir.join(PACKAGE_RETURN_FILE),
        data_dir.join(PACKAGE_RETURN_TEMPORARY_FILE),
    ]
}

/// Moves a checked download from its download folder into the slot that installs it. A note in
/// the data directory names the slot first, so until a journal owns the slot, a crash or a failed
/// install hands the package back instead of losing it with the slot. A package from anywhere
/// else moves without the note.
pub(in crate::chain) fn move_package_into_slot(
    data_dir: &Path,
    slot: &Path,
    package: &Path,
) -> Result<(), SnapshotSlotError> {
    require_directory(&slots_root(data_dir))?;
    require_directory(slot)?;
    let destination = slot.join(crate::chain::bootstrap::IMPORTED_PACKAGE);
    if comes_from_the_download_folder(data_dir, package)? {
        let id = slot
            .file_name()
            .and_then(slot_of_directory_entry)
            .filter(|id| RecoveredSlot::database_path_for_id(data_dir, *id) == slot)
            .ok_or(SnapshotSlotError::SlotUnavailable)?;
        if let Some(other) = read_package_return(data_dir)?
            && other != id
        {
            tracing::warn!(
                "an older checked snapshot package that could not go back stays in {} only until that slot is reclaimed",
                RecoveredSlot::database_path_for_id(data_dir, other).display()
            );
        }
        write_package_return(data_dir, id)?;
        tenrai_traidag_storage::crash_point("package-noted");
    }
    tenrai_platform::install_directory_durably(package, &destination)?;
    tenrai_traidag_storage::crash_point("package-moved");
    Ok(())
}

/// The journal owns the slot now, and with it the package.
pub(in crate::chain) fn settle_package_return(
    data_dir: &Path,
    id: [u8; SLOT_ID_BYTES],
) -> Result<(), SnapshotSlotError> {
    if read_package_return(data_dir)? == Some(id) {
        clear_package_return(data_dir)?;
    }
    Ok(())
}

/// Hands a checked download back to its download folder from the slot the note names, as a crash
/// or a failed install left it, so the next start checks it again instead of downloading it. A
/// reset, a store retirement, an active slot or a journal decides about the slots instead, and
/// nothing is ever overwritten. Returns whether a package went back.
pub(in crate::chain) fn return_moved_package(data_dir: &Path) -> Result<bool, SnapshotSlotError> {
    let Some(id) = read_package_return(data_dir)? else {
        return Ok(false);
    };
    match require_no_reset_in_progress(data_dir) {
        Ok(()) => {}
        Err(SnapshotSlotError::ResetInProgress) => return Ok(false),
        Err(error) => return Err(error),
    }
    let journal = recovery_journal::read(data_dir)
        .map_err(map_recovery_journal_error)?
        .map(RecoveryJournal::slot_id);
    if journal == Some(id) || active_slot_id(data_dir)? == Some(id) {
        clear_package_return(data_dir)?;
        return Ok(false);
    }
    if journal.is_some() || read_store_retirement_unchecked(data_dir)?.is_some() {
        return Ok(false);
    }
    let slot = RecoveredSlot::database_path_for_id(data_dir, id);
    match fs::symlink_metadata(&slot) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            clear_package_return(data_dir)?;
            return Ok(false);
        }
        Err(error) => return Err(error.into()),
    }
    require_directory(&slots_root(data_dir))?;
    require_directory(&slot)?;
    let package = slot.join(crate::chain::bootstrap::IMPORTED_PACKAGE);
    match fs::symlink_metadata(&package) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => return Err(SnapshotSlotError::SlotContents),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            clear_package_return(data_dir)?;
            return Ok(false);
        }
        Err(error) => return Err(error.into()),
    }
    let home = data_dir.join(crate::chain::bootstrap::SNAPSHOT_DOWNLOAD_DIRECTORY);
    match fs::symlink_metadata(&home) {
        Ok(_) => {
            tracing::warn!(
                "{} is taken, so the checked snapshot package stays in {} until one of them is removed",
                home.display(),
                package.display()
            );
            return Ok(false);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    tenrai_traidag_storage::crash_point("package-returning");
    tenrai_platform::install_directory_durably(&package, &home)?;
    tenrai_traidag_storage::crash_point("package-returned");
    clear_package_return(data_dir)?;
    tracing::info!(
        "the checked snapshot package went back to {}; the next start checks it again instead of downloading it",
        home.display()
    );
    Ok(true)
}

fn comes_from_the_download_folder(
    data_dir: &Path,
    package: &Path,
) -> Result<bool, SnapshotSlotError> {
    let home = data_dir.join(crate::chain::bootstrap::SNAPSHOT_DOWNLOAD_DIRECTORY);
    match (fs::canonicalize(package), fs::canonicalize(&home)) {
        (Ok(package), Ok(home)) => Ok(package == home),
        (Err(error), _) => Err(error.into()),
        (_, Err(error)) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        (_, Err(error)) => Err(error.into()),
    }
}

/// The slot a note names; the reclaim of inactive slots spares it.
pub(super) fn read_package_return(
    data_dir: &Path,
) -> Result<Option<[u8; SLOT_ID_BYTES]>, SnapshotSlotError> {
    let path = data_dir.join(PACKAGE_RETURN_FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let bytes = read_fixed_regular_file::<PACKAGE_RETURN_BYTES>(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            SnapshotSlotError::PackageReturnMalformed
        } else {
            SnapshotSlotError::Io(error)
        }
    })?;
    let (magic, id) = bytes.split_at(PACKAGE_RETURN_MAGIC.len());
    let id: [u8; SLOT_ID_BYTES] = id
        .try_into()
        .map_err(|_| SnapshotSlotError::PackageReturnMalformed)?;
    if magic != PACKAGE_RETURN_MAGIC || id == [0; SLOT_ID_BYTES] {
        return Err(SnapshotSlotError::PackageReturnMalformed);
    }
    Ok(Some(id))
}

fn write_package_return(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) -> Result<(), SnapshotSlotError> {
    let temporary = data_dir.join(PACKAGE_RETURN_TEMPORARY_FILE);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(SnapshotSlotError::PackageReturnMalformed);
        }
        Ok(_) => fs::remove_file(&temporary)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut bytes = [0_u8; PACKAGE_RETURN_BYTES];
    bytes[..PACKAGE_RETURN_MAGIC.len()].copy_from_slice(PACKAGE_RETURN_MAGIC);
    bytes[PACKAGE_RETURN_MAGIC.len()..].copy_from_slice(&id);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    let path = data_dir.join(PACKAGE_RETURN_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::PackageReturnMalformed)
        }
        Ok(_) => Ok(replace_file_atomically(&temporary, &path)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(install_file_atomically(&temporary, &path)?)
        }
        Err(error) => Err(error.into()),
    }
}

fn clear_package_return(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    match fs::remove_file(data_dir.join(PACKAGE_RETURN_FILE)) {
        Ok(()) => sync_directory(data_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
