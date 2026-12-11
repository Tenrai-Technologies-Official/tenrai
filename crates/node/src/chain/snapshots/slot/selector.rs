use super::*;

pub(super) fn map_selector_read_error(error: io::Error) -> SnapshotSlotError {
    if error.kind() == io::ErrorKind::InvalidData {
        SnapshotSlotError::SelectorMalformed
    } else {
        SnapshotSlotError::Io(error)
    }
}

pub(super) fn map_retirement_read_error(error: io::Error) -> SnapshotSlotError {
    if error.kind() == io::ErrorKind::InvalidData {
        SnapshotSlotError::RetirementMalformed
    } else {
        SnapshotSlotError::Io(error)
    }
}

pub(super) fn map_recovery_journal_error(error: RecoveryJournalError) -> SnapshotSlotError {
    match error {
        RecoveryJournalError::Malformed => SnapshotSlotError::RecoveryJournalMalformed,
        RecoveryJournalError::Checksum => SnapshotSlotError::RecoveryJournalChecksum,
        RecoveryJournalError::Genesis => SnapshotSlotError::RecoveryJournalGenesis,
        RecoveryJournalError::Io(error) => SnapshotSlotError::Io(error),
    }
}

pub(super) fn read_fixed_regular_file<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != N as u64 {
        return Err(invalid_data("expected a fixed-size regular file"));
    }

    let mut file = OpenOptions::new().read(true).open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != N as u64 {
        return Err(invalid_data("opened file does not have the expected size"));
    }

    let mut bytes = [0_u8; N];
    file.read_exact(&mut bytes)?;
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(invalid_data("fixed-size file has trailing data"));
    }
    Ok(bytes)
}

pub(super) fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn require_no_reset_in_progress(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    let path = reset_marker_path(data_dir);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::ResetMarkerMalformed)
        }
        Ok(_) => {
            validate_reset_marker(&path)?;
            Err(SnapshotSlotError::ResetInProgress)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn begin_or_resume_reset(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    let marker = reset_marker_path(data_dir);
    match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(SnapshotSlotError::ResetMarkerMalformed);
        }
        Ok(_) => validate_reset_marker(&marker)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            remove_reset_marker_temporary(data_dir)?;
            let temporary = reset_marker_temporary_path(data_dir);
            write_reset_marker(&temporary)?;
            install_file_atomically(&temporary, &marker)?;
        }
        Err(error) => return Err(error.into()),
    }
    remove_reset_marker_temporary(data_dir)
}

fn validate_reset_marker(path: &Path) -> Result<(), SnapshotSlotError> {
    let bytes = read_fixed_regular_file(path).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            SnapshotSlotError::ResetMarkerMalformed
        } else {
            SnapshotSlotError::Io(error)
        }
    })?;
    if bytes != *RESET_MARKER_BYTES {
        return Err(SnapshotSlotError::ResetMarkerMalformed);
    }
    Ok(())
}

fn write_reset_marker(path: &Path) -> Result<(), SnapshotSlotError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(RESET_MARKER_BYTES)?;
    file.sync_all()?;
    Ok(())
}

fn remove_reset_marker_temporary(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    let temporary = reset_marker_temporary_path(data_dir);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::ResetMarkerMalformed)
        }
        Ok(_) => {
            fs::remove_file(&temporary)?;
            sync_directory(data_dir)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn clear_reset_marker(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    let marker = reset_marker_path(data_dir);
    validate_reset_marker(&marker)?;
    match fs::remove_file(marker) {
        Ok(()) => sync_directory(data_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn validate_optional_regular_file(path: &Path) -> Result<(), SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn validate_optional_database_directory(path: &Path) -> Result<(), SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => validate_directory_tree(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn validate_optional_slots_directory(path: &Path) -> Result<(), SnapshotSlotError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::ResetTargetType);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if !is_slot_directory_name(&entry.file_name()) {
            return Err(SnapshotSlotError::SlotContents);
        }
        validate_directory_tree(&entry.path())?;
    }
    Ok(())
}

fn is_slot_directory_name(name: &std::ffi::OsStr) -> bool {
    slot_of_directory_entry(name).is_some()
}

/// The slot a directory in the slot root belongs to: its store, or an export checkpoint of it.
pub(super) fn slot_of_directory_entry(name: &std::ffi::OsStr) -> Option<[u8; SLOT_ID_BYTES]> {
    slot_id_from_directory_name(name).or_else(|| {
        let store = tenrai_traidag_storage::export_checkpoint_store_name(name.to_str()?)?;
        slot_id_from_directory_name(std::ffi::OsStr::new(store))
    })
}

pub(super) fn slot_id_from_directory_name(name: &std::ffi::OsStr) -> Option<[u8; SLOT_ID_BYTES]> {
    let hex_id = name.to_str()?.strip_prefix("snapshot-")?;
    if hex_id.len() != SLOT_ID_BYTES * 2
        || !hex_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut id = [0_u8; SLOT_ID_BYTES];
    hex::decode_to_slice(hex_id, &mut id).ok()?;
    (id != [0; SLOT_ID_BYTES]).then_some(id)
}

pub(super) fn validate_directory_tree(path: &Path) -> Result<(), SnapshotSlotError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::ResetTargetType);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child)?;
        if metadata.file_type().is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
            return Err(SnapshotSlotError::ResetTargetType);
        }
        if metadata.is_dir() {
            validate_directory_tree(&child)?;
        }
    }
    Ok(())
}

pub(super) fn remove_optional_regular_file(
    path: &Path,
    deleted: &mut Vec<PathBuf>,
) -> Result<(), SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => {
            fs::remove_file(path)?;
            sync_parent_directory(path)?;
            deleted.push(path.to_path_buf());
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn remove_optional_directory_tree(
    path: &Path,
    deleted: &mut Vec<PathBuf>,
) -> Result<(), SnapshotSlotError> {
    if remove_optional_owned_directory(path)? {
        deleted.push(path.to_path_buf());
    }
    Ok(())
}

pub(super) fn remove_optional_owned_directory(path: &Path) -> Result<bool, SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => {
            remove_directory_tree(path)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn remove_optional_slots_directory(
    path: &Path,
    deleted: &mut Vec<PathBuf>,
) -> Result<(), SnapshotSlotError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::ResetTargetType);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if !is_slot_directory_name(&entry.file_name()) {
            return Err(SnapshotSlotError::SlotContents);
        }
        remove_directory_tree(&entry.path())?;
    }
    fs::remove_dir(path)?;
    sync_parent_directory(path)?;
    deleted.push(path.to_path_buf());
    Ok(())
}

pub(super) fn remove_reserved_slot(
    data_dir: &Path,
    id: [u8; SLOT_ID_BYTES],
) -> Result<(), SnapshotSlotError> {
    if recovery_journal::read(data_dir)
        .map_err(map_recovery_journal_error)?
        .is_some_and(|journal| journal.slot_id() == id)
    {
        return Ok(());
    }
    let root = slots_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(SnapshotSlotError::SlotType);
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }

    let slot = RecoveredSlot::database_path_for_id(data_dir, id);
    match fs::symlink_metadata(&slot) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::SlotType)
        }
        Ok(_) => remove_directory_tree(&slot),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn remove_unselected_staged_slot(
    data_dir: &Path,
    id: [u8; SLOT_ID_BYTES],
) -> Result<(), SnapshotSlotError> {
    if active_slot_id(data_dir)? == Some(id) {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }
    let root = slots_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(SnapshotSlotError::SlotType);
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }

    let slot = RecoveredSlot::database_path_for_id(data_dir, id);
    match fs::symlink_metadata(&slot) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::SlotType)
        }
        Ok(_) => remove_directory_tree(&slot),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn remove_directory_tree(path: &Path) -> Result<(), SnapshotSlotError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::ResetTargetType);
    }
    fs::remove_dir_all(path)?;
    sync_parent_directory(path)
}

pub(super) fn sync_parent_directory(path: &Path) -> Result<(), SnapshotSlotError> {
    let parent = path.parent().ok_or_else(|| {
        SnapshotSlotError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "storage path has no parent directory",
        ))
    })?;
    sync_directory(parent)
}

#[cfg(unix)]
pub(super) fn sync_recovered_slot_before_publish(
    data_dir: &Path,
    slot: RecoveredSlot,
) -> Result<(), SnapshotSlotError> {
    sync_directory(&slot.database_path(data_dir))?;
    sync_directory(&slots_root(data_dir))?;
    sync_directory(data_dir)
}

#[cfg(not(unix))]
pub(super) fn sync_recovered_slot_before_publish(
    _: &Path,
    _: RecoveredSlot,
) -> Result<(), SnapshotSlotError> {
    // Rust's portable filesystem API exposes no directory fsync on this target.
    // Use the platform's atomic replacement primitive here.
    // Directory metadata durability depends on the platform.
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_directory(path: &Path) -> Result<(), SnapshotSlotError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn sync_directory(_: &Path) -> Result<(), SnapshotSlotError> {
    Ok(())
}

pub(super) fn require_directory(path: &Path) -> Result<(), SnapshotSlotError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            SnapshotSlotError::SlotUnavailable
        } else {
            SnapshotSlotError::Io(error)
        }
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::SlotType);
    }
    Ok(())
}

pub(super) fn is_lock_contention(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied
    )
}

pub(super) fn write(target: &mut [u8], offset: &mut usize, value: &[u8]) {
    let end = offset
        .checked_add(value.len())
        .expect("fixed active-slot record length");
    target[*offset..end].copy_from_slice(value);
    *offset = end;
}

pub(super) fn take<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], SnapshotSlotError> {
    let end = offset
        .checked_add(N)
        .ok_or(SnapshotSlotError::SelectorMalformed)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(SnapshotSlotError::SelectorMalformed)?
        .try_into()
        .map_err(|_| SnapshotSlotError::SelectorMalformed)?;
    *offset = end;
    Ok(value)
}
