//! Bounded, nonrecursive collection of positively identified, unlocked disposable caches.
use super::*;

const MAX_ENTRIES: usize = 1024;
const FILES: [&str; 5] = [
    OWNER,
    DATABASE,
    "coins.sqlite-journal",
    "coins.sqlite-wal",
    "coins.sqlite-shm",
];

pub(super) fn collect(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)?.take(MAX_ENTRIES) {
        let entry = entry?;
        if valid_name(&entry.file_name()) {
            // An unknown, damaged, externally modified or actively owned directory is preserved.
            let _ = remove_session(root, &entry.path());
        }
    }
    Ok(())
}

pub(super) fn remove_session(root: &Path, session: &Path) -> io::Result<()> {
    if session.parent() != Some(root)
        || !session.file_name().is_some_and(valid_name)
        || fs::canonicalize(root)? != root
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "coin cache cleanup escaped its managed root",
        ));
    }
    tenrai_platform::validate_private_directory(root)?;
    reject_link(session)?;
    tenrai_platform::validate_private_directory(session)?;
    if fs::canonicalize(session)?.parent() != Some(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "coin cache session left its managed root",
        ));
    }
    let mut names = Vec::with_capacity(FILES.len());
    for entry in fs::read_dir(session)?.take(FILES.len() + 1) {
        let entry = entry?;
        let name = entry.file_name();
        if !FILES.iter().any(|allowed| name == *allowed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "coin cache session contains unrelated data",
            ));
        }
        reject_link(&entry.path())?;
        if !entry.file_type()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cache child is not a file",
            ));
        }
        names.push(name);
    }
    if names.is_empty() {
        return fs::remove_dir(session);
    }
    let owner = session.join(OWNER);
    let mut lease = tenrai_platform::open_private_read_file(&owner)?;
    tenrai_platform::validate_private_file(&lease)?;
    lease.try_lock().map_err(io::Error::from)?;
    let name = session
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid coin cache session name",
            )
        })?;
    let mut expected = MAGIC.to_vec();
    expected.extend_from_slice(name.as_bytes());
    let length = usize::try_from(lease.metadata()?.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid cache marker length"))?;
    if length > expected.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cache marker",
        ));
    }
    let mut actual = vec![0; length];
    lease.read_exact(&mut actual)?;
    let complete = actual == expected;
    let partial_empty = names.len() == 1 && names[0] == OWNER && expected.starts_with(&actual);
    if !complete && !partial_empty {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized cache marker",
        ));
    }
    // Maintenance is still held by the caller; release the Windows handle before unlinking.
    drop(lease);
    for name in names.iter().filter(|name| *name != OWNER) {
        fs::remove_file(session.join(name))?;
    }
    fs::remove_file(owner)?;
    fs::remove_dir(session)
}

pub(super) fn valid_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        name.len() == 32
            && name
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Every admitted cache fits inside the next bounded collection pass. Unknown entries are preserved.
pub(super) fn ensure_capacity(root: &Path) -> io::Result<()> {
    let mut entries = fs::read_dir(root)?;
    for _ in 0..MAX_ENTRIES {
        match entries.next() {
            None => return Ok(()),
            Some(entry) => {
                entry?;
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "public coin cache namespace reached 1024 entries; remove unrelated cache-directory entries or choose TENRAI_WALLET_COIN_CACHE_DIRECTORY on another protected directory",
    ))
}
