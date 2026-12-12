//! A private rebuildable cache is never a wallet, journal, or source of monetary authority.
use super::AccountError;
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

mod cleanup;
mod retained;
const NAMESPACE: &str = "tenrai-public-coins-v1";
const MAINTENANCE: &str = ".maintenance.lock";
const OWNER: &str = "owner.lock";
const DATABASE: &str = "coins.sqlite";
const MAGIC: &[u8] = b"Tenrai public coin cache v1\n";

pub(super) struct OwnedCache {
    root: PathBuf,
    session: PathBuf,
    database: PathBuf,
    // Physical ownership follows the SQLite connection, including every error path.
    lease: Option<File>,
    retained: bool,
}

impl OwnedCache {
    pub fn create() -> Result<Self, AccountError> {
        let base = selected_base()?;
        Self::create_in(&base).map_err(AccountError::from)
    }

    fn create_in(base: &Path) -> io::Result<Self> {
        let root = managed_root(base)?;
        let _maintenance = maintenance_for_create(&root)?;
        cleanup::collect(&root)?;
        cleanup::ensure_capacity(&root)?;
        let mut nonce = [0; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| io::Error::other("coin cache randomness is unavailable"))?;
        let name = hex::encode(nonce);
        let session = root.join(&name);
        tenrai_platform::create_private_directory(&session)?;
        let mut backing = Self {
            database: session.join(DATABASE),
            root,
            session,
            lease: None,
            retained: false,
        };
        let mut lease = tenrai_platform::create_private_file(&backing.session.join(OWNER))?;
        lease.try_lock().map_err(io::Error::from)?;
        lease.write_all(MAGIC)?;
        lease.write_all(name.as_bytes())?;
        lease.sync_all()?;
        backing.lease = Some(lease);
        // SQLite opens the already private regular file instead of creating a public one.
        let file = tenrai_platform::create_private_file(&backing.database)?;
        file.sync_all()?;
        drop(file);
        Ok(backing)
    }

    pub fn database(&self) -> &Path {
        &self.database
    }

    pub fn directory(&self) -> &Path {
        &self.session
    }

    pub fn journal_path(&self) -> PathBuf {
        self.session.join(format!("{DATABASE}-journal"))
    }
}

impl Drop for OwnedCache {
    fn drop(&mut self) {
        if self.retained {
            return;
        }
        // A busy maintenance process will collect this now-unowned cache on a later open.
        let Ok(_maintenance) = maintenance(&self.root) else {
            return;
        };
        drop(self.lease.take());
        let _ = cleanup::remove_session(&self.root, &self.session);
    }
}

fn managed_root(base: &Path) -> io::Result<PathBuf> {
    if !base.is_absolute() || !base.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "coin cache directory must be an existing absolute directory",
        ));
    }
    let base = fs::canonicalize(base)?;
    let root = base.join(NAMESPACE);
    match tenrai_platform::create_private_directory(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    validate_initializing_root(&root)?;
    let canonical = fs::canonicalize(&root)?;
    if canonical.parent() != Some(base.as_path()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "coin cache root left its selected parent",
        ));
    }
    Ok(canonical)
}

fn validate_initializing_root(root: &Path) -> io::Result<()> {
    let started = std::time::Instant::now();
    loop {
        match tenrai_platform::validate_private_directory(root) {
            Ok(()) => return Ok(()),
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && started.elapsed() < std::time::Duration::from_secs(15) =>
            {
                // Another creator may be installing the owner-only Windows ACL.
                // Retry validation and leave any existing directory intact.
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

// Creation may wait for local maintenance. Drop must stay nonblocking
// because error unwinding can call it while creation holds the lock.
fn maintenance_for_create(root: &Path) -> io::Result<File> {
    let started = std::time::Instant::now();
    loop {
        match maintenance(root) {
            Ok(file) => return Ok(file),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied
                ) =>
            {
                if started.elapsed() >= std::time::Duration::from_secs(15) {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "public coin cache maintenance could not be acquired within 15 seconds: {error}"
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn maintenance(root: &Path) -> io::Result<File> {
    tenrai_platform::validate_private_directory(root)?;
    let path = root.join(MAINTENANCE);
    let file = match tenrai_platform::create_private_file(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            reject_link(&path)?;
            let file = tenrai_platform::open_private_read_file(&path)?;
            tenrai_platform::validate_private_file(&file)?;
            if file.metadata()?.len() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "coin cache maintenance file has unexpected content",
                ));
            }
            file
        }
        Err(error) => return Err(error),
    };
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

fn reject_link(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "coin cache entries must not be links or reparse points",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn is_reparse(_: &fs::Metadata) -> bool {
    false
}

fn selected_base() -> Result<PathBuf, AccountError> {
    if let Some(explicit) = std::env::var_os("TENRAI_WALLET_COIN_CACHE_DIRECTORY") {
        let path = PathBuf::from(explicit);
        if path.is_absolute() && path.is_dir() {
            return Ok(path);
        }
        return Err(AccountError::InventoryDisk);
    }
    let path = default_base().ok_or(AccountError::InventoryDisk)?;
    if !path.is_absolute() {
        return Err(AccountError::InventoryDisk);
    }
    fs::create_dir_all(&path)?;
    Ok(path)
}

#[cfg(windows)]
fn default_base() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}
#[cfg(target_os = "macos")]
fn default_base() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|path| PathBuf::from(path).join("Library/Caches"))
}
#[cfg(all(unix, not(target_os = "macos")))]
fn default_base() -> Option<PathBuf> {
    match std::env::var_os("XDG_CACHE_HOME") {
        Some(path) if Path::new(&path).is_absolute() => Some(PathBuf::from(path)),
        Some(_) => None,
        None => std::env::var_os("HOME").map(|path| PathBuf::from(path).join(".cache")),
    }
}
#[cfg(not(any(unix, windows)))]
fn default_base() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests;
