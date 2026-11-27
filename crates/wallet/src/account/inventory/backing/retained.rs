//! Stable caches never enter the disposable 32-hex namespace or its orphan collector.
use super::*;
use tenrai_primitives::Hash384;

const RETAINED_NAMESPACE: &str = "tenrai-retained-public-coins-v1";
const RETAINED_MAGIC: &[u8] = b"Tenrai retained public coin cache v1\n";
const ALLOWED: [&str; 3] = [OWNER, DATABASE, "coins.sqlite-journal"];

impl OwnedCache {
    pub fn retained(scope: Hash384) -> Result<Self, AccountError> {
        Self::retained_in(&selected_base()?, scope).map_err(AccountError::from)
    }

    pub(in crate::account) fn retained_in(base: &Path, scope: Hash384) -> io::Result<Self> {
        if !base.is_absolute() || !base.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache parent must be an existing absolute directory",
            ));
        }
        let base = fs::canonicalize(base)?;
        let root = base.join(RETAINED_NAMESPACE);
        match tenrai_platform::create_private_directory(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        validate_initializing_root(&root)?;
        if fs::canonicalize(&root)?.parent() != Some(base.as_path()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained cache root escaped its parent",
            ));
        }
        let _maintenance = maintenance_for_create(&root)?;
        let name = scope.to_hex();
        let session = root.join(&name);
        if !session.exists() {
            cleanup::ensure_capacity(&root)?;
        }
        match tenrai_platform::create_private_directory(&session) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        };
        reject_link(&session)?;
        tenrai_platform::validate_private_directory(&session)?;
        if fs::canonicalize(&session)?.parent() != Some(root.as_path()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained cache escaped its root",
            ));
        }
        validate_children(&session)?;
        let owner = session.join(OWNER);
        let mut expected = RETAINED_MAGIC.to_vec();
        expected.extend_from_slice(name.as_bytes());
        if !owner.exists() && fs::read_dir(&session)?.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing cache has no ownership marker",
            ));
        }
        let (mut lease, new_owner) = match tenrai_platform::create_private_file(&owner) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                reject_link(&owner)?;
                (tenrai_platform::open_private_read_file(&owner)?, false)
            }
            Err(error) => return Err(error),
        };
        tenrai_platform::validate_private_file(&lease)?;
        tenrai_platform::validate_single_link_file(&lease)?;
        lease.try_lock().map_err(io::Error::from)?;
        let length = usize::try_from(lease.metadata()?.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid owner marker length")
        })?;
        if length == 0 && new_owner {
            lease.write_all(&expected)?;
            lease.sync_all()?;
        } else {
            if length > expected.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid retained ownership marker",
                ));
            }
            let mut actual = vec![0; length];
            lease.read_exact(&mut actual)?;
            if actual != expected
                && expected.starts_with(&actual)
                && !session.join(DATABASE).exists()
            {
                // An interrupted creator may leave a partial marker.
                // Serialize recreation and preserve the database and other entries.
                drop(lease);
                fs::remove_file(&owner)?;
                lease = tenrai_platform::create_private_file(&owner)?;
                lease.try_lock().map_err(io::Error::from)?;
                lease.write_all(&expected)?;
                lease.sync_all()?;
            } else if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "foreign retained ownership marker",
                ));
            }
        }
        let database = session.join(DATABASE);
        if !database.exists() {
            tenrai_platform::create_private_file(&database)?.sync_all()?;
        }
        validate_children(&session)?;
        Ok(Self {
            root,
            session,
            database,
            lease: Some(lease),
            retained: true,
        })
    }

    /// Only our exact privately owned cache files may be rebuilt; unrelated children stop recovery.
    pub(in super::super) fn reset_retained(&self) -> io::Result<()> {
        if !self.retained || self.lease.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retained cache ownership is required",
            ));
        }
        validate_children(&self.session)?;
        for name in [DATABASE, "coins.sqlite-journal"] {
            let path = self.session.join(name);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        tenrai_platform::create_private_file(&self.database)?.sync_all()?;
        Ok(())
    }

    pub(in super::super) fn prepare_retained_journal(&self) -> io::Result<()> {
        validate_children(&self.session)?;
        let path = self.session.join("coins.sqlite-journal");
        match tenrai_platform::create_private_file(&path) {
            Ok(file) => file.sync_all(),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = tenrai_platform::open_private_read_file(&path)?;
                tenrai_platform::validate_private_file(&file)
            }
            Err(error) => Err(error),
        }
    }
}

fn validate_children(directory: &Path) -> io::Result<()> {
    tenrai_platform::validate_private_directory(directory)?;
    for entry in fs::read_dir(directory)?.take(ALLOWED.len() + 1) {
        let entry = entry?;
        if !ALLOWED.iter().any(|name| entry.file_name() == *name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained cache contains unrelated files",
            ));
        }
        reject_link(&entry.path())?;
        let file = tenrai_platform::open_private_read_file(&entry.path())?;
        tenrai_platform::validate_private_file(&file)?;
        tenrai_platform::validate_single_link_file(&file)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
