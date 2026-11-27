//! Convert paths to the Windows extended namespace at the RocksDB C ABI.
//! Callers keep their original paths for ownership and cleanup.

use std::{borrow::Cow, io, path::Path};

pub(super) fn existing(path: &Path) -> io::Result<Cow<'_, Path>> {
    #[cfg(windows)]
    {
        let path = std::fs::canonicalize(path)?;
        if path.to_str().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the native database path cannot be represented as UTF-8",
            ));
        }
        Ok(Cow::Owned(path))
    }
    #[cfg(not(windows))]
    {
        Ok(Cow::Borrowed(path))
    }
}

pub(super) fn for_open(path: &Path) -> io::Result<Cow<'_, Path>> {
    #[cfg(windows)]
    std::fs::create_dir_all(path)?;
    existing(path)
}

#[cfg(all(test, windows))]
#[path = "tests/database_path.rs"]
mod tests;
