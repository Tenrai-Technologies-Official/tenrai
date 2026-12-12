//! Direct I/O policy for RocksDB flushes and compactions.

use std::path::Path;
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackgroundIo {
    /// Prefer direct I/O on Linux.
    #[default]
    Auto,
    /// Request direct I/O on supported file systems.
    Direct,
    Buffered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackgroundWrites {
    Direct,
    Buffered,
    /// Buffered fallback after an unsuccessful direct I/O probe.
    Refused,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BackgroundIoError {
    #[error("the flush and compaction writes are set already")]
    AlreadySet,
    #[error("a store opened before the flush and compaction writes were set")]
    StoreOpened,
}

const DIRECT_BY_DEFAULT: bool = cfg!(target_os = "linux");

static CONFIGURED: OnceLock<BackgroundIo> = OnceLock::new();

/// Set the process-wide policy before opening the first store.
pub fn configure_background_io(choice: BackgroundIo) -> Result<(), BackgroundIoError> {
    if super::schema::block_cache_created() {
        return Err(BackgroundIoError::StoreOpened);
    }
    CONFIGURED
        .set(choice)
        .map_err(|_| BackgroundIoError::AlreadySet)
}

pub(super) fn background_writes(path: &Path) -> BackgroundWrites {
    let choice = match CONFIGURED.get() {
        Some(choice) => *choice,
        None if crate::measurement("TENRAI_ROCKS_UNBUFFERED_BACKGROUND").is_some() => {
            BackgroundIo::Direct
        }
        None => BackgroundIo::Buffered,
    };
    writes_for(choice, DIRECT_BY_DEFAULT, path)
}

fn writes_for(choice: BackgroundIo, direct_by_default: bool, path: &Path) -> BackgroundWrites {
    let wanted = match choice {
        BackgroundIo::Auto => direct_by_default,
        BackgroundIo::Direct => true,
        BackgroundIo::Buffered => false,
    };
    if !wanted {
        return BackgroundWrites::Buffered;
    }
    // Probe the parent before creating a new RocksDB store.
    let probed = if path.join("CURRENT").is_file() {
        Some(path)
    } else {
        path.parent()
    };
    if probed.is_some_and(tenrai_platform::unbuffered_writes_in) {
        BackgroundWrites::Direct
    } else {
        BackgroundWrites::Refused
    }
}

#[cfg(test)]
#[path = "tests/background_io.rs"]
mod tests;
