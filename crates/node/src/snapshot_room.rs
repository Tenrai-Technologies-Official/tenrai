//! Free disk space a snapshot start needs before each long step.

use std::fmt;
use std::path::{Path, PathBuf};
use tenrai_traidag_storage::size_text;

/// Beside its package, the checked state and the store copied from it take nearly three times the
/// package by the end of the install.
const LEAST_TENTHS: u64 = 29;

/// With room over that for the table merges that run meanwhile.
const AMPLE_TENTHS: u64 = 32;

/// Beside its bytes, each node takes about this much in the store: its key in its blob record and
/// in the key tables, the record header and the table entry.
const STORE_BYTES_PER_NODE: u64 = 176;

/// The steps of a snapshot start that first make sure the disk can hold them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotRoomStep {
    Download,
    Check,
    Install,
}

impl SnapshotRoomStep {
    const fn work(self) -> &'static str {
        match self {
            Self::Download => "download and check the snapshot package",
            Self::Check => "check the downloaded snapshot package",
            Self::Install => "copy the checked snapshot state into the store",
        }
    }
}

/// A snapshot start stopped before a step the disk cannot hold. Nothing it downloaded is lost.
#[derive(Debug)]
pub struct SnapshotRoomError {
    pub step: SnapshotRoomStep,
    pub needed: u64,
    pub free: u64,
    pub path: PathBuf,
}

impl fmt::Display for SnapshotRoomError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "not enough free disk space to {}: it needs at least {} free on {}, and {} are free; \
             free space there and start the node again, it goes on with what it downloaded",
            self.step.work(),
            size_text(self.needed),
            self.path.display(),
            size_text(self.free)
        )
    }
}

impl std::error::Error for SnapshotRoomError {}

/// The room one step needs: with less than `least` free it cannot finish, with less than `ample`
/// it may run out at its peak.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SnapshotRoom {
    step: SnapshotRoomStep,
    least: u64,
    ample: u64,
}

impl SnapshotRoom {
    /// Before the rest of a package downloads: that rest, then the check and the install.
    pub(crate) fn download(package: u64, present: u64, reserve: u64) -> Self {
        let rest = package.saturating_sub(present);
        Self::beside(
            SnapshotRoomStep::Download,
            package,
            rest.saturating_add(reserve),
        )
    }

    /// Before a downloaded package is checked.
    pub(crate) fn check(package: u64, reserve: u64) -> Self {
        Self::beside(SnapshotRoomStep::Check, package, reserve)
    }

    /// Before the checked state is copied into the store, which keeps each node with its key twice.
    pub(crate) fn install(state: u64, nodes: u64, reserve: u64) -> Self {
        let least = state
            .saturating_add(nodes.saturating_mul(STORE_BYTES_PER_NODE))
            .saturating_add(reserve);
        Self {
            step: SnapshotRoomStep::Install,
            least,
            ample: least.saturating_add(least / 8),
        }
    }

    fn beside(step: SnapshotRoomStep, package: u64, base: u64) -> Self {
        Self {
            step,
            least: base.saturating_add(tenths(package, LEAST_TENTHS)),
            ample: base.saturating_add(tenths(package, AMPLE_TENTHS)),
        }
    }

    #[cfg(test)]
    pub(crate) const fn least(self) -> u64 {
        self.least
    }

    /// Stops a step the free space cannot hold, and warns of one it may not.
    pub(crate) fn require(self, path: &Path, free: u64) -> Result<(), SnapshotRoomError> {
        if free < self.least {
            return Err(SnapshotRoomError {
                step: self.step,
                needed: self.least,
                free,
                path: path.to_path_buf(),
            });
        }
        if free < self.ample {
            tracing::warn!(
                "the disk may run short before the snapshot start is done: {} free on {}, up to about {} needed at the peak",
                size_text(free),
                path.display(),
                size_text(self.ample)
            );
        }
        Ok(())
    }

    /// The same with the free space of the disk that holds `path`.
    pub(crate) fn require_on(self, path: &Path) -> Result<(), SnapshotRoomError> {
        match tenrai_platform::available_disk_bytes(path) {
            Ok(free) => self.require(path, free),
            Err(error) => {
                tracing::warn!(%error, "the free disk space for the snapshot start is unknown");
                Ok(())
            }
        }
    }
}

fn tenths(bytes: u64, tenths: u64) -> u64 {
    u64::try_from(u128::from(bytes) * u128::from(tenths) / 10).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
