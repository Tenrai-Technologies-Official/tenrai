//! A package export can read its epoch end from the live store instead of a checkpoint: a hold in
//! the store's metadata names the epoch end, the lowest height the package still reads and the
//! commitment of the frames read at the export's start. Installs keep every state from that height
//! on until the hold goes, also after a restart or a crash: an opening store puts a stored hold
//! back in force before its first install.

use super::{FinalizedStateLocator, StateHistoryError, StoreError, TraiDagStore, schema};
use rocksdb::{DB, WriteBatch};
use tenrai_primitives::Hash384;

const PACKAGE_EXPORT_HOLD_KEY: &[u8] = b"package-export-hold/v1";
const ENCODED_BYTES: usize = 8 + 48 + 48 + 8 + 48;

/// The epoch end a package export reads from the live store, the lowest height it reads and the
/// commitment of the frames it read at its start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackageExportHold {
    locator: FinalizedStateLocator,
    floor: u64,
    frames: Hash384,
}

impl PackageExportHold {
    pub const fn new(locator: FinalizedStateLocator, floor: u64, frames: Hash384) -> Self {
        Self {
            locator,
            floor,
            frames,
        }
    }

    pub const fn locator(self) -> FinalizedStateLocator {
        self.locator
    }

    pub const fn floor(self) -> u64 {
        self.floor
    }

    pub const fn frames(self) -> Hash384 {
        self.frames
    }

    fn encode(self) -> [u8; ENCODED_BYTES] {
        let mut bytes = [0; ENCODED_BYTES];
        bytes[..8].copy_from_slice(&self.locator.height().to_be_bytes());
        bytes[8..56].copy_from_slice(self.locator.cut_id().as_bytes());
        bytes[56..104].copy_from_slice(self.locator.state_root().as_bytes());
        bytes[104..112].copy_from_slice(&self.floor.to_be_bytes());
        bytes[112..].copy_from_slice(self.frames.as_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; ENCODED_BYTES] = bytes.try_into().ok()?;
        let height = u64::from_be_bytes(bytes[..8].try_into().ok()?);
        let floor = u64::from_be_bytes(bytes[104..112].try_into().ok()?);
        let hash = |range: std::ops::Range<usize>| bytes[range].try_into().ok().map(Hash384);
        let locator = FinalizedStateLocator::new(height, hash(8..56)?, hash(56..104)?);
        (floor <= height).then_some(Self::new(locator, floor, hash(112..160)?))
    }
}

/// The floor of the stored hold, when the store opens with `floor` and so still keeps every state
/// from the hold's floor on.
pub(super) fn held_export_floor(db: &DB, floor: u64) -> Option<u64> {
    let meta = db.cf_handle(schema::CF_META)?;
    let bytes = db.get_cf(&meta, PACKAGE_EXPORT_HOLD_KEY).ok()??;
    PackageExportHold::decode(&bytes)
        .map(PackageExportHold::floor)
        .filter(|held| *held >= floor)
}

impl TraiDagStore {
    /// Keeps every state from the hold's floor on, from before this returns and after any
    /// restart, until the hold is released. It takes the place of any other hold, which keeps its
    /// states until the new one is on disk. Fails when a state from the floor on is no longer
    /// complete.
    pub fn hold_package_export(&self, hold: PackageExportHold) -> Result<(), StateHistoryError> {
        let _writes = self.state_history.export_hold_writes()?;
        let previous = self.state_history.hold_export_from(hold.floor())?;
        let written = self.write_package_export_hold(Some(hold));
        let held = if written.is_ok() {
            Some(hold.floor())
        } else {
            previous
        };
        self.state_history.set_export_hold(held)?;
        Ok(written?)
    }

    /// Whether a package export's hold is in force, without a read of the disk.
    pub fn holds_package_export(&self) -> bool {
        self.state_history
            .export_hold()
            .is_ok_and(|held| held.is_some())
    }

    /// The hold a package export left, while it is in force; a stored hold that is not, or that
    /// does not decode, goes, and its export starts again.
    pub fn package_export_hold(&self) -> Result<Option<PackageExportHold>, StateHistoryError> {
        let _writes = self.state_history.export_hold_writes()?;
        let Some(stored) = self.stored_package_export_hold()? else {
            return Ok(None);
        };
        let held = self.state_history.export_hold()?;
        let floor = self.state_history_floor();
        if let Some(hold) =
            stored.filter(|hold| held == Some(hold.floor()) && hold.floor() >= floor)
        {
            return Ok(Some(hold));
        }
        tracing::warn!(
            ?stored,
            floor,
            "a package export holds states the store no longer keeps whole; the hold goes and the export starts again"
        );
        self.write_package_export_hold(None)?;
        self.state_history.set_export_hold(None)?;
        Ok(None)
    }

    /// Lets go of the hold of the package export at `height`, on disk first; a hold of another
    /// epoch end stays.
    pub fn release_package_export_hold(&self, height: u64) -> Result<(), StateHistoryError> {
        let _writes = self.state_history.export_hold_writes()?;
        let stored = self.stored_package_export_hold()?;
        if stored.is_some_and(|hold| hold.is_some_and(|hold| hold.locator().height() != height)) {
            return Ok(());
        }
        if stored.is_some() {
            self.write_package_export_hold(None)?;
        }
        self.state_history.set_export_hold(None)
    }

    /// The stored hold, `Some(None)` for a record that does not decode.
    pub(super) fn stored_package_export_hold(
        &self,
    ) -> Result<Option<Option<PackageExportHold>>, StoreError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_META)?, PACKAGE_EXPORT_HOLD_KEY)?
            .map(|bytes| PackageExportHold::decode(&bytes)))
    }

    fn write_package_export_hold(&self, hold: Option<PackageExportHold>) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        let meta = self.cf(schema::CF_META)?;
        match hold {
            Some(hold) => batch.put_cf(&meta, PACKAGE_EXPORT_HOLD_KEY, hold.encode()),
            None => batch.delete_cf(&meta, PACKAGE_EXPORT_HOLD_KEY),
        }
        drop(meta);
        self.write_logged(batch)?;
        self.sync_logged()
    }

    #[cfg(test)]
    pub(in crate::rocks) fn put_package_export_hold_record_for_test(&self, bytes: &[u8]) {
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_META).unwrap(),
            PACKAGE_EXPORT_HOLD_KEY,
            bytes,
        );
        self.write_logged(batch).unwrap();
        self.sync_logged().unwrap();
    }
}
