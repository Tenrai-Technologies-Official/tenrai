//! A snapshot package reads its epoch end from a checkpoint of the store: links to the store's
//! files beside it, which a restart does not lose. The live store meanwhile lets go of old states
//! and compacts at its own pace, as it does without an export.

use super::{StoreError, TraiDagStore, schema};
use rocksdb::{DB, checkpoint::Checkpoint};
use std::path::{Path, PathBuf};
use std::{fs, io, sync::Arc};

const CHECKPOINT_INFIX: &str = ".export-";
const PARTIAL_SUFFIX: &str = ".partial";

impl TraiDagStore {
    /// Where the checkpoint for the package of `height` lives: beside the store, on its file
    /// system, so that its files are links and no copies.
    pub fn export_checkpoint_path(&self, height: u64) -> PathBuf {
        checkpoint_path(self.db.path(), height)
    }

    /// Whether the complete checkpoint for the package of `height` is on disk.
    pub fn has_export_checkpoint(&self, height: u64) -> bool {
        fs::symlink_metadata(self.export_checkpoint_path(height))
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
    }

    /// Takes the checkpoint for the package of `height` and removes any other. The memtables are
    /// flushed first, so it needs no log to replay, and it appears complete or not at all.
    pub fn write_export_checkpoint(&self, height: u64) -> Result<PathBuf, StoreError> {
        self.remove_export_checkpoints_except(None)?;
        let target = self.export_checkpoint_path(height);
        let partial = partial_path(&target);
        Checkpoint::new(&self.db)?.create_checkpoint(&partial)?;
        tenrai_platform::install_directory_durably(&partial, &target)?;
        Ok(target)
    }

    /// Opens the checkpoint of `height` for reading only. It shares this store's identity, value
    /// mask and stop signal, and leaves the cuts of this store their turns as a walk here does.
    pub fn open_export_checkpoint(&self, height: u64) -> Result<Self, StoreError> {
        let path = self.export_checkpoint_path(height);
        let native_path = super::database_path::existing(&path)?;
        let mut options = schema::options(false, &path);
        options.set_max_open_files(schema::checkpoint_open_files());
        let db = DB::open_cf_descriptors_read_only(
            &options,
            native_path.as_ref(),
            schema::descriptors(),
            false,
        )?;
        let mut checkpoint =
            Self::from_open_database(Arc::new(db), self.identity, self.masked_values.clone());
        checkpoint.private_from = self.private_from;
        checkpoint.stopping = Arc::clone(&self.stopping);
        checkpoint.cuts_in_store = Arc::clone(&self.cuts_in_store);
        checkpoint.cut_reads = Arc::clone(&self.cut_reads);
        checkpoint.walk_turns = Arc::clone(&self.walk_turns);
        #[cfg(any(test, feature = "test-support"))]
        {
            checkpoint.package_view_hook = Arc::clone(&self.package_view_hook);
        }
        Ok(checkpoint)
    }

    /// Removes every checkpoint beside the store but the one of `kept`, and what a checkpoint
    /// that broke off left there.
    pub fn remove_export_checkpoints_except(&self, kept: Option<u64>) -> Result<(), StoreError> {
        let db = self.db.path();
        let (Some(parent), Some(name)) = (db.parent(), db.file_name()) else {
            return Ok(());
        };
        let mut prefix = name.to_os_string();
        prefix.push(CHECKPOINT_INFIX);
        let prefix = prefix.to_string_lossy().into_owned();
        let kept = kept.map(|height| checkpoint_path(db, height));
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let named = entry.file_name();
            if !named.to_string_lossy().starts_with(&prefix) {
                continue;
            }
            let path = entry.path();
            if kept.as_ref() != Some(&path) {
                remove_tree(&path)?;
            }
        }
        Ok(())
    }
}

fn checkpoint_path(db: &Path, height: u64) -> PathBuf {
    let mut name = db.file_name().unwrap_or_default().to_os_string();
    name.push(format!("{CHECKPOINT_INFIX}{height:020}"));
    db.with_file_name(name)
}

fn partial_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(PARTIAL_SUFFIX);
    target.with_file_name(name)
}

fn remove_tree(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir_all(path)
        }
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "tests/export_checkpoint.rs"]
mod tests;
