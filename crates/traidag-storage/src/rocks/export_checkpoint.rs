//! A snapshot package reads its epoch end from a checkpoint of the store: links to the store's
//! files beside it, which a restart does not lose. The live store meanwhile lets go of old states
//! and compacts at its own pace, as it does without an export.

use super::{BackgroundWrites, StoreError, TraiDagStore, schema};
use rocksdb::{DB, checkpoint::Checkpoint};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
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
        let mut options = schema::read_only_options();
        options.set_max_open_files(schema::checkpoint_open_files());
        let db = DB::open_cf_descriptors_read_only(
            &options,
            native_path.as_ref(),
            schema::descriptors(),
            false,
        )?;
        let mut checkpoint = Self::from_open_database(
            Arc::new(db),
            self.identity,
            self.masked_values.clone(),
            BackgroundWrites::Buffered,
        );
        checkpoint.private_from = self.private_from;
        checkpoint.stopping = Arc::clone(&self.stopping);
        checkpoint.cuts_in_store = Arc::clone(&self.cuts_in_store);
        checkpoint.cut_reads = Arc::clone(&self.cut_reads);
        checkpoint.walk_turns = Arc::clone(&self.walk_turns);
        checkpoint.slow_syncs = Arc::clone(&self.slow_syncs);
        checkpoint.walk_pace = Arc::clone(&self.walk_pace);
        #[cfg(any(test, feature = "test-support"))]
        {
            checkpoint.package_view_hook = Arc::clone(&self.package_view_hook);
            checkpoint.package_test = Arc::clone(&self.package_test);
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

    /// The epoch end of a finished or partial checkpoint beside the store, which no export reads
    /// any more.
    pub fn leftover_export_checkpoint(&self) -> Result<Option<u64>, StoreError> {
        let db = self.db.path();
        let (Some(parent), Some(name)) = (db.parent(), db.file_name()) else {
            return Ok(None);
        };
        let store = name.to_string_lossy();
        for entry in fs::read_dir(parent)? {
            let named = entry?.file_name();
            let named = named.to_string_lossy();
            if export_checkpoint_store_name(&named) != Some(store.as_ref()) {
                continue;
            }
            let height = named
                .rsplit_once(CHECKPOINT_INFIX)
                .and_then(|(_, height)| height.get(..20))
                .and_then(|height| height.parse().ok());
            if height.is_some() {
                return Ok(height);
            }
        }
        Ok(None)
    }

    /// Whether the store has a finished or partial checkpoint at `height`.
    pub fn holds_export_checkpoint(&self, height: u64) -> bool {
        let target = self.export_checkpoint_path(height);
        fs::symlink_metadata(partial_path(&target)).is_ok() || fs::symlink_metadata(target).is_ok()
    }

    /// Marks the checkpoint partial before paced deletion. Returns `false` on shutdown or yield,
    /// so the next call can finish cleanup.
    pub fn release_export_checkpoint(
        &self,
        height: u64,
        freed_per_second: u64,
        yields: &AtomicBool,
    ) -> Result<bool, StoreError> {
        let target = self.export_checkpoint_path(height);
        let partial = partial_path(&target);
        let ends = || self.stopping.load(Ordering::Acquire) || yields.load(Ordering::Acquire);
        if !remove_paced(&partial, freed_per_second, &ends)? {
            return Ok(false);
        }
        if fs::symlink_metadata(&target).is_ok() {
            fs::rename(&target, &partial)?;
        }
        Ok(remove_paced(&partial, freed_per_second, &ends)?)
    }
}

/// Extracts the store name from a finished or partial checkpoint name.
pub fn export_checkpoint_store_name(name: &str) -> Option<&str> {
    let (store, height) = name.split_once(CHECKPOINT_INFIX)?;
    let height = height.strip_suffix(PARTIAL_SUFFIX).unwrap_or(height);
    (height.len() == 20 && height.bytes().all(|byte| byte.is_ascii_digit())).then_some(store)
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

/// Removes `path` one entry at a time, at most `freed_per_second` bytes of freed space a second;
/// `false` if `ends` came first.
fn remove_paced(path: &Path, freed_per_second: u64, ends: &dyn Fn() -> bool) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => return fs::remove_file(path).map(|()| true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    }
    let entries = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    let started = Instant::now();
    let mut freed = 0_u64;
    for entry in entries {
        if ends() {
            return Ok(false);
        }
        freed = freed.saturating_add(freed_by_removing(&entry)?);
        let due = Duration::from_secs_f64(freed as f64 / freed_per_second.max(1) as f64);
        while let Some(wait) = due.checked_sub(started.elapsed()) {
            if ends() {
                return Ok(false);
            }
            std::thread::sleep(wait.min(Duration::from_millis(100)));
        }
    }
    fs::remove_dir(path)?;
    Ok(true)
}

/// Removes one entry of a checkpoint and returns the space that frees: a file the store still
/// links frees none.
fn freed_by_removing(path: &Path) -> io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
        return Ok(0);
    }
    fs::remove_file(path)?;
    Ok(if only_link(&metadata) {
        metadata.len()
    } else {
        0
    })
}

#[cfg(unix)]
fn only_link(metadata: &fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(metadata) <= 1
}

#[cfg(not(unix))]
fn only_link(_: &fs::Metadata) -> bool {
    true
}

#[cfg(test)]
#[path = "tests/export_checkpoint.rs"]
mod tests;
