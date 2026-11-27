//! Encrypted scan scratch. Every generation belongs to this wallet/chain/account namespace.

use anyhow::{Context, Result, bail, ensure};
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tenrai_platform::ExclusiveFileLock;
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::wallet::{
    TSP2_LOCAL_SCAN_MAX_SEALED_PAGE, Tsp2LocalScanOrder, Tsp2LocalScanPage,
};

pub(super) struct LocalStore {
    root: PathBuf,
    _lock: ExclusiveFileLock,
    retained: Option<Hash384>,
    retention_decided: bool,
}

fn ordinary_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !is_reparse(&metadata),
        "private scan scratch directory is not a regular directory"
    );
    Ok(())
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// Every call holds the account lock. A crash can leave only this target's empty sibling.
fn durable_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return ordinary_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = path.parent().context("scratch directory has no parent")?;
    ordinary_directory(parent)?;
    let mut staging = path.as_os_str().to_owned();
    staging.push(".publish");
    let staging = PathBuf::from(staging);
    if staging.try_exists()? {
        ordinary_directory(&staging)?;
        let canonical = fs::canonicalize(&staging)?;
        ensure!(
            canonical.parent() == Some(fs::canonicalize(parent)?.as_path()),
            "staged scratch escaped its account parent"
        );
        fs::remove_dir(canonical)?; // The interrupted directory was empty.
    }
    fs::create_dir(&staging)?;
    let result = tenrai_platform::install_directory_durably(&staging, path);
    if result.is_err() {
        let _ = fs::remove_dir(&staging);
    }
    result?;
    Ok(())
}

impl LocalStore {
    pub fn open(root: &Path) -> Result<Self> {
        let root = if root.is_absolute() {
            root.to_owned()
        } else {
            std::env::current_dir()?.join(root)
        };
        let parent = root.parent().context("scratch directory has no parent")?;
        ordinary_directory(parent)?;
        let mut lock = root.as_os_str().to_owned();
        lock.push(".operation.lock");
        let lock = tenrai_platform::lock_exclusive_file(&PathBuf::from(lock))
            .context("another process owns this account's private scan scratch")?;
        durable_directory(&root)?;
        ordinary_directory(&root)?;
        let root = fs::canonicalize(root)?;
        Ok(Self {
            root,
            _lock: lock,
            retained: None,
            retention_decided: false,
        })
    }

    pub fn retain(&mut self, generation: Option<Hash384>) -> Result<()> {
        self.retained = generation;
        self.retention_decided = true;
        self.clean_generations()
    }

    fn generation(&self, generation: Hash384) -> PathBuf {
        self.root.join(hex::encode(generation.as_bytes()))
    }

    fn directory(&self, generation: Hash384, page: Tsp2LocalScanPage) -> Result<PathBuf> {
        let generation = self.generation(generation);
        durable_directory(&generation)?;
        ordinary_directory(&generation)?;
        let path = generation.join(format!("{}-{}", page.order as u8, page.pass));
        durable_directory(&path)?;
        ordinary_directory(&path)?;
        ensure!(
            fs::canonicalize(&path)?.starts_with(&self.root),
            "private scan scratch escaped its account directory"
        );
        Ok(path)
    }

    pub fn read(&self, generation: Hash384, page: Tsp2LocalScanPage) -> Result<Vec<u8>> {
        let path = self
            .directory(generation, page)?
            .join(page.index.to_string());
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file()
                && !is_reparse(&metadata)
                && metadata.len() <= TSP2_LOCAL_SCAN_MAX_SEALED_PAGE as u64,
            "private scan scratch page is missing or damaged"
        );
        let file = tenrai_platform::open_private_read_file(&path)?;
        tenrai_platform::validate_private_file(&file)?;
        let mut bytes = Vec::new();
        file.take(TSP2_LOCAL_SCAN_MAX_SEALED_PAGE as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= TSP2_LOCAL_SCAN_MAX_SEALED_PAGE,
            "private scan scratch page grew"
        );
        Ok(bytes)
    }

    pub fn write(&self, generation: Hash384, page: Tsp2LocalScanPage, bytes: &[u8]) -> Result<()> {
        ensure!(
            (40..=TSP2_LOCAL_SCAN_MAX_SEALED_PAGE).contains(&bytes.len()),
            "invalid encrypted private scan page"
        );
        let directory = self.directory(generation, page)?;
        let destination = directory.join(page.index.to_string());
        let mut random = [0; 16];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| anyhow::anyhow!("system randomness is unavailable"))?;
        let staging = directory.join(format!("{}.new", hex::encode(random)));
        let result = (|| -> Result<()> {
            let mut file = tenrai_platform::create_private_file(&staging)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            tenrai_platform::put_private_file_atomically(&staging, &destination)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staging);
        }
        result?;
        // Starting pass n proves pass n-1 finished durably. Pass n-2 is no longer read.
        if page.pass >= 2 {
            self.remove_pass(generation, page.order, page.pass - 2)?;
        }
        // Leaf merge pass one starts only after the certified NF join completed durably.
        if page.order == Tsp2LocalScanOrder::Leaf && page.pass == 1 {
            self.remove_order(generation, Tsp2LocalScanOrder::Nullifier)?;
        }
        Ok(())
    }

    fn remove_pass(&self, generation: Hash384, order: Tsp2LocalScanOrder, pass: u16) -> Result<()> {
        let path = self
            .generation(generation)
            .join(format!("{}-{pass}", order as u8));
        self.remove_directory(&path)
    }

    fn remove_order(&self, generation: Hash384, order: Tsp2LocalScanOrder) -> Result<()> {
        let path = self.generation(generation);
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{}-", order as u8)) {
                self.remove_directory(&entry.path())?;
            }
        }
        Ok(())
    }

    fn remove_directory(&self, path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        ordinary_directory(path)?;
        let canonical = fs::canonicalize(path)?;
        ensure!(
            canonical != self.root && canonical.starts_with(&self.root),
            "refusing to remove scratch outside this account directory"
        );
        fs::remove_dir_all(canonical)?;
        Ok(())
    }

    fn clean_generations(&self) -> Result<()> {
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "session.lock" {
                continue;
            }
            if let Some(generation) = name.strip_suffix(".publish")
                && generation.len() == 96
                && generation
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                ordinary_directory(&entry.path())?;
                let canonical = fs::canonicalize(entry.path())?;
                ensure!(
                    canonical.parent() == Some(self.root.as_path()),
                    "staged generation escaped its account directory"
                );
                fs::remove_dir(canonical)?;
                continue;
            }
            if name.len() != 96
                || !name
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                bail!("unknown data in the private scan scratch directory; refusing to remove it");
            }
            if self
                .retained
                .is_some_and(|generation| hex::encode(generation.as_bytes()) == name)
            {
                continue;
            }
            self.remove_directory(&entry.path())?;
        }
        Ok(())
    }
}

impl Drop for LocalStore {
    fn drop(&mut self) {
        if !self.retention_decided {
            return;
        }
        if let Err(error) = self.clean_generations() {
            eprintln!("private scan scratch cleanup failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests;
