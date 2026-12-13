//! TenQ datasets saved for restart in the same epoch.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};
use tenrai_traidag::TenQCacheKey;

const DIRECTORY: &str = "tenq-datasets";
const EXTENSION: &str = "tenq";
const PARTIAL: &str = "partial";
const MAGIC: &[u8; 16] = b"TRAI_TENQ_DATA_1";
const HEADER_BYTES: usize = 16 + 48 + 4 + 4 + 8 + 32;
const CHUNK_WORDS: usize = 1 << 20;
const SPARE_DISK_BYTES: u64 = 4 << 30;
static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// Stores datasets in the node's data directory: beside the primary database, or beside the slot
/// folder when a snapshot start activated a slot store. Any other store keeps none.
pub(super) fn directory(database: &Path) -> Option<PathBuf> {
    let parent = database.parent()?;
    if database.file_name()? == crate::chain::bootstrap::CHAIN_DATABASE_DIRECTORY {
        return Some(parent.join(DIRECTORY));
    }
    if parent.file_name()? == crate::chain::snapshot_slot::SLOT_DIRECTORY {
        return Some(parent.parent()?.join(DIRECTORY));
    }
    None
}

fn file(directory: &Path, key: TenQCacheKey) -> PathBuf {
    directory.join(format!(
        "epoch-{}-profile-{}.{EXTENSION}",
        key.epoch(),
        key.profile().id()
    ))
}

fn header(key: TenQCacheKey, words: usize, digest: &[u8; 32]) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_BYTES);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(key.chain_id().as_bytes());
    header.extend_from_slice(&key.profile().id().to_le_bytes());
    header.extend_from_slice(&key.epoch().to_le_bytes());
    header.extend_from_slice(&(words as u64).to_le_bytes());
    header.extend_from_slice(digest);
    header
}

fn bytes_of(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Checks the saved length and digest. Attaching the dataset also checks it against the light cache.
pub(super) fn load(directory: &Path, key: TenQCacheKey, words: usize) -> Option<Vec<u32>> {
    let source = File::open(file(directory, key)).ok()?;
    let length = (words as u64)
        .checked_mul(4)?
        .checked_add(HEADER_BYTES as u64)?;
    if source.metadata().ok()?.len() != length {
        return None;
    }
    let mut reader = BufReader::with_capacity(1 << 22, source);
    let mut stored = [0_u8; HEADER_BYTES];
    reader.read_exact(&mut stored).ok()?;
    let digest: [u8; 32] = stored[HEADER_BYTES - 32..].try_into().ok()?;
    if stored[..] != header(key, words, &digest)[..] {
        return None;
    }
    let mut dataset = Vec::new();
    dataset.try_reserve_exact(words).ok()?;
    let mut hasher = Sha256::new();
    let mut bytes = vec![0_u8; CHUNK_WORDS.min(words) * 4];
    let mut left = words;
    while left > 0 {
        let chunk = &mut bytes[..left.min(CHUNK_WORDS) * 4];
        reader.read_exact(chunk).ok()?;
        hasher.update(&*chunk);
        dataset.extend(
            chunk
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_le_bytes(*word)),
        );
        left -= chunk.len() / 4;
    }
    if reader.read(&mut [0_u8; 1]).ok()? != 0 {
        return None;
    }
    (hasher.finalize()[..] == digest[..]).then_some(dataset)
}

/// Publishes a complete dataset and removes files older than the active epochs.
pub(super) fn save(
    directory: &Path,
    key: TenQCacheKey,
    dataset: &[u32],
    kept: &BTreeSet<TenQCacheKey>,
) -> io::Result<()> {
    // Cleanup must wait for other writes to finish.
    let _saving = SAVE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    fs::create_dir_all(directory)?;
    // A previous interrupted write may occupy the space needed for its replacement.
    remove_files(directory, PARTIAL, |_| true)?;
    let needed = (dataset.len() as u64)
        .saturating_mul(4)
        .saturating_add(SPARE_DISK_BYTES);
    if tenrai_platform::available_disk_bytes(directory)? < needed {
        return Err(io::Error::other("the disk has no room for the dataset"));
    }
    let mut hasher = Sha256::new();
    for chunk in dataset.chunks(CHUNK_WORDS) {
        hasher.update(bytes_of(chunk));
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let target = file(directory, key);
    let partial = target.with_extension(PARTIAL);
    let output = File::create_new(&partial)?;
    let written = (|| {
        let mut writer = BufWriter::with_capacity(1 << 22, output);
        writer.write_all(&header(key, dataset.len(), &digest))?;
        for chunk in dataset.chunks(CHUNK_WORDS) {
            writer.write_all(&bytes_of(chunk))?;
        }
        writer.flush()?;
        drop(writer);
        fs::rename(&partial, &target)
    })();
    if let Err(error) = written {
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    let oldest = kept
        .iter()
        .fold(key.epoch(), |oldest, key| oldest.min(key.epoch()));
    remove_files(directory, EXTENSION, |epoch| epoch < oldest)
}

fn remove_files(directory: &Path, extension: &str, remove: impl Fn(u32) -> bool) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != extension) || !entry.file_type()?.is_file() {
            continue;
        }
        let Some((epoch, profile)) = path
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("epoch-"))
            .and_then(|name| name.split_once("-profile-"))
        else {
            continue;
        };
        let (Ok(epoch), Ok(_)) = (epoch.parse::<u32>(), profile.parse::<u32>()) else {
            continue;
        };
        if remove(epoch) {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/execution/tenq_dataset_saved.rs"]
mod tests;
