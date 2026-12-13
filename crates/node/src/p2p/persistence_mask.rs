use crate::identity::private_file::{
    install_private_file, open_private_file, validate_private_file, validate_private_metadata,
};
use blake3::Hasher;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use tenrai_traidag_storage::TraiDagStore;
use zeroize::{Zeroize, Zeroizing};

const NETWORK_DIRECTORY: &str = "network";
const KEY_FILE: &str = "local-persistence-mask-v1.key";
const SNAPSHOT_SINK_DIRECTORY: &str = ".snapshot-state-nodes";
const SNAPSHOT_SLOT_DIRECTORY: &str = "traidag.slots";
const CHAIN_DATABASE_DIRECTORY: &str = "traidag.rocks";
const KEY_MAGIC: &[u8; 8] = b"TRAI_LMK";
const KEY_VERSION: u8 = 1;
const KEY_BYTES: usize = 32;
const CHECKSUM_BYTES: usize = 32;
const KEY_FILE_BYTES: usize = KEY_MAGIC.len() + 1 + KEY_BYTES + CHECKSUM_BYTES;
const CHECKSUM_DOMAIN: &[u8] = b"tenrai/local-persistence-mask-key/v1";
const OFFSET_STREAM_DOMAIN: &[u8] = b"tenrai/local-persistence-mask/offset-stream/v1";
const OFFSET_TAG_DOMAIN: &[u8] = b"tenrai/local-persistence-mask/offset-tag/v1";
const MASK_BLOCK_BYTES: usize = 4096;

/// Local key for masking opaque persistence records.
pub(crate) struct PersistenceMaskKey([u8; KEY_BYTES]);

impl PersistenceMaskKey {
    fn new(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) fn copy_bytes(&self) -> [u8; KEY_BYTES] {
        self.0
    }

    /// Returns a local mask for a length-preserving opaque file stream.
    pub(crate) fn offset_mask(&self) -> PersistenceOffsetMask {
        PersistenceOffsetMask { key: self.0 }
    }
}

impl Drop for PersistenceMaskKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Local keyed stream mask for resumable opaque files.
pub(crate) struct PersistenceOffsetMask {
    key: [u8; KEY_BYTES],
}

impl PersistenceOffsetMask {
    /// Applies the same stream in either direction at a logical byte offset.
    pub(crate) fn apply_at(&self, context: &[u8], offset: u64, bytes: &mut [u8]) {
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(OFFSET_STREAM_DOMAIN);
        update_length_prefixed(&mut hasher, context);
        let mut reader = hasher.finalize_xof();
        reader.set_position(offset);

        let mut stream = [0_u8; MASK_BLOCK_BYTES];
        for chunk in bytes.chunks_mut(MASK_BLOCK_BYTES) {
            let chunk_len = chunk.len();
            reader.fill(&mut stream[..chunk_len]);
            for (byte, mask) in chunk.iter_mut().zip(&stream[..chunk_len]) {
                *byte ^= *mask;
            }
        }
        stream.zeroize();
    }

    /// Authenticates opaque bytes under their stage-specific context.
    pub(crate) fn tag(&self, context: &[u8], bytes: &[u8]) -> [u8; KEY_BYTES] {
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(OFFSET_TAG_DOMAIN);
        update_length_prefixed(&mut hasher, context);
        hasher.update(bytes);
        *hasher.finalize().as_bytes()
    }

    /// Verifies a tag without exposing an early-match timing signal.
    pub(crate) fn verify_tag(
        &self,
        context: &[u8],
        bytes: &[u8],
        expected: &[u8; KEY_BYTES],
    ) -> bool {
        self.tag(context, bytes).ct_eq(expected).unwrap_u8() == 1
    }
}

impl Drop for PersistenceOffsetMask {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn update_length_prefixed(hasher: &mut Hasher, bytes: &[u8]) {
    hasher.update(
        &u64::try_from(bytes.len())
            .expect("slice length fits u64")
            .to_be_bytes(),
    );
    hasher.update(bytes);
}

/// Loads the root-local persistence mask key or installs one atomically.
pub(crate) fn load_or_create_persistence_mask_key(
    data_dir: &Path,
) -> io::Result<PersistenceMaskKey> {
    let path = persistence_mask_key_path(data_dir);
    match load_persistence_mask_key(&path) {
        Ok(key) => Ok(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            require_no_masked_persistence(data_dir)?;
            create_persistence_mask_key(&path)
        }
        Err(error) => Err(error),
    }
}

fn require_no_masked_persistence(data_dir: &Path) -> io::Result<()> {
    require_no_masked_store(&data_dir.join(CHAIN_DATABASE_DIRECTORY))?;
    let slots = data_dir.join(SNAPSHOT_SLOT_DIRECTORY);
    let entries = match fs::read_dir(slots) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let metadata = entry.file_type()?;
        if metadata.is_symlink() {
            return Err(invalid_data(
                "snapshot slot layout contains a symbolic link",
            ));
        }
        if !metadata.is_dir() {
            continue;
        }
        let slot = entry.path();
        let database_current = slot.join("CURRENT");
        match fs::symlink_metadata(&database_current) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                require_no_masked_store(&slot)?;
            }
            Ok(_) => return Err(invalid_data("snapshot slot database layout is invalid")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let current = slot.join(SNAPSHOT_SINK_DIRECTORY).join("CURRENT");
        match fs::symlink_metadata(current) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                return Err(invalid_data(
                    "local persistence mask key is missing while a masked snapshot import exists",
                ));
            }
            Ok(_) => {
                return Err(invalid_data("snapshot state-node sink layout is invalid"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn require_no_masked_store(path: &Path) -> io::Result<()> {
    match TraiDagStore::local_value_mask_metadata_present(path) {
        Ok(false) => Ok(()),
        Ok(true) => Err(invalid_data(
            "local persistence mask key is missing while a masked chain database exists",
        )),
        Err(error) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cannot inspect local chain masking metadata: {error}"),
        )),
    }
}

pub(crate) fn persistence_mask_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(NETWORK_DIRECTORY).join(KEY_FILE)
}

pub(crate) fn load_persistence_mask_key(path: &Path) -> io::Result<PersistenceMaskKey> {
    validate_private_metadata(&fs::symlink_metadata(path)?, "local persistence mask key")?;
    let mut file = open_private_file(path)?;
    let metadata = file.metadata()?;
    validate_private_file(&file, &metadata, "local persistence mask key")?;
    validate_private_metadata(&fs::symlink_metadata(path)?, "local persistence mask key")?;
    if metadata.len() != KEY_FILE_BYTES as u64 {
        return Err(invalid_data(
            "local persistence mask key has an invalid length",
        ));
    }

    let mut record = Zeroizing::new([0_u8; KEY_FILE_BYTES]);
    file.read_exact(&mut *record)?;
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(invalid_data(
            "local persistence mask key has an invalid length",
        ));
    }
    decode_record(&record[..])
}

fn create_persistence_mask_key(path: &Path) -> io::Result<PersistenceMaskKey> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("local persistence mask key has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    OsRng
        .try_fill_bytes(&mut *key)
        .map_err(|_| io::Error::other("operating system randomness is unavailable"))?;
    let record = Zeroizing::new(encode_record(*key));
    if !install_private_file(path, &record[..])? {
        return load_persistence_mask_key(path);
    }
    Ok(PersistenceMaskKey::new(*key))
}

fn encode_record(key: [u8; KEY_BYTES]) -> [u8; KEY_FILE_BYTES] {
    let mut record = [0_u8; KEY_FILE_BYTES];
    let mut offset = 0;
    write(&mut record, &mut offset, KEY_MAGIC);
    write(&mut record, &mut offset, &[KEY_VERSION]);
    write(&mut record, &mut offset, &key);
    let checksum = checksum(&record[..offset]);
    write(&mut record, &mut offset, &checksum);
    debug_assert_eq!(offset, KEY_FILE_BYTES);
    record
}

fn decode_record(record: &[u8]) -> io::Result<PersistenceMaskKey> {
    if record.len() != KEY_FILE_BYTES || !record.starts_with(KEY_MAGIC) {
        return Err(invalid_data("local persistence mask key is malformed"));
    }
    let mut offset = KEY_MAGIC.len();
    if record[offset] != KEY_VERSION {
        return Err(invalid_data(
            "local persistence mask key has an unsupported version",
        ));
    }
    offset += 1;
    let mut key = [0_u8; KEY_BYTES];
    key.copy_from_slice(&record[offset..offset + KEY_BYTES]);
    offset += KEY_BYTES;
    if checksum(&record[..offset]) != record[offset..] {
        key.zeroize();
        return Err(invalid_data(
            "local persistence mask key checksum is invalid",
        ));
    }
    Ok(PersistenceMaskKey::new(key))
}

fn checksum(bytes: &[u8]) -> [u8; CHECKSUM_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(CHECKSUM_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = *offset + bytes.len();
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "tests/persistence_mask.rs"]
mod tests;
