//! Persist verified bridges so imported stores can serve the path from genesis.
//! When resuming a walk or replacing a store, recheck the saved links before reuse.

use super::bridge_recovery::{SnapshotBridgeSource, VerifiedSnapshotBridgeRecovery};
use crate::chain::bootstrap::ChainStore;
use crate::p2p::persistence_mask::{PersistenceOffsetMask, load_or_create_persistence_mask_key};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tenrai_traidag::{
    CertifiedSnapshotBridge, CertifiedSnapshotBridgeError, CertifiedSnapshotBridgeLimits,
    FinalizedHead, GenesisDescriptor, RuleSchedule, VerifiedSnapshotAnchor,
};
use tenrai_traidag_storage::{CertifiedSnapshotBridgeStoreError, TraiDagStore};
use thiserror::Error;

const PATH_FILE: &str = ".traidag-bridge-path";
const STREAM_CONTEXT: &[u8] = b"TRAI_BRIDGE_PATH_STREAM";
const LENGTH_BYTES: u64 = 4;

#[derive(Debug, Error)]
pub enum WalkedBridgesError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
    #[error(transparent)]
    Store(#[from] CertifiedSnapshotBridgeStoreError),
    #[error("a walked bridge is too long for this node's limits")]
    Length,
}

pub(crate) fn walked_bridges_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PATH_FILE)
}

/// What a walk that broke off long ago left; a recent one may still go on from it.
pub(crate) fn forget_walked_bridges_older_than(data_dir: &Path, age: Duration) -> io::Result<()> {
    let path = walked_bridges_path(data_dir);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata
        .modified()?
        .elapsed()
        .is_ok_and(|elapsed| elapsed < age)
    {
        return Ok(());
    }
    fs::remove_file(path)
}

/// The links of one walk, each checked before it was kept.
pub struct WalkedBridges {
    path: PathBuf,
    file: File,
    mask: PersistenceOffsetMask,
    root: SnapshotBridgeSource,
    end: SnapshotBridgeSource,
    written: u64,
    limits: CertifiedSnapshotBridgeLimits,
}

impl WalkedBridges {
    /// Opens what an earlier walk kept and checks it from `root` again, giving each link to `note`.
    /// What does not check out goes, with all that follows it: those links are fetched again.
    pub(crate) fn open<E: From<WalkedBridgesError>>(
        data_dir: &Path,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        root: SnapshotBridgeSource,
        limits: CertifiedSnapshotBridgeLimits,
        mut note: impl FnMut(VerifiedSnapshotBridgeRecovery) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut walked = Self::at(data_dir, root, limits).map_err(WalkedBridgesError::from)?;
        let length = walked
            .file
            .metadata()
            .map_err(WalkedBridgesError::from)?
            .len();
        let mut offset = 0;
        let mut end = root;
        while let Some(encoded) = walked
            .read_at(offset, length)
            .map_err(WalkedBridgesError::from)?
        {
            let Ok(bridge) = CertifiedSnapshotBridge::decode(rules, &encoded, limits) else {
                break;
            };
            let Ok((anchor, committees)) = end.verify(rules, genesis, &bridge, limits) else {
                break;
            };
            note(VerifiedSnapshotBridgeRecovery::replayed(
                rules, genesis, anchor, committees,
            ))?;
            end = SnapshotBridgeSource::Anchor(anchor);
            offset += LENGTH_BYTES + encoded.len() as u64;
        }
        walked.end = end;
        walked.written = offset;
        walked
            .file
            .set_len(offset)
            .map_err(WalkedBridgesError::from)?;
        Ok(walked)
    }

    fn at(
        data_dir: &Path,
        root: SnapshotBridgeSource,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> io::Result<Self> {
        let path = walked_bridges_path(data_dir);
        let file = open_file(&path)?;
        Ok(Self {
            path,
            file,
            mask: load_or_create_persistence_mask_key(data_dir)?.offset_mask(),
            root,
            end: root,
            written: 0,
            limits,
        })
    }

    /// The source of the next link.
    pub(crate) const fn end(&self) -> SnapshotBridgeSource {
        self.end
    }

    /// Reopens the immutable completed walk for one isolated install attempt.
    /// A failed package check leaves the original walk available for another target.
    pub(crate) fn for_install(&self) -> io::Result<Self> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("bridge path has no parent"))?;
        let mut copy = Self::at(parent, self.root, self.limits)?;
        copy.end = self.end;
        copy.written = self.written;
        Ok(copy)
    }

    /// Keeps a link checked from `end`. A record a crash cut short is found by checking it again.
    pub(crate) fn push(
        &mut self,
        encoded: &[u8],
        reached: VerifiedSnapshotAnchor,
    ) -> Result<(), WalkedBridgesError> {
        write_record(&mut self.file, &self.mask, self.written, encoded)?;
        self.written += LENGTH_BYTES + encoded.len() as u64;
        self.end = SnapshotBridgeSource::Anchor(reached);
        Ok(())
    }

    fn read_at(&mut self, offset: u64, length: u64) -> io::Result<Option<Vec<u8>>> {
        if offset + LENGTH_BYTES > length {
            return Ok(None);
        }
        let mut bytes = [0; LENGTH_BYTES as usize];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut bytes)?;
        self.mask.apply_at(STREAM_CONTEXT, offset, &mut bytes);
        let record = u64::from(u32::from_be_bytes(bytes));
        if record > self.limits.maximum_encoded_bytes() as u64
            || offset + LENGTH_BYTES + record > length
        {
            return Ok(None);
        }
        let mut encoded = vec![0; record as usize];
        self.file.read_exact(&mut encoded)?;
        self.mask
            .apply_at(STREAM_CONTEXT, offset + LENGTH_BYTES, &mut encoded);
        Ok(Some(encoded))
    }

    /// Stores the whole walk in `store`, checking every link once more on its way in, and removes
    /// the file. A slot that holds them only then gets its name, so a crash here costs the slot.
    pub(crate) fn into_store(
        mut self,
        store: &TraiDagStore,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
    ) -> Result<(), WalkedBridgesError> {
        let length = self.written;
        let mut offset = 0;
        let mut source = self.root;
        while let Some(encoded) = self.read_at(offset, length)? {
            let bridge = CertifiedSnapshotBridge::decode(rules, &encoded, self.limits)?;
            let stored = source.store_on(store, rules, genesis, &bridge, self.limits)?;
            source = SnapshotBridgeSource::Anchor(stored.target());
            offset += LENGTH_BYTES + encoded.len() as u64;
        }
        let Self { path, file, .. } = self;
        drop(file);

        if let Some(data_dir) = path.parent() {
            super::discard_download_stages(data_dir)?;
        }
        Ok(())
    }
}

/// Starts the walk of a node that replaces its store with the links that store holds, unless an
/// earlier attempt left more. Returns where its path ends.
pub(crate) fn seed_walked_bridges(
    data_dir: &Path,
    chain: &ChainStore,
) -> Result<Option<FinalizedHead>, WalkedBridgesError> {
    let mask = load_or_create_persistence_mask_key(data_dir)?.offset_mask();
    let path = walked_bridges_path(data_dir);
    let mut file = open_file(&path)?;
    let mut written = 0;
    let seeding = file.metadata()?.len() == 0;
    let store = chain.store();
    let mut source = chain.genesis().finalized_head();
    let mut end = None;
    while let Some((key, encoded)) = store.certified_snapshot_bridge_bytes_after(source)? {
        if seeding {
            write_record(&mut file, &mask, written, &encoded)?;
            written += LENGTH_BYTES + encoded.len() as u64;
        }
        source = key.target_head();
        end = Some(source);
    }
    Ok(end)
}

fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

fn write_record(
    file: &mut File,
    mask: &PersistenceOffsetMask,
    offset: u64,
    encoded: &[u8],
) -> Result<(), WalkedBridgesError> {
    let length = u32::try_from(encoded.len()).map_err(|_| WalkedBridgesError::Length)?;
    let mut record = Vec::with_capacity(LENGTH_BYTES as usize + encoded.len());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(encoded);
    mask.apply_at(STREAM_CONTEXT, offset, &mut record);
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&record)?;
    Ok(())
}
