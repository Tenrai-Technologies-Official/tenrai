//! Record each durable output segment and the next traversal mark.
//! On restart, verify the segment prefix and recover the walk from the map root.
//! Validate the complete package before serving it.

use super::*;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::patricia::KEY_BYTES;

const MAGIC: &[u8; 8] = b"TRPKGPR1";
const HEADER_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_PACKAGE_PROGRESS_HEADER_V1";
const RECORD_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_PACKAGE_PROGRESS_RECORD_V1";
const DIGEST_BYTES: usize = 48;
/// Magic, genesis, height, cut and state root of the snapshot, then their digest.
const HEADER_BYTES: usize = MAGIC.len() + 48 + 8 + 48 + 48;
/// Segment metadata followed by the path, depth, node and traversal counts.
const PAYLOAD_BYTES: usize = 4 + 48 + 4 + KEY_BYTES + 2 + 48 + 8 + 8;
const RECORD_BYTES: usize = PAYLOAD_BYTES + DIGEST_BYTES;
/// Bound reads even if the progress file is corrupt.
const MAX_FILE_BYTES: u64 = 64 << 20;

/// Progress starts with the first complete output segment.
pub(super) struct ExportProgress {
    path: PathBuf,
    header: [u8; HEADER_BYTES],
    digest: Hash384,
    file: Option<File>,
}

/// Reusable output segments and the mark following each one.
pub(super) struct ProgressFound {
    pub(super) kept: Vec<SegmentDescriptor>,
    marks: Vec<WalkMark>,
}

impl ProgressFound {
    /// First node after the retained prefix.
    pub(super) fn mark(&self) -> Option<WalkMark> {
        self.marks.last().copied()
    }

    /// Truncate to the verified prefix.
    pub(super) fn keep(&mut self, whole: usize) {
        self.kept.truncate(whole);
        self.marks.truncate(whole);
    }

    /// The length of the progress file that notes the segments kept.
    fn length(&self) -> u64 {
        let bytes = HEADER_BYTES + DIGEST_BYTES + self.kept.len() * RECORD_BYTES;
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }
}

impl ExportProgress {
    /// Replace stale progress only after the first complete segment.
    pub(super) fn create(
        path: &Path,
        genesis: GenesisDescriptor,
        locator: FinalizedStateLocator,
    ) -> std::io::Result<Self> {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let (header, digest) = header(genesis, locator);
        Ok(Self {
            path: path.to_path_buf(),
            header,
            digest,
            file: None,
        })
    }

    /// Read records for this snapshot up to the first invalid or incomplete record.
    pub(super) fn found(
        path: &Path,
        genesis: GenesisDescriptor,
        locator: FinalizedStateLocator,
        state: tenrai_traidag::StateCommitment,
    ) -> Option<ProgressFound> {
        if fs::metadata(path).ok()?.len() > MAX_FILE_BYTES {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        let (expected, digest) = header(genesis, locator);
        let (head, records) = bytes.split_at_checked(HEADER_BYTES + DIGEST_BYTES)?;
        if head[..HEADER_BYTES] != expected || head[HEADER_BYTES..] != *digest.as_bytes() {
            return None;
        }
        let root = SnapshotNamespace::Utxo.state_root(state);
        let mut kept = Vec::new();
        let mut marks = Vec::new();
        for (index, record) in records.as_chunks::<RECORD_BYTES>().0.iter().enumerate() {
            let (payload, sealed) = record.split_at(PAYLOAD_BYTES);
            if sha384_domain_hash(RECORD_DOMAIN, &[digest.as_bytes(), payload]).as_bytes() != sealed
            {
                break;
            }
            let Some((descriptor, mark)) = decode(payload, index, root) else {
                break;
            };
            kept.push(descriptor);
            marks.push(mark);
        }
        (!kept.is_empty()).then_some(ProgressFound { kept, marks })
    }

    /// Resume logging after the retained segment prefix.
    pub(super) fn resume(
        path: &Path,
        genesis: GenesisDescriptor,
        locator: FinalizedStateLocator,
        found: &ProgressFound,
    ) -> std::io::Result<Self> {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.set_len(found.length())?;
        file.sync_all()?;
        file.seek(SeekFrom::End(0))?;
        let (header, digest) = header(genesis, locator);
        Ok(Self {
            path: path.to_path_buf(),
            header,
            digest,
            file: Some(file),
        })
    }

    /// Record a durable segment and the first node of the next one.
    pub(super) fn record(
        &mut self,
        segment: &SnapshotSegment,
        mark: WalkMark,
    ) -> std::io::Result<()> {
        let length = u32::try_from(segment.bytes().len()).map_err(std::io::Error::other)?;
        let mut record = Vec::with_capacity(RECORD_BYTES);
        record.extend_from_slice(&segment.index().to_be_bytes());
        record.extend_from_slice(segment.commitment().as_bytes());
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(&mark.place.0);
        record.extend_from_slice(&mark.place.1.to_be_bytes());
        record.extend_from_slice(mark.id.as_bytes());
        record.extend_from_slice(&mark.nodes_before.to_be_bytes());
        record.extend_from_slice(&mark.leaves_before.to_be_bytes());
        let sealed = sha384_domain_hash(RECORD_DOMAIN, &[self.digest.as_bytes(), &record]);
        record.extend_from_slice(sealed.as_bytes());
        match &mut self.file {
            Some(file) => {
                file.write_all(&record)?;
                file.sync_data()
            }
            None => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&self.path)?;
                file.write_all(&self.header)?;
                file.write_all(self.digest.as_bytes())?;
                file.write_all(&record)?;
                file.sync_all()?;
                self.file = Some(file);
                Ok(())
            }
        }
    }
}

fn header(
    genesis: GenesisDescriptor,
    locator: FinalizedStateLocator,
) -> ([u8; HEADER_BYTES], Hash384) {
    let mut header = [0; HEADER_BYTES];
    let (genesis_id, cut_id, state_root) =
        (genesis.genesis_id(), locator.cut_id(), locator.state_root());
    let parts: [&[u8]; 5] = [
        MAGIC,
        genesis_id.as_bytes(),
        &locator.height().to_be_bytes(),
        cut_id.as_bytes(),
        state_root.as_bytes(),
    ];
    let mut at = 0;
    for part in parts {
        header[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    let digest = sha384_domain_hash(HEADER_DOMAIN, &[&header]);
    (header, digest)
}

/// Decode the descriptor and restart mark for the expected segment index.
fn decode(payload: &[u8], index: usize, root: Hash384) -> Option<(SegmentDescriptor, WalkMark)> {
    let mut rest = payload;
    let mut take = |bytes: usize| {
        let (taken, left) = rest.split_at_checked(bytes)?;
        rest = left;
        Some(taken)
    };
    let segment = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let commitment = Hash384(take(48)?.try_into().ok()?);
    let length = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let path = take(KEY_BYTES)?.try_into().ok()?;
    let depth = u16::from_be_bytes(take(2)?.try_into().ok()?);
    let id = Hash384(take(48)?.try_into().ok()?);
    let nodes_before = u64::from_be_bytes(take(8)?.try_into().ok()?);
    let leaves_before = u64::from_be_bytes(take(8)?.try_into().ok()?);
    if usize::try_from(segment).ok()? != index {
        return None;
    }
    let descriptor =
        SegmentDescriptor::new(SnapshotNamespace::Utxo, segment, root, commitment, length).ok()?;
    let mark = WalkMark {
        place: (path, depth),
        id,
        nodes_before,
        leaves_before,
    };
    Some((descriptor, mark))
}
