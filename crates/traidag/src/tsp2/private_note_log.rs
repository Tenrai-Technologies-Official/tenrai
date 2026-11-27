//! Append notes in execution order and record spends in the nullifier set.
//! The recovery manifest binds contiguous capsule segments for a complete scan.

use std::sync::OnceLock;

use super::creation_lineage::TSP2_CREATION_LINEAGE_BYTES;
#[cfg(test)]
use super::tsp2_test_creation_lineage;
use super::{
    Tsp2CreationLineage, Tsp2CreationLineageError, Tsp2NoteTreeError, Tsp2NoteTreeState,
    tsp2_note_tree_descriptor_digest,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Version of the TSP-2 append-only private-note log state.
pub(crate) const TSP2_PRIVATE_NOTE_LOG_STATE_VERSION: u16 = 2;
/// Version of one recovery-segment manifest state.
pub(crate) const TSP2_RECOVERY_LOG_STATE_VERSION: u16 = 2;
/// Fixed number of note/capsule entries in one recovery segment.
pub(crate) const TSP2_RECOVERY_LOG_SEGMENT_ENTRIES: u16 = 256;
/// Fixed width of one canonical private-note recovery-log entry.
///
/// This is an internal state codec only.
pub const TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES: usize = (2 * 48) + TSP2_CREATION_LINEAGE_BYTES;

const RECOVERY_LOG_SEGMENT_DEPTH: usize = 8;
const RECOVERY_LOG_MMR_DEPTH: usize = 56;
const RECOVERY_LOG_MAX_SEALED_SEGMENTS: u64 = 1_u64 << RECOVERY_LOG_MMR_DEPTH;
const RECOVERY_LOG_STATE_HEADER_BYTES: usize = 2 + 48 + 2 + 8 + 2;

/// Domain for one capsule-recovery entry.
pub(crate) const TSP2_RECOVERY_LOG_ENTRY_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECOVERY_LOG_V4_ENTRY_LINEAGE_V1";
/// Domain for one fixed-width recovery-segment branch.
pub(crate) const TSP2_RECOVERY_LOG_SEGMENT_BRANCH_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECOVERY_LOG_V4_SEGMENT_BRANCH";
/// Domain for an empty recovery-segment leaf.
pub(crate) const TSP2_RECOVERY_LOG_EMPTY_SEGMENT_LEAF_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECOVERY_LOG_V4_EMPTY_SEGMENT_LEAF";
/// Domain for a sealed-segment manifest frontier node.
pub(crate) const TSP2_RECOVERY_LOG_MMR_BRANCH_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECOVERY_LOG_V4_MMR_BRANCH";
/// Domain for an unused sealed-segment manifest frontier position.
pub(crate) const TSP2_RECOVERY_LOG_EMPTY_MMR_FRONTIER_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECOVERY_LOG_V4_EMPTY_MMR_FRONTIER";
/// Domain for the complete recovery-segment manifest commitment.
pub(crate) const TSP2_RECOVERY_LOG_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_RECOVERY_LOG_V4_STATE";
/// Domain for the combined note-tree and recovery-manifest commitment.
pub(crate) const TSP2_PRIVATE_NOTE_LOG_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_PRIVATE_NOTE_LOG_V4_STATE";
/// Domain for the fixed private-note-log layout descriptor.
pub(crate) const TSP2_PRIVATE_NOTE_LOG_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_PRIVATE_NOTE_LOG_V4_DESCRIPTOR_V3";

/// Immutable layout description for the private-note log.
pub(crate) const TSP2_PRIVATE_NOTE_LOG_DESCRIPTOR: &[u8] = b"TSP2-PRIVATE-NOTE-LOG-DESCRIPTOR\x00\
descriptor_version:u16be=3\x00\
note_tree:exact_v4_append_only_note_commitment_and_capsule_digest_and_creation_lineage_commitment_tree+transitively_bound_descriptor_digest\x00\
recovery_entry:index:u64be+note_commitment:hash384+capsule_digest:hash384+creation_lineage(version:u16be+admission_anchor_height:u64be+admission_anchor_digest:hash384+suite_binding_digest:hash384)\x00\
segment:fixed_binary_merkle+entries:u16be=256+contiguous_global_indices\x00\
manifest:append_only_sealed_segments_mmr+tail_segment+cursor\x00\
recovery:complete_prefix_scan_must_match_cursor_and_manifest_state;partial_scan_is_not_zero_balance\x00\
privacy:spends_publish_only_nullifiers;no_source_leaf_or_segment_coordinate_on_wire\x00\
activation:rules_with_private_transfers\x00";

/// Fixed length of one canonical recovery-manifest state.
pub(crate) const TSP2_RECOVERY_LOG_STATE_BYTES: usize =
    RECOVERY_LOG_STATE_HEADER_BYTES + ((RECOVERY_LOG_MMR_DEPTH + RECOVERY_LOG_SEGMENT_DEPTH) * 48);
/// Fixed length of one canonical private-note-log state.
pub(crate) const TSP2_PRIVATE_NOTE_LOG_STATE_BYTES: usize =
    2 + 48 + super::TSP2_NOTE_TREE_STATE_BYTES + TSP2_RECOVERY_LOG_STATE_BYTES;

/// Returns the stable fingerprint of the private-note-log layout.
pub(crate) fn tsp2_private_note_log_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_PRIVATE_NOTE_LOG_DESCRIPTOR_DOMAIN,
            &[
                TSP2_PRIVATE_NOTE_LOG_DESCRIPTOR,
                tsp2_note_tree_descriptor_digest().as_bytes(),
            ],
        )
    })
}

/// Public, non-identifying data needed to append one recovery entry.
///
/// The capsule bytes stay out of this state object until a suite defines their framing. A
/// storage reader must verify those bytes against `capsule_digest` before it hands an entry to a
/// recovery scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2PrivateNoteLogEntry {
    note_commitment: Hash384,
    capsule_digest: Hash384,
    creation_lineage: Tsp2CreationLineage,
}

impl Tsp2PrivateNoteLogEntry {
    /// Builds one nonzero note/capsule commitment pair.
    pub(crate) fn new(
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage: Tsp2CreationLineage,
    ) -> Result<Self, Tsp2PrivateNoteLogError> {
        let entry = Self {
            note_commitment,
            capsule_digest,
            creation_lineage,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Decodes one internal entry representation.
    ///
    /// The fixed field order is `note_commitment || capsule_digest || creation_lineage`; all fields
    /// remain structurally valid when reconstructed from retained state.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2PrivateNoteLogError> {
        if bytes.len() != TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES {
            return Err(Tsp2PrivateNoteLogError::EntryWrongLength);
        }
        Self::new(
            Hash384(copy_hash(&bytes[..48])),
            Hash384(copy_hash(&bytes[48..96])),
            Tsp2CreationLineage::from_canonical_bytes(&bytes[96..])?,
        )
    }

    /// Encodes this entry in the fixed internal state order.
    pub(crate) fn canonical_bytes(self) -> [u8; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES] {
        let mut bytes = [0; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES];
        bytes[..48].copy_from_slice(self.note_commitment.as_bytes());
        bytes[48..96].copy_from_slice(self.capsule_digest.as_bytes());
        bytes[96..].copy_from_slice(&self.creation_lineage.canonical_bytes());
        bytes
    }

    /// Rechecks the required nonzero commitments after a retained-state read.
    pub(crate) fn validate(self) -> Result<(), Tsp2PrivateNoteLogError> {
        if self.note_commitment == Hash384::ZERO {
            return Err(Tsp2PrivateNoteLogError::ZeroNoteCommitment);
        }
        if self.capsule_digest == Hash384::ZERO {
            return Err(Tsp2PrivateNoteLogError::ZeroCapsuleDigest);
        }
        Ok(())
    }

    /// Returns the public note commitment at this immutable log position.
    pub(crate) const fn note_commitment(self) -> Hash384 {
        self.note_commitment
    }

    /// Returns the digest of the retained capsule bytes.
    pub(crate) const fn capsule_digest(self) -> Hash384 {
        self.capsule_digest
    }

    /// Returns the opaque authenticated origin data retained for a
    /// lineage check. It is local recovery/storage data, never wire data.
    pub(crate) const fn creation_lineage(self) -> Tsp2CreationLineage {
        self.creation_lineage
    }

    fn leaf_hash(self, index: u64) -> Hash384 {
        sha384_domain_hash(
            TSP2_RECOVERY_LOG_ENTRY_DOMAIN,
            &[
                &TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes(),
                &index.to_be_bytes(),
                self.note_commitment.as_bytes(),
                self.capsule_digest.as_bytes(),
                &self.creation_lineage.canonical_bytes(),
            ],
        )
    }
}

/// Compact commitment to all sealed recovery segments plus one mutable tail.
///
/// It is rebuilt from a strictly consecutive stream. A single inclusion proof is not enough for
/// seed recovery because it cannot prove that an archive did not omit another entry; a complete
/// scan must rebuild this state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecoveryLogState {
    sealed_segment_count: u64,
    sealed_frontier: [Hash384; RECOVERY_LOG_MMR_DEPTH],
    tail_entry_count: u16,
    tail_frontier: [Hash384; RECOVERY_LOG_SEGMENT_DEPTH],
}

impl Tsp2RecoveryLogState {
    /// Creates the canonical empty recovery manifest.
    pub(crate) fn empty() -> Self {
        Self {
            sealed_segment_count: 0,
            sealed_frontier: empty_mmr_frontier(),
            tail_entry_count: 0,
            tail_frontier: empty_segment_frontier(),
        }
    }

    /// Returns the number of contiguous entries committed by this state.
    pub(crate) fn cursor(&self) -> u128 {
        (u128::from(self.sealed_segment_count) * u128::from(TSP2_RECOVERY_LOG_SEGMENT_ENTRIES))
            + u128::from(self.tail_entry_count)
    }

    /// Returns the number of immutable, complete recovery segments.
    #[cfg(test)]
    pub(crate) const fn sealed_segment_count(&self) -> u64 {
        self.sealed_segment_count
    }

    /// Returns the entry count in the current incomplete tail segment.
    #[cfg(test)]
    pub(crate) const fn tail_entry_count(&self) -> u16 {
        self.tail_entry_count
    }

    /// Commits the complete manifest state, including its cursor and tail.
    pub(crate) fn state_commitment(&self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_RECOVERY_LOG_STATE_DOMAIN, &[&bytes])
    }

    /// Appends one output in its canonical global position.
    ///
    /// The caller cannot supply the position: it is derived from the current cursor. On a full tail
    /// segment, its root becomes the next immutable manifest element and the tail resets before the
    /// method returns.
    pub(crate) fn append(
        &mut self,
        entry: Tsp2PrivateNoteLogEntry,
    ) -> Result<(), Tsp2PrivateNoteLogError> {
        self.validate()?;
        let index =
            u64::try_from(self.cursor()).map_err(|_| Tsp2PrivateNoteLogError::CapacityExhausted)?;
        let tail_index = u64::from(self.tail_entry_count);
        let mut tail_frontier = self.tail_frontier;
        let completed_segment_root = append_to_frontier(
            &mut tail_frontier,
            tail_index,
            entry.leaf_hash(index),
            &empty_segment_frontier(),
            segment_branch,
        )?;

        if self.tail_entry_count + 1 == TSP2_RECOVERY_LOG_SEGMENT_ENTRIES {
            let segment_root =
                completed_segment_root.ok_or(Tsp2PrivateNoteLogError::InconsistentTailFrontier)?;
            self.append_sealed_segment(segment_root)?;
            self.tail_entry_count = 0;
            self.tail_frontier = empty_segment_frontier();
        } else {
            if completed_segment_root.is_some() {
                return Err(Tsp2PrivateNoteLogError::InconsistentTailFrontier);
            }
            self.tail_entry_count += 1;
            self.tail_frontier = tail_frontier;
        }
        Ok(())
    }

    /// Decodes one fixed-width recovery-manifest state.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2PrivateNoteLogError> {
        if bytes.len() != TSP2_RECOVERY_LOG_STATE_BYTES {
            return Err(Tsp2PrivateNoteLogError::RecoveryStateWrongLength);
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_RECOVERY_LOG_STATE_VERSION {
            return Err(Tsp2PrivateNoteLogError::UnsupportedRecoveryStateVersion { version });
        }
        if Hash384(copy_hash(&bytes[2..50])) != tsp2_private_note_log_descriptor_digest() {
            return Err(Tsp2PrivateNoteLogError::RecoveryStateDescriptorMismatch);
        }
        let entries = u16::from_be_bytes([bytes[50], bytes[51]]);
        if entries != TSP2_RECOVERY_LOG_SEGMENT_ENTRIES {
            return Err(Tsp2PrivateNoteLogError::SegmentEntryCountMismatch { entries });
        }
        let sealed_segment_count = u64::from_be_bytes(
            bytes[52..60]
                .try_into()
                .expect("fixed recovery manifest sealed-count width"),
        );
        let tail_entry_count = u16::from_be_bytes([bytes[60], bytes[61]]);
        let sealed_frontier = std::array::from_fn(|level| {
            let offset = RECOVERY_LOG_STATE_HEADER_BYTES + (level * 48);
            Hash384(copy_hash(&bytes[offset..offset + 48]))
        });
        let tail_offset = RECOVERY_LOG_STATE_HEADER_BYTES + (RECOVERY_LOG_MMR_DEPTH * 48);
        let tail_frontier = std::array::from_fn(|level| {
            let offset = tail_offset + (level * 48);
            Hash384(copy_hash(&bytes[offset..offset + 48]))
        });
        let state = Self {
            sealed_segment_count,
            sealed_frontier,
            tail_entry_count,
            tail_frontier,
        };
        state.validate()?;
        Ok(state)
    }

    /// Encodes the canonical fixed-width recovery-manifest state.
    pub(crate) fn canonical_bytes(&self) -> [u8; TSP2_RECOVERY_LOG_STATE_BYTES] {
        let mut bytes = [0; TSP2_RECOVERY_LOG_STATE_BYTES];
        bytes[0..2].copy_from_slice(&TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(tsp2_private_note_log_descriptor_digest().as_bytes());
        bytes[50..52].copy_from_slice(&TSP2_RECOVERY_LOG_SEGMENT_ENTRIES.to_be_bytes());
        bytes[52..60].copy_from_slice(&self.sealed_segment_count.to_be_bytes());
        bytes[60..62].copy_from_slice(&self.tail_entry_count.to_be_bytes());
        for (level, node) in self.sealed_frontier.iter().enumerate() {
            let offset = RECOVERY_LOG_STATE_HEADER_BYTES + (level * 48);
            bytes[offset..offset + 48].copy_from_slice(node.as_bytes());
        }
        let tail_offset = RECOVERY_LOG_STATE_HEADER_BYTES + (RECOVERY_LOG_MMR_DEPTH * 48);
        for (level, node) in self.tail_frontier.iter().enumerate() {
            let offset = tail_offset + (level * 48);
            bytes[offset..offset + 48].copy_from_slice(node.as_bytes());
        }
        bytes
    }

    pub(crate) fn validate(&self) -> Result<(), Tsp2PrivateNoteLogError> {
        if self.sealed_segment_count > RECOVERY_LOG_MAX_SEALED_SEGMENTS {
            return Err(Tsp2PrivateNoteLogError::CapacityExhausted);
        }
        if self.sealed_segment_count == RECOVERY_LOG_MAX_SEALED_SEGMENTS
            && self.tail_entry_count != 0
        {
            return Err(Tsp2PrivateNoteLogError::CapacityExhausted);
        }
        if self.tail_entry_count >= TSP2_RECOVERY_LOG_SEGMENT_ENTRIES {
            return Err(Tsp2PrivateNoteLogError::TailEntryCountOutOfRange);
        }
        validate_frontier(
            &self.sealed_frontier,
            self.sealed_segment_count,
            &empty_mmr_frontier(),
            Tsp2PrivateNoteLogError::InconsistentSealedFrontier,
        )?;
        validate_frontier(
            &self.tail_frontier,
            u64::from(self.tail_entry_count),
            &empty_segment_frontier(),
            Tsp2PrivateNoteLogError::InconsistentTailFrontier,
        )?;
        Ok(())
    }

    fn append_sealed_segment(
        &mut self,
        segment_root: Hash384,
    ) -> Result<(), Tsp2PrivateNoteLogError> {
        if self.sealed_segment_count >= RECOVERY_LOG_MAX_SEALED_SEGMENTS {
            return Err(Tsp2PrivateNoteLogError::CapacityExhausted);
        }
        let mut frontier = self.sealed_frontier;
        let completed = append_to_frontier(
            &mut frontier,
            self.sealed_segment_count,
            segment_root,
            &empty_mmr_frontier(),
            mmr_branch,
        )?;
        if completed.is_some() && self.sealed_segment_count + 1 != RECOVERY_LOG_MAX_SEALED_SEGMENTS
        {
            return Err(Tsp2PrivateNoteLogError::CapacityExhausted);
        }
        self.sealed_segment_count += 1;
        self.sealed_frontier = frontier;
        Ok(())
    }
}

/// One coupled append-only note-tree and recovery-manifest state.
///
/// Both children advance from the same derived cursor. This prevents a node
/// from claiming a note-tree root while serving a shorter or reordered capsule
/// history for the same finalized state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2PrivateNoteLogState {
    note_tree: Tsp2NoteTreeState,
    recovery_log: Tsp2RecoveryLogState,
}

impl Tsp2PrivateNoteLogState {
    /// Creates the one canonical empty coupled state.
    pub(crate) fn empty() -> Self {
        Self {
            note_tree: Tsp2NoteTreeState::empty(),
            recovery_log: Tsp2RecoveryLogState::empty(),
        }
    }

    /// Returns the fixed-depth note tree used by the private relation.
    pub(crate) const fn note_tree(&self) -> &Tsp2NoteTreeState {
        &self.note_tree
    }

    /// Returns the contiguous recovery-log manifest.
    pub(crate) const fn recovery_log(&self) -> &Tsp2RecoveryLogState {
        &self.recovery_log
    }

    /// Returns the only cursor shared by the note tree and recovery log.
    pub(crate) fn cursor(&self) -> u128 {
        self.note_tree.next_leaf_index()
    }

    /// Commits both append-only children under one explicit domain.
    pub(crate) fn state_commitment(&self) -> Hash384 {
        sha384_domain_hash(
            TSP2_PRIVATE_NOTE_LOG_STATE_DOMAIN,
            &[
                &TSP2_PRIVATE_NOTE_LOG_STATE_VERSION.to_be_bytes(),
                tsp2_private_note_log_descriptor_digest().as_bytes(),
                self.note_tree.state_commitment().as_bytes(),
                self.recovery_log.state_commitment().as_bytes(),
            ],
        )
    }

    /// Atomically appends one output to both committed histories.
    pub(crate) fn append(
        &mut self,
        entry: Tsp2PrivateNoteLogEntry,
    ) -> Result<(), Tsp2PrivateNoteLogError> {
        self.validate()?;
        let mut note_tree = self.note_tree.clone();
        let mut recovery_log = self.recovery_log.clone();
        note_tree.append(
            entry.note_commitment(),
            entry.capsule_digest(),
            entry.creation_lineage().commitment(),
        )?;
        recovery_log.append(entry)?;
        if note_tree.next_leaf_index() != recovery_log.cursor() {
            return Err(Tsp2PrivateNoteLogError::CursorMismatch);
        }
        self.note_tree = note_tree;
        self.recovery_log = recovery_log;
        Ok(())
    }

    /// Decodes one fixed-width combined state.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2PrivateNoteLogError> {
        if bytes.len() != TSP2_PRIVATE_NOTE_LOG_STATE_BYTES {
            return Err(Tsp2PrivateNoteLogError::PrivateStateWrongLength);
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_PRIVATE_NOTE_LOG_STATE_VERSION {
            return Err(Tsp2PrivateNoteLogError::UnsupportedPrivateStateVersion { version });
        }
        if Hash384(copy_hash(&bytes[2..50])) != tsp2_private_note_log_descriptor_digest() {
            return Err(Tsp2PrivateNoteLogError::PrivateStateDescriptorMismatch);
        }
        let tree_end = 50 + super::TSP2_NOTE_TREE_STATE_BYTES;
        let note_tree = Tsp2NoteTreeState::from_canonical_bytes(&bytes[50..tree_end])?;
        let recovery_log = Tsp2RecoveryLogState::from_canonical_bytes(&bytes[tree_end..])?;
        let state = Self {
            note_tree,
            recovery_log,
        };
        state.validate()?;
        Ok(state)
    }

    /// Encodes the canonical fixed-width combined state.
    pub(crate) fn canonical_bytes(&self) -> [u8; TSP2_PRIVATE_NOTE_LOG_STATE_BYTES] {
        let mut bytes = [0; TSP2_PRIVATE_NOTE_LOG_STATE_BYTES];
        bytes[0..2].copy_from_slice(&TSP2_PRIVATE_NOTE_LOG_STATE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(tsp2_private_note_log_descriptor_digest().as_bytes());
        let tree_end = 50 + super::TSP2_NOTE_TREE_STATE_BYTES;
        bytes[50..tree_end].copy_from_slice(&self.note_tree.canonical_bytes());
        bytes[tree_end..].copy_from_slice(&self.recovery_log.canonical_bytes());
        bytes
    }

    pub(crate) fn validate(&self) -> Result<(), Tsp2PrivateNoteLogError> {
        self.note_tree.validate()?;
        self.recovery_log.validate()?;
        if self.note_tree.next_leaf_index() != self.recovery_log.cursor() {
            return Err(Tsp2PrivateNoteLogError::CursorMismatch);
        }
        Ok(())
    }
}

/// Structural failures in the append-only note/recovery-log model.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum Tsp2PrivateNoteLogError {
    #[error("a private-note log entry has the wrong fixed length")]
    EntryWrongLength,
    #[error("a private-note log entry has a zero note commitment")]
    ZeroNoteCommitment,
    #[error("a private-note log entry has a zero capsule digest")]
    ZeroCapsuleDigest,
    #[error(transparent)]
    CreationLineage(#[from] Tsp2CreationLineageError),
    #[error("the TSP-2 recovery manifest has the wrong length")]
    RecoveryStateWrongLength,
    #[error("unsupported TSP-2 recovery manifest version {version}")]
    UnsupportedRecoveryStateVersion { version: u16 },
    #[error("the TSP-2 recovery manifest uses another descriptor")]
    RecoveryStateDescriptorMismatch,
    #[error("the TSP-2 recovery manifest has {entries} entries per segment")]
    SegmentEntryCountMismatch { entries: u16 },
    #[error("the TSP-2 recovery manifest tail cursor is outside one segment")]
    TailEntryCountOutOfRange,
    #[error("the TSP-2 recovery manifest has an incoherent sealed frontier")]
    InconsistentSealedFrontier,
    #[error("the TSP-2 recovery manifest has an incoherent tail frontier")]
    InconsistentTailFrontier,
    #[error("the TSP-2 private-note log has the wrong length")]
    PrivateStateWrongLength,
    #[error("unsupported TSP-2 private-note log version {version}")]
    UnsupportedPrivateStateVersion { version: u16 },
    #[error("the TSP-2 private-note log uses another descriptor")]
    PrivateStateDescriptorMismatch,
    #[error("the TSP-2 note tree and recovery manifest have different cursors")]
    CursorMismatch,
    #[error("the TSP-2 private-note log is at its fixed capacity")]
    CapacityExhausted,
    #[error(transparent)]
    NoteTree(#[from] Tsp2NoteTreeError),
}

fn empty_segment_subtrees() -> [Hash384; RECOVERY_LOG_SEGMENT_DEPTH + 1] {
    static EMPTY: OnceLock<[Hash384; RECOVERY_LOG_SEGMENT_DEPTH + 1]> = OnceLock::new();
    *EMPTY.get_or_init(|| {
        let mut empty = [Hash384::ZERO; RECOVERY_LOG_SEGMENT_DEPTH + 1];
        empty[0] = sha384_domain_hash(
            TSP2_RECOVERY_LOG_EMPTY_SEGMENT_LEAF_DOMAIN,
            &[&TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes()],
        );
        for level in 1..=RECOVERY_LOG_SEGMENT_DEPTH {
            empty[level] = segment_branch(level - 1, empty[level - 1], empty[level - 1]);
        }
        empty
    })
}

fn empty_segment_frontier() -> [Hash384; RECOVERY_LOG_SEGMENT_DEPTH] {
    let empty = empty_segment_subtrees();
    std::array::from_fn(|level| empty[level])
}

fn empty_mmr_frontier() -> [Hash384; RECOVERY_LOG_MMR_DEPTH] {
    static EMPTY: OnceLock<[Hash384; RECOVERY_LOG_MMR_DEPTH]> = OnceLock::new();
    *EMPTY.get_or_init(|| {
        std::array::from_fn(|level| {
            sha384_domain_hash(
                TSP2_RECOVERY_LOG_EMPTY_MMR_FRONTIER_DOMAIN,
                &[
                    &TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes(),
                    &u8::try_from(level)
                        .expect("fixed MMR depth fits u8")
                        .to_be_bytes(),
                ],
            )
        })
    })
}

fn segment_branch(level: usize, left: Hash384, right: Hash384) -> Hash384 {
    sha384_domain_hash(
        TSP2_RECOVERY_LOG_SEGMENT_BRANCH_DOMAIN,
        &[
            &TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes(),
            &u8::try_from(level + 1)
                .expect("fixed segment depth fits u8")
                .to_be_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

fn mmr_branch(level: usize, left: Hash384, right: Hash384) -> Hash384 {
    sha384_domain_hash(
        TSP2_RECOVERY_LOG_MMR_BRANCH_DOMAIN,
        &[
            &TSP2_RECOVERY_LOG_STATE_VERSION.to_be_bytes(),
            &u8::try_from(level + 1)
                .expect("fixed MMR depth fits u8")
                .to_be_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

fn append_to_frontier<const DEPTH: usize>(
    frontier: &mut [Hash384; DEPTH],
    index: u64,
    mut node: Hash384,
    empty: &[Hash384; DEPTH],
    branch: fn(usize, Hash384, Hash384) -> Hash384,
) -> Result<Option<Hash384>, Tsp2PrivateNoteLogError> {
    let mut carry_index = index;
    for level in 0..DEPTH {
        if carry_index & 1 == 0 {
            frontier[level] = node;
            return Ok(None);
        }
        node = branch(level, frontier[level], node);
        frontier[level] = empty[level];
        carry_index >>= 1;
    }
    if carry_index != 0 {
        return Err(Tsp2PrivateNoteLogError::CapacityExhausted);
    }
    Ok(Some(node))
}

fn validate_frontier<const DEPTH: usize>(
    frontier: &[Hash384; DEPTH],
    count: u64,
    empty: &[Hash384; DEPTH],
    error: Tsp2PrivateNoteLogError,
) -> Result<(), Tsp2PrivateNoteLogError> {
    for level in 0..DEPTH {
        if (count >> level) & 1 == 0 && frontier[level] != empty[level] {
            return Err(error);
        }
    }
    Ok(())
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    bytes
        .try_into()
        .expect("fixed TSP-2 private-note-log hash width")
}

#[cfg(test)]
mod tests;
