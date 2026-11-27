use super::{FinalizedStateRecordError, StoreError, TraiDagStore, schema::CF_INDEX_META};
use crate::{EpochSnapshotAnchor, EpochSnapshotAnchorError, EpochSnapshotAnchorOrigin};
use rocksdb::WriteBatch;
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    GenesisDescriptor, ResolvedFinalizedState, ResolvedFinalizedStateError, RuleSchedule,
    StateCommitmentError,
};
use thiserror::Error;

const BY_CUT_PREFIX: &[u8] = b"epoch-snapshot/cut/";
const BY_EPOCH_PREFIX: &[u8] = b"epoch-snapshot/epoch/";

/// Errors raised while indexing frozen epoch state.
#[derive(Debug, Error)]
pub enum EpochSnapshotStoreError {
    #[error("epoch snapshot index lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("epoch snapshot anchor is invalid: {0}")]
    Anchor(#[from] EpochSnapshotAnchorError),
    #[error("stored certified cut is invalid: {0}")]
    CertifiedCut(#[from] crate::RawCertifiedCutRecordError),
    #[error("stored state commitment is invalid: {0}")]
    StateCommitment(#[from] StateCommitmentError),
    #[error("the supplied consensus profile does not match the genesis descriptor")]
    ProfileIdentity,
    #[error("epoch snapshot host is after durable finality")]
    HostAfterFinality,
    #[error("epoch snapshot source is after its hosting state")]
    SourceAfterHost,
    #[error("epoch snapshot source is not at the scheduled finalized height")]
    SourceHeight,
    #[error("genesis-origin snapshots are resolved from the genesis state, not this index")]
    GenesisOrigin,
    #[error("epoch snapshot candidate-height arithmetic overflowed")]
    CandidateHeightOverflow,
    #[error("epoch snapshot epoch does not match the candidate-height schedule")]
    EpochSchedule,
    #[error("finalized state has no durable height index")]
    FinalizedHeightMissing,
    #[error("finalized state cut does not match its durable height index")]
    FinalizedHeightMismatch,
    #[error("finalized state has no durable certified-cut record")]
    FinalizedCutMissing,
    #[error("finalized state has no durable verified-finality marker")]
    FinalizedVerificationMissing,
    #[error("durable verified-finality marker is malformed")]
    FinalizedVerificationMalformed,
    #[error("durable verified-finality marker does not match the certified cut")]
    FinalizedVerificationMismatch,
    #[error("height-zero finalized head does not match immutable genesis")]
    FinalizedGenesisHeadMismatch,
    #[error("finalized state cut does not match the active network")]
    FinalizedCutIdentity,
    #[error("finalized state cut has a different height")]
    FinalizedCutHeight,
    #[error("finalized state cut has a different state root")]
    FinalizedCutStateRoot,
    #[error("finalized state has no durable state commitment")]
    FinalizedStateMissing,
    #[error("durable state commitment does not match its certified cut")]
    FinalizedStateMismatch,
    #[error("durable state commitment does not match the requested root")]
    FinalizedStateRoot,
    #[error("a TSP-2-disabled rule profile committed a non-disabled compute root")]
    FinalizedTsp2ComputeRoot,
    #[error("stored finalized state does not form a valid resolved state: {0}")]
    ResolvedState(#[from] ResolvedFinalizedStateError),
    #[error("epoch snapshot root does not match its hosting state commitment")]
    EpochStateRoot,
    #[error("epoch snapshot index contains only one side of its cut/epoch mapping")]
    IncompleteIndex,
    #[error("epoch snapshot index points to a different anchor")]
    IndexMismatch,
    #[error("epoch snapshot index contains a malformed cut identifier")]
    IndexValueLength,
}

impl From<FinalizedStateRecordError> for EpochSnapshotStoreError {
    fn from(error: FinalizedStateRecordError) -> Self {
        match error {
            FinalizedStateRecordError::Storage(error) => Self::Storage(error),
            FinalizedStateRecordError::Rocks(error) => Self::Rocks(error),
            FinalizedStateRecordError::CertifiedCut(error) => Self::CertifiedCut(error),
            FinalizedStateRecordError::StateCommitment(error) => Self::StateCommitment(error),
            FinalizedStateRecordError::HeightMissing => Self::FinalizedHeightMissing,
            FinalizedStateRecordError::HeightMismatch => Self::FinalizedHeightMismatch,
            FinalizedStateRecordError::CutMissing => Self::FinalizedCutMissing,
            FinalizedStateRecordError::VerificationMissing => Self::FinalizedVerificationMissing,
            FinalizedStateRecordError::VerificationMalformed => {
                Self::FinalizedVerificationMalformed
            }
            FinalizedStateRecordError::VerificationMismatch => Self::FinalizedVerificationMismatch,
            FinalizedStateRecordError::GenesisHeadMismatch => Self::FinalizedGenesisHeadMismatch,
            FinalizedStateRecordError::CutIdentity => Self::FinalizedCutIdentity,
            FinalizedStateRecordError::CutHeight => Self::FinalizedCutHeight,
            FinalizedStateRecordError::CutStateRoot => Self::FinalizedCutStateRoot,
            FinalizedStateRecordError::StateMissing => Self::FinalizedStateMissing,
            FinalizedStateRecordError::StateMismatch => Self::FinalizedStateMismatch,
            FinalizedStateRecordError::StateRoot => Self::FinalizedStateRoot,
            FinalizedStateRecordError::DisabledTsp2ComputeRoot => Self::FinalizedTsp2ComputeRoot,
            FinalizedStateRecordError::Resolved(error) => Self::ResolvedState(error),
        }
    }
}

impl TraiDagStore {
    /// Records a lookup only; the state columns stay the only source of consensus data.
    pub fn persist_epoch_snapshot_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor: EpochSnapshotAnchor,
    ) -> Result<(), EpochSnapshotStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| EpochSnapshotStoreError::LockPoisoned)?;
        self.assert_epoch_snapshot_context(genesis, rules)?;
        if anchor.origin() == EpochSnapshotAnchorOrigin::Genesis {
            return Err(EpochSnapshotStoreError::GenesisOrigin);
        }
        self.validate_epoch_snapshot_anchor(genesis, rules, anchor)?;

        let index = self.cf(CF_INDEX_META)?;
        let cut_key = by_cut_key(anchor.finalized_cut_id());
        let epoch_key = by_epoch_key(anchor.epoch());
        let by_cut = self.db.get_cf(&index, &cut_key)?;
        let by_epoch = self.db.get_cf(&index, &epoch_key)?;

        match (by_cut, by_epoch) {
            (None, None) => {
                let mut batch = WriteBatch::default();
                batch.put_cf(&index, cut_key, anchor.encode());
                batch.put_cf(&index, epoch_key, anchor.finalized_cut_id().as_bytes());
                self.write_sync(batch)?;
                Ok(())
            }
            (Some(by_cut), Some(by_epoch)) => {
                let stored = EpochSnapshotAnchor::from_bytes(&by_cut)?;
                let indexed_cut = cut_id_from_bytes(&by_epoch)?;
                if stored != anchor || indexed_cut != anchor.finalized_cut_id() {
                    return Err(EpochSnapshotStoreError::IndexMismatch);
                }
                Ok(())
            }
            (Some(_), None) | (None, Some(_)) => Err(EpochSnapshotStoreError::IncompleteIndex),
        }
    }

    /// Loads an epoch snapshot anchor only when both index directions and finality agree.
    pub fn load_epoch_snapshot_by_epoch(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        epoch: u64,
    ) -> Result<Option<EpochSnapshotAnchor>, EpochSnapshotStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| EpochSnapshotStoreError::LockPoisoned)?;
        self.assert_epoch_snapshot_context(genesis, rules)?;

        let index = self.cf(CF_INDEX_META)?;
        let Some(cut_id) = self.db.get_cf(&index, by_epoch_key(epoch))? else {
            return Ok(None);
        };
        let cut_id = cut_id_from_bytes(&cut_id)?;
        let Some(anchor) = self.read_epoch_snapshot_by_cut(&index, cut_id)? else {
            return Err(EpochSnapshotStoreError::IncompleteIndex);
        };
        if anchor.epoch() != epoch || anchor.finalized_cut_id() != cut_id {
            return Err(EpochSnapshotStoreError::IndexMismatch);
        }
        self.validate_epoch_snapshot_anchor(genesis, rules, anchor)?;
        Ok(Some(anchor))
    }

    /// Loads an epoch snapshot anchor by the finalized cut that hosts its epoch root.
    pub fn load_epoch_snapshot_by_cut(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        cut_id: Hash384,
    ) -> Result<Option<EpochSnapshotAnchor>, EpochSnapshotStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| EpochSnapshotStoreError::LockPoisoned)?;
        self.assert_epoch_snapshot_context(genesis, rules)?;

        let index = self.cf(CF_INDEX_META)?;
        let Some(anchor) = self.read_epoch_snapshot_by_cut(&index, cut_id)? else {
            return Ok(None);
        };
        let Some(indexed_cut) = self.db.get_cf(&index, by_epoch_key(anchor.epoch()))? else {
            return Err(EpochSnapshotStoreError::IncompleteIndex);
        };
        if cut_id_from_bytes(&indexed_cut)? != cut_id {
            return Err(EpochSnapshotStoreError::IndexMismatch);
        }
        self.validate_epoch_snapshot_anchor(genesis, rules, anchor)?;
        Ok(Some(anchor))
    }

    fn assert_epoch_snapshot_context(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), EpochSnapshotStoreError> {
        if !rules.starts_from(genesis) {
            return Err(EpochSnapshotStoreError::ProfileIdentity);
        }
        self.assert_genesis_descriptor(genesis)?;
        Ok(())
    }

    fn read_epoch_snapshot_by_cut(
        &self,
        index: &Arc<rocksdb::BoundColumnFamily<'_>>,
        cut_id: Hash384,
    ) -> Result<Option<EpochSnapshotAnchor>, EpochSnapshotStoreError> {
        self.db
            .get_cf(index, by_cut_key(cut_id))?
            .map(|bytes| EpochSnapshotAnchor::from_bytes(&bytes))
            .transpose()
            .map_err(EpochSnapshotStoreError::from)
    }

    fn validate_epoch_snapshot_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor: EpochSnapshotAnchor,
    ) -> Result<(), EpochSnapshotStoreError> {
        if anchor.epoch() == 0 {
            return Err(EpochSnapshotStoreError::GenesisOrigin);
        }
        let finalized = self.read_durable_finalized_head()?;
        if anchor.finalized_height() > finalized.height() {
            return Err(EpochSnapshotStoreError::HostAfterFinality);
        }
        let host = self.resolve_finalized_state(
            genesis,
            rules,
            anchor.finalized_height(),
            anchor.finalized_cut_id(),
            anchor.finalized_state_root(),
        )?;
        if host.state().epoch_state_root() != anchor.epoch_state_root() {
            return Err(EpochSnapshotStoreError::EpochStateRoot);
        }
        let candidate_height = anchor
            .finalized_height()
            .checked_add(1)
            .ok_or(EpochSnapshotStoreError::CandidateHeightOverflow)?;
        let epochs = rules.at(candidate_height).epoch_rules();
        if epochs.epoch_at_finalized_height(candidate_height) != anchor.epoch() {
            return Err(EpochSnapshotStoreError::EpochSchedule);
        }

        match anchor.origin() {
            EpochSnapshotAnchorOrigin::Genesis => {
                return Err(EpochSnapshotStoreError::GenesisOrigin);
            }
            EpochSnapshotAnchorOrigin::Finalized(source) => {
                let expected_height = epochs
                    .snapshot_source_height(anchor.epoch())
                    .map_err(|_| EpochSnapshotStoreError::EpochSchedule)?;
                if source.height() != expected_height {
                    return Err(EpochSnapshotStoreError::SourceHeight);
                }
                if source.height() > anchor.finalized_height() {
                    return Err(EpochSnapshotStoreError::SourceAfterHost);
                }
                self.resolve_finalized_state(
                    genesis,
                    rules,
                    source.height(),
                    source.cut_id(),
                    source.state_root(),
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_finalized_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
    ) -> Result<ResolvedFinalizedState, EpochSnapshotStoreError> {
        self.resolve_finalized_state_record(genesis, rules, height, cut_id, state_root)
            .map_err(EpochSnapshotStoreError::from)
    }

    pub(crate) fn read_durable_finalized_head(
        &self,
    ) -> Result<tenrai_traidag::DecodedFinalizedHeadRecord, EpochSnapshotStoreError> {
        self.read_finalized_head_record()
            .map_err(EpochSnapshotStoreError::from)
    }
}

fn by_cut_key(cut_id: Hash384) -> Vec<u8> {
    let mut key = Vec::with_capacity(BY_CUT_PREFIX.len() + cut_id.as_bytes().len());
    key.extend_from_slice(BY_CUT_PREFIX);
    key.extend_from_slice(cut_id.as_bytes());
    key
}

fn by_epoch_key(epoch: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(BY_EPOCH_PREFIX.len() + std::mem::size_of::<u64>());
    key.extend_from_slice(BY_EPOCH_PREFIX);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

fn cut_id_from_bytes(bytes: &[u8]) -> Result<Hash384, EpochSnapshotStoreError> {
    let bytes: [u8; 48] = bytes
        .try_into()
        .map_err(|_| EpochSnapshotStoreError::IndexValueLength)?;
    Ok(Hash384(bytes))
}
