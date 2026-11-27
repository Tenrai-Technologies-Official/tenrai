use super::super::{
    StoreError, TraiDagStore, archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY, schema,
};
#[cfg(test)]
use super::ExpectedFinalizedHead;
use super::{FINALITY_HALT_KEY, FINALIZED_HEAD_KEY, GENESIS_HEAD_KEY};
#[cfg(test)]
use crate::{ArchiveVerificationCheckpoint, ArchiveVerificationCheckpointError};
#[cfg(test)]
use rocksdb::WriteBatch;
#[cfg(test)]
use tenrai_traidag::GenesisDescriptor;
use tenrai_traidag::{FinalizedHead, FinalizedHeadRecordError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GenesisBootstrapError {
    #[error("the genesis descriptor does not match this store identity")]
    IdentityMismatch,
    #[error("genesis head must use finalized height zero")]
    Height,
    #[error("genesis head does not match the store chain ID")]
    ChainId,
    #[error("genesis head does not match the store parameter profile")]
    Parameters,
    #[error("the genesis installer lock was poisoned")]
    InstallLockPoisoned,
    #[error("stored finalized head is malformed")]
    StoredHeadMalformed,
    #[error("stored genesis head is malformed")]
    StoredGenesisMalformed,
    #[error("stored genesis head does not have height zero")]
    StoredGenesisHeight,
    #[error("stored genesis and finalized heads are incomplete")]
    IncompleteHeadRecords,
    #[error("the genesis head is already initialized")]
    AlreadyInitialized,
    #[error("cut or state data exists before genesis initialization")]
    StatePresent,
    #[error(transparent)]
    Head(#[from] FinalizedHeadRecordError),
    #[cfg(test)]
    #[error("genesis archive checkpoint is invalid: {0}")]
    ArchiveCheckpoint(#[from] ArchiveVerificationCheckpointError),
    #[error(transparent)]
    Storage(#[from] StoreError),
}

impl TraiDagStore {
    /// Test-only head bootstrap.
    #[cfg(test)]
    pub(crate) fn initialize_genesis(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<(), GenesisBootstrapError> {
        if genesis.chain_id() != self.identity.chain_id()
            || genesis.params_hash() != self.identity.params_hash()
            || genesis.genesis_id() != self.identity.genesis_hash()
        {
            return Err(GenesisBootstrapError::IdentityMismatch);
        }
        let head = ExpectedFinalizedHead::from_bytes(genesis.head_record())?;
        self.initialize_head_record(head)
    }

    #[cfg(test)]
    pub(crate) fn initialize_genesis_head_for_test(
        &self,
        genesis: ExpectedFinalizedHead,
    ) -> Result<(), GenesisBootstrapError> {
        self.initialize_head_record(genesis)
    }

    #[cfg(test)]
    fn initialize_head_record(
        &self,
        genesis: ExpectedFinalizedHead,
    ) -> Result<(), GenesisBootstrapError> {
        let decoded = genesis.decode()?;
        if decoded.height() != 0 {
            return Err(GenesisBootstrapError::Height);
        }
        if decoded.chain_id() != self.identity.chain_id() {
            return Err(GenesisBootstrapError::ChainId);
        }
        if decoded.params_hash() != self.identity.params_hash() {
            return Err(GenesisBootstrapError::Parameters);
        }

        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| GenesisBootstrapError::InstallLockPoisoned)?;
        self.assert_genesis_slot_empty()?;

        let meta = self.cf(schema::CF_META)?;
        let archive_checkpoint = ArchiveVerificationCheckpoint::new(self.identity, decoded)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(&meta, GENESIS_HEAD_KEY, genesis.as_bytes());
        batch.put_cf(&meta, FINALIZED_HEAD_KEY, genesis.as_bytes());
        batch.put_cf(
            &meta,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            archive_checkpoint.encode(),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    pub(super) fn assert_genesis_slot_empty(&self) -> Result<(), GenesisBootstrapError> {
        let meta = self.cf(schema::CF_META)?;
        let stored_genesis = self
            .db
            .get_cf(&meta, GENESIS_HEAD_KEY)
            .map_err(StoreError::from)?;
        let stored_finalized = self
            .db
            .get_cf(&meta, FINALIZED_HEAD_KEY)
            .map_err(StoreError::from)?;
        let stored_checkpoint = self
            .db
            .get_cf(&meta, ARCHIVE_VERIFICATION_CHECKPOINT_KEY)
            .map_err(StoreError::from)?;
        match (stored_genesis, stored_finalized, stored_checkpoint) {
            (Some(genesis), Some(finalized), _) => {
                let stored_genesis = FinalizedHead::decode_record(&genesis)
                    .map_err(|_| GenesisBootstrapError::StoredGenesisMalformed)?;
                if stored_genesis.height() != 0 {
                    return Err(GenesisBootstrapError::StoredGenesisHeight);
                }
                FinalizedHead::decode_record(&finalized)
                    .map_err(|_| GenesisBootstrapError::StoredHeadMalformed)?;
                return Err(GenesisBootstrapError::AlreadyInitialized);
            }
            (None, None, None) => {}
            _ => return Err(GenesisBootstrapError::IncompleteHeadRecords),
        }
        if self
            .db
            .get_cf(&meta, FINALITY_HALT_KEY)
            .map_err(StoreError::from)?
            .is_some()
        {
            return Err(GenesisBootstrapError::StatePresent);
        }
        for column in schema::COLUMN_FAMILY_NAMES {
            if column == "default" || column == schema::CF_META {
                continue;
            }
            let column = self.cf(column)?;
            if self
                .db
                .iterator_cf(&column, rocksdb::IteratorMode::Start)
                .next()
                .is_some()
            {
                return Err(GenesisBootstrapError::StatePresent);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/bootstrap.rs"]
mod tests;
