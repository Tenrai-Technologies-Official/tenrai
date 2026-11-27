use super::{
    FinalizedStateLocator, HistoryError, StoreError, TraiDagStore, install::FINALIZED_HEAD_KEY,
    schema,
};
use crate::{
    ArchiveVerificationCheckpoint, ArchiveVerificationCheckpointError, FinalizedStateStoreError,
};
use tenrai_traidag::{
    CutValidationError, DecodedFinalizedHeadRecord, FinalizedHead, FinalizedHeadRecordError,
    GenesisDescriptor, RuleSchedule,
};
use thiserror::Error;

pub(super) const ARCHIVE_VERIFICATION_CHECKPOINT_KEY: &[u8] = b"archive-verification-checkpoint/v1";

#[derive(Debug, Error)]
pub enum ArchiveVerificationCheckpointStoreError {
    #[error("archive verification checkpoint lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("the finalized archive tip cannot be verified: {0}")]
    FinalizedHead(#[from] FinalizedStateStoreError),
    #[error("archive verification checkpoint is missing")]
    Missing,
    #[error("archive verification checkpoint is invalid: {0}")]
    Checkpoint(#[from] ArchiveVerificationCheckpointError),
    #[error("archive verification checkpoint has an invalid finalized head: {0}")]
    HeadRecord(#[from] FinalizedHeadRecordError),
    #[error("the finalized head changed while verifying archive history")]
    HeadMoved,
}

#[derive(Debug, Error)]
pub enum ArchiveHistoryStoreError {
    #[error("the archive tip cannot be verified: {source}")]
    Tip {
        #[source]
        source: FinalizedStateStoreError,
    },
    #[error("archive history at height {height} cannot be verified: {source}")]
    History {
        height: u64,
        #[source]
        source: HistoryError,
    },
    #[error("archive history is missing at height {height}")]
    MissingHistory { height: u64 },
    #[error("archive state at height {height} cannot be verified: {source}")]
    State {
        height: u64,
        #[source]
        source: FinalizedStateStoreError,
    },
    #[error("archive work body is missing at cut height {height}")]
    MissingWorkBody { height: u64 },
    #[error("archive work has the wrong registration height at cut height {height}")]
    RegistrationHeight { height: u64 },
    #[error("archive height cannot advance")]
    HeightOverflow,
    #[error("the archive recovery anchor is not retained as a finalized state")]
    RecoveryAnchor,
    #[error(
        "archive history at height {height} does not follow its certified predecessor: {source}"
    )]
    Predecessor {
        height: u64,
        #[source]
        source: CutValidationError,
    },
}

impl TraiDagStore {
    /// Verifies the atomic archive checkpoint against the current tip.
    pub fn verify_archive_checkpoint(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), ArchiveVerificationCheckpointStoreError> {
        let verified = self.finalized_head(genesis, rules)?;
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| ArchiveVerificationCheckpointStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;

        let head = self.read_archive_checkpoint_head()?;
        if head != FinalizedHead::decode_record(&verified.encode())? {
            return Err(ArchiveVerificationCheckpointStoreError::HeadMoved);
        }

        let checkpoint = self
            .read_archive_checkpoint()?
            .ok_or(ArchiveVerificationCheckpointStoreError::Missing)?;
        checkpoint.require_identity(self.identity)?;
        checkpoint.require_finalized_head(head)?;
        Ok(())
    }

    /// Verifies every retained archive record against finalized history.
    pub fn verify_archive_history(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), ArchiveHistoryStoreError> {
        self.verify_archive_history_from(genesis, rules, genesis.finalized_head())
    }

    /// Verifies the retained archive range after a snapshot recovery anchor.
    ///
    /// A recovered archive has no claim about history before `anchor`.
    pub fn verify_archive_history_from(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor: FinalizedHead,
    ) -> Result<(), ArchiveHistoryStoreError> {
        let tip = self
            .finalized_head(genesis, rules)
            .map_err(|source| ArchiveHistoryStoreError::Tip { source })?;
        let anchor_state = self
            .finalized_state_at(
                genesis,
                rules,
                FinalizedStateLocator::new(anchor.height(), anchor.cut_id(), anchor.state_root()),
            )
            .map_err(|_| ArchiveHistoryStoreError::RecoveryAnchor)?;
        if anchor_state.head() != anchor || anchor.height() > tip.height() {
            return Err(ArchiveHistoryStoreError::RecoveryAnchor);
        }
        if anchor == tip {
            return Ok(());
        }

        let mut previous = anchor;
        let mut previous_state = anchor_state.state();
        let mut height = anchor
            .height()
            .checked_add(1)
            .ok_or(ArchiveHistoryStoreError::HeightOverflow)?;

        loop {
            if height > tip.height() {
                return (previous == tip)
                    .then_some(())
                    .ok_or(ArchiveHistoryStoreError::RecoveryAnchor);
            }
            let cut = self
                .historical_cut(genesis, rules, height)
                .map_err(|source| ArchiveHistoryStoreError::History { height, source })?
                .ok_or(ArchiveHistoryStoreError::MissingHistory { height })?;
            cut.candidate
                .validate_successor(previous, rules.id_at(height))
                .map_err(|source| ArchiveHistoryStoreError::Predecessor { height, source })?;
            let locator = FinalizedStateLocator::new(
                height,
                cut.candidate.id(),
                cut.candidate.state().root(),
            );
            let state = self
                .finalized_state_at(genesis, rules, locator)
                .map_err(|source| ArchiveHistoryStoreError::State { height, source })?;
            state
                .registration_queue()
                .map_err(|source| ArchiveHistoryStoreError::State { height, source })?;

            for block_id in &cut.registrations {
                let Some((_, _, registration_height)) = self
                    .retained_work(rules, *block_id)
                    .map_err(|source| ArchiveHistoryStoreError::History { height, source })?
                else {
                    return Err(ArchiveHistoryStoreError::MissingWorkBody { height });
                };
                if registration_height != height {
                    return Err(ArchiveHistoryStoreError::RegistrationHeight { height });
                }
            }
            if !self
                .historical_availability_is_servable_after_state(
                    genesis,
                    rules,
                    cut.candidate,
                    &cut.availability_receipt,
                    &cut.registrations,
                    previous_state,
                )
                .map_err(|source| ArchiveHistoryStoreError::History { height, source })?
            {
                return Err(ArchiveHistoryStoreError::MissingWorkBody { height });
            }

            previous = FinalizedHead::from_candidate(cut.candidate);
            previous_state = state.state();
            if height == tip.height() {
                return Ok(());
            }
            height = height
                .checked_add(1)
                .ok_or(ArchiveHistoryStoreError::HeightOverflow)?;
        }
    }

    pub(super) fn next_archive_checkpoint(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        finalized: DecodedFinalizedHeadRecord,
        history_complete: bool,
    ) -> Result<Option<ArchiveVerificationCheckpoint>, ArchiveVerificationCheckpointStoreError>
    {
        let Some(checkpoint) = self.read_archive_checkpoint()? else {
            return Ok(None);
        };
        checkpoint.require_identity(self.identity)?;
        checkpoint.require_finalized_head(predecessor)?;
        if !history_complete {
            return Ok(None);
        }
        Ok(Some(ArchiveVerificationCheckpoint::new(
            self.identity,
            finalized,
        )?))
    }

    pub(super) fn verify_replayed_archive_checkpoint(
        &self,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), ArchiveVerificationCheckpointStoreError> {
        let Some(checkpoint) = self.read_archive_checkpoint()? else {
            return Ok(());
        };
        checkpoint.require_identity(self.identity)?;
        checkpoint.require_finalized_head(finalized)?;
        Ok(())
    }

    pub(super) fn read_archive_checkpoint(
        &self,
    ) -> Result<Option<ArchiveVerificationCheckpoint>, ArchiveVerificationCheckpointStoreError>
    {
        self.db
            .get_cf(
                &self.cf(schema::CF_META)?,
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            )
            .map_err(StoreError::from)?
            .map(|bytes| ArchiveVerificationCheckpoint::from_bytes(&bytes))
            .transpose()
            .map_err(ArchiveVerificationCheckpointStoreError::from)
    }

    pub(super) fn read_archive_checkpoint_head(
        &self,
    ) -> Result<DecodedFinalizedHeadRecord, ArchiveVerificationCheckpointStoreError> {
        let bytes = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, FINALIZED_HEAD_KEY)
            .map_err(StoreError::from)?
            .ok_or(StoreError::FinalizedHeadMissing)?;
        Ok(FinalizedHead::decode_record(&bytes)?)
    }
}
