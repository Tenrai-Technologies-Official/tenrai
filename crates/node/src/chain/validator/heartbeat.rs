use super::bootstrap::ChainStore;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};
use tenrai_traidag::{
    ConsensusProfile, FinalizedAnchorDerivationError, FinalizedAnchorDescriptor, FinalizedHead,
    OutPoint, PosState, PosStateError, UtxoMap, UtxoMapError, UtxoRecord, ValidatorRecord,
    derive_finalized_anchor,
};
use tenrai_traidag_storage::FinalizedStateStoreError;
use thiserror::Error;

/// A pending heartbeat needs its input and its deterministic successor only.
pub const MAX_VALIDATOR_HEARTBEAT_RESERVES: usize = 2;

/// One local finalized state for a validator heartbeat.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorHeartbeatSnapshot {
    finalized_head: FinalizedHead,
    finalized_anchor: FinalizedAnchorDescriptor,
    /// The rules of the execution height.
    profile: ConsensusProfile,
    execution_height: u64,
    execution_epoch: u64,
    validator: ValidatorRecord,
    fee_reserves: Vec<UtxoRecord>,
}

impl ValidatorHeartbeatSnapshot {
    pub const fn finalized_head(&self) -> FinalizedHead {
        self.finalized_head
    }

    pub const fn finalized_anchor(&self) -> FinalizedAnchorDescriptor {
        self.finalized_anchor
    }

    pub const fn profile(&self) -> ConsensusProfile {
        self.profile
    }

    /// Finalized height at which a transaction admitted from this anchor can execute.
    pub const fn execution_height(&self) -> u64 {
        self.execution_height
    }

    /// Epoch in which a transaction admitted from this anchor can execute.
    pub const fn execution_epoch(&self) -> u64 {
        self.execution_epoch
    }

    pub const fn validator(&self) -> &ValidatorRecord {
        &self.validator
    }

    pub fn fee_reserve(&self, outpoint: OutPoint) -> Option<&UtxoRecord> {
        self.fee_reserves
            .iter()
            .find(|record| record.outpoint() == outpoint)
    }
}

#[derive(Debug, Error)]
pub enum ValidatorHeartbeatSnapshotError {
    #[error("the configured validator is absent from finalized state")]
    ValidatorMissing,
    #[error("the configured validator consensus key does not match finalized state")]
    ConsensusKeyMismatch,
    #[error("the finalized height cannot advance")]
    ExecutionHeightOverflow,
    #[error("too many heartbeat fee reserves were requested")]
    FeeReserveLimit,
    #[error("a heartbeat fee reserve was requested more than once")]
    DuplicateFeeReserve,
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    Anchor(#[from] FinalizedAnchorDerivationError),
}

impl ChainStore {
    /// Reads exact fee reserves from one local finalized state.
    pub(crate) fn validator_heartbeat_snapshot(
        &self,
        validator_id: Hash384,
        expected_consensus_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_reserves: &[OutPoint],
    ) -> Result<ValidatorHeartbeatSnapshot, ValidatorHeartbeatSnapshotError> {
        let rules = self.rules();
        let view = self.store().finalized_state(self.genesis(), rules)?;
        let head = view.head();
        let state = view.state();
        let stake = PosState::from_roots(
            state.validator_registry_root(),
            state.stake_state_root(),
            state.pending_exit_root(),
        )?;
        let validator = stake
            .validator(&view.state_nodes(), validator_id)?
            .ok_or(ValidatorHeartbeatSnapshotError::ValidatorMissing)?;
        if validator.consensus_public_key() != expected_consensus_key {
            return Err(ValidatorHeartbeatSnapshotError::ConsensusKeyMismatch);
        }

        if fee_reserves.len() > MAX_VALIDATOR_HEARTBEAT_RESERVES {
            return Err(ValidatorHeartbeatSnapshotError::FeeReserveLimit);
        }
        let mut requested = Vec::with_capacity(fee_reserves.len());
        for outpoint in fee_reserves {
            if requested.contains(outpoint) {
                return Err(ValidatorHeartbeatSnapshotError::DuplicateFeeReserve);
            }
            requested.push(*outpoint);
        }
        let utxos = UtxoMap::from_root(state.utxo().root());
        let reader = view.state_nodes();
        let mut live_reserves = Vec::with_capacity(fee_reserves.len());
        for outpoint in fee_reserves {
            if let Some(record) = utxos.get(&reader, *outpoint)? {
                live_reserves.push(record);
            }
        }

        let finalized_anchor = derive_finalized_anchor(rules, view.resolved(), view.daa_record()?)?;
        let execution_height = finalized_anchor
            .finalized_height()
            .checked_add(1)
            .ok_or(ValidatorHeartbeatSnapshotError::ExecutionHeightOverflow)?;
        let profile = rules.at(execution_height);
        Ok(ValidatorHeartbeatSnapshot {
            finalized_head: head,
            finalized_anchor,
            profile,
            execution_height,
            execution_epoch: profile
                .epoch_rules()
                .epoch_at_finalized_height(execution_height),
            validator,
            fee_reserves: live_reserves,
        })
    }
}
