use super::bootstrap::ChainStore;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    EvidenceVerificationError, PosState, PosStateError, transaction::EquivocationEvidence,
    verify_equivocation,
};
use tenrai_traidag_storage::{
    FinalizedStateStoreError, RocksEpochSnapshotResolverError, RocksEvidenceCommitteeResolver,
};
use thiserror::Error;

/// What a held double-signature proof can still do on the finalized chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EquivocationStatus {
    /// The signer still holds the stake the proof slashes.
    Reportable { validator_id: Hash384 },
    /// The signer is gone or the proof is past its window, so a report changes nothing.
    Settled,
}

#[derive(Debug, Error)]
pub enum EquivocationStatusError {
    #[error("the finalized height cannot advance")]
    HeightOverflow,
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Resolver(#[from] RocksEpochSnapshotResolverError),
    #[error(transparent)]
    Evidence(#[from] EvidenceVerificationError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
}

impl ChainStore {
    /// Checks a proof the way admission does at the next height. A slashed validator is
    /// removed from the registry, so a later report of the same signer has no effect.
    pub(crate) fn equivocation_status(
        &self,
        evidence: &EquivocationEvidence,
    ) -> Result<EquivocationStatus, EquivocationStatusError> {
        let rules = self.rules();
        let genesis = self.genesis();
        let view = self.store().finalized_state(genesis, rules)?;
        let evaluation_height = view
            .head()
            .height()
            .checked_add(1)
            .ok_or(EquivocationStatusError::HeightOverflow)?;
        let resolver = RocksEvidenceCommitteeResolver::new(
            self.store(),
            rules,
            genesis,
            view.resolved(),
            evaluation_height,
        )?;
        let verified =
            match verify_equivocation(rules, genesis, evaluation_height, &resolver, evidence) {
                Ok(verified) => verified,
                Err(EvidenceVerificationError::OutsideWindow) => {
                    return Ok(EquivocationStatus::Settled);
                }
                Err(error) => return Err(error.into()),
            };
        let state = view.state();
        let stake = PosState::from_roots(
            state.validator_registry_root(),
            state.stake_state_root(),
            state.pending_exit_root(),
        )?;
        let validator_id = verified.validator_id();
        Ok(
            if stake
                .validator(&view.state_nodes(), validator_id)?
                .is_some()
            {
                EquivocationStatus::Reportable { validator_id }
            } else {
                EquivocationStatus::Settled
            },
        )
    }
}

#[cfg(test)]
#[path = "tests/finality/equivocation_status.rs"]
mod tests;
