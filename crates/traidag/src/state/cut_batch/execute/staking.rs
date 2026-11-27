use super::{CutStateBatch, CutStateError, CutStateReceipt, is_valid_at, record_prepared_nodes};
use crate::{
    ConsensusProfile, EpochAttendanceSummary, KeyRegistryNodeReader, NativeOperation,
    ResolvedWorkAnchor, StakeExecutionError, StakeNoEffect, StakeReceipt, StakeRegistration,
    UtxoNodeReader,
    ordered_index::OrderedIndexNodeReader,
    patricia::NodeReader,
    pos::{PosStageError, prepare_stake_operation},
    state::{UtxoStageError, burned_output_atoms, regular_output_records},
};
use tenrai_primitives::Hash384;

impl<U, K, V, P, Q> CutStateBatch<'_, '_, '_, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    /// Completes mandatory validator-state transitions after transparent work.
    pub fn activate_scheduled_validator_updates(
        &mut self,
        profile: ConsensusProfile,
        attendance: Option<&EpochAttendanceSummary>,
    ) -> Result<(), CutStateError> {
        if self.system_transitions_applied {
            return Err(CutStateError::SystemTransitionsApplied);
        }
        if !self.context.matches_profile(profile) {
            return Err(CutStateError::ProfileContext);
        }
        let height = self.context.finalized_height();
        // Both steps can write at the activation boundary. Publish them together.
        let mut staged = (attendance.is_some()
            && profile.epoch_rules().is_epoch_activation_boundary(height))
        .then(|| self.stakes.clone());
        let stakes = staged.as_mut().unwrap_or(&mut self.stakes);
        stakes
            .apply_validator_inactivity(
                self.context.current_epoch(),
                attendance,
                self.context.rule_set_parameters().validator_jail_epochs(),
            )
            .map_err(map_rotation_stage_error)?;
        stakes
            .activate_scheduled_validator_updates(profile, height)
            .map_err(map_rotation_stage_error)?;
        if let Some(staged) = staged {
            self.stakes = staged;
        }
        self.system_transitions_applied = true;
        Ok(())
    }

    /// Releases exits once the active snapshot no longer carries their weight.
    pub fn release_retired_exit_positions(
        &mut self,
        profile: ConsensusProfile,
        active_snapshot_source_height: u64,
    ) -> Result<(), CutStateError> {
        if !self.context.matches_profile(profile) {
            return Err(CutStateError::ProfileContext);
        }
        self.stakes
            .release_retired_exit_positions(
                profile,
                active_snapshot_source_height,
                self.context.finalized_height(),
            )
            .map_err(map_rotation_stage_error)?;
        Ok(())
    }

    pub fn execute_stake(
        &mut self,
        registration: &StakeRegistration,
        expected_anchor: ResolvedWorkAnchor,
    ) -> Result<StakeReceipt, CutStateError> {
        if self.system_transitions_applied {
            return Err(CutStateError::TransparentWorkSealed);
        }
        let admitted = registration.payment_registration();
        if !self.context.rules().runs(admitted.rules()) {
            return Err(StakeExecutionError::ContextMismatch.into());
        }
        if registration.anchor().payment().resolved() != expected_anchor {
            return Err(StakeExecutionError::AnchorMismatch.into());
        }

        let transaction = registration.transaction();
        let transaction_id = transaction.transaction_id();
        if self.seen_transaction_ids.contains(&transaction_id) {
            return Ok(
                self.record_stake_no_effect(transaction_id, StakeNoEffect::DuplicateCanonical)
            );
        }
        if !self.inputs_match(transaction.body().inputs(), admitted.anchor_inputs())? {
            return Ok(self.record_stake_no_effect(transaction_id, StakeNoEffect::InputUnavailable));
        }
        if !is_valid_at(
            self.context.finalized_height(),
            transaction.body().valid_from_height(),
            transaction.body().valid_until_height(),
        ) {
            return Ok(
                self.record_stake_no_effect(transaction_id, StakeNoEffect::OutsideValidityInterval)
            );
        }

        let is_evidence = matches!(
            transaction.body().operation(),
            Some(NativeOperation::Evidence { .. })
        );
        if is_evidence {
            if registration.evidence_outside_window() {
                return Ok(self
                    .record_stake_no_effect(transaction_id, StakeNoEffect::EvidenceOutsideWindow));
            }
            if registration.evidence_deferred()
                || self.evidence_operations
                    >= self
                        .context
                        .rule_set_parameters()
                        .max_equivocation_evidence_per_cut()
            {
                return Ok(
                    self.record_stake_no_effect(transaction_id, StakeNoEffect::EvidenceLimit)
                );
            }
        }

        let Some(prepared_stakes) =
            prepare_stake_operation(self.context, &self.stakes, registration)?
        else {
            return Ok(self.record_stake_no_effect(transaction_id, StakeNoEffect::StateChanged));
        };
        let next_evidence_operations = self
            .evidence_operations
            .checked_add(u8::from(is_evidence))
            .ok_or(StakeExecutionError::EvidenceLimit)?;
        let outputs = regular_output_records(
            transaction_id,
            transaction.body().outputs(),
            self.context.finalized_height(),
        )
        .map_err(map_stake_utxo_error)?;
        let next_burned_outputs = burned_output_atoms(transaction.body().outputs())
            .and_then(|atoms| self.burned_outputs.checked_add(atoms))
            .ok_or(StakeExecutionError::OutputValueOverflow)?;
        let next_totals = self
            .totals
            .checked_add(registration.fee())
            .map_err(|_| StakeExecutionError::FeeOverflow)?;
        let next_slashed_principal = self
            .slashed_principal
            .checked_add(prepared_stakes.slashed_principal())
            .ok_or(StakeExecutionError::SlashArithmetic)?;
        let applied_slash = prepared_stakes.applied_slash();
        if applied_slash.is_some_and(|slash| {
            slash.burned_principal_atoms() != prepared_stakes.slashed_principal()
                || self.applied_slashes.iter().any(|existing| {
                    existing.validator_id() == slash.validator_id()
                        || existing.evidence_id() == slash.evidence_id()
                })
        }) {
            return Err(CutStateError::SlashDescriptor);
        }
        let spent = self
            .utxos
            .spend(transaction.body().inputs(), &outputs)
            .map_err(map_stake_utxo_error)?;
        let prepared_keys =
            self.prepare_keys(registration.key_records(), Some(&prepared_stakes), spent)?;
        record_prepared_nodes(
            &mut self.state_nodes,
            prepared_keys.as_ref(),
            Some(&prepared_stakes),
        );

        if let Some(prepared_keys) = prepared_keys {
            self.key_registry.commit(prepared_keys);
        }
        self.stakes.commit(prepared_stakes);
        self.evidence_operations = next_evidence_operations;
        self.totals = next_totals;
        self.burned_outputs = next_burned_outputs;
        self.slashed_principal = next_slashed_principal;
        if let Some(slash) = applied_slash {
            self.applied_slashes.push(slash);
        }
        self.seen_transaction_ids.insert(transaction_id);

        let receipt = StakeReceipt::applied(transaction_id, registration.fee());
        self.receipts.push(CutStateReceipt::Stake(receipt));
        Ok(receipt)
    }

    pub(crate) fn evidence_candidate_ready(
        &self,
        registration: &StakeRegistration,
    ) -> Result<bool, CutStateError> {
        let Some(validator_id) = registration.evidence_candidate_validator_id() else {
            return Ok(false);
        };
        let transaction = registration.transaction();
        if self
            .seen_transaction_ids
            .contains(&transaction.transaction_id())
            || self.evidence_operations
                >= self
                    .context
                    .rule_set_parameters()
                    .max_equivocation_evidence_per_cut()
            || !self.inputs_match(
                transaction.body().inputs(),
                registration.payment_registration().anchor_inputs(),
            )?
            || !is_valid_at(
                self.context.finalized_height(),
                transaction.body().valid_from_height(),
                transaction.body().valid_until_height(),
            )
        {
            return Ok(false);
        }
        Ok(self
            .stakes
            .validator(validator_id)
            .map_err(map_rotation_stage_error)?
            .is_some())
    }

    fn record_stake_no_effect(
        &mut self,
        transaction_id: Hash384,
        reason: StakeNoEffect,
    ) -> StakeReceipt {
        self.seen_transaction_ids.insert(transaction_id);
        let receipt = StakeReceipt::no_effect(transaction_id, reason);
        self.receipts.push(CutStateReceipt::Stake(receipt));
        receipt
    }

    pub(super) fn execute_duplicate_stake(
        &mut self,
        transaction_id: Hash384,
    ) -> Result<StakeReceipt, CutStateError> {
        if !self.seen_transaction_ids.contains(&transaction_id) {
            return Err(CutStateError::DuplicateWithoutFirst);
        }
        Ok(self.record_stake_no_effect(transaction_id, StakeNoEffect::DuplicateCanonical))
    }
}

fn map_rotation_stage_error(error: PosStageError) -> StakeExecutionError {
    match error {
        PosStageError::NodeConflict => StakeExecutionError::PosNodeConflict,
        PosStageError::StaleValidatorPositionIndex
        | PosStageError::UncommittedValidatorPositionIndex => {
            StakeExecutionError::ValidatorPositionIndexState
        }
        PosStageError::ValidatorPositionIndex(error) => {
            StakeExecutionError::ValidatorPositionIndex(error)
        }
        PosStageError::State(error) => StakeExecutionError::PosState(error),
        PosStageError::ValidatorUpdate(error) => StakeExecutionError::ValidatorUpdate(error),
        PosStageError::StakeRelease(error) => StakeExecutionError::StakeRelease(error),
        PosStageError::Inactivity(error) => StakeExecutionError::ValidatorInactivity(error),
    }
}

fn map_stake_utxo_error(error: UtxoStageError) -> StakeExecutionError {
    match error {
        UtxoStageError::NodeConflict => StakeExecutionError::UtxoNodeConflict,
        UtxoStageError::InputUnavailable => StakeExecutionError::UtxoInputUnavailable,
        UtxoStageError::OutputIndexOverflow => StakeExecutionError::OutputIndexOverflow,
        UtxoStageError::Utxo(error) => StakeExecutionError::Utxo(error),
    }
}
