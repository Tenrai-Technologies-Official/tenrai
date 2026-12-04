mod fees;
mod inputs;
mod outcome;
mod prefix;
mod private_effects;
mod settlement;

pub use crate::settlement::StakeShare;
pub use fees::{FeeSettlement, settle_fees};
pub use inputs::{CutInputs, PrivateCutInputs, StakePayouts, StakePoolClosure, WorkRegistration};
pub use outcome::{ProducedCut, ProducedCutError};
pub use prefix::{
    ExecutedPrefix, PrefixExecution, PrefixInputs, PrefixTimings, PrefixWork, execute_prefix,
};
pub use settlement::{
    PaidStake, PaidWork, STAKE_REWARD_DOMAIN, WORK_REWARD_DOMAIN, stake_reward_outpoint,
    work_reward_outpoint,
};

use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use crate::pos::{AttendanceTransition, AttendanceTransitionInput};
use crate::state::{
    FinalStateNodeRoots, PreparedEmissionTransition, StagedNodeReader, compact_final_state_nodes,
};
use crate::tsp2::chain::{
    Tsp2CutOutcome, Tsp2CutStatements, private_execution_id, run_private_stage,
};
use crate::{
    AvailabilityAnchor, AvailabilityAnchors, AvailabilityQueue, AvailabilityQueueEntry,
    AvailabilitySelection, AvailabilitySelectionContext, AvailabilityTransition,
    BLOCK_STATUS_CUT_UPDATE_NODES, BlockStatus, BlockStatusOverlayLimits, CutCandidate,
    CutCommitment, DaaControllerState, DaaControllerStateRecord, EmissionAccounting,
    FinalizedAnchorIndex, FinalizedDaaCut, PosFinalizationInput, PreparedPosFinalization,
    ProposerPriorityState, RegistrationBatch, RegistrationQueue, SettlementState,
    SlashForfeitureRecord, StateCommitment, derive_finalized_anchor, entering_daa,
    select_execution_prefix,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

mod stake;
use stake::*;

/// Builds the next cut candidate from committed state only, so every node gets the same one.
pub fn produce_cut<R>(input: CutInputs<'_, R>) -> Result<ProducedCut, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader + Sync,
{
    produce_cut_observed(input, None)
}

/// Builds a cut and reports phase boundaries when an observer is supplied.
pub fn produce_cut_observed<R>(
    input: CutInputs<'_, R>,
    mut observe: Option<&mut dyn FnMut(&'static str)>,
) -> Result<ProducedCut, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader + Sync,
{
    let mut phase = |name| {
        if let Some(observe) = observe.as_mut() {
            observe(name);
        }
    };
    let predecessor = input.predecessor;
    let previous = predecessor.state();
    let previous_head = predecessor.head();
    let height = previous_head
        .height()
        .checked_add(1)
        .ok_or(ProducedCutError::HeightOverflow)?;
    let profile = input.rules.at(height);
    let rules = profile.execution_rules();
    let pacing_slot = previous_head
        .pacing_slot()
        .checked_add(1)
        .ok_or(ProducedCutError::PacingSlotOverflow)?;
    if input.availability_certificate_id == Hash384::ZERO {
        return Err(ProducedCutError::AvailabilityCertificateId);
    }
    let parent_precommit_receipt = input.parent_precommit_receipt;
    let predecessor_availability_queue_root = input.predecessor_availability_queue.root()?;
    if predecessor_availability_queue_root != previous.availability_queue_root() {
        return Err(ProducedCutError::AvailabilityQueueRoot);
    }
    let executed_entries = match &input.execution {
        PrefixExecution::Run(_) => {
            select_execution_prefix(input.queue.entries(), profile.execution_limits())?
                .entries
                .len()
        }
        PrefixExecution::Executed(executed) => {
            if !executed.executed_on(
                profile,
                predecessor,
                &input.predecessor_epoch_state,
                &input.predecessor_stake,
                input.queue,
                input.anchors,
            ) {
                return Err(ProducedCutError::ExecutedPrefixMismatch);
            }
            executed.executed_entries
        }
    };
    let predecessor_daa = entering_daa(input.rules, predecessor, input.predecessor_daa)?;
    let availability = canonical_availability_transition(
        profile,
        height,
        previous_head.cut_id(),
        predecessor_daa,
        input.queue,
        input.predecessor_availability_queue,
        input.availability_admitted,
        input.availability_queue,
        input.anchors,
        executed_entries,
    )?;
    verify_registration_selection(availability.selection(), &input.registrations, height)?;
    let availability_queue_root = availability.post_queue().root()?;
    phase("produce_availability");
    let ran;
    let executed = match input.execution {
        PrefixExecution::Run(work) => {
            ran = execute_prefix(PrefixInputs {
                rules: input.rules,
                predecessor,
                predecessor_epoch_state: &input.predecessor_epoch_state,
                predecessor_stake: &input.predecessor_stake,
                queue: input.queue,
                anchors: input.anchors,
                work,
                reader: input.reader,
                timings: None,
                workers: 1,
                before_execute: None,
            })?;
            &ran
        }
        PrefixExecution::Executed(executed) => executed,
    };
    phase("produce_prefix");
    let execution_set = executed.execution_set.clone();
    let work_ids = execution_set.as_slice().to_vec();
    let work_receipts = &executed.receipts;
    let prepared = &executed.prepared;
    let attendance = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor,
        parent_precommits: parent_precommit_receipt.certificate(),
        outgoing_committee: input.outgoing_committee,
        incoming_committee: input.incoming_committee,
        epoch_rules: profile.epoch_rules(),
        reader: input.reader,
    })?;

    let registered_work: Vec<_> = input
        .registrations
        .iter()
        .map(|entry| entry.registered)
        .collect();
    let registration = RegistrationBatch::build(
        height,
        previous_head.cut_id(),
        registered_work.clone(),
        profile.admission().registration_limits(),
    )?;
    let queue = input.queue.after_execution_and_registration(
        executed_entries,
        previous_head.cut_id(),
        height,
        registered_work.clone(),
        profile.queue_limits(),
    )?;

    phase("produce_registration");
    let previous_emission = input.predecessor_emission.state(profile.emission())?;
    let mut next_emission = previous_emission.clone();
    let reward = next_emission.next_cut_reward()?;
    let emission_record = next_emission.record();
    let mut accounting = EmissionAccounting::entering(
        input.rules,
        previous_head.height(),
        input.predecessor_accounting,
    )?;
    accounting.apply_schedule_successor(&previous_emission, emission_record)?;
    let fee_settlement = fees::settle_fees(&mut accounting, work_receipts)?;
    let slash_forfeitures = slash_forfeitures(profile, height, &executed.applied_slashes)?;
    let recorded_slash_principal = slash_forfeitures.iter().try_fold(0_u128, |total, record| {
        total
            .checked_add(record.burned_principal_atoms())
            .ok_or(ProducedCutError::SlashForfeiturePhase)
    })?;
    if recorded_slash_principal != executed.slashed_principal {
        return Err(ProducedCutError::SlashForfeiturePhase);
    }
    accounting.burn_slashed_principal(executed.slashed_principal)?;
    accounting.burn_outputs(executed.burned_outputs)?;
    phase("produce_fees");
    let private_items = input
        .private
        .as_ref()
        .map(PrivateCutInputs::items)
        .transpose()?
        .unwrap_or_default();
    let private_item_bytes = input
        .private
        .as_ref()
        .map_or_else(Vec::new, PrivateCutInputs::item_bytes);
    phase("produce_private_encoding");
    let private_outcome = private_stage(
        profile,
        &previous,
        previous_head,
        input.private.as_ref(),
        input.reader,
    )?;
    if private_outcome.as_ref().is_some_and(|outcome| {
        outcome.registration_funding().iter().any(|funding| {
            !funding.require_payment_rules(crate::PaymentRules::from_execution_rules(rules))
        })
    }) {
        return Err(ProducedCutError::PrivateRegistrationFunding);
    }
    let private_stake_atoms = match &private_outcome {
        Some(outcome) => {
            accounting.credit_private_fees(
                outcome.burned_fee_atoms(),
                outcome.distributable_fee_atoms(),
            )?;
            outcome.distributable_fee_atoms()
        }
        None => 0,
    };
    let stake_income = stake_pool_income(
        reward.scheduled_stake_atoms,
        fee_settlement
            .stake_atoms
            .checked_add(private_stake_atoms)
            .ok_or(ProducedCutError::StakeArithmetic)?,
    )?;

    phase("produce_private_stage");
    let (block_status, block_status_nodes) = advance_block_status(
        BlockStatus::from_root(previous.block_status_root()),
        input.reader,
        &input.registrations,
        &work_ids,
        height,
        &fee_settlement,
    )?;

    phase("produce_block_status");
    let anchor_registrations = anchor_registrations(profile, &registration)?;
    let (next_daa, closed_anchor) = predecessor_daa.apply_finalized_cut(FinalizedDaaCut::new(
        height,
        profile.controller_segment_id(),
        profile.admission().profile_id(),
        registration.usage(),
        queue.post_cut_usage()?,
        &anchor_registrations,
    ))?;
    let daa_state = DaaControllerStateRecord::from_state(next_daa);
    let predecessor_settlement = SettlementState::entering(
        input.rules,
        previous_head.height(),
        input.predecessor_settlement,
    )?;
    let stake = stake_phase(
        profile,
        height,
        predecessor,
        &predecessor_settlement,
        input.reader,
        stake_income,
        &input.stake_payouts,
    )?;

    phase("produce_difficulty_and_stake");
    let mut staged = BTreeMap::new();
    merge_staged_nodes(&mut staged, prepared.state_nodes())?;
    merge_staged_nodes(&mut staged, attendance.state_nodes())?;
    merge_staged_nodes(
        &mut staged,
        block_status_nodes
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice())),
    )?;
    let utxos = match &private_outcome {
        Some(outcome) => private_effects::apply_private_effects(
            prepared.utxos().clone(),
            input.reader,
            &mut staged,
            outcome,
            height,
            &mut accounting,
        )?,
        None => prepared.utxos().clone(),
    };
    let key_registry = match &private_outcome {
        Some(outcome) => private_effects::apply_registration_keys(
            prepared.key_registry().clone(),
            input.reader,
            &mut staged,
            outcome,
        )?,
        None => prepared.key_registry().clone(),
    };
    phase("produce_stage_nodes");
    let settled = {
        let reader = StagedNodeReader::new(input.reader, &staged);
        settlement::settle(
            settlement::SettlementPhase {
                profile,
                height,
                reader: &reader,
                anchor: derive_finalized_anchor(input.rules, predecessor, input.predecessor_daa)?,
                scheduled_work_atoms: reward.scheduled_work_atoms,
                registrations: &registered_work,
                closed: closed_anchor,
                executed: &work_ids,
                slash_forfeitures: &slash_forfeitures,
                stake,
            },
            predecessor_settlement,
            block_status,
            accounting,
            utxos,
        )?
    };
    merge_staged_nodes(
        &mut staged,
        settled
            .nodes
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice())),
    )?;
    let utxo_commitment = {
        let reader = StagedNodeReader::new(input.reader, &staged);
        settled.utxos.commitment(&reader)?
    };
    let accounting = settled.accounting;
    let bonded_total = {
        let reader = StagedNodeReader::new(input.reader, &staged);
        prepared.stakes().stake_principal(&reader)?
    };
    accounting.validate_value_domain(crate::ValueDomain::new(
        utxo_commitment.subtotal(),
        private_outcome
            .as_ref()
            .map_or(0, |outcome| outcome.confidential_atoms()),
        bonded_total,
        0,
    ))?;

    phase("produce_settlement");
    let epoch_state_update = input.predecessor_epoch_state.advance(
        input.rules,
        predecessor,
        &input.predecessor_stake,
        input.reader,
        input.reader,
        input.reader,
    )?;
    let epoch_state = input.predecessor_epoch_state.apply(&epoch_state_update)?;
    let priority = advance_priority(
        profile,
        height,
        &input.predecessor_priority,
        input.incoming_committee,
    )?;

    let state = StateCommitment::new(
        rules.protocol_version(),
        height,
        utxo_commitment,
        queue.root(),
        availability_queue_root,
        settled.block_status.root(),
        prepared.stakes().validator_registry_root(),
        key_registry.root(),
        prepared.stakes().stake_state_root(),
        prepared.stakes().pending_exit_root(),
        priority.root(),
        epoch_state.root(),
        emission_record.commitment(),
        accounting.record().commitment(),
        daa_state.commitment(),
        settled.settlement.root(),
        private_outcome
            .as_ref()
            .map_or(previous.compute_root(), |outcome| outcome.compute_root()),
        profile.params_hash(),
    )
    .with_attendance_root(attendance.root());

    let candidate = CutCandidate::new(
        CutCommitment::new(
            rules.chain_id(),
            rules.protocol_version(),
            height,
            pacing_slot,
            previous_head.cut_id(),
            private_execution_id(
                execution_set.execution_id(
                    rules.chain_id(),
                    rules.protocol_version(),
                    height,
                    previous_head.cut_id(),
                ),
                private_outcome
                    .as_ref()
                    .map_or(&[], |outcome| outcome.executed()),
            ),
            registration.root()?,
            state.root(),
            input.incoming_committee.descriptor()?.validator_set_id(),
            profile.params_hash(),
            input.transition_proof.transition_id(),
            input.availability_outcome_id,
            input.availability_certificate_id,
            parent_precommit_receipt.id(),
        ),
        state,
    )?;

    let post_validator_update_reader = StagedNodeReader::new(input.reader, &staged);
    let finalization = PreparedPosFinalization::prepare(PosFinalizationInput {
        rules: input.rules,
        predecessor,
        candidate,
        predecessor_epoch_state: &input.predecessor_epoch_state,
        predecessor_stake: &input.predecessor_stake,
        post_validator_update_stake: prepared.stakes(),
        predecessor_priority: &input.predecessor_priority,
        outgoing_committee: input.outgoing_committee,
        incoming_committee: input.incoming_committee,
        epoch_reader: input.reader,
        predecessor_validator_reader: input.reader,
        predecessor_position_reader: input.reader,
        post_validator_update_validator_reader: &post_validator_update_reader,
        post_validator_update_position_reader: &post_validator_update_reader,
        post_validator_update_pending_exit_reader: &post_validator_update_reader,
    })?;

    let emission_transition = PreparedEmissionTransition::prepare(
        input.rules,
        predecessor,
        input.predecessor_emission,
        candidate,
        emission_record,
    )?;
    phase("produce_state_commitments");
    let priority_write = finalization.priority_write();
    merge_staged_nodes(&mut staged, epoch_state_update.nodes())?;
    let mut state_nodes = compact_final_state_nodes(
        staged,
        FinalStateNodeRoots {
            rules: input.rules,
            utxos: &settled.utxos,
            key_registry: &key_registry,
            attendance: attendance.successor(),
            stakes: prepared.stakes(),
            block_status: &settled.block_status,
            settlement: &settled.settlement,
            epoch_state: &epoch_state,
        },
    )?;

    phase("produce_compact_nodes");
    let mut state_values = [
        (priority_write.root(), priority_write.value().to_vec()),
        (
            settled.settlement.record().commitment(),
            settled.settlement.record().to_bytes().to_vec(),
        ),
    ]
    .into_iter()
    .collect::<std::collections::BTreeMap<_, _>>();
    if let Some(outcome) = &private_outcome {
        // Repeated content addresses must carry identical bytes.
        state_nodes.extend_from_slice(outcome.state_nodes());
        state_nodes.sort_unstable_by_key(|(id, _)| *id);
        state_nodes.dedup_by(|next, kept| next.0 == kept.0 && next.1 == kept.1);
        if state_nodes.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(ProducedCutError::StateNodeConflict);
        }
        state_values.extend(outcome.state_values().iter().cloned());
    }
    phase("produce_state_values");
    Ok(ProducedCut {
        candidate,
        parent_precommit_receipt,
        transition_proof: input.transition_proof,
        execution_set,
        work_ids,
        queue,
        availability_queue: availability.post_queue().clone(),
        emission_transition,
        paid_stake: settled.paid_stake,
        stake_income,
        fees: fee_settlement,
        execution_receipts: work_receipts.clone(),
        state_nodes,
        state_values: state_values.into_iter().collect(),
        paid: settled.paid,
        emission: emission_record,
        accounting: accounting.record(),
        daa_state,
        finalization,
        private: private_outcome,
        private_items,
        private_item_bytes,
    })
}

/// Runs the private stage if the rules of this cut have one, and refuses inputs that do not fit
/// them or the predecessor.
fn private_stage<R>(
    profile: crate::ConsensusProfile,
    previous: &StateCommitment,
    previous_head: crate::FinalizedHead,
    private: Option<&PrivateCutInputs<'_>>,
    reader: &R,
) -> Result<Option<Tsp2CutOutcome>, ProducedCutError>
where
    R: NodeReader,
{
    let rules = profile.tsp2_parameters().private_profile();
    let (Some(rules), Some(private)) = (rules, private) else {
        return if rules.is_none() && private.is_none() {
            Ok(None)
        } else {
            Err(ProducedCutError::PrivateStageInputs)
        };
    };
    let starts = previous.compute_root() == crate::disabled_compute_root();
    let statements = Tsp2CutStatements {
        transfers: &private.transfers,
        enters: &private.enters,
        exits: &private.exits,
        registrations: &private.registrations,
    };
    // Execute private items only under their bound rules. Upgrade cuts carry none.
    if previous_head.rules() != profile.id() && !statements.is_empty() {
        return Err(ProducedCutError::PrivateStageInputs);
    }
    match private.predecessor {
        None if starts => {}
        Some(state) if !starts && state.head() == previous_head && state.state() == previous => {}
        _ => return Err(ProducedCutError::PrivateStageInputs),
    }
    Ok(Some(run_private_stage(
        rules,
        private.predecessor,
        statements,
        reader,
    )?))
}

#[cfg(test)]
mod tests;
