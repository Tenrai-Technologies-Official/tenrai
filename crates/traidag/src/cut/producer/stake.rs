use super::*;

pub(super) fn merge_staged_nodes<'a>(
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
    nodes: impl IntoIterator<Item = (Hash384, &'a [u8])>,
) -> Result<(), ProducedCutError> {
    for (id, bytes) in nodes {
        match staged.entry(id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(bytes.to_vec());
            }
            std::collections::btree_map::Entry::Occupied(entry)
                if entry.get().as_slice() == bytes => {}
            std::collections::btree_map::Entry::Occupied(_) => {
                return Err(ProducedCutError::StateNodeConflict);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn canonical_availability_transition(
    profile: crate::ConsensusProfile,
    height: u64,
    previous_cut_id: Hash384,
    predecessor_daa: DaaControllerState,
    queue: &RegistrationQueue,
    predecessor_availability_queue: &AvailabilityQueue,
    admitted: &[AvailabilityQueueEntry],
    supplied_availability_queue: &AvailabilityQueue,
    finalized_anchors: &FinalizedAnchorIndex,
    executed_entries: usize,
) -> Result<AvailabilityTransition, ProducedCutError> {
    let anchors = AvailabilityAnchors::new(
        finalized_anchors
            .descriptors()
            .map(|anchor| {
                AvailabilityAnchor::new(
                    anchor.work_ref(),
                    anchor.finalized_height(),
                    anchor.registration_profile_id(),
                    anchor.registration_window_heights(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let retained_queue = &queue.entries()[executed_entries..];
    let context = AvailabilitySelectionContext {
        height,
        previous_cut_id,
        anchors: &anchors,
        daa: &predecessor_daa,
        retained_queue,
        registration_limits: profile.admission().registration_limits(),
        queue_limits: profile.queue_limits(),
    };
    let transition = AvailabilityTransition::from_entries(
        predecessor_availability_queue,
        context,
        admitted.to_vec(),
        profile.availability_queue_limits(),
        profile.availability_batch_limits(),
    )?;
    if transition.post_queue() != supplied_availability_queue {
        return Err(ProducedCutError::AvailabilityTransitionMismatch);
    }
    Ok(transition)
}

pub(super) fn verify_registration_selection(
    selection: &AvailabilitySelection,
    registrations: &[WorkRegistration],
    registration_height: u64,
) -> Result<(), ProducedCutError> {
    if selection.candidates().len() != registrations.len() {
        return Err(ProducedCutError::AvailabilityRegistrationMismatch);
    }
    let mut expected = selection
        .candidates()
        .iter()
        .map(|entry| (entry.descriptor().block_id(), entry.descriptor()))
        .collect::<BTreeMap<_, _>>();
    for registration in registrations {
        let descriptor = expected
            .remove(&registration.registered.block_id())
            .ok_or(ProducedCutError::AvailabilityRegistrationMismatch)?;
        if !descriptor.matches_registration(
            registration.registered,
            &registration.header,
            registration_height,
        ) {
            return Err(ProducedCutError::AvailabilityRegistrationMismatch);
        }
    }
    expected
        .is_empty()
        .then_some(())
        .ok_or(ProducedCutError::AvailabilityRegistrationMismatch)
}

/// A block-status map plus the nodes its update staged.
type StagedBlockStatus = (BlockStatus, Vec<(Hash384, Vec<u8>)>);

pub(super) fn advance_block_status<R: NodeReader>(
    status: BlockStatus,
    reader: &R,
    registrations: &[WorkRegistration],
    executed: &[Hash384],
    height: u64,
    fees: &fees::FeeSettlement,
) -> Result<StagedBlockStatus, ProducedCutError> {
    if registrations.is_empty() && executed.is_empty() {
        return Ok((status, Vec::new()));
    }
    let mut overlay = status.overlay(
        reader,
        BlockStatusOverlayLimits {
            max_nodes: BLOCK_STATUS_CUT_UPDATE_NODES,
            max_changes: registrations.len() + executed.len(),
        },
    )?;
    for entry in registrations {
        overlay.register(entry.registered, &entry.header)?;
    }
    for block_id in executed {
        overlay.mark_executed(*block_id, height, fees.work_claim(*block_id))?;
    }
    let update = overlay.finish()?;
    let nodes = update
        .nodes()
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    Ok((status.apply(&update)?, nodes))
}

pub(super) fn anchor_registrations(
    profile: crate::ConsensusProfile,
    batch: &RegistrationBatch,
) -> Result<Vec<crate::ValidatedAnchorRegistration>, crate::DaaControllerError> {
    let mut blocks_by_anchor: std::collections::BTreeMap<u64, u32> =
        std::collections::BTreeMap::new();
    for registered in batch.registrations() {
        let blocks = blocks_by_anchor
            .entry(registered.anchor_height())
            .or_default();
        *blocks = blocks
            .checked_add(1)
            .ok_or(crate::DaaControllerError::RegistrationCountOverflow)?;
    }
    let registrations = blocks_by_anchor
        .into_iter()
        .map(|(anchor_height, blocks)| {
            crate::ValidatedAnchorRegistration::new(
                anchor_height,
                profile.controller_segment_id(),
                profile.admission().profile_id(),
                blocks,
            )
        })
        .collect();
    Ok(registrations)
}

pub(super) fn advance_priority(
    profile: crate::ConsensusProfile,
    height: u64,
    predecessor: &ProposerPriorityState,
    incoming: &crate::ActiveCommittee,
) -> Result<ProposerPriorityState, ProducedCutError> {
    let base = if profile.epoch_rules().is_epoch_activation_boundary(height) {
        ProposerPriorityState::for_activated_committee(incoming)?
    } else {
        predecessor.clone()
    };
    Ok(base.advance(incoming)?.into_next())
}

pub(super) fn stake_pool_income(
    scheduled_atoms: u128,
    fee_atoms: u128,
) -> Result<u128, ProducedCutError> {
    scheduled_atoms
        .checked_add(fee_atoms)
        .ok_or(ProducedCutError::StakeArithmetic)
}

pub(super) fn slash_forfeitures(
    profile: crate::ConsensusProfile,
    height: u64,
    applied: &[crate::pos::AppliedSlash],
) -> Result<Vec<SlashForfeitureRecord>, ProducedCutError> {
    let retire_height = slash_forfeiture_retire_height(profile, height)?;
    let mut records = applied
        .iter()
        .map(|slash| {
            SlashForfeitureRecord::new(
                slash.validator_id(),
                slash.self_bond_position_id(),
                slash.evidence_id(),
                slash.evidence_height(),
                height,
                retire_height,
                slash.position_index_root(),
                slash.position_count(),
                slash.burned_principal_atoms(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    records.sort_unstable_by_key(|record| record.validator_id());
    if records
        .windows(2)
        .any(|pair| pair[0].validator_id() == pair[1].validator_id())
    {
        return Err(ProducedCutError::SlashForfeiturePhase);
    }
    Ok(records)
}

fn slash_forfeiture_retire_height(
    profile: crate::ConsensusProfile,
    applied_height: u64,
) -> Result<u64, ProducedCutError> {
    let retention = crate::slash_forfeiture_retention_cuts_with_rules(
        profile.operating_work().accounting_interval_cuts(),
        profile.epoch_snapshot_limits().max_stake_positions(),
        profile
            .epoch_snapshot_limits()
            .max_positions_per_validator(),
        profile.rule_set_parameters(),
    )?;
    applied_height
        .checked_add(retention)
        .ok_or(ProducedCutError::HeightOverflow)
}

/// This cut's stake pool contributions and the payout prefix it pays.
pub(super) fn stake_phase<R>(
    profile: crate::ConsensusProfile,
    height: u64,
    predecessor: crate::ResolvedFinalizedState,
    settlement: &SettlementState,
    reader: &R,
    income_atoms: u128,
    payouts: &StakePayouts,
) -> Result<settlement::StakePhase, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    let days = profile.days();
    let income_interval = days
        .interval_of_cut(height)
        .ok_or(ProducedCutError::StakePoolSource)?;
    let source_height = days
        .interval_source_height(height)
        .ok_or(ProducedCutError::StakePoolSource)?;
    let predecessor_height = height
        .checked_sub(1)
        .ok_or(ProducedCutError::StakePoolSource)?;
    if predecessor.head().height() != predecessor_height
        || predecessor.state().height() != predecessor_height
    {
        return Err(ProducedCutError::StakePoolSource);
    }
    let opens_pool = predecessor_height == source_height;
    let source_state_root = if opens_pool {
        if predecessor.state().height() != source_height
            || settlement.stake_pool(reader, income_interval)?.is_some()
        {
            return Err(ProducedCutError::StakePoolSource);
        }
        predecessor.state().root()
    } else {
        let pool = settlement
            .stake_pool(reader, income_interval)?
            .ok_or(ProducedCutError::StakePoolSource)?;
        if pool.source_height() != source_height {
            return Err(ProducedCutError::StakePoolSource);
        }
        pool.source_state_root()
    };
    Ok(settlement::StakePhase {
        income_interval,
        source_state_root,
        source_height,
        opens_pool,
        income_atoms,
        closing: payouts.closing,
        payout_interval: payouts.payout_interval,
        payout_rule_set: payouts.payout_rule_set,
        payouts: payouts.shares.clone(),
        payout_positions: payouts.payout_positions,
        settles_pool: payouts.settles_pool,
    })
}
