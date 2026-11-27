use super::*;

pub(super) const SEGMENT_ID: Hash384 = Hash384([3; 48]);

pub(super) const PROFILE_ID: Hash384 = Hash384([4; 48]);

pub(super) fn limits() -> SettlementLimits {
    SettlementLimits::new(4, 3, 3, 3).unwrap()
}

fn accounting_with_one_work_budget() -> EmissionAccounting {
    let policy = EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 200,
        developer_allocation_atoms: 0,
        emission_budget_atoms: 200,
        initial_subsidy_atoms: 20,
        reduction_interval_heights: 5,
        reduction_numerator: 1,
        reduction_denominator: 2,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (successor, reward) = initial.transition().unwrap();
    let mut accounting = EmissionAccounting::new(policy, Hash384([15; 48])).unwrap();

    assert_eq!(reward.scheduled_work_atoms, 10);
    assert_eq!(
        accounting.apply_schedule_successor(&initial, successor.record()),
        Ok(reward)
    );
    accounting
}

pub(super) fn anchor(height: u64) -> FinalizedAnchorDescriptor {
    FinalizedAnchorDescriptor::new(
        Hash384([1; 48]),
        height,
        Hash384([1; 48]),
        target(2),
        1,
        96,
        SEGMENT_ID,
        PROFILE_ID,
        Hash384([5; 48]),
    )
    .unwrap()
}

pub(super) fn target(marker: u64) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&marker.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn registered(anchor: FinalizedAnchorDescriptor, marker: u8) -> RegisteredWork {
    let header = WorkHeader::new(
        Hash384([6; 48]),
        anchor.work_ref(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        0,
        1,
        RewardLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    RegisteredWork::test_registered(TestRegisteredWork {
        block_id: header.block_id(),
        work_ref: anchor.work_ref(),
        anchor_height: anchor.finalized_height(),
        registration_profile_id: anchor.registration_profile_id(),
        registration_height: anchor.finalized_height() + 1,
        encoded_bytes: 1,
        logical_mass: 1,
        authorizations: 1,
    })
}

pub(super) fn apply(
    state: SettlementState,
    store: &mut SettlementMemoryNodeStore,
    update: &SettlementUpdate,
) -> SettlementState {
    state.apply_to_memory_store(store, update).unwrap()
}

fn work_receipt(
    chain_id: Hash384,
    settlement_height: u64,
    readiness_height: u64,
    marker: u8,
    amount: u128,
) -> PaidWorkReceipt {
    let block_id = Hash384([marker; 48]);
    PaidWorkReceipt::new(
        chain_id,
        settlement_height,
        readiness_height,
        readiness_height,
        block_id,
        work_reward_outpoint(chain_id, block_id),
        amount,
        amount,
        0,
        RewardLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
    )
    .unwrap()
}

pub(super) fn closed_anchor(registered_blocks: u32) -> ClosedDaaAnchor {
    let capacity = AdmissionCapacityProfile::new(
        PROFILE_ID,
        RegistrationBatchLimits {
            blocks: registered_blocks,
            encoded_bytes: 16,
            logical_mass: 16,
            authorizations: 16,
        },
        AdmissionQueueLimits {
            blocks: 16,
            encoded_bytes: 16,
        },
        MaximumSingleBlock {
            encoded_bytes: 1,
            logical_mass: 1,
            authorizations: 1,
        },
    )
    .unwrap();
    let parameters = DaaParameters::new(target(1_000), target(8_000), 125, 2, 22_500).unwrap();
    let mut state = DaaControllerState::new(parameters, capacity, SEGMENT_ID, 0).unwrap();
    let registrations = [ValidatedAnchorRegistration::new(
        0,
        SEGMENT_ID,
        PROFILE_ID,
        registered_blocks,
    )];
    let first_usage = RegistrationBatchUsage {
        blocks: registered_blocks,
        encoded_bytes: u64::from(registered_blocks),
        logical_mass: u64::from(registered_blocks),
        authorizations: registered_blocks,
    };
    let first = FinalizedDaaCut::new(
        1,
        SEGMENT_ID,
        PROFILE_ID,
        first_usage,
        PostCutQueueUsage {
            blocks: 0,
            encoded_bytes: 0,
        },
        &registrations,
    );
    (state, _) = state.apply_finalized_cut(first).unwrap();

    for height in 2..96 {
        let cut = FinalizedDaaCut::new(
            height,
            SEGMENT_ID,
            PROFILE_ID,
            RegistrationBatchUsage {
                blocks: 0,
                encoded_bytes: 0,
                logical_mass: 0,
                authorizations: 0,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            &[],
        );
        (state, _) = state.apply_finalized_cut(cut).unwrap();
    }
    let cut = FinalizedDaaCut::new(
        96,
        SEGMENT_ID,
        PROFILE_ID,
        RegistrationBatchUsage {
            blocks: 0,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        },
        PostCutQueueUsage {
            blocks: 0,
            encoded_bytes: 0,
        },
        &[],
    );
    state.apply_finalized_cut(cut).unwrap().1.unwrap()
}

#[test]
fn scheduled_anchor_closes_once_with_exact_subsidy_claims() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let anchor = anchor(0);
    let accounting = accounting_with_one_work_budget();
    let update = state.schedule_anchor(&store, anchor, 10).unwrap();
    state = apply(state, &mut store, &update);

    for marker in [9, 1, 5] {
        let update = state
            .register_work(&store, registered(anchor, marker))
            .unwrap();
        state = apply(state, &mut store, &update);
    }
    let close = state
        .close_anchor(&store, closed_anchor(3), &accounting)
        .unwrap();
    assert_eq!(close.closed_bucket_index(), 0);
    assert_eq!(
        close
            .claims()
            .iter()
            .map(|claim| claim.subsidy_atoms())
            .sum::<u128>(),
        10
    );
    assert_eq!(close.claims()[0].subsidy_atoms(), 4);
    assert!(
        close.claims()[1..]
            .iter()
            .all(|claim| claim.subsidy_atoms() == 3)
    );
    assert_eq!(accounting.work_reserve_atoms(), 0);
    assert_eq!(close.accounting().work_reserve_atoms(), 10);
    state = apply(state, &mut store, close.update());

    assert_eq!(state.anchor_record(&store, 0), Ok(None));
    assert_eq!(state.next_anchor_to_close(), 1);
    assert!(matches!(
        state.close_anchor(&store, closed_anchor(3), &accounting),
        Err(SettlementError::CloseOrder)
    ));
    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );
}

#[test]
fn anchor_close_rejects_an_accounting_budget_that_does_not_match() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let anchor = anchor(0);
    let accounting = accounting_with_one_work_budget();
    let update = state.schedule_anchor(&store, anchor, 11).unwrap();
    state = apply(state, &mut store, &update);
    for marker in [9, 1, 5] {
        let update = state
            .register_work(&store, registered(anchor, marker))
            .unwrap();
        state = apply(state, &mut store, &update);
    }

    assert_eq!(
        state.close_anchor(&store, closed_anchor(3), &accounting),
        Err(SettlementError::Accounting(
            crate::EmissionAccountingError::WorkBudgetExceeded
        ))
    );
    assert_eq!(accounting.outstanding_scheduled_work_atoms(), 10);
    assert!(state.anchor_record(&store, 0).unwrap().is_some());
}

#[test]
fn member_registration_is_bounded_and_rejects_duplicates() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let anchor = anchor(0);
    let update = state.schedule_anchor(&store, anchor, 10).unwrap();
    state = apply(state, &mut store, &update);
    let first = registered(anchor, 1);
    let update = state.register_work(&store, first).unwrap();
    state = apply(state, &mut store, &update);
    assert_eq!(
        state.register_work(&store, first),
        Err(SettlementError::DuplicateMember)
    );
    for marker in [2, 3] {
        let update = state
            .register_work(&store, registered(anchor, marker))
            .unwrap();
        state = apply(state, &mut store, &update);
    }
    assert_eq!(
        state.register_work(&store, registered(anchor, 4)),
        Err(SettlementError::MemberLimit)
    );
}

#[test]
fn full_anchors_with_late_executions_fit_the_ready_queue() {
    use crate::consensus_profile::canonical::NetworkIdentity;
    use crate::{ConsensusProfile, Network};

    let target = |value: u8| {
        let mut bytes = [0_u8; 32];
        bytes[31] = value;
        Target::from_be_bytes(bytes).unwrap()
    };
    for network in [Network::Mainnet, Network::Testnet100] {
        let profile = ConsensusProfile::for_network(
            network,
            NetworkIdentity {
                chain_id: Hash384([1; 48]),
                work_profile_id: Hash384([2; 48]),
                registration_profile_id: Hash384([3; 48]),
                controller_segment_id: Hash384([4; 48]),
                initial_target: target(1),
                pow_limit: target(2),
            },
        )
        .unwrap();
        let limits = SettlementLimits::from_profile(profile).unwrap();
        let members = profile.admission().registration_limits().blocks;
        let payouts = profile.execution_limits().max_blocks;
        let queued = profile.queue_limits().max_entries;
        assert_eq!(limits.max_ready_queue_entries(), queued + payouts);

        let mut state = SettlementState::empty(limits, 0).unwrap();
        let mut store = SettlementMemoryNodeStore::default();
        let mut next = 1_u32;
        let mut late = queued;
        for height in 1..=8_u64 {
            let late_now = late.min(payouts);
            late -= late_now;
            for _ in 0..members + late_now {
                let mut id = [0_u8; 48];
                id[..4].copy_from_slice(&next.to_be_bytes());
                next += 1;
                let update = state
                    .enqueue_ready_payment(&store, height, Hash384(id))
                    .unwrap();
                state = apply(state, &mut store, &update);
            }
            let batch = state.dequeue_ready_payments(&store, height).unwrap();
            assert_eq!(batch.payments().len(), payouts as usize);
            state = apply(state, &mut store, batch.update().unwrap());
        }
        assert!(
            state
                .validate_records(
                    &store,
                    ValidationLimits { max_nodes: 65_536 },
                    OrderedIndexValidationLimits { max_nodes: 65_536 },
                )
                .is_ok()
        );
    }
}

#[test]
fn ready_queue_is_ordered_and_bounded() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    for block_id in [Hash384([3; 48]), Hash384([1; 48]), Hash384([2; 48])] {
        let update = state.enqueue_ready_payment(&store, 7, block_id).unwrap();
        state = apply(state, &mut store, &update);
    }
    let waiting = state.dequeue_ready_payments(&store, 6).unwrap();
    assert!(waiting.payments().is_empty());
    assert!(waiting.update().is_none());

    let batch = state.dequeue_ready_payments(&store, 7).unwrap();
    assert_eq!(batch.payments().len(), 3);
    assert_eq!(batch.payments()[0].block_id(), Hash384([1; 48]));
    assert_eq!(batch.payments()[1].block_id(), Hash384([2; 48]));
    assert_eq!(batch.payments()[2].block_id(), Hash384([3; 48]));
    state = apply(state, &mut store, batch.update().unwrap());
    assert_eq!(state.ready_payment_count(), 0);

    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );
}

#[test]
fn work_receipt_accumulator_survives_restart_and_rejects_stale_replay() {
    let chain_id = Hash384([33; 48]);
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let receipts = [
        work_receipt(chain_id, 8, 7, 1, 19),
        work_receipt(chain_id, 8, 7, 2, 23),
    ];

    let update = state
        .append_paid_work_receipts(chain_id, &receipts)
        .unwrap();
    let next = apply(state, &mut store, &update);
    let root = next.paid_work_receipt_root();
    assert_ne!(root, Hash384::ZERO);
    assert_eq!(next.paid_work_receipt_count(), 2);

    let restored_record = SettlementStateRecord::from_bytes(&next.record().to_bytes()).unwrap();
    let restored = SettlementState::from_record(limits(), restored_record).unwrap();
    assert_eq!(restored.paid_work_receipt_root(), root);
    assert_eq!(restored.paid_work_receipt_count(), 2);
    assert!(matches!(
        restored.apply(&update),
        Err(SettlementError::StaleUpdate)
    ));
    assert_eq!(
        restored.append_paid_work_receipts(chain_id, &[]),
        Err(SettlementError::EmptyReceiptBatch)
    );
    assert_eq!(
        restored.append_paid_work_receipts(chain_id, &[receipts[1], receipts[0]],),
        Err(SettlementError::ReceiptOrder)
    );
}

#[test]
fn zero_value_work_receipts_advance_the_accumulator_without_an_output() {
    let chain_id = Hash384([37; 48]);
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let receipt = work_receipt(chain_id, 8, 7, 1, 0);

    let update = state
        .append_paid_work_receipts(chain_id, &[receipt])
        .unwrap();
    let next = apply(state, &mut store, &update);
    assert_eq!(next.paid_work_receipt_count(), 1);
    assert_ne!(next.paid_work_receipt_root(), Hash384::ZERO);
}

#[test]
fn spending_a_reward_cannot_restore_its_retired_payment() {
    let chain_id = Hash384([34; 48]);
    let block_id = Hash384([35; 48]);
    let reward_lock = RewardLock::key_mldsa65([36; SPEND_LOCK_COMMITMENT_BYTES]).unwrap();
    let amount = 29;
    let outpoint = work_reward_outpoint(chain_id, block_id);

    let status = BlockStatus::empty();
    let mut status_store = BlockStatusMemoryNodeStore::default();
    let queued = BlockStatusRecord::test_registered_with(block_id, reward_lock)
        .mark_executed(7, 11)
        .unwrap()
        .mark_anchor_closed(0, amount - 11)
        .unwrap()
        .enqueue_payment(8)
        .unwrap();
    let status_update = {
        let mut overlay = status
            .overlay(
                &status_store,
                BlockStatusOverlayLimits {
                    max_nodes: 64,
                    max_changes: 1,
                },
            )
            .unwrap();
        overlay.insert_test_record(queued).unwrap();
        overlay.finish().unwrap()
    };
    let status = status
        .apply_to_memory_store(&mut status_store, &status_update)
        .unwrap();

    let receipt = PaidWorkReceipt::new(
        chain_id,
        8,
        7,
        8,
        block_id,
        outpoint,
        amount,
        amount,
        0,
        reward_lock,
    )
    .unwrap();
    let settlement = SettlementState::empty(limits(), 0).unwrap();
    let mut settlement_store = SettlementMemoryNodeStore::default();
    let settlement_update = settlement
        .append_paid_work_receipts(chain_id, &[receipt])
        .unwrap();
    let settlement = apply(settlement, &mut settlement_store, &settlement_update);

    let utxos = UtxoMap::empty();
    let mut utxo_store = UtxoMemoryNodeStore::default();
    let reward = UtxoRecord::new(outpoint, amount, reward_lock, 8, UtxoSource::WorkReward).unwrap();
    let created = utxos.insert(&utxo_store, reward).unwrap();
    let utxos = utxos
        .apply_to_memory_store(&mut utxo_store, &created)
        .unwrap();
    let spent = utxos.remove(&utxo_store, outpoint).unwrap();
    let utxos = utxos
        .apply_to_memory_store(&mut utxo_store, &spent)
        .unwrap();

    let status_update = {
        let mut overlay = status
            .overlay(
                &status_store,
                BlockStatusOverlayLimits {
                    max_nodes: 64,
                    max_changes: 1,
                },
            )
            .unwrap();
        overlay.retire_payment(block_id).unwrap();
        overlay.finish().unwrap()
    };
    let status = status
        .apply_to_memory_store(&mut status_store, &status_update)
        .unwrap();

    assert_eq!(utxos.get(&utxo_store, outpoint), Ok(None));
    assert_eq!(status.record(&status_store, block_id), Ok(None));
    assert_eq!(settlement.paid_work_receipt_count(), 1);
    let mut replay = status
        .overlay(
            &status_store,
            BlockStatusOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    assert_eq!(
        replay.retire_payment(block_id),
        Err(BlockStatusError::MissingRecord)
    );
}
