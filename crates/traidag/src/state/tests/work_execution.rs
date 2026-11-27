use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::state::payment_test_support::{
    empty_key_registry, limits as payment_limits, map_with, output, payment_batch_for_profile,
    record, signed_payment,
};
use crate::{
    CommitteeLimits, ExecutionSet, FinalizedHead, ParentSet, PaymentRules, PosState,
    ResolvedFinalizedState, ResolvedWorkAnchor, RewardLock, SPEND_CONTEXT, StateCommitment,
    TransactionLimits, WireTransaction, Witness, WorkBody, WorkBodyLimits,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

fn body_limits() -> WorkBodyLimits {
    WorkBodyLimits {
        max_body_bytes: 1_024,
        max_transactions: 1,
        max_authorizations: 1,
        max_transparent_payload_bytes: 0,
        transaction_limits: TransactionLimits {
            max_wire_bytes: 1_024,
            max_inputs: 1,
            max_outputs: 1,
            max_operation_bytes: 1,
            max_witnesses: 1,
            max_signature_checks: 1,
        },
    }
}

fn envelope(marker: u8) -> WorkEnvelope {
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        body_limits(),
    )
    .unwrap();
    WorkEnvelope::new(
        WorkHeader::new(
            Hash384([1; 48]),
            Hash384([marker; 48]),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            0,
            RewardLock::key_mldsa65([marker; 40]).unwrap(),
            [marker; 32],
            [marker.wrapping_add(1); 32],
        )
        .unwrap(),
        body,
    )
}

fn execution(artifacts: &[WorkEnvelope]) -> ExecutionSet {
    let mut block_ids: Vec<_> = artifacts.iter().map(WorkEnvelope::block_id).collect();
    block_ids.sort_unstable();
    ExecutionSet::new(block_ids).unwrap()
}

#[test]
fn artifacts_must_match_the_committed_execution_set_exactly() {
    let first = envelope(11);
    let second = envelope(12);
    let complete = execution(&[first.clone(), second.clone()]);

    let artifacts =
        WorkArtifacts::for_execution(&complete, [first.clone(), second.clone()]).unwrap();
    assert_eq!(artifacts.get(first.block_id()), Some(&first));
    assert_eq!(artifacts.get(second.block_id()), Some(&second));

    let only_first = execution(std::slice::from_ref(&first));
    assert_eq!(
        WorkArtifacts::for_execution(&only_first, [first.clone(), first.clone()]),
        Err(WorkArtifactError::DuplicateBlock)
    );
    assert_eq!(
        WorkArtifacts::for_execution(&only_first, [second.clone()]),
        Err(WorkArtifactError::UnexpectedBlock)
    );
    assert_eq!(
        WorkArtifacts::for_execution(&complete, [first]),
        Err(WorkArtifactError::MissingBlock)
    );
}

#[test]
fn authorization_context_checks_body_witnesses_against_the_anchor() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let rules = profile.execution_rules();
    let payment_rules = PaymentRules::from_execution_rules(rules);
    let sender = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let input = record(43, 100_000, &sender);
    let (utxos, utxo_store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = ResolvedWorkAnchor::test_anchor(rules.chain_id(), Hash384([44; 48]), 4);
    let state = StateCommitment::new(
        rules.protocol_version(),
        anchor.finalized_height(),
        utxos.commitment(&utxo_store).unwrap(),
        Hash384([45; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([46; 48]),
        stakes.validator_registry_root(),
        key_registry.root(),
        stakes.stake_state_root(),
        stakes.pending_exit_root(),
        Hash384([47; 48]),
        Hash384([48; 48]),
        Hash384([49; 48]),
        Hash384([50; 48]),
        Hash384([51; 48]),
        Hash384([52; 48]),
        Hash384([53; 48]),
        profile.params_hash(),
    );
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        state.root(),
        Hash384([54; 48]),
        profile.params_hash(),
    );
    let historical = HistoricalAnchorState::new(
        anchor,
        ResolvedFinalizedState::new(profile.into(), head, state).unwrap(),
        &utxos,
        &key_registry,
        &stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let authorization = historical
        .authorization_context(
            profile.into(),
            rules,
            profile.stake_admission_policy(),
            profile
                .epoch_rules()
                .epoch_at_finalized_height(anchor.finalized_height() + 1),
        )
        .unwrap();
    let transaction = signed_payment(
        payment_rules,
        &[(&sender, input)],
        output(90_000, &recipient),
        1,
        8,
        55,
    );
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction.clone()],
        WorkBodyLimits {
            max_body_bytes: 20_000,
            max_transactions: 1,
            max_authorizations: 1,
            max_transparent_payload_bytes: 0,
            transaction_limits: payment_limits(),
        },
    )
    .unwrap();
    assert!(authorization.validate_body_authorizations(&body).is_ok());

    let wrong_signer = MlDsa65KeygenSeed::from_bytes([56; 32]);
    let message = transaction
        .body()
        .spend_message(0, input.amount(), input.lock())
        .unwrap();
    let signature = wrong_signer
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [57; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let invalid = WireTransaction::new(
        transaction.body().clone(),
        vec![Witness::inline(
            *wrong_signer.public_key().as_bytes(),
            *signature.as_bytes(),
        )],
        payment_limits(),
    )
    .unwrap();
    assert_eq!(invalid.transaction_id(), transaction.transaction_id());
    assert!(matches!(
        authorization.validate_transaction(&invalid),
        Err(AnchoredWorkAuthorizationError::Payment(
            PaymentError::Authorization(_)
        ))
    ));
}

fn prepared_execution_on(
    profile: crate::ConsensusProfile,
    utxos: crate::ValueRoot,
    key_registry_root: Hash384,
    stakes: &PosState,
) -> PreparedTransparentExecution {
    let rules = profile.execution_rules();
    let state = StateCommitment::new(
        rules.protocol_version(),
        4,
        utxos,
        crate::RegistrationQueue::default().root(),
        crate::AvailabilityQueue::empty_root(),
        Hash384([81; 48]),
        stakes.validator_registry_root(),
        key_registry_root,
        stakes.stake_state_root(),
        stakes.pending_exit_root(),
        Hash384([82; 48]),
        Hash384([83; 48]),
        Hash384([84; 48]),
        Hash384([85; 48]),
        Hash384([86; 48]),
        Hash384([87; 48]),
        crate::disabled_compute_root(),
        profile.params_hash(),
    );
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        state.height(),
        Hash384([88; 48]),
        state.root(),
        Hash384([89; 48]),
        profile.params_hash(),
    );
    PreparedTransparentExecution {
        execution_id: Hash384([90; 48]),
        predecessor: ResolvedFinalizedState::new(profile.into(), head, state).unwrap(),
        height: 5,
        execution_epoch: profile.epoch_rules().epoch_at_finalized_height(5),
        works: Vec::new(),
    }
}

#[test]
fn transparent_execution_accepts_a_fresh_batch_without_work() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let (utxos, utxo_store) = map_with(&[]);
    let (keys, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let prepared = prepared_execution_on(
        profile,
        utxos.commitment(&utxo_store).unwrap(),
        keys.root(),
        &PosState::empty(),
    );
    let mut batch = payment_batch_for_profile(
        profile,
        prepared.height(),
        utxos,
        keys,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let before = batch.clone().finish().unwrap();

    assert!(prepared.execute(&mut batch).unwrap().is_empty());
    assert_eq!(batch.finish().unwrap(), before);
}

#[test]
fn transparent_execution_rejects_another_pending_exit_base() {
    use crate::ordered_index::OrderedIndexMemoryNodeStore;
    use crate::pos::{PendingExit, PendingExitQueue};

    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let (utxos, utxo_store) = map_with(&[]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let prepared = prepared_execution_on(
        profile,
        utxos.commitment(&utxo_store).unwrap(),
        keys.root(),
        &stakes,
    );
    let queue = PendingExitQueue::empty();
    let mut pending_store = OrderedIndexMemoryNodeStore::default();
    let update = {
        let mut overlay = queue.overlay(&pending_store, Default::default()).unwrap();
        overlay
            .enqueue(PendingExit::new(4, Hash384([91; 48])))
            .unwrap();
        overlay.finish().unwrap()
    };
    let other_queue = queue
        .index()
        .apply_to_memory_store(&mut pending_store, &update)
        .unwrap();
    assert_ne!(other_queue.root(), stakes.pending_exit_root());
    let other_stakes = PosState::from_roots(
        stakes.validator_registry_root(),
        stakes.stake_state_root(),
        other_queue.root(),
    )
    .unwrap();
    let mut batch = CutStateBatch::new(
        crate::StakeExecutionContext::from_profile(profile, prepared.height()).unwrap(),
        utxos,
        keys,
        other_stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        &pending_store,
    );
    let before = batch.clone().finish().unwrap();

    assert!(matches!(
        prepared.execute(&mut batch),
        Err(TransparentWorkExecutionError::BatchBaseState)
    ));
    assert_eq!(batch.finish().unwrap(), before);
}

#[test]
fn transparent_execution_rejects_a_prior_no_effect_payment_without_consuming_work() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let rules = PaymentRules::from_execution_rules(profile.execution_rules());
    let sender = MlDsa65KeygenSeed::from_bytes([92; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([93; 32]);
    let input = record(94, 100_000, &sender);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let mut prepared = prepared_execution_on(
        profile,
        utxos.commitment(&utxo_store).unwrap(),
        keys.root(),
        &PosState::empty(),
    );
    let resolved_anchor = ResolvedWorkAnchor::test_anchor(
        rules.chain_id(),
        prepared.predecessor.head().cut_id(),
        prepared.predecessor.head().height(),
    );
    let anchor = PaymentAnchor::new(resolved_anchor, utxos.root(), keys.root()).unwrap();
    let register = |valid_from, valid_until| {
        register_payment(
            signed_payment(
                rules,
                &[(&sender, input)],
                output(90_000, &recipient),
                valid_from,
                valid_until,
                95,
            ),
            rules,
            anchor,
            &utxos,
            &utxo_store,
            &keys,
            &key_store,
        )
        .unwrap()
    };
    let expired = register(1, 4);
    let valid = register(5, 8);
    prepared.works.push(PreparedTransparentWork {
        block_id: Hash384([96; 48]),
        anchor: resolved_anchor,
        operations: vec![PreparedTransparentOperation::Payment(Box::new(valid))],
    });
    let new_batch = || {
        payment_batch_for_profile(
            profile,
            prepared.height(),
            utxos.clone(),
            keys.clone(),
            &utxo_store,
            &key_store,
            &stake_store,
        )
    };
    let mut fresh = new_batch();
    let receipts = prepared.execute(&mut fresh).unwrap();
    assert!(matches!(
        receipts[0].receipts(),
        [CutStateReceipt::Payment(receipt)]
            if matches!(receipt.outcome(), crate::PaymentOutcome::Applied(_))
    ));

    let mut dirty = new_batch();
    let receipt = dirty.execute_payment(&expired, resolved_anchor).unwrap();
    assert_eq!(
        receipt.outcome(),
        crate::PaymentOutcome::NoEffect(crate::PaymentNoEffect::OutsideValidityInterval)
    );
    assert_eq!(dirty.utxo_root(), dirty.base_utxo_root());
    assert_eq!(dirty.key_registry_root(), dirty.base_key_registry_root());
    assert_eq!(
        dirty.validator_registry_root(),
        dirty.base_validator_registry_root()
    );
    assert_eq!(dirty.stake_state_root(), dirty.base_stake_state_root());
    assert_eq!(dirty.pending_exit_root(), dirty.base_pending_exit_root());
    let before = dirty.clone().finish().unwrap();

    assert!(matches!(
        prepared.execute(&mut dirty),
        Err(TransparentWorkExecutionError::BatchNotPristine)
    ));
    assert_eq!(dirty.finish().unwrap(), before);
}

#[test]
fn transparent_execution_rejects_system_transitions_even_without_root_changes() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let (utxos, utxo_store) = map_with(&[]);
    let (keys, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let prepared = prepared_execution_on(
        profile,
        utxos.commitment(&utxo_store).unwrap(),
        keys.root(),
        &PosState::empty(),
    );
    let mut batch = payment_batch_for_profile(
        profile,
        prepared.height(),
        utxos,
        keys,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    batch
        .activate_scheduled_validator_updates(profile, None)
        .unwrap();
    assert_eq!(batch.utxo_root(), batch.base_utxo_root());
    assert_eq!(batch.key_registry_root(), batch.base_key_registry_root());
    assert_eq!(
        batch.validator_registry_root(),
        batch.base_validator_registry_root()
    );
    assert_eq!(batch.stake_state_root(), batch.base_stake_state_root());
    assert_eq!(batch.pending_exit_root(), batch.base_pending_exit_root());
    let before = batch.clone().finish().unwrap();

    assert!(matches!(
        prepared.execute(&mut batch),
        Err(TransparentWorkExecutionError::BatchNotPristine)
    ));
    assert_eq!(batch.finish().unwrap(), before);
}
