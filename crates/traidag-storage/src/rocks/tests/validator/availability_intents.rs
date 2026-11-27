use super::*;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use std::{
    sync::{Arc, Barrier},
    thread,
};
use tenrai_traidag::{
    AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityBatchLimits, AvailabilityDescriptor,
    AvailabilityOutcomeContext,
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

fn rules() -> RuleSetId {
    RuleSetId {
        protocol_version: 7,
        params_hash: identity().params_hash(),
    }
}

fn outcome(marker: u8, state_root: Hash384, queue_root: Hash384) -> AvailabilityOutcome {
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(marker).as_bytes());
    bytes[48..96].copy_from_slice(hash(marker.wrapping_add(10)).as_bytes());
    bytes[96..104].copy_from_slice(&9_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(marker.wrapping_add(20)).as_bytes());
    bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&1_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&1_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    let descriptor = AvailabilityDescriptor::from_bytes(&bytes).unwrap();
    AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            identity().chain_id(),
            7,
            identity().params_hash(),
            10,
            hash(5),
            state_root,
            queue_root,
            hash(4),
            11,
        ),
        vec![descriptor],
        AvailabilityBatchLimits {
            max_entries: 4,
            max_encoded_bytes: 4,
            max_logical_mass: 4,
            max_authorizations: 4,
        },
    )
    .unwrap()
}

fn body(
    outcome: &AvailabilityOutcome,
    view: u64,
    phase: AvailabilityVotePhase,
) -> AvailabilityVoteBody {
    let context = outcome.context();
    AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        context.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        context.target_height(),
        view,
        phase,
        outcome.id(),
    )
}

fn slot(outcome: &AvailabilityOutcome, body: AvailabilityVoteBody) -> AvailabilityVoteIntentSlot {
    AvailabilityVoteIntentSlot::from_outcome(outcome, body).unwrap()
}

#[test]
fn reservation_survives_restart_and_replays_the_same_body() {
    let path = test_directory("availability-signer-safety-restart");
    let first_outcome = outcome(7, hash(6), hash(7));
    let stored = body(&first_outcome, 2, AvailabilityVotePhase::Precommit);
    let slot = slot(&first_outcome, stored);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .reserve_availability_vote(rules(), 1, &first_outcome, stored)
        .unwrap();
    assert_eq!(
        store.availability_vote_intent(rules(), 1, slot).unwrap(),
        Some(stored)
    );
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(
        store.availability_vote_intent(rules(), 1, slot).unwrap(),
        Some(stored)
    );
    assert!(
        store
            .reserve_availability_vote(rules(), 1, &first_outcome, stored)
            .is_ok()
    );
    let conflicting_outcome = outcome(8, hash(6), hash(7));
    let conflicting = body(&conflicting_outcome, 2, AvailabilityVotePhase::Precommit);
    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &conflicting_outcome, conflicting),
        Err(AvailabilitySignerSafetyStoreError::Equivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn every_predecessor_context_field_is_part_of_the_slot() {
    let path = test_directory("availability-signer-safety-context");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let first_outcome = outcome(7, hash(6), hash(7));
    let second_outcome = outcome(8, hash(9), hash(10));
    let first = body(&first_outcome, 2, AvailabilityVotePhase::Prevote);
    let second = body(&second_outcome, 2, AvailabilityVotePhase::Prevote);

    store
        .reserve_availability_vote(rules(), 1, &first_outcome, first)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &second_outcome, second)
        .unwrap();
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, slot(&first_outcome, first))
            .unwrap(),
        Some(first)
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, slot(&second_outcome, second))
            .unwrap(),
        Some(second)
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn phases_and_views_have_independent_reservations() {
    let path = test_directory("availability-signer-safety-views");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let outcome = outcome(7, hash(6), hash(7));
    let prevote = body(&outcome, 2, AvailabilityVotePhase::Prevote);
    let precommit = body(&outcome, 2, AvailabilityVotePhase::Precommit);
    let next_view = body(&outcome, 3, AvailabilityVotePhase::Prevote);

    store
        .reserve_availability_vote(rules(), 1, &outcome, prevote)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &outcome, precommit)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &outcome, next_view)
        .unwrap();
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, slot(&outcome, prevote))
            .unwrap(),
        Some(prevote)
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, slot(&outcome, precommit))
            .unwrap(),
        Some(precommit)
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, slot(&outcome, next_view))
            .unwrap(),
        Some(next_view)
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_foreign_parameter_profile_or_outcome_cannot_reserve_a_slot() {
    let path = test_directory("availability-signer-safety-parameters");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let foreign = AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            identity().chain_id(),
            7,
            hash(99),
            10,
            hash(5),
            hash(6),
            hash(7),
            hash(4),
            11,
        ),
        Vec::new(),
        AvailabilityBatchLimits {
            max_entries: 4,
            max_encoded_bytes: 4,
            max_logical_mass: 4,
            max_authorizations: 4,
        },
    )
    .unwrap();
    let foreign_body = body(&foreign, 2, AvailabilityVotePhase::Prevote);
    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &foreign, foreign_body),
        Err(AvailabilitySignerSafetyStoreError::WrongParameters)
    ));

    let valid = outcome(7, hash(6), hash(7));
    let mismatched = AvailabilityVoteBody::new(
        identity().chain_id(),
        7,
        identity().params_hash(),
        hash(4),
        10,
        hash(5),
        hash(6),
        11,
        2,
        AvailabilityVotePhase::Prevote,
        hash(100),
    );
    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &valid, mismatched),
        Err(AvailabilitySignerSafetyStoreError::OutcomeMismatch)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn concurrent_conflicting_reservations_leave_one_durable_body() {
    let path = test_directory("availability-signer-safety-concurrent");
    let store = Arc::new(TraiDagStore::open(&path, identity()).unwrap());
    let barrier = Arc::new(Barrier::new(3));
    let first_outcome = outcome(7, hash(6), hash(7));
    let second_outcome = outcome(8, hash(6), hash(7));
    let first = body(&first_outcome, 2, AvailabilityVotePhase::Precommit);
    let second = body(&second_outcome, 2, AvailabilityVotePhase::Precommit);
    let mut workers = Vec::new();
    for (outcome, body) in [(first_outcome, first), (second_outcome, second)] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            store.reserve_availability_vote(rules(), 1, &outcome, body)
        }));
    }
    barrier.wait();

    let outcomes: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| {
                matches!(
                    outcome.as_ref(),
                    Err(AvailabilitySignerSafetyStoreError::Equivocation)
                )
            })
            .count(),
        1
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_records_stop_local_availability_signing() {
    let path = test_directory("availability-signer-safety-malformed");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let outcome = outcome(7, hash(6), hash(7));
    let stored = body(&outcome, 2, AvailabilityVotePhase::Prevote);
    store
        .reserve_availability_vote(rules(), 1, &outcome, stored)
        .unwrap();
    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    store
        .db
        .put_cf(
            &column,
            slot_key(1, identity().chain_id(), slot(&outcome, stored)),
            [RECORD_VERSION],
        )
        .unwrap();

    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &outcome, stored),
        Err(AvailabilitySignerSafetyStoreError::MalformedRecord)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}
