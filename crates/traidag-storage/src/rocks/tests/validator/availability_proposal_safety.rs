use super::*;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use std::{
    sync::{Arc, Barrier},
    thread,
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

fn slot(marker: u8, view: u64) -> AvailabilityProposalIntentSlot {
    AvailabilityProposalIntentSlot::new(
        identity().chain_id(),
        7,
        identity().params_hash(),
        hash(marker),
        10,
        hash(marker.wrapping_add(1)),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        11,
        view,
    )
}

#[test]
fn proposal_reservation_survives_restart_with_its_exact_payload() {
    let path = test_directory("availability-proposal-safety-restart");
    let slot = slot(4, 2);
    let payload = [0, 7, 0xff, 9, 3];
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let intent = store
        .reserve_availability_proposal(rules(), 1, slot, &payload)
        .unwrap();
    assert_eq!(intent.payload(), payload);
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, slot)
            .unwrap()
            .as_ref()
            .map(AvailabilityProposalIntent::payload),
        Some(payload.as_slice())
    );
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(
        store
            .reserve_availability_proposal(rules(), 1, slot, &payload)
            .unwrap(),
        intent
    );
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, slot, b"different"),
        Err(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn proposal_slots_bind_every_predecessor_context_field_and_view() {
    let path = test_directory("availability-proposal-safety-context");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let base = slot(4, 2);
    let slots = [
        base,
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            8,
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            hash(90),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height() + 1,
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            hash(91),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            hash(92),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            hash(93),
            base.target_height(),
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height() + 1,
            base.view(),
        ),
        AvailabilityProposalIntentSlot::new(
            identity().chain_id(),
            base.protocol_version(),
            identity().params_hash(),
            base.validator_set_id(),
            base.predecessor_height(),
            base.predecessor_cut_id(),
            base.predecessor_state_root(),
            base.predecessor_availability_queue_root(),
            base.target_height(),
            base.view() + 1,
        ),
    ];
    for (index, slot) in slots.into_iter().enumerate() {
        let payload = [u8::try_from(index).unwrap()];
        // Rules of another version name another slot, so each slot is reserved under its own.
        let rules = RuleSetId {
            protocol_version: slot.protocol_version(),
            params_hash: slot.params_hash(),
        };
        store
            .reserve_availability_proposal(rules, 1, slot, &payload)
            .unwrap();
        assert_eq!(
            store
                .availability_proposal_intent(rules, 1, slot)
                .unwrap()
                .as_ref()
                .map(AvailabilityProposalIntent::payload),
            Some(payload.as_slice())
        );
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_proposal_slot_rejects_other_parameters_and_oversized_payloads() {
    let path = test_directory("availability-proposal-safety-bounds");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let wrong_chain = AvailabilityProposalIntentSlot::new(
        hash(98),
        7,
        identity().params_hash(),
        hash(4),
        10,
        hash(5),
        hash(6),
        hash(7),
        11,
        2,
    );
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, wrong_chain, b"proposal"),
        Err(AvailabilitySignerSafetyStoreError::WrongChain)
    ));
    let wrong_parameters = AvailabilityProposalIntentSlot::new(
        identity().chain_id(),
        7,
        hash(99),
        hash(4),
        10,
        hash(5),
        hash(6),
        hash(7),
        11,
        2,
    );
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, wrong_parameters, b"proposal"),
        Err(AvailabilitySignerSafetyStoreError::WrongParameters)
    ));
    let too_large = vec![0_u8; MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES + 1];
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, slot(4, 2), &too_large),
        Err(AvailabilitySignerSafetyStoreError::ProposalPayloadLimit)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn concurrent_proposal_reservations_leave_one_durable_payload() {
    let path = test_directory("availability-proposal-safety-concurrent");
    let store = Arc::new(TraiDagStore::open(&path, identity()).unwrap());
    let barrier = Arc::new(Barrier::new(3));
    let slot = slot(4, 2);
    let mut workers = Vec::new();
    for payload in [b"first".as_slice(), b"second".as_slice()] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            store.reserve_availability_proposal(rules(), 1, slot, payload)
        }));
    }
    barrier.wait();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| {
                matches!(
                    result.as_ref(),
                    Err(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
                )
            })
            .count(),
        1
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_proposal_records_stop_restart_reuse() {
    let path = test_directory("availability-proposal-safety-malformed");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let slot = slot(4, 2);
    store
        .reserve_availability_proposal(rules(), 1, slot, b"payload")
        .unwrap();
    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    let mut record = proposal_record(&proposal_intent(b"payload").unwrap()).unwrap();
    record[1] ^= 1;
    store
        .db
        .put_cf(&column, proposal_slot_key(1, slot), record)
        .unwrap();
    assert!(matches!(
        store.availability_proposal_intent(rules(), 1, slot),
        Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}
