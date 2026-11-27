use super::*;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use std::{
    sync::{Arc, Barrier},
    thread,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::VotePhase;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn body(value: u8) -> VoteBody {
    body_at(6, VotePhase::Prevote, value)
}

fn body_at(view: u64, phase: VotePhase, value: u8) -> VoteBody {
    VoteBody::new(
        identity().chain_id(),
        1,
        Hash384([4; 48]),
        5,
        view,
        phase,
        Hash384([value; 48]),
    )
}

fn slot(body: VoteBody) -> VoteIntentSlot {
    VoteIntentSlot::new(
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
        body.phase(),
    )
}

#[test]
fn a_reservation_survives_restart_and_replays_idempotently() {
    let path = test_directory("signer-safety-restart");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let reserved = body(8);
    let intent_slot = slot(reserved);
    store.reserve_vote_body(7, reserved).unwrap();
    assert_eq!(store.vote_intent(7, intent_slot).unwrap(), Some(reserved));
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(store.vote_intent(7, intent_slot).unwrap(), Some(reserved));
    assert!(store.reserve_vote_body(7, reserved).is_ok());
    assert!(matches!(
        store.reserve_vote_body(7, body(9)),
        Err(SignerSafetyStoreError::Equivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_missing_vote_intent_is_none() {
    let path = test_directory("signer-safety-missing-intent");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let reserved = body(8);
    store.reserve_vote_body(7, reserved).unwrap();
    assert_eq!(store.vote_intent(8, slot(reserved)).unwrap(), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn concurrent_replays_share_one_durable_reservation() {
    let path = test_directory("signer-safety-concurrent");
    let store = Arc::new(TraiDagStore::open(&path, identity()).unwrap());
    let mut workers = Vec::new();
    for _ in 0..16 {
        let store = Arc::clone(&store);
        workers.push(thread::spawn(move || store.reserve_vote_body(10, body(11))));
    }
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    assert!(matches!(
        store.reserve_vote_body(10, body(12)),
        Err(SignerSafetyStoreError::Equivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn concurrent_conflicts_leave_one_reservation() {
    let path = test_directory("signer-safety-conflict");
    let store = Arc::new(TraiDagStore::open(&path, identity()).unwrap());
    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for value in [15, 16] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            store.reserve_vote_body(14, body(value))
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
                matches!(outcome.as_ref(), Err(SignerSafetyStoreError::Equivocation))
            })
            .count(),
        1
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_and_unknown_records_stop_signing() {
    let path = test_directory("signer-safety-corrupt");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
    let key = slot_key(13, body(14));

    store.db.put_cf(&column, key, [RECORD_VERSION]).unwrap();
    assert!(matches!(
        store.reserve_vote_body(13, body(14)),
        Err(SignerSafetyStoreError::MalformedRecord)
    ));
    store.db.put_cf(&column, key, [2; RECORD_BYTES]).unwrap();
    assert!(matches!(
        store.reserve_vote_body(13, body(14)),
        Err(SignerSafetyStoreError::UnknownRecord)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_or_mismatched_vote_intents_fail_closed() {
    let path = test_directory("signer-safety-corrupt-intent");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let expected = body(14);
    let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
    let key = slot_key(13, expected);

    store.db.put_cf(&column, key, [RECORD_VERSION]).unwrap();
    assert!(matches!(
        store.vote_intent(13, slot(expected)),
        Err(SignerSafetyStoreError::MalformedRecord)
    ));

    let wrong_context = VoteBody::new(
        expected.chain_id(),
        expected.protocol_version(),
        expected.validator_set_id(),
        expected.height(),
        expected.view(),
        VotePhase::Precommit,
        expected.value_digest(),
    );
    store
        .db
        .put_cf(&column, key, record(wrong_context))
        .unwrap();
    assert!(matches!(
        store.vote_intent(13, slot(expected)),
        Err(SignerSafetyStoreError::MalformedRecord)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn another_chain_cannot_claim_a_local_signer_slot() {
    let path = test_directory("signer-safety-chain");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let foreign = VoteBody::new(
        Hash384([20; 48]),
        1,
        Hash384([4; 48]),
        5,
        6,
        VotePhase::Prevote,
        Hash384([7; 48]),
    );
    assert!(matches!(
        store.reserve_vote_body(0, foreign),
        Err(SignerSafetyStoreError::WrongChain)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_recovery_checkpoint_bounds_only_the_completed_view_intents() {
    let path = test_directory("signer-safety-round-recovery");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let completed = body_at(4, VotePhase::Precommit, 8);
    let current = body_at(5, VotePhase::Prevote, 9);
    let context = RoundContext::new(
        identity().chain_id(),
        completed.protocol_version(),
        completed.height(),
    );
    let recovery = RoundRecoveryState::new(
        context,
        completed.validator_set_id(),
        5,
        vec![0x71, 0x72],
        Vec::new(),
        Some(LockedValue::new(completed.value_digest(), completed.view())),
        Some(ValidValue::new(completed.value_digest(), completed.view())),
    );

    store.reserve_vote_body(2, completed).unwrap();
    store.reserve_vote_body(2, current).unwrap();
    store.store_round_recovery(2, &recovery).unwrap();
    assert_eq!(
        store.round_recovery(2, context).unwrap(),
        Some(recovery.clone())
    );
    assert_eq!(
        store
            .prune_vote_intents_before_view(2, context, completed.validator_set_id(), 5, 8,)
            .unwrap(),
        1
    );
    assert_eq!(store.vote_intent(2, slot(completed)).unwrap(), None);
    assert_eq!(store.vote_intent(2, slot(current)).unwrap(), Some(current));

    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(store.round_recovery(2, context).unwrap(), Some(recovery));
    assert_eq!(store.vote_intent(2, slot(current)).unwrap(), Some(current));
    drop(store);
    remove_test_directory(path);
}
