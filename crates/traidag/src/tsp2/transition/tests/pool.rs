//! The TSP-2 pool: every cheap refusal before the proof work, and the budget kept as transfers
//! enter and leave.

use super::verification::{FRAME_PROOF_BYTES, PROOF, case_spending, q1_schedule, verifier};
use super::*;
use crate::tsp2::{
    envelope::Tsp2ArtifactFrame,
    nullifier_set::Tsp2NullifierSetMemoryNodeStore,
    private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool},
    transition::verification::artifact_resource_usage,
    verifier_input::Tsp2VerifierInstance,
};

const ROOM: Tsp2PoolLimits = Tsp2PoolLimits {
    max_statements: 8,
    max_bytes: 16 << 20,
    max_registrations: 8,
};

fn transfer(nonce_marker: u8, spent: [u8; 2]) -> (Tsp2VerifierInstance, Tsp2ArtifactFrame) {
    case_spending(nonce_marker, spent, q1_schedule(FRAME_PROOF_BYTES), PROOF)
}

/// The same statement as a second, separately authenticated instance; a new
/// [`transfer`] seals fresh capsules and so has another statement.
fn duplicate(
    instance: &Tsp2VerifierInstance,
    frame: &Tsp2ArtifactFrame,
) -> (Tsp2VerifierInstance, Tsp2ArtifactFrame) {
    let fixture = fixture();
    let relation = relation_context(
        instance.relation().statement(),
        fixture.suite_binding,
        fixture.context,
    )
    .unwrap();
    let copy = Tsp2VerifierInstance::new(relation, fixture.record, instance.schedule()).unwrap();
    (copy, frame.clone())
}

/// The capability a test mints for transfer's own statement and resources.
fn minted(instance: &Tsp2VerifierInstance, frame: &Tsp2ArtifactFrame) -> VerifiedTsp2Proof {
    VerifiedTsp2Proof::for_schedule_tests(
        instance.relation(),
        instance.schedule(),
        artifact_resource_usage(frame),
    )
    .expect("the fixture statement binds its schedule")
}

fn admit_minted(
    pool: &mut Tsp2PrivatePool,
    (instance, frame): (Tsp2VerifierInstance, Tsp2ArtifactFrame),
    store: &Tsp2NullifierSetMemoryNodeStore,
) -> Result<Hash384, Tsp2PoolError> {
    let proof = minted(&instance, &frame);
    pool.admit_verified(instance, frame, &Tsp2NullifierSet::empty(), store, proof)
}

#[test]
fn cheap_refusals_come_before_the_proof_work() {
    let store = Tsp2NullifierSetMemoryNodeStore::default();
    let empty = Tsp2NullifierSet::empty();
    let verifier = verifier();
    let mut pool = Tsp2PrivatePool::new(ROOM, 16);
    let first = transfer(0x45, [0x46, 0x47]);
    let (instance, frame) = duplicate(&first.0, &first.1);
    admit_minted(&mut pool, first, &store).expect("room for one");

    assert_eq!(
        pool.admit(&verifier, instance, frame, &empty, &store),
        Err(Tsp2PoolError::Known)
    );
    for (nonce_marker, spent) in [(0x45, [0x46, 0x47]), (0x50, [0x47, 0x49])] {
        let (instance, frame) = transfer(nonce_marker, spent);
        assert_eq!(
            pool.admit(&verifier, instance, frame, &empty, &store),
            Err(Tsp2PoolError::SpentInPool),
            "another statement spending a pooled note"
        );
    }

    let mut final_store = Tsp2NullifierSetMemoryNodeStore::default();
    let update = empty.insert(&final_store, nullifier(0x52)).unwrap();
    let finalized = empty
        .apply_to_memory_store(&mut final_store, &update)
        .unwrap();
    let (instance, frame) = transfer(0x51, [0x52, 0x53]);
    assert_eq!(
        pool.admit(&verifier, instance, frame, &finalized, &final_store),
        Err(Tsp2PoolError::SpentFinal)
    );

    let mut small = Tsp2PrivatePool::new(
        Tsp2PoolLimits {
            max_statements: 8,
            max_bytes: pool.bytes() * 3 / 2,
            max_registrations: 8,
        },
        16,
    );
    admit_minted(&mut small, transfer(0x45, [0x46, 0x47]), &store).unwrap();
    let (instance, frame) = transfer(0x54, [0x55, 0x56]);
    assert_eq!(
        small.admit(&verifier, instance, frame, &empty, &store),
        Err(Tsp2PoolError::Full)
    );

    let (instance, frame) = transfer(0x54, [0x55, 0x56]);
    let result = pool.admit(&verifier, instance, frame, &empty, &store);
    assert!(
        matches!(
            &result,
            Err(Tsp2PoolError::Verification(reason)) if reason.contains("proof rejected")
        ),
        "a transfer with room reaches its proof: {result:?}"
    );
    assert_eq!(pool.len(), 1);
}

#[test]
fn the_count_budget_holds_and_leaving_transfers_free_their_room() {
    let store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut pool = Tsp2PrivatePool::new(
        Tsp2PoolLimits {
            max_statements: 2,
            max_bytes: 16 << 20,
            max_registrations: 8,
        },
        16,
    );
    let first = admit_minted(&mut pool, transfer(0x45, [0x46, 0x47]), &store).unwrap();
    let second = admit_minted(&mut pool, transfer(0x48, [0x49, 0x4a]), &store).unwrap();
    let one = pool.bytes() / 2;
    assert_eq!(pool.bytes(), 2 * one);
    assert_eq!(
        admit_minted(&mut pool, transfer(0x4b, [0x4c, 0x4d]), &store),
        Err(Tsp2PoolError::Full)
    );

    assert_eq!(pool.remove_spent([nullifier(0x4a), nullifier(0x60)]), 1);
    assert_eq!((pool.len(), pool.bytes()), (1, one));
    assert!(
        !pool.remove(second),
        "the spent transfer left with its nullifiers"
    );
    admit_minted(&mut pool, transfer(0x4b, [0x49, 0x4d]), &store)
        .expect("a nullifier is free again once its spender left");

    let expiry = {
        let (instance, _) = transfer(0x45, [0x46, 0x47]);
        instance.relation().statement().valid_until_height()
    };
    assert_eq!(
        pool.remove_expired(expiry),
        0,
        "the last valid height still counts"
    );
    assert_eq!(pool.remove_expired(expiry + 1), 2);
    assert_eq!((pool.len(), pool.bytes()), (0, 0));
    assert!(!pool.remove(first));
}

#[test]
fn pooled_transfers_bind_to_their_capsules_in_statement_order() {
    let store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut pool = Tsp2PrivatePool::new(ROOM, 16);
    let mut digests = vec![
        admit_minted(&mut pool, transfer(0x45, [0x46, 0x47]), &store).unwrap(),
        admit_minted(&mut pool, transfer(0x48, [0x49, 0x4a]), &store).unwrap(),
        admit_minted(&mut pool, transfer(0x4b, [0x4c, 0x4d]), &store).unwrap(),
    ];
    digests.sort();
    let bound: Vec<Hash384> = pool
        .verified_transfers()
        .expect("every pooled capability binds its relation and capsules")
        .iter()
        .map(|transfer| transfer.statement_digest())
        .collect();
    assert_eq!(bound, digests);
}
