use super::*;
use crate::{AvailabilityQueue, KeyRegistryMemoryNodeStore, ValueRoot};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn record(marker: u8) -> KeyRegistryRecord {
    KeyRegistryRecord::new([marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn state(key_registry_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        1,
        11,
        ValueRoot::new(crate::UtxoMap::empty().root(), 0),
        Hash384([1; 48]),
        AvailabilityQueue::empty_root(),
        Hash384([2; 48]),
        Hash384([3; 48]),
        key_registry_root,
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
    )
}

#[test]
fn finalized_membership_and_absence_are_root_bound() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let record = record(7);
    let update = initial.insert(&store, record.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let missing = SpendLock::for_mldsa65(&[8; MLDSA65_PUBLIC_KEY_BYTES]);
    let membership = registry.prove(&store, record.lock()).unwrap();
    let absence = registry.prove(&store, missing).unwrap();
    let state = state(registry.root());

    assert_eq!(
        verify_finalized_key_registry_membership(
            state.root(),
            state.height(),
            &state.encode(),
            record.lock(),
            &record.encode(),
            &encode_key_registry_proof(&membership),
        ),
        Ok(record)
    );
    assert_eq!(
        verify_finalized_key_registry_absence(
            state.root(),
            state.height(),
            &state.encode(),
            missing,
            &encode_key_registry_proof(&absence),
        ),
        Ok(())
    );
}

#[test]
fn proofs_reject_a_wrong_anchor_or_tampered_record() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let record = record(9);
    let update = initial.insert(&store, record.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let proof = registry.prove(&store, record.lock()).unwrap();
    let state = state(registry.root());

    assert_eq!(
        verify_finalized_key_registry_membership(
            Hash384([99; 48]),
            state.height(),
            &state.encode(),
            record.lock(),
            &record.encode(),
            &encode_key_registry_proof(&proof),
        ),
        Err(KeyRegistryProofError::StateRootMismatch)
    );

    let mut changed_record = record.encode();
    changed_record[0] ^= 1;
    assert!(matches!(
        verify_finalized_key_registry_membership(
            state.root(),
            state.height(),
            &state.encode(),
            record.lock(),
            &changed_record,
            &encode_key_registry_proof(&proof),
        ),
        Err(KeyRegistryProofError::Registry(
            KeyRegistryError::KeyMismatch
        ))
    ));
}

#[test]
fn a_membership_proof_cannot_prove_absence() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let record = record(10);
    let update = initial.insert(&store, record.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let state = state(registry.root());
    let proof = registry.prove(&store, record.lock()).unwrap();

    assert!(matches!(
        verify_finalized_key_registry_absence(
            state.root(),
            state.height(),
            &state.encode(),
            record.lock(),
            &encode_key_registry_proof(&proof),
        ),
        Err(KeyRegistryProofError::Registry(KeyRegistryError::StateMap(
            crate::patricia::MapError::ProofMismatch
        )))
    ));
}
