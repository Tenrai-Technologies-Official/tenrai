use super::*;
#[path = "utxo_presence.rs"]
mod presence;
use crate::{UtxoMemoryNodeStore, UtxoSource, ValueRoot};
use tenrai_primitives::{Hash384, SpendLock};

fn record() -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([7; 48]),
            output_index: 3,
        },
        42,
        SpendLock::key_mldsa65([8; 40]).unwrap(),
        11,
        UtxoSource::Regular,
    )
    .unwrap()
}

fn state(utxo: ValueRoot) -> StateCommitment {
    StateCommitment::new(
        1,
        11,
        utxo,
        Hash384([1; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([2; 48]),
        Hash384([3; 48]),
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
        Hash384([14; 48]),
    )
}

#[test]
fn a_membership_proof_is_bound_to_the_finalized_state() {
    let record = record();
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let update = initial.insert(&store, record).unwrap();
    let map = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let proof = map.prove(&store, record.outpoint()).unwrap();
    let bytes = encode_utxo_membership_proof(&proof);
    let state = state(map.commitment(&store).unwrap());

    assert!(bytes.len() <= MAX_UTXO_MEMBERSHIP_PROOF_BYTES);
    assert_eq!(
        verify_finalized_utxo_membership(
            state.root(),
            state.height(),
            &state.encode(),
            record.outpoint(),
            &record.encode(),
            &bytes,
        ),
        Ok(record)
    );
}

#[test]
fn each_output_in_a_multi_output_map_proves_its_own_amount() {
    let first = record();
    let second = UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([9; 48]),
            output_index: 1,
        },
        99,
        tenrai_primitives::NativeLock::Timelock {
            owner: first.lock(),
            not_before_height: 12,
        }
        .lock(),
        11,
        UtxoSource::Regular,
    )
    .unwrap();
    let mut store = UtxoMemoryNodeStore::default();
    let mut map = UtxoMap::empty();
    for output in [first, second] {
        let update = map.insert(&store, output).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
    }
    let commitment = map.commitment(&store).unwrap();
    assert_eq!(commitment.subtotal(), 141);
    let anchored = state(commitment);
    for output in [first, second] {
        let proof = encode_utxo_membership_proof(&map.prove(&store, output.outpoint()).unwrap());
        assert_eq!(
            verify_finalized_utxo_membership(
                anchored.root(),
                anchored.height(),
                &anchored.encode(),
                output.outpoint(),
                &output.encode(),
                &proof
            ),
            Ok(output)
        );
        let inconsistent = state(ValueRoot::new(commitment.root(), commitment.subtotal() + 1));
        assert_eq!(
            verify_finalized_utxo_membership(
                inconsistent.root(),
                inconsistent.height(),
                &inconsistent.encode(),
                output.outpoint(),
                &output.encode(),
                &proof
            ),
            Err(UtxoMembershipProofError::StateTotalMismatch)
        );
    }
}

#[test]
fn a_committed_leaf_subtotal_must_equal_the_encoded_output_amount() {
    let output = record();
    let mut map = crate::patricia::PatriciaMap::new(crate::patricia::maps::UTXO_MAP);
    let key = *crate::utxo_map_key(output.outpoint()).as_bytes();
    map.put(key, output.encode().to_vec(), output.amount() + 1)
        .unwrap();
    let anchored = state(ValueRoot::new(map.root(), map.total()));
    let proof = encode_utxo_membership_proof(&map.prove(key));
    assert_eq!(
        verify_finalized_utxo_membership(
            anchored.root(),
            anchored.height(),
            &anchored.encode(),
            output.outpoint(),
            &output.encode(),
            &proof
        ),
        Err(UtxoMembershipProofError::Utxo(UtxoMapError::StateMap(
            crate::patricia::MapError::SubtotalMismatch
        )))
    );
}

#[test]
fn a_proof_cannot_be_reused_at_another_state_anchor() {
    let record = record();
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let update = initial.insert(&store, record).unwrap();
    let map = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let proof = map.prove(&store, record.outpoint()).unwrap();
    let state = state(map.commitment(&store).unwrap());

    assert_eq!(
        verify_finalized_utxo_membership(
            Hash384([99; 48]),
            state.height(),
            &state.encode(),
            record.outpoint(),
            &record.encode(),
            &encode_utxo_membership_proof(&proof),
        ),
        Err(UtxoMembershipProofError::StateRootMismatch)
    );
}

#[test]
fn a_proof_cannot_be_reused_for_a_changed_record() {
    let record = record();
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let update = initial.insert(&store, record).unwrap();
    let map = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let proof = map.prove(&store, record.outpoint()).unwrap();
    let state = state(map.commitment(&store).unwrap());
    let mut changed_record = record.encode();
    changed_record[67] ^= 1;

    assert!(matches!(
        verify_finalized_utxo_membership(
            state.root(),
            state.height(),
            &state.encode(),
            record.outpoint(),
            &changed_record,
            &encode_utxo_membership_proof(&proof),
        ),
        Err(UtxoMembershipProofError::Utxo(UtxoMapError::StateMap(
            crate::patricia::MapError::ProofMismatch
        )))
    ));
}
