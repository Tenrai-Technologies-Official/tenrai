use super::*;

#[test]
fn presence_proves_both_live_and_missing_outputs_without_claiming_execution() {
    let live = record();
    let mut nodes = UtxoMemoryNodeStore::default();
    let empty = UtxoMap::empty();
    let change = empty.insert(&nodes, live).unwrap();
    let map = empty.apply_to_memory_store(&mut nodes, &change).unwrap();
    let state = state(map.commitment(&nodes).unwrap());
    for (point, record, expected) in [
        (live.outpoint(), Some(live.encode()), Some(live)),
        (
            OutPoint {
                output_index: 4,
                ..live.outpoint()
            },
            None,
            None,
        ),
    ] {
        let proof = encode_utxo_membership_proof(&map.prove(&nodes, point).unwrap());
        assert_eq!(
            verify_finalized_utxo_presence(
                state.root(),
                state.height(),
                &state.encode(),
                point,
                record.as_ref().map(|bytes| bytes.as_slice()),
                &proof
            ),
            Ok(expected)
        );
    }
}
#[test]
fn absence_cannot_hide_a_live_output_change_the_anchor_or_forge_the_map_total() {
    let live = record();
    let mut nodes = UtxoMemoryNodeStore::default();
    let empty = UtxoMap::empty();
    let change = empty.insert(&nodes, live).unwrap();
    let map = empty.apply_to_memory_store(&mut nodes, &change).unwrap();
    let state = state(map.commitment(&nodes).unwrap());
    let proof = encode_utxo_membership_proof(&map.prove(&nodes, live.outpoint()).unwrap());
    assert!(
        verify_finalized_utxo_presence(
            state.root(),
            state.height(),
            &state.encode(),
            live.outpoint(),
            None,
            &proof
        )
        .is_err()
    );
    let missing = OutPoint {
        output_index: 4,
        ..live.outpoint()
    };
    let proof = encode_utxo_membership_proof(&map.prove(&nodes, missing).unwrap());
    assert!(
        verify_finalized_utxo_presence(
            Hash384([99; 48]),
            state.height(),
            &state.encode(),
            missing,
            None,
            &proof
        )
        .is_err()
    );
    assert!(
        verify_finalized_utxo_presence(
            state.root(),
            state.height() + 1,
            &state.encode(),
            missing,
            None,
            &proof
        )
        .is_err()
    );
    let wrong = super::state(ValueRoot::new(map.root(), 43));
    assert_eq!(
        verify_finalized_utxo_presence(
            wrong.root(),
            wrong.height(),
            &wrong.encode(),
            missing,
            None,
            &proof
        ),
        Err(UtxoMembershipProofError::StateTotalMismatch)
    );
    let mut corrupt = proof;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(
        verify_finalized_utxo_presence(
            state.root(),
            state.height(),
            &state.encode(),
            missing,
            None,
            &corrupt
        )
        .is_err()
    );
}
#[test]
fn an_empty_map_proves_absence_but_unreadable_nonempty_nodes_do_not() {
    let nodes = UtxoMemoryNodeStore::default();
    let map = UtxoMap::empty();
    let state = state(map.commitment(&nodes).unwrap());
    let missing = record().outpoint();
    let proof = encode_utxo_membership_proof(&map.prove(&nodes, missing).unwrap());
    assert_eq!(
        verify_finalized_utxo_presence(
            state.root(),
            state.height(),
            &state.encode(),
            missing,
            None,
            &proof
        ),
        Ok(None)
    );
    let corrupt = UtxoMap::from_root(Hash384([99; 48]));
    assert!(corrupt.get(&nodes, missing).is_err());
    assert!(corrupt.prove(&nodes, missing).is_err());
}
