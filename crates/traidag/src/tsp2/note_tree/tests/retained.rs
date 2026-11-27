use super::*;

#[test]
fn retained_history_fails_closed_for_missing_tampered_or_noncanonical_nodes() {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13), (4, 14), (5, 15)] {
        append(&mut tree, note, capsule);
    }
    let state = tree.state();

    let mut missing_leaf = RetainedHistory::from_tree(&tree);
    missing_leaf.leaves.remove(&2);
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &state,
            2,
            hash(3),
            hash(13),
            lineage(3, 13),
            &missing_leaf,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::MissingLeaf)
    ));

    let mut altered_leaf = RetainedHistory::from_tree(&tree);
    altered_leaf.leaves.insert(2, hash(0x91));
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &state,
            2,
            hash(3),
            hash(13),
            lineage(3, 13),
            &altered_leaf,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::LeafMismatch)
    ));

    let mut missing_branch = RetainedHistory::from_tree(&tree);
    missing_branch.branches.remove(&(1, 0));
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &state,
            2,
            hash(3),
            hash(13),
            lineage(3, 13),
            &missing_branch,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::MissingBranch)
    ));

    let mut unexpected_empty = RetainedHistory::from_tree(&tree);
    unexpected_empty.branches.insert((3, 1), hash(0x92));
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &state,
            0,
            hash(1),
            hash(11),
            lineage(1, 11),
            &unexpected_empty,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::UnexpectedEmptySubtree)
    ));

    let mut unavailable = RetainedHistory::from_tree(&tree);
    unavailable.unavailable = true;
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &state,
            0,
            hash(1),
            hash(11),
            lineage(1, 11),
            &unavailable,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::HistoryRead(
            Tsp2NoteTreeHistoryReadError::Unavailable
        ))
    ));
}

#[test]
fn private_membership_paths_bind_the_exact_compact_state_and_cursor() {
    let mut tree = Tsp2NoteTree::empty();
    append(&mut tree, 1, 11);
    append(&mut tree, 2, 12);
    let witness = tree.membership_witness(1).unwrap();
    let original = tree.state();
    assert_eq!(witness.verify_against_state(&original), Ok(()));
    let original_anchor = original.membership_anchor().unwrap();
    assert_eq!(witness.require_membership_at(original_anchor), Ok(()));

    append(&mut tree, 3, 13);
    let advanced_anchor = tree.state().membership_anchor().unwrap();
    assert_eq!(
        witness.require_membership_at(advanced_anchor),
        Err(Tsp2NoteTreeError::WitnessRootMismatch)
    );
    assert_eq!(
        witness.verify_against_state(&tree.state()),
        Err(Tsp2NoteTreeError::WitnessRootMismatch)
    );

    let mut another_tree = Tsp2NoteTree::empty();
    append(&mut another_tree, 4, 14);
    append(&mut another_tree, 5, 15);
    assert_eq!(another_tree.next_leaf_index(), original.next_leaf_index());
    assert_eq!(
        witness.verify_against_state(&another_tree.state()),
        Err(Tsp2NoteTreeError::WitnessRootMismatch)
    );

    let mut beyond_cursor = witness.clone();
    beyond_cursor.leaf_index = u64::try_from(original.next_leaf_index()).unwrap();
    assert_eq!(
        beyond_cursor.verify_against_state(&original),
        Err(Tsp2NoteTreeError::LeafNotAppended)
    );

    let mut zero_note = witness.clone();
    zero_note.note_commitment = Hash384::ZERO;
    assert_eq!(
        zero_note.verify_against_state(&original),
        Err(Tsp2NoteTreeError::ZeroNoteCommitment)
    );

    let mut zero_capsule = witness;
    zero_capsule.capsule_digest = Hash384::ZERO;
    assert_eq!(
        zero_capsule.verify_against_state(&original),
        Err(Tsp2NoteTreeError::ZeroCapsuleDigest)
    );
}

#[test]
fn membership_anchor_refuses_a_structurally_invalid_compact_state() {
    let mut tree = Tsp2NoteTree::empty();
    append(&mut tree, 1, 11);
    let mut malformed = tree.state();
    malformed.tree_root = Hash384::ZERO;

    assert!(matches!(
        malformed.membership_anchor(),
        Err(Tsp2NoteTreeError::ZeroTreeRoot)
    ));
}

#[test]
fn state_commitment_binds_root_cursor_and_every_frontier_node() {
    let mut tree = Tsp2NoteTree::empty();
    append(&mut tree, 1, 11);
    let committed = tree.state_commitment();

    let mut other_root = tree.clone();
    append(&mut other_root, 2, 12);
    assert_ne!(committed, other_root.state_commitment());

    let mut altered_frontier = tree.clone();
    altered_frontier.frontier[9] = hash(0x99);
    assert_ne!(committed, altered_frontier.state_commitment());

    let mut altered_cursor = tree;
    altered_cursor.next_leaf_index = 2;
    assert_ne!(committed, altered_cursor.state_commitment());
}

#[test]
fn append_only_order_and_positions_are_unique_even_for_equal_leaf_data() {
    let mut ordered = Tsp2NoteTree::empty();
    append(&mut ordered, 1, 11);
    append(&mut ordered, 2, 12);

    let mut reversed = Tsp2NoteTree::empty();
    append(&mut reversed, 2, 12);
    append(&mut reversed, 1, 11);
    assert_ne!(ordered.tree_root(), reversed.tree_root());

    let mut repeated = Tsp2NoteTree::empty();
    append(&mut repeated, 7, 17);
    append(&mut repeated, 7, 17);
    assert_eq!(repeated.leaves.len(), 2);
    assert_ne!(
        repeated.leaves[&0].hash(0),
        repeated.leaves[&1].hash(1),
        "the canonical append index binds otherwise equal leaf data"
    );
    assert_eq!(
        repeated
            .membership_witness(0)
            .unwrap()
            .verify_against(&repeated),
        Ok(())
    );
    assert_eq!(
        repeated
            .membership_witness(1)
            .unwrap()
            .verify_against(&repeated),
        Ok(())
    );
}

#[test]
fn capacity_and_zero_commitments_fail_closed() {
    let mut tree = Tsp2NoteTree::empty();
    assert_eq!(
        tree.append(Hash384::ZERO, hash(1), hash(2)),
        Err(Tsp2NoteTreeError::ZeroNoteCommitment)
    );
    assert_eq!(
        tree.append(hash(1), Hash384::ZERO, hash(2)),
        Err(Tsp2NoteTreeError::ZeroCapsuleDigest)
    );
    assert_eq!(
        tree.append(hash(1), hash(2), Hash384::ZERO),
        Err(Tsp2NoteTreeError::ZeroCreationLineageCommitment)
    );

    tree.next_leaf_index = TSP2_NOTE_TREE_CAPACITY;
    assert_eq!(
        tree.append(hash(1), hash(2), hash(3)),
        Err(Tsp2NoteTreeError::CapacityExhausted)
    );
}

#[test]
fn descriptor_commits_the_private_append_only_contract() {
    let descriptor = std::str::from_utf8(TSP2_NOTE_TREE_DESCRIPTOR).unwrap();
    assert!(descriptor.contains("depth:u8be=64"));
    assert!(descriptor.contains("next_leaf_index:u128be"));
    assert!(descriptor.contains("frontier:[64]hash384"));
    assert!(descriptor.contains("private-circuit-witness-not-wire-or-public-source-reference"));
    assert_ne!(tsp2_note_tree_descriptor_digest(), Hash384::ZERO);
}
