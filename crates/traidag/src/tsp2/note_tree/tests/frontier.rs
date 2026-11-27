use super::*;

pub(super) fn lineage(note: u8, capsule: u8) -> Hash384 {
    hash(note.wrapping_add(capsule).wrapping_add(1))
}

pub(super) fn append(tree: &mut Tsp2NoteTree, note: u8, capsule: u8) {
    tree.append(hash(note), hash(capsule), lineage(note, capsule))
        .expect("valid note-tree append");
}

fn nonempty_state() -> Tsp2NoteTreeState {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13)] {
        append(&mut tree, note, capsule);
    }
    tree.state()
}

#[test]
fn deterministic_append_commits_the_same_root_and_state() {
    let mut left = Tsp2NoteTree::empty();
    let mut right = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13)] {
        append(&mut left, note, capsule);
        append(&mut right, note, capsule);
    }

    assert_eq!(left.tree_root(), right.tree_root());
    assert_eq!(left.state_commitment(), right.state_commitment());
    assert_eq!(left.next_leaf_index(), 3);
    assert_ne!(left.tree_root(), Tsp2NoteTree::empty().tree_root());
}

#[test]
fn note_leaf_hash_binds_the_creation_lineage_commitment() {
    let first = note_leaf_hash(7, hash(0x11), hash(0x22), hash(0x33));
    let second = note_leaf_hash(7, hash(0x11), hash(0x22), hash(0x34));
    assert_ne!(first, second);
    assert_ne!(first, Hash384::ZERO);
}

#[test]
fn note_tree_root_changes_when_only_creation_lineage_changes() {
    let mut first = Tsp2NoteTree::empty();
    let mut second = Tsp2NoteTree::empty();
    first.append(hash(0x11), hash(0x22), hash(0x33)).unwrap();
    second.append(hash(0x11), hash(0x22), hash(0x34)).unwrap();

    assert_ne!(first.tree_root(), second.tree_root());
    assert_ne!(first.state_commitment(), second.state_commitment());
}

#[test]
fn note_branch_hash_has_a_stable_golden_vector() {
    assert_eq!(
        note_branch_hash(9, hash(0x33), hash(0x44)),
        Hash384([
            0xab, 0x41, 0x25, 0x95, 0x73, 0xbc, 0x8d, 0xc9, 0xf7, 0x48, 0x2c, 0x11, 0x36, 0xdc,
            0x14, 0x2f, 0x16, 0xb9, 0xcb, 0xe4, 0xd0, 0x0d, 0x98, 0xdf, 0xd6, 0x77, 0x16, 0x6d,
            0x70, 0xc6, 0x84, 0x2d, 0x02, 0xc3, 0x5f, 0x58, 0x95, 0x25, 0x22, 0x1a, 0x8d, 0x20,
            0x2b, 0x00, 0xe5, 0xe3, 0x80, 0xd3,
        ])
    );
}

#[test]
fn compact_state_restores_then_appends_like_the_full_tree() {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13)] {
        append(&mut tree, note, capsule);
    }

    let state = tree.state();
    let mut restored = Tsp2NoteTreeState::from_parts(
        state.tree_root(),
        state.next_leaf_index(),
        *state.frontier(),
    )
    .unwrap();
    assert_eq!(restored.state_commitment(), tree.state_commitment());

    restored.append(hash(4), hash(14), lineage(4, 14)).unwrap();
    append(&mut tree, 4, 14);
    assert_eq!(restored, tree.state());
    assert_eq!(restored.state_commitment(), tree.state_commitment());
}

#[test]
fn canonical_compact_state_round_trips_in_one_fixed_layout() {
    let state = nonempty_state();
    let bytes = state.canonical_bytes();

    assert_eq!(bytes.len(), TSP2_NOTE_TREE_STATE_BYTES);
    assert_eq!(TSP2_NOTE_TREE_STATE_BYTES, 3_188);
    assert_eq!(&bytes[0..2], &TSP2_NOTE_TREE_STATE_VERSION.to_be_bytes());
    assert_eq!(&bytes[2..50], tsp2_note_tree_descriptor_digest().as_bytes());
    assert_eq!(bytes[50], TSP2_NOTE_TREE_DEPTH);
    assert_eq!(bytes[51], TSP2_NOTE_TREE_FRONTIER_NODES);
    assert_eq!(&bytes[52..100], state.tree_root().as_bytes());
    assert_eq!(
        &bytes[100..NOTE_TREE_STATE_HEADER_BYTES],
        &state.next_leaf_index().to_be_bytes()
    );
    assert_eq!(Tsp2NoteTreeState::from_canonical_bytes(&bytes), Ok(state));
}

#[test]
fn canonical_compact_state_rejects_every_header_and_state_tamper() {
    let bytes = nonempty_state().canonical_bytes();

    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&bytes[..TSP2_NOTE_TREE_STATE_BYTES - 1]),
        Err(Tsp2NoteTreeError::CanonicalStateWrongLength)
    );
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&extended),
        Err(Tsp2NoteTreeError::CanonicalStateWrongLength)
    );

    let mut version = bytes;
    version[0..2].copy_from_slice(&3_u16.to_be_bytes());
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&version),
        Err(Tsp2NoteTreeError::UnsupportedCanonicalStateVersion { received: 3 })
    );

    let mut descriptor = bytes;
    descriptor[2] ^= 0x80;
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&descriptor),
        Err(Tsp2NoteTreeError::CanonicalStateDescriptorMismatch)
    );

    let mut depth = bytes;
    depth[50] = TSP2_NOTE_TREE_DEPTH - 1;
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&depth),
        Err(Tsp2NoteTreeError::CanonicalStateDepthMismatch {
            received: TSP2_NOTE_TREE_DEPTH - 1,
            expected: TSP2_NOTE_TREE_DEPTH,
        })
    );

    let mut frontier_count = bytes;
    frontier_count[51] = TSP2_NOTE_TREE_FRONTIER_NODES - 1;
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&frontier_count),
        Err(Tsp2NoteTreeError::CanonicalStateFrontierCountMismatch {
            received: TSP2_NOTE_TREE_FRONTIER_NODES - 1,
            expected: TSP2_NOTE_TREE_FRONTIER_NODES,
        })
    );

    let mut root = bytes;
    root[52..100].fill(0);
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&root),
        Err(Tsp2NoteTreeError::ZeroTreeRoot)
    );

    let mut cursor = bytes;
    cursor[100..NOTE_TREE_STATE_HEADER_BYTES].copy_from_slice(&4_u128.to_be_bytes());
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&cursor),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );

    let mut frontier = bytes;
    frontier[NOTE_TREE_STATE_HEADER_BYTES + (10 * 48)] ^= 0x80;
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&frontier),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );
}

#[test]
fn canonical_compact_state_preserves_the_full_cursor_case() {
    let empty = empty_subtree_hashes();
    let full = Tsp2NoteTreeState::from_parts(
        hash(0x66),
        TSP2_NOTE_TREE_CAPACITY,
        std::array::from_fn(|level| empty[level]),
    )
    .unwrap();
    let bytes = full.canonical_bytes();
    assert_eq!(Tsp2NoteTreeState::from_canonical_bytes(&bytes), Ok(full));

    let mut noncanonical_frontier = bytes;
    noncanonical_frontier[NOTE_TREE_STATE_HEADER_BYTES + (63 * 48)] ^= 0x80;
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&noncanonical_frontier),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );

    let mut out_of_range_cursor = bytes;
    out_of_range_cursor[100..NOTE_TREE_STATE_HEADER_BYTES]
        .copy_from_slice(&(TSP2_NOTE_TREE_CAPACITY + 1).to_be_bytes());
    assert_eq!(
        Tsp2NoteTreeState::from_canonical_bytes(&out_of_range_cursor),
        Err(Tsp2NoteTreeError::CursorOutOfRange)
    );
}

#[test]
fn compact_state_rejects_tampered_root_frontier_and_cursor() {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13)] {
        append(&mut tree, note, capsule);
    }
    let state = tree.state();

    assert_eq!(
        Tsp2NoteTreeState::from_parts(Hash384::ZERO, state.next_leaf_index(), *state.frontier(),),
        Err(Tsp2NoteTreeError::ZeroTreeRoot)
    );
    assert_eq!(
        Tsp2NoteTreeState::from_parts(hash(0x44), state.next_leaf_index(), *state.frontier(),),
        Err(Tsp2NoteTreeError::StateRootMismatch)
    );

    let mut altered_frontier = *state.frontier();
    altered_frontier[10] = hash(0x55);
    assert_eq!(
        Tsp2NoteTreeState::from_parts(state.tree_root(), state.next_leaf_index(), altered_frontier,),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );
    assert_eq!(
        Tsp2NoteTreeState::from_parts(
            state.tree_root(),
            state.next_leaf_index() + 1,
            *state.frontier(),
        ),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );
}

#[test]
fn compact_state_handles_the_full_cursor_without_u64_overflow() {
    let empty = empty_subtree_hashes();
    let full = Tsp2NoteTreeState::from_parts(
        hash(0x66),
        TSP2_NOTE_TREE_CAPACITY,
        std::array::from_fn(|level| empty[level]),
    )
    .unwrap();
    let mut full = full;
    assert_eq!(
        full.append(hash(1), hash(2), hash(3)),
        Err(Tsp2NoteTreeError::CapacityExhausted)
    );

    let mut noncanonical_frontier = std::array::from_fn(|level| empty[level]);
    noncanonical_frontier[63] = hash(0x67);
    assert_eq!(
        Tsp2NoteTreeState::from_parts(hash(0x66), TSP2_NOTE_TREE_CAPACITY, noncanonical_frontier,),
        Err(Tsp2NoteTreeError::InconsistentFrontier)
    );
    assert_eq!(
        Tsp2NoteTreeState::from_parts(
            hash(0x66),
            TSP2_NOTE_TREE_CAPACITY + 1,
            std::array::from_fn(|level| empty[level]),
        ),
        Err(Tsp2NoteTreeError::CursorOutOfRange)
    );
}

#[test]
fn the_last_leaf_appends_without_u64_overflow() {
    let frontier =
        std::array::from_fn(|level| hash(u8::try_from(level + 1).expect("frontier level fits u8")));
    let cursor = TSP2_NOTE_TREE_CAPACITY - 1;
    let mut state = Tsp2NoteTreeState::from_parts(
        root_from_frontier(&frontier, cursor).unwrap(),
        cursor,
        frontier,
    )
    .unwrap();

    state.append(hash(1), hash(2), hash(3)).unwrap();

    assert_eq!(state.next_leaf_index(), TSP2_NOTE_TREE_CAPACITY);
    assert!(
        state
            .frontier()
            .iter()
            .enumerate()
            .all(|(level, hash)| *hash == empty_subtree_hashes()[level])
    );
    assert_eq!(state.validate(), Ok(()));
}

#[test]
fn dense_snapshot_accumulator_handles_the_last_u64_leaf_without_overflow() {
    let frontier = std::array::from_fn(|level| {
        hash(u8::try_from(level + 1).expect("fixed TSP-2 frontier level fits u8"))
    });
    let cursor = TSP2_NOTE_TREE_CAPACITY - 1;
    let state = Tsp2NoteTreeState::from_parts(
        root_from_frontier(&frontier, cursor).unwrap(),
        cursor,
        frontier,
    )
    .unwrap();
    let accumulator = Tsp2NoteTreeSnapshotAccumulator { state };

    let (full, append) = accumulator.prepare_next_leaf_hash(hash(0xf1)).unwrap();

    assert_eq!(append.leaf_index(), u64::MAX);
    assert_eq!(full.state().next_leaf_index(), TSP2_NOTE_TREE_CAPACITY);
    assert!(
        full.state()
            .frontier()
            .iter()
            .enumerate()
            .all(|(level, hash)| *hash == empty_subtree_hashes()[level])
    );
    assert_eq!(full.state().validate(), Ok(()));
}

#[test]
fn membership_witness_is_bounded_and_rejects_tampering() {
    let mut tree = Tsp2NoteTree::empty();
    append(&mut tree, 1, 11);
    append(&mut tree, 2, 12);
    append(&mut tree, 3, 13);

    let witness = tree.membership_witness(1).unwrap();
    assert_eq!(witness.siblings.len(), NOTE_TREE_LEVELS);
    assert_eq!(witness.verify_against(&tree), Ok(()));
    assert_eq!(witness.verify_against_state(&tree.state()), Ok(()));
    assert_eq!(
        witness.require_leaf_binding(hash(2), hash(12), lineage(2, 12)),
        Ok(())
    );
    assert_eq!(
        witness.require_leaf_binding(hash(0xa0), hash(12), lineage(2, 12)),
        Err(Tsp2NoteTreeError::WitnessLeafMismatch)
    );
    assert_eq!(
        witness.require_leaf_binding(hash(2), hash(0xa1), lineage(2, 12)),
        Err(Tsp2NoteTreeError::WitnessLeafMismatch)
    );
    assert_eq!(
        witness.require_leaf_binding(Hash384::ZERO, hash(12), lineage(2, 12)),
        Err(Tsp2NoteTreeError::ZeroNoteCommitment)
    );
    assert_eq!(
        witness.require_leaf_binding(hash(2), Hash384::ZERO, lineage(2, 12)),
        Err(Tsp2NoteTreeError::ZeroCapsuleDigest)
    );
    assert_eq!(
        witness.require_leaf_binding(hash(2), hash(12), hash(0xa2)),
        Err(Tsp2NoteTreeError::WitnessLeafMismatch)
    );
    assert_eq!(
        witness.require_leaf_binding(hash(2), hash(12), Hash384::ZERO),
        Err(Tsp2NoteTreeError::ZeroCreationLineageCommitment)
    );

    let mut altered_sibling = witness.clone();
    altered_sibling.siblings[17] = hash(0xa1);
    assert_eq!(
        altered_sibling.verify_against(&tree),
        Err(Tsp2NoteTreeError::WitnessRootMismatch)
    );
    assert_eq!(
        altered_sibling.verify_against_state(&tree.state()),
        Err(Tsp2NoteTreeError::WitnessRootMismatch)
    );

    let mut altered_leaf = witness;
    altered_leaf.note_commitment = hash(0xb2);
    assert_eq!(
        altered_leaf.verify_against(&tree),
        Err(Tsp2NoteTreeError::WitnessLeafMismatch)
    );
    let mut altered_lineage = tree.membership_witness(1).unwrap();
    altered_lineage.creation_lineage_commitment = hash(0xb3);
    assert_eq!(
        altered_lineage.verify_against(&tree),
        Err(Tsp2NoteTreeError::WitnessLeafMismatch)
    );
    assert!(matches!(
        tree.membership_witness(3),
        Err(Tsp2NoteTreeError::LeafNotAppended)
    ));
}

#[test]
fn retained_history_rebuilds_the_same_private_path_with_bounded_reads() {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13), (4, 14), (5, 15)] {
        append(&mut tree, note, capsule);
    }
    let state = tree.state();
    let direct = tree.membership_witness(2).unwrap();
    let history = RetainedHistory::from_tree(&tree);

    let rebuilt = Tsp2NoteTreeMembershipWitness::from_history(
        &state,
        2,
        hash(3),
        hash(13),
        lineage(3, 13),
        &history,
    )
    .unwrap();

    assert_eq!(rebuilt.verify_against_state(&state), Ok(()));
    assert_eq!(rebuilt.siblings, direct.siblings);
    assert_eq!(rebuilt.note_commitment, direct.note_commitment);
    assert_eq!(rebuilt.capsule_digest, direct.capsule_digest);
    assert_eq!(
        rebuilt.creation_lineage_commitment,
        direct.creation_lineage_commitment
    );
}

#[test]
fn versioned_history_rebuilds_old_and_new_paths_at_their_exact_cursors() {
    let mut tree = Tsp2NoteTree::empty();
    for (note, capsule) in [(1, 11), (2, 12), (3, 13)] {
        append(&mut tree, note, capsule);
    }
    let anchor_state = tree.state();
    let mut history = VersionedRetainedHistory::default();
    history.retain_tree(&tree);

    append(&mut tree, 4, 14);
    let successor_state = tree.state();
    history.retain_tree(&tree);

    let anchor_witness = Tsp2NoteTreeMembershipWitness::from_history(
        &anchor_state,
        0,
        hash(1),
        hash(11),
        lineage(1, 11),
        &history,
    )
    .unwrap();
    let successor_witness = Tsp2NoteTreeMembershipWitness::from_history(
        &successor_state,
        0,
        hash(1),
        hash(11),
        lineage(1, 11),
        &history,
    )
    .unwrap();

    assert_eq!(anchor_witness.verify_against_state(&anchor_state), Ok(()));
    assert_eq!(
        successor_witness.verify_against_state(&successor_state),
        Ok(())
    );
    assert_ne!(anchor_witness.siblings[1], successor_witness.siblings[1]);

    // History records only changed branches.
    // The sibling of leaves zero and one has no C=4 row.
    // An as-of C=4 lookup must return its C=3 value.
    let unchanged = history.branches.get(&(1, 0)).unwrap();
    assert!(unchanged.contains_key(&anchor_state.next_leaf_index()));
    assert!(!unchanged.contains_key(&successor_state.next_leaf_index()));
    assert_eq!(
        history
            .retained_branch_hash(successor_state.next_leaf_index(), 1, 0)
            .unwrap(),
        unchanged.get(&anchor_state.next_leaf_index()).copied()
    );

    let latest_only = RetainedHistory::from_tree(&tree);
    assert!(matches!(
        Tsp2NoteTreeMembershipWitness::from_history(
            &anchor_state,
            0,
            hash(1),
            hash(11),
            lineage(1, 11),
            &latest_only,
        ),
        Err(Tsp2NoteTreeWitnessHistoryError::HistoryRead(
            Tsp2NoteTreeHistoryReadError::Unavailable
        ))
    ));
}
