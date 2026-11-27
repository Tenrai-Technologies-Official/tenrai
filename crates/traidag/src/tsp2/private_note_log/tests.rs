use super::*;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn entry(marker: u8) -> Tsp2PrivateNoteLogEntry {
    Tsp2PrivateNoteLogEntry::new(
        hash(marker),
        hash(marker.wrapping_add(1)),
        tsp2_test_creation_lineage(marker),
    )
    .unwrap()
}

#[test]
fn empty_state_is_canonical_and_round_trips() {
    let state = Tsp2PrivateNoteLogState::empty();
    assert_eq!(state.cursor(), 0);
    assert_eq!(state.recovery_log().sealed_segment_count(), 0);
    assert_eq!(state.recovery_log().tail_entry_count(), 0);
    assert_ne!(state.state_commitment(), Hash384::ZERO);
    assert_eq!(
        Tsp2PrivateNoteLogState::from_canonical_bytes(&state.canonical_bytes()),
        Ok(state)
    );
}

#[test]
fn entry_is_fixed_width_and_round_trips() {
    let entry = entry(0x41);
    let bytes = entry.canonical_bytes();

    assert_eq!(bytes.len(), TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES);
    assert_eq!(&bytes[..48], entry.note_commitment().as_bytes());
    assert_eq!(&bytes[48..96], entry.capsule_digest().as_bytes());
    assert_eq!(&bytes[96..], &entry.creation_lineage().canonical_bytes());
    assert_eq!(
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&bytes),
        Ok(entry)
    );
}

#[test]
fn entry_decoder_rejects_malformed_or_zero_commitments() {
    assert_eq!(
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&[0; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES - 1]),
        Err(Tsp2PrivateNoteLogError::EntryWrongLength)
    );
    assert_eq!(
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&[0; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES + 1]),
        Err(Tsp2PrivateNoteLogError::EntryWrongLength)
    );

    let mut zero_note = entry(0x43).canonical_bytes();
    zero_note[..48].fill(0);
    assert_eq!(
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&zero_note),
        Err(Tsp2PrivateNoteLogError::ZeroNoteCommitment)
    );

    let mut zero_capsule = entry(0x45).canonical_bytes();
    zero_capsule[48..96].fill(0);
    assert_eq!(
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&zero_capsule),
        Err(Tsp2PrivateNoteLogError::ZeroCapsuleDigest)
    );
}

#[test]
fn retained_entry_lineage_binds_height_anchor_and_suite_into_recovery_state() {
    let original = entry(0x47);
    let original_bytes = original.canonical_bytes();
    let lineage_offset = 96;

    for index in [
        lineage_offset + 2,
        lineage_offset + 9,
        lineage_offset + 10,
        lineage_offset + 57,
        lineage_offset + 58,
        TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES - 1,
    ] {
        let mut bytes = original_bytes;
        bytes[index] ^= 0x80;
        let altered = Tsp2PrivateNoteLogEntry::from_canonical_bytes(&bytes).unwrap();
        assert_ne!(altered, original);

        let mut original_state = Tsp2PrivateNoteLogState::empty();
        original_state.append(original).unwrap();
        let mut altered_state = Tsp2PrivateNoteLogState::empty();
        altered_state.append(altered).unwrap();
        assert_ne!(
            original_state.note_tree().tree_root(),
            altered_state.note_tree().tree_root()
        );
        assert_ne!(
            original_state.state_commitment(),
            altered_state.state_commitment()
        );
    }
}

#[test]
fn appends_note_and_recovery_histories_in_one_deterministic_order() {
    let mut first = Tsp2PrivateNoteLogState::empty();
    let mut second = Tsp2PrivateNoteLogState::empty();
    for marker in [1, 3, 5, 7] {
        first.append(entry(marker)).unwrap();
        second.append(entry(marker)).unwrap();
    }

    assert_eq!(first, second);
    assert_eq!(first.cursor(), 4);
    assert_eq!(first.note_tree().next_leaf_index(), 4);
    assert_eq!(first.recovery_log().cursor(), 4);
    assert_ne!(
        first.state_commitment(),
        Tsp2PrivateNoteLogState::empty().state_commitment()
    );
}

#[test]
fn a_full_segment_seals_and_resets_the_tail_without_losing_the_cursor() {
    let mut state = Tsp2PrivateNoteLogState::empty();
    for marker in 0..TSP2_RECOVERY_LOG_SEGMENT_ENTRIES {
        state.append(entry(((marker % 254) + 1) as u8)).unwrap();
    }

    assert_eq!(
        state.cursor(),
        u128::from(TSP2_RECOVERY_LOG_SEGMENT_ENTRIES)
    );
    assert_eq!(state.recovery_log().sealed_segment_count(), 1);
    assert_eq!(state.recovery_log().tail_entry_count(), 0);
    state.append(entry(0xf1)).unwrap();
    assert_eq!(
        state.cursor(),
        u128::from(TSP2_RECOVERY_LOG_SEGMENT_ENTRIES) + 1
    );
    assert_eq!(state.recovery_log().sealed_segment_count(), 1);
    assert_eq!(state.recovery_log().tail_entry_count(), 1);
}

#[test]
fn final_sealed_segment_uses_the_canonical_full_capacity_frontier() {
    let mut state = Tsp2RecoveryLogState {
        sealed_segment_count: RECOVERY_LOG_MAX_SEALED_SEGMENTS - 1,
        sealed_frontier: std::array::from_fn(|level| hash((level as u8) + 1)),
        tail_entry_count: 0,
        tail_frontier: empty_segment_frontier(),
    };
    state.append_sealed_segment(hash(0xf1)).unwrap();
    assert_eq!(
        state.sealed_segment_count(),
        RECOVERY_LOG_MAX_SEALED_SEGMENTS
    );
    assert_eq!(state.sealed_frontier, empty_mmr_frontier());
    assert_eq!(
        state.append_sealed_segment(hash(0xf2)),
        Err(Tsp2PrivateNoteLogError::CapacityExhausted)
    );
}

#[test]
fn malformed_or_crossed_canonical_states_fail_closed() {
    let state = Tsp2PrivateNoteLogState::empty();
    let mut malformed = state.canonical_bytes();
    let recovery_offset = 50 + super::super::TSP2_NOTE_TREE_STATE_BYTES;
    malformed[recovery_offset + 60..recovery_offset + 62]
        .copy_from_slice(&TSP2_RECOVERY_LOG_SEGMENT_ENTRIES.to_be_bytes());
    assert_eq!(
        Tsp2PrivateNoteLogState::from_canonical_bytes(&malformed),
        Err(Tsp2PrivateNoteLogError::TailEntryCountOutOfRange)
    );

    assert_eq!(
        Tsp2PrivateNoteLogEntry::new(Hash384::ZERO, hash(1), tsp2_test_creation_lineage(1),),
        Err(Tsp2PrivateNoteLogError::ZeroNoteCommitment)
    );
    assert_eq!(
        Tsp2PrivateNoteLogEntry::new(hash(1), Hash384::ZERO, tsp2_test_creation_lineage(1),),
        Err(Tsp2PrivateNoteLogError::ZeroCapsuleDigest)
    );
}
