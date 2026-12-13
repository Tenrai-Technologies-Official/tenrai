use super::*;

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn member_ids(count: usize) -> [Hash384; MAX_ATTENDANCE_MEMBERS] {
    let mut ids = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
    for (index, id) in ids.iter_mut().take(count).enumerate() {
        id.0[..2].copy_from_slice(&((index + 1) as u16).to_be_bytes());
    }
    ids
}

fn window(member_count: u16) -> AttendanceWindow {
    AttendanceWindow::new(7, hash(91), hash(92), member_count).unwrap()
}

#[test]
fn slot_schedule_uses_only_finalized_height_and_integer_math() {
    let epochs = |cuts| crate::EpochRules::new(cuts, 1).unwrap();
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(12), 0),
        Ok(AttendanceSlot { epoch: 0, slot: 0 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(12), 11),
        Ok(AttendanceSlot { epoch: 0, slot: 11 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(12), 12),
        Ok(AttendanceSlot { epoch: 1, slot: 0 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(13), 1),
        Ok(AttendanceSlot { epoch: 0, slot: 0 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(13), 2),
        Ok(AttendanceSlot { epoch: 0, slot: 1 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs(11), 0),
        Err(AttendanceError::EpochTooShort)
    );
}

#[test]
fn slots_divide_the_epoch_of_the_height_whatever_length_it_has() {
    static DAYS: [crate::DayAnchor; 2] = [
        crate::DayAnchor::new(0, 0, 24),
        crate::DayAnchor::new(48, 2, 12),
    ];
    let epochs = crate::EpochRules::new(12, 1)
        .unwrap()
        .in_schedule(DAYS[1], &DAYS);

    assert_eq!(
        attendance_slot_at_finalized_height(epochs, 47),
        Ok(AttendanceSlot { epoch: 1, slot: 11 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs, 46),
        Ok(AttendanceSlot { epoch: 1, slot: 11 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs, 48),
        Ok(AttendanceSlot { epoch: 2, slot: 0 })
    );
    assert_eq!(
        attendance_slot_at_finalized_height(epochs, 59),
        Ok(AttendanceSlot { epoch: 2, slot: 11 })
    );
}

#[test]
fn claim_is_once_per_member_and_slot() {
    let mut window = window(2);
    assert_eq!(window.claim(0, 3), Ok(AttendanceClaim::Recorded));
    assert_eq!(window.claim(0, 3), Ok(AttendanceClaim::Duplicate));
    assert_eq!(window.claim(0, 4), Ok(AttendanceClaim::Recorded));
    assert_eq!(window.claim(2, 0), Err(AttendanceError::Member));
    assert_eq!(window.claim(0, 12), Err(AttendanceError::Slot));
    assert_eq!(window.claimed(0, 3), Ok(true));
    assert_eq!(window.claimed(1, 3), Ok(false));
}

#[test]
fn summary_uses_the_fixed_threshold_and_preserves_committee_binding() {
    let mut window = window(3);
    for slot in 0..MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 {
        assert_eq!(window.claim(0, slot), Ok(AttendanceClaim::Recorded));
    }
    for slot in 0..(MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 - 1) {
        assert_eq!(window.claim(1, slot), Ok(AttendanceClaim::Recorded));
    }
    let ids = member_ids(3);
    let summary = window.summarize(ids).unwrap();

    assert_eq!(summary.qualified_members(), MemberBits::below(1));
    assert_eq!(summary.qualified_member_count(), 1);
    assert!(summary.is_qualified(0));
    assert!(!summary.is_qualified(1));
    assert_eq!(summary.member_ids(), &ids[..3]);
    assert!(summary.matches_committee(7, hash(91), hash(92), &ids[..3]));
    assert!(!summary.matches_committee(8, hash(91), hash(92), &ids[..3]));
}

#[test]
fn summaries_reject_ambiguous_member_lists() {
    let window = window(2);
    let mut duplicate = member_ids(2);
    duplicate[1] = duplicate[0];
    assert_eq!(
        window.summarize(duplicate),
        Err(AttendanceError::DuplicateMemberId)
    );

    let mut padding = member_ids(2);
    padding[2] = hash(3);
    assert_eq!(
        window.summarize(padding),
        Err(AttendanceError::MemberPadding)
    );
}

#[test]
fn windows_reject_unbound_committees() {
    assert_eq!(
        AttendanceWindow::new(0, Hash384::ZERO, hash(1), 1),
        Err(AttendanceError::ZeroValidatorSet)
    );
    assert_eq!(
        AttendanceWindow::new(0, hash(1), Hash384::ZERO, 1),
        Err(AttendanceError::ZeroMembersRoot)
    );
    assert_eq!(
        AttendanceWindow::new(0, hash(1), hash(2), 0),
        Err(AttendanceError::EmptyCommittee)
    );
}

#[test]
fn fixed_record_decoders_reject_out_of_range_member_bits() {
    let mut window_bytes = window(2).to_bytes();
    let claims_offset = 2 + 8 + 48 + 48 + 1;
    window_bytes[claims_offset] = 0x80;
    assert_eq!(
        AttendanceWindow::from_bytes(&window_bytes),
        Err(AttendanceError::ClaimBits)
    );

    let summary = window(2).summarize(member_ids(2)).unwrap();
    let mut summary_bytes = summary.to_bytes();
    let qualified_offset = 2 + 8 + 48 + 48 + 1;
    summary_bytes[qualified_offset] = 0x80;
    assert_eq!(
        EpochAttendanceSummary::from_bytes(&summary_bytes),
        Err(AttendanceError::QualifiedBits)
    );
}

#[test]
fn attendance_state_round_trips_one_active_window() {
    let mut store = MemoryNodeStore::default();
    let state = AttendanceState::empty();
    let mut active = window(2);
    active.claim(0, 0).unwrap();

    let update = state.store(&store, active.clone()).unwrap();
    let root = update.root();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let records = AttendanceState::from_root(root).load(&store).unwrap();

    assert_eq!(state.root(), root);
    assert_eq!(records.active_window(), Some(&active));
    assert_eq!(records.latest_closed_epoch(), None);
}

#[test]
fn attendance_state_rejects_claim_regression() {
    let mut store = MemoryNodeStore::default();
    let state = AttendanceState::empty();
    let mut active = window(2);
    active.claim(0, 0).unwrap();
    let update = state.store(&store, active).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state.store(&store, window(2)),
        Err(AttendanceError::ClaimRegression)
    );
}

#[test]
fn close_replaces_the_summary_and_opens_an_empty_successor() {
    let mut store = MemoryNodeStore::default();
    let state = AttendanceState::empty();
    let mut active = window(1);
    for slot in 0..MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 {
        active.claim(0, slot).unwrap();
    }
    let update = state.store(&store, active).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let next = AttendanceWindow::new(8, hash(93), hash(94), 1).unwrap();
    let update = state.close(&store, member_ids(1), next.clone()).unwrap();
    let root = update.root();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let records = state.load(&store).unwrap();

    let summary = records.latest_closed_epoch().unwrap();
    assert_eq!(summary.epoch(), 7);
    assert!(summary.is_qualified(0));
    assert_eq!(records.active_window(), Some(&next));
    assert!(next.slot_claims().iter().all(|claims| claims.is_empty()));
    assert_eq!(AttendanceState::from_root(root).load(&store), Ok(records));
}

#[test]
fn attendance_state_rejects_a_summary_without_an_active_window() {
    let mut store = MemoryNodeStore::default();
    let state = AttendanceState::empty();
    let summary = window(1).summarize(member_ids(1)).unwrap();
    let mut overlay = state.map.overlay(&store);
    overlay
        .put(latest_summary_key(), summary_value(&summary))
        .unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state.load(&store),
        Err(AttendanceError::MissingActiveWindow)
    );
}

#[test]
fn committee_resizes_keep_exact_counts_and_canonical_masks() {
    for size in [1_u16, 64, 65, 128, 129, 205, 255, 256, 64, 1] {
        let mut active = window(size);
        for index in 0..size {
            for slot in 0..MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 {
                assert_eq!(
                    active.claim(index as u8, slot),
                    Ok(AttendanceClaim::Recorded)
                );
            }
        }
        let bytes = active.to_bytes();
        assert_eq!(
            bytes.len(),
            if size <= 64 {
                ATTENDANCE_WINDOW_RECORD_BYTES
            } else {
                WIDE_WINDOW_BYTES
            }
        );
        assert_eq!(AttendanceWindow::from_bytes(&bytes).unwrap(), active);
        let summary = active.summarize(member_ids(size as usize)).unwrap();
        assert_eq!(summary.qualified_member_count(), size);
        let bytes = summary.to_bytes();
        assert_eq!(EpochAttendanceSummary::from_bytes(&bytes).unwrap(), summary);
        assert!(summary.is_qualified((size - 1) as u8));
    }
    assert_eq!(
        AttendanceWindow::new(1, hash(1), hash(2), 257),
        Err(AttendanceError::MemberLimit)
    );
}

#[test]
fn wide_records_reject_aliases_and_padding() {
    let mut bytes = window(65).to_bytes();
    bytes[WIDE_HEADER_BYTES + 8] = 0x80;
    assert_eq!(
        AttendanceWindow::from_bytes(&bytes),
        Err(AttendanceError::ClaimBits)
    );
    bytes[WIDE_HEADER_BYTES + 8] = 0;
    bytes[WIDE_HEADER_BYTES - 1] = 64;
    assert_eq!(
        AttendanceWindow::from_bytes(&bytes),
        Err(AttendanceError::MemberLimit)
    );
    let mut bytes = window(129).summarize(member_ids(129)).unwrap().to_bytes();
    bytes[WIDE_HEADER_BYTES + 24] = 1;
    assert_eq!(
        EpochAttendanceSummary::from_bytes(&bytes),
        Err(AttendanceError::QualifiedBits)
    );
    bytes.truncate(EPOCH_ATTENDANCE_SUMMARY_RECORD_BYTES);
    assert!(EpochAttendanceSummary::from_bytes(&bytes).is_err());
}
