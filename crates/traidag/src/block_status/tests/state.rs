use super::*;

fn status_record(marker: u8) -> BlockStatusRecord {
    BlockStatusRecord::test_registered(marker)
}

#[test]
fn settled_statuses_are_retired_from_the_active_map() {
    let state = BlockStatus::empty();
    let mut store = BlockStatusMemoryNodeStore::default();
    let record = status_record(1);
    let block_id = record.block_id();
    let mut overlay = state
        .overlay(
            &store,
            BlockStatusOverlayLimits {
                max_nodes: 256,
                max_changes: 4,
            },
        )
        .unwrap();

    overlay.insert_record(record).unwrap();
    overlay.mark_anchor_closed(block_id, 0, 31).unwrap();
    overlay.mark_executed(block_id, 11, 29).unwrap();
    overlay.enqueue_payment(block_id, 96).unwrap();
    overlay.retire_payment(block_id).unwrap();
    let update = overlay.finish().unwrap();
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(update.base_root(), state.root());
    assert_eq!(update.root(), next.root());
    assert_eq!(next.record_count(&store), Ok(0));
    assert_eq!(next.record(&store, block_id), Ok(None));
    let mut replay = next
        .overlay(
            &store,
            BlockStatusOverlayLimits {
                max_nodes: 256,
                max_changes: 1,
            },
        )
        .unwrap();
    assert_eq!(
        replay.retire_payment(block_id),
        Err(BlockStatusError::MissingRecord)
    );
    assert!(
        next.validate_structure(&store, ValidationLimits { max_nodes: 64 })
            .is_ok()
    );
    assert!(
        next.validate_records(&store, ValidationLimits { max_nodes: 64 })
            .is_ok()
    );
}

#[test]
fn registration_is_immutable_and_overlay_work_is_bounded() {
    let state = BlockStatus::empty();
    let store = BlockStatusMemoryNodeStore::default();
    let first = status_record(2);
    let conflicting =
        BlockStatusRecord::test_registered_with(first.block_id(), status_record(3).reward_lock());
    let mut overlay = state
        .overlay(
            &store,
            BlockStatusOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();

    overlay.insert_record(first).unwrap();
    overlay.insert_record(first).unwrap();
    assert_eq!(
        overlay.insert_record(conflicting),
        Err(BlockStatusError::RegistrationConflict)
    );
    assert_eq!(
        overlay.insert_record(status_record(4)),
        Err(BlockStatusError::StateMap(MapError::UpdateLimit))
    );
}

#[test]
fn map_rejects_records_under_the_wrong_key_or_with_the_wrong_subtotal() {
    let state = BlockStatus::empty();
    let mut store = BlockStatusMemoryNodeStore::default();
    let record = status_record(5);
    let wrong_key = map_key(Hash384([6; 48]));
    let update = state
        .map
        .insert(&store, wrong_key, record_value(record))
        .unwrap();
    let corrupt = state.map.apply(&update).unwrap();
    store.apply(&state.map, update).unwrap();
    let corrupt_state = BlockStatus { map: corrupt };

    assert_eq!(
        corrupt_state.record(&store, Hash384([6; 48])),
        Err(BlockStatusError::KeyMismatch)
    );
    assert_eq!(
        corrupt_state.validate_records(&store, ValidationLimits { max_nodes: 32 }),
        Err(BlockStatusError::KeyMismatch)
    );

    let state = BlockStatus::empty();
    let mut store = BlockStatusMemoryNodeStore::default();
    let record = status_record(7);
    let key = map_key(record.block_id());
    let update = state
        .map
        .insert(&store, key, MapValue::new(record.to_bytes().to_vec(), 0))
        .unwrap();
    let corrupt = state.map.apply(&update).unwrap();
    store.apply(&state.map, update).unwrap();
    let corrupt_state = BlockStatus { map: corrupt };

    assert_eq!(
        corrupt_state.record(&store, record.block_id()),
        Err(BlockStatusError::RecordValue)
    );
}

#[test]
fn stale_updates_do_not_change_the_memory_store() {
    let state = BlockStatus::empty();
    let mut store = BlockStatusMemoryNodeStore::default();
    let mut overlay = state
        .overlay(
            &store,
            BlockStatusOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    overlay.insert_record(status_record(8)).unwrap();
    let update = overlay.finish().unwrap();
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();
    let before = store.clone();

    assert_eq!(
        next.apply_to_memory_store(&mut store, &update),
        Err(BlockStatusError::StateMap(MapError::StaleUpdate))
    );
    assert_eq!(store, before);
}

#[test]
fn reachable_node_stream_preserves_typed_errors() {
    let initial = BlockStatus::empty();
    let mut store = BlockStatusMemoryNodeStore::default();
    let mut overlay = initial
        .overlay(
            &store,
            BlockStatusOverlayLimits {
                max_nodes: 64,
                max_changes: 2,
            },
        )
        .unwrap();
    overlay.insert_record(status_record(11)).unwrap();
    overlay.insert_record(status_record(12)).unwrap();
    let update = overlay.finish().unwrap();
    let state = initial.apply_to_memory_store(&mut store, &update).unwrap();

    let expected = state
        .map
        .reachable_nodes(&store, WalkLimits::new(64, 64))
        .unwrap();
    let mut streamed = Vec::new();
    let stats = state
        .visit_reachable_nodes(&store, WalkLimits::new(64, 64), |id, bytes| {
            streamed.push((id, bytes));
            Ok::<(), ()>(())
        })
        .unwrap();
    streamed.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(streamed, expected);
    assert_eq!(stats.node_count(), streamed.len());

    assert!(matches!(
        state.visit_reachable_nodes(&store, WalkLimits::new(64, 64), |_, _| {
            Err::<(), _>("stop")
        }),
        Err(BlockStatusWalkError::Visitor("stop"))
    ));
    assert!(matches!(
        state.visit_reachable_nodes(&store, WalkLimits::new(1, 64), |_, _| Ok::<(), ()>(())),
        Err(BlockStatusWalkError::Status(BlockStatusError::StateMap(
            MapError::ValidationLimit
        )))
    ));
}
