use super::*;

#[path = "projection_byte_cap.rs"]
mod byte_cap;

fn joined_fixture() -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
) {
    let (profile, genesis, checkpoint, first, second) = sequential_bridge_fixture();
    let links = first
        .links()
        .iter()
        .chain(second.links())
        .cloned()
        .collect();
    let joined = CertifiedSnapshotBridge::new(
        first.source_state(),
        links,
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    (profile, genesis, checkpoint, joined)
}

#[test]
fn an_imported_multilink_bridge_continues_from_each_exact_interior_head_without_writes() {
    let (profile, genesis, checkpoint, bridge) = joined_fixture();
    let path = test_directory("bridge-prefix-interior");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let limits = CertifiedSnapshotBridgeLimits::standard();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            limits,
        )
        .unwrap();
    let original = store
        .certified_snapshot_bridge_bytes_after(checkpoint.head())
        .unwrap()
        .unwrap();
    let sequence = store.db.latest_sequence_number();
    let (source, middle, first) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 1)
        .unwrap()
        .unwrap();
    assert_eq!(source, checkpoint.head());
    assert_eq!(
        middle,
        FinalizedHead::from_candidate(bridge.links()[0].target())
    );
    let first = CertifiedSnapshotBridge::decode(profile.into(), &first, limits).unwrap();
    assert_eq!(first.links().len(), 1);
    let first_anchor = first
        .verify_from_checkpoint(profile.into(), genesis, checkpoint, limits)
        .unwrap();
    assert_eq!(first_anchor.head(), middle);
    assert!(
        store
            .certified_snapshot_bridge_successor(middle)
            .unwrap()
            .is_none(),
        "no interior index was persisted"
    );

    let (source, target, second) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), middle, 1)
        .unwrap()
        .unwrap();
    assert_eq!(source, middle);
    assert_eq!(target, stored.target().head());
    let second = CertifiedSnapshotBridge::decode(profile.into(), &second, limits).unwrap();
    assert_eq!(second.links().len(), 1);
    assert_eq!(second.source_state(), bridge.links()[0].target().state());
    assert_eq!(
        second
            .verify_from_anchor(profile.into(), genesis, first_anchor, limits)
            .unwrap(),
        stored.target()
    );
    assert!(
        store
            .certified_snapshot_bridge_prefix_after(profile.into(), target, 1)
            .unwrap()
            .is_none()
    );

    let (_, all_target, all) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 64)
        .unwrap()
        .unwrap();
    assert_eq!(all_target, stored.target().head());
    assert_eq!(all, original.1);
    assert_eq!(
        store
            .certified_snapshot_bridge_bytes_after(checkpoint.head())
            .unwrap()
            .unwrap(),
        original
    );
    assert!(
        store
            .certified_snapshot_bridge_successor(middle)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.db.latest_sequence_number(),
        sequence,
        "projection never rewrites a segment or index"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_projection_continues_through_the_stored_segments_that_follow_it() {
    let (profile, genesis, checkpoint, first, second) = sequential_bridge_fixture();
    let path = test_directory("bridge-prefix-chained");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let limits = CertifiedSnapshotBridgeLimits::standard();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &first,
            limits,
        )
        .unwrap();
    let anchor = first
        .verify_from_checkpoint(profile.into(), genesis, checkpoint, limits)
        .unwrap();
    store
        .store_certified_snapshot_bridge_from_anchor(
            genesis,
            profile.into(),
            anchor,
            &second,
            limits,
        )
        .unwrap();

    let (source, target, bytes) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 64)
        .unwrap()
        .unwrap();
    assert_eq!(source, checkpoint.head());
    let chained = CertifiedSnapshotBridge::decode(profile.into(), &bytes, limits).unwrap();
    assert_eq!(
        chained.links().len(),
        first.links().len() + second.links().len(),
        "one answer carries both stored segments"
    );
    let last = FinalizedHead::from_candidate(second.links().last().unwrap().target());
    assert_eq!(target, last);
    let reached = chained
        .verify_from_checkpoint(profile.into(), genesis, checkpoint, limits)
        .unwrap();
    assert_eq!(
        reached.head(),
        last,
        "the joined answer verifies as one bridge"
    );

    let (_, one_target, one) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 1)
        .unwrap()
        .unwrap();
    let one = CertifiedSnapshotBridge::decode(profile.into(), &one, limits).unwrap();
    assert_eq!(one.links().len(), 1, "a one-link request gets one link");
    assert_eq!(
        one_target,
        FinalizedHead::from_candidate(first.links()[0].target())
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn projection_refuses_invalid_limits_foreign_context_forged_heads_and_height_overflow() {
    let (profile, genesis, checkpoint, bridge) = joined_fixture();
    let path = test_directory("bridge-prefix-refusals");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    for maximum in [0, 65] {
        assert!(matches!(
            store.certified_snapshot_bridge_prefix_after(
                profile.into(),
                checkpoint.head(),
                maximum
            ),
            Err(CertifiedSnapshotBridgeStoreError::ProjectionLimit { maximum: 64 })
        ));
    }
    for offset in [0, 49, 210] {
        let mut forged = checkpoint.head().encode();
        forged[offset] ^= 1;
        let forged = FinalizedHead::decode_record(&forged).unwrap().into_head();
        assert!(matches!(
            store.certified_snapshot_bridge_prefix_after(profile.into(), forged, 1),
            Err(CertifiedSnapshotBridgeStoreError::ProjectionSourceContext)
        ));
    }
    let middle = FinalizedHead::from_candidate(bridge.links()[0].target());
    for offset in [66, 114] {
        let mut forged = middle.encode();
        forged[offset] ^= 1;
        let forged = FinalizedHead::decode_record(&forged).unwrap().into_head();
        assert!(matches!(
            store.certified_snapshot_bridge_prefix_after(profile.into(), forged, 1),
            Err(CertifiedSnapshotBridgeStoreError::ProjectionSourceMismatch)
        ));
    }
    let mut maximum = checkpoint.head().encode();
    maximum[50..58].copy_from_slice(&u64::MAX.to_be_bytes());
    maximum[58..66].copy_from_slice(&u64::MAX.to_be_bytes());
    let maximum = FinalizedHead::decode_record(&maximum).unwrap().into_head();
    assert!(matches!(
        store.certified_snapshot_bridge_prefix_after(profile.into(), maximum, 1),
        Err(CertifiedSnapshotBridgeStoreError::Bridge(
            CertifiedSnapshotBridgeError::Arithmetic
        ))
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn projection_refuses_an_exhausted_key_budget_without_decoding_skipped_records() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("bridge-prefix-key-budget");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    let target = FinalizedHead::from_candidate(bridge.links()[0].target());
    let mut inserted = 0;
    for marker in 0..=u8::MAX {
        let other = head(
            profile,
            bridge.source_state(),
            marker,
            checkpoint.head().validator_set_id(),
        );
        if other == checkpoint.head() {
            continue;
        }
        let key = CertifiedSnapshotBridgeKey::new(other, target, Hash384([marker; 48]));
        // These records reference a different source head.
        // Filter by key before decoding to keep them outside the scan budget.
        store
            .db
            .put_cf(&column, key.encode(), b"not a bridge")
            .unwrap();
        inserted += 1;
        if inserted == 65 {
            break;
        }
    }
    assert_eq!(inserted, 65);
    let sequence = store.db.latest_sequence_number();
    assert!(matches!(
        store.certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 1),
        Err(CertifiedSnapshotBridgeStoreError::ProjectionLookupLimit { maximum: 64 })
    ));
    assert_eq!(store.db.latest_sequence_number(), sequence);
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn one_link_projection_preserves_the_original_canonical_bytes_and_detects_corruption() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("bridge-prefix-one-link");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let (key, original) = store
        .certified_snapshot_bridge_bytes_after(checkpoint.head())
        .unwrap()
        .unwrap();
    let (source, target, encoded) = store
        .certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 1)
        .unwrap()
        .unwrap();
    assert_eq!(source, checkpoint.head());
    assert_eq!(target, stored.target().head());
    assert_eq!(encoded, original);
    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    let mut corrupt = original;
    *corrupt.last_mut().unwrap() ^= 1;
    store.db.put_cf(&column, key.encode(), corrupt).unwrap();
    assert!(matches!(
        store.certified_snapshot_bridge_prefix_after(profile.into(), checkpoint.head(), 1),
        Err(CertifiedSnapshotBridgeStoreError::KeyMismatch)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}
