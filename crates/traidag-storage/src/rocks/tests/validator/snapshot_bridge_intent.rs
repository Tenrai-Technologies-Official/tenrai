use super::*;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, SnapshotBridgeBody};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn head(protocol_version: u16, height: u64, marker: u8) -> FinalizedHead {
    let mut bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
    bytes[..48].copy_from_slice(identity().chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&protocol_version.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..114].copy_from_slice(&[marker; 48]);
    bytes[114..162].copy_from_slice(&[marker.wrapping_add(1); 48]);
    bytes[162..210].copy_from_slice(&[marker.wrapping_add(2); 48]);
    bytes[210..258].copy_from_slice(&[marker.wrapping_add(3); 48]);
    FinalizedHead::decode_record(&bytes).unwrap().into_head()
}

fn body(target_marker: u8) -> SnapshotBridgeBody {
    let source = head(1, 17, 0x31);
    let target = head(1, 63, target_marker);
    SnapshotBridgeBody::new(source, target, 4, target.validator_set_id())
}

#[test]
fn bridge_reservation_survives_restart_and_replays_idempotently() {
    let path = test_directory("snapshot-bridge-intent-restart");
    let reserved = body(0x41);
    let slot = SnapshotBridgeIntentSlot::from_body(reserved);
    let store = TraiDagStore::open(&path, identity()).unwrap();

    store.reserve_snapshot_bridge_body(7, reserved).unwrap();
    assert_eq!(
        store.snapshot_bridge_intent(7, slot).unwrap(),
        Some(reserved)
    );
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(
        store.snapshot_bridge_intent(7, slot).unwrap(),
        Some(reserved)
    );
    store.reserve_snapshot_bridge_body(7, reserved).unwrap();
    assert!(matches!(
        store.reserve_snapshot_bridge_body(7, body(0x42)),
        Err(SignerSafetyStoreError::Equivocation)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn bridge_intent_rejects_malformed_and_mismatched_records() {
    let path = test_directory("snapshot-bridge-intent-malformed");
    let reserved = body(0x51);
    let slot = SnapshotBridgeIntentSlot::from_body(reserved);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
    let key = intent_key(9, identity().chain_id(), slot);

    store.db.put_cf(&column, &key, [1_u8]).unwrap();
    assert!(matches!(
        store.snapshot_bridge_intent(9, slot),
        Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent)
    ));

    let wrong_source = head(1, 18, 0x32);
    let mismatched = SnapshotBridgeBody::new(
        wrong_source,
        reserved.target_head(),
        reserved.target_epoch(),
        reserved.attesting_validator_set_id(),
    );
    store.db.put_cf(&column, &key, record(mismatched)).unwrap();
    assert!(matches!(
        store.snapshot_bridge_intent(9, slot),
        Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent)
    ));

    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn bridge_intent_allows_a_target_after_a_protocol_upgrade() {
    let path = test_directory("snapshot-bridge-intent-upgrade");
    let source = head(1, 17, 0x61);
    let target = head(2, 63, 0x62);
    let body = SnapshotBridgeBody::new(source, target, 4, target.validator_set_id());
    let slot = SnapshotBridgeIntentSlot::from_body(body);
    let store = TraiDagStore::open(&path, identity()).unwrap();

    store.reserve_snapshot_bridge_body(3, body).unwrap();
    assert_eq!(store.snapshot_bridge_intent(3, slot).unwrap(), Some(body));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn bridge_intent_rejects_a_nonadvancing_target() {
    let path = test_directory("snapshot-bridge-intent-nonadvancing");
    let source = head(1, 17, 0x71);
    let target = head(2, 17, 0x72);
    let body = SnapshotBridgeBody::new(source, target, 4, target.validator_set_id());
    let store = TraiDagStore::open(&path, identity()).unwrap();

    assert!(matches!(
        store.reserve_snapshot_bridge_body(3, body),
        Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent)
    ));

    drop(store);
    remove_test_directory(path);
}
