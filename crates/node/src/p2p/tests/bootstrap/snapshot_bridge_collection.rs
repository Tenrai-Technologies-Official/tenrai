//! Completed paths release early signature buckets even when no range needs gathering.

use super::*;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::snapshot_bridge_tests::{grow, short_day_manifest, store_bridge};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;

#[test]
fn completed_paths_drop_reached_early_votes_and_keep_the_next_epoch() {
    let source_path = directory("bridge-collection-source");
    let local_path = directory("bridge-collection-local");
    {
        let manifest = short_day_manifest();
        let source = ChainStore::open(&source_path, &manifest).unwrap();
        let local = ChainStore::open(&local_path, &manifest).unwrap();
        let hub = SnapshotBridgeHub::open(&local).unwrap();
        let mut source_engine = CutEngine::new(source.clone(), seats()).unwrap();
        let mut local_engine = CutEngine::new(local.clone(), seats()).unwrap();
        let target = next_snapshot_bridge_anchor_height(source.rules(), 0).unwrap();
        grow(&mut source_engine, target);
        let body = source
            .store()
            .snapshot_bridge_body_at(source.genesis(), source.rules(), target)
            .unwrap()
            .unwrap();
        let signature = SnapshotBridgeSignature::sign(
            body,
            0,
            &seats()[0].seed,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        let offered = SnapshotBridgeCertificate::new(body, vec![signature]).unwrap();
        hub.offer(&local, offered).unwrap();
        grow(&mut local_engine, target);
        store_bridge(&local, target);
        let completed = hub
            .check(&local, |_, _| panic!("the path is complete"))
            .unwrap();
        assert!(
            completed.missing.is_none(),
            "no missing lane precedes this completion"
        );
        assert_eq!(completed.stored_path_height, target);
        assert!(
            completed.verified_tip.is_none(),
            "this is not a future-state proof"
        );
        let repeated = hub
            .check(&local, |_, _| panic!("the path remains complete"))
            .unwrap();
        assert_eq!(
            repeated.stored_path_height, target,
            "a successful retry still reports a frontier a failed step could have observed"
        );
        assert!(
            hub.state
                .lock()
                .unwrap()
                .collector
                .take_reached(target)
                .is_empty(),
            "an early offer is released when another path completes its bridge"
        );

        let next = next_snapshot_bridge_anchor_height(local.rules(), target).unwrap();
        // The next offer is still unchecked until that target is finalized.
        let mut encoded = body.target_head().encode();
        encoded[50..58].copy_from_slice(&next.to_be_bytes());
        encoded[58..66].copy_from_slice(&next.to_be_bytes());
        let next_head = FinalizedHead::decode_record(&encoded).unwrap().into_head();
        let next_body = SnapshotBridgeBody::new(
            body.target_head(),
            next_head,
            body.target_epoch() + 1,
            body.attesting_validator_set_id(),
        );
        let next_vote = SnapshotBridgeSignature::sign(
            next_body,
            0,
            &seats()[0].seed,
            [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        let next_offer = SnapshotBridgeCertificate::new(next_body, vec![next_vote]).unwrap();
        hub.offer(&local, next_offer).unwrap();
        hub.check(&local, |_, _| panic!("the path is complete"))
            .unwrap();
        let reached = hub.state.lock().unwrap().collector.take_reached(u64::MAX);
        assert_eq!(reached.len(), 1);
        assert_eq!(reached[0].body(), next_body);
    }
    let _ = std::fs::remove_dir_all(local_path);
    let _ = std::fs::remove_dir_all(source_path);
}
