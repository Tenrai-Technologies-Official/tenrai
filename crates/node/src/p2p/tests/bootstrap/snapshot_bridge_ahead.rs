//! The live recovery probe authenticates future state with the same rooted bridge verifier.
use super::*;
use crate::chain::{
    engine::tests::{directory, seats},
    engine::{CutEngine, EngineLock},
    snapshot_bridge_tests::{grow, short_day_manifest, store_bridge},
};
use std::sync::Arc;
#[test]
fn only_a_genuine_future_bridge_proves_lag_and_an_old_bridge_cannot_restore_it_after_catchup() {
    let source_path = directory("bridge-probe-source");
    let local_path = directory("bridge-probe-local");
    let manifest = short_day_manifest();
    let source = ChainStore::open(&source_path, &manifest).unwrap();
    let mut source_engine = CutEngine::new(source.clone(), seats()).unwrap();
    let target = next_snapshot_bridge_anchor_height(source.rules(), 0).unwrap();
    grow(&mut source_engine, target);
    store_bridge(&source, target);
    let origin = source.genesis().finalized_head();
    let bytes = SnapshotBridgeHub::served(&source, origin).unwrap().unwrap();
    let chain = ChainStore::open(&local_path, &manifest).unwrap();
    let engine = Arc::new(EngineLock::new(
        CutEngine::new(chain.clone(), seats()).unwrap(),
    ));
    let node = crate::p2p::host::NodeHost::new(Arc::clone(&engine));
    let hub = node.snapshot_bridges().unwrap();
    let probe = hub.probe_ahead(&chain).unwrap();
    assert!(probe.verified_tip.is_none());
    assert_eq!(probe.missing.unwrap().source, origin);
    assert_eq!(node.verified_sync_height(), None);
    let mut corrupt = bytes.clone();
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 1;
    assert!(hub.pulled(&chain, origin, &corrupt).is_err());
    assert!(
        chain
            .store()
            .certified_snapshot_bridge_successor(origin)
            .unwrap()
            .is_none()
    );
    assert_eq!(node.verified_sync_height(), None);
    let verified = hub.pulled(&chain, origin, &bytes).unwrap();
    let tip = verified.verified_tip.unwrap();
    assert_eq!(tip.height(), target);
    assert_eq!(chain.finalized_head().unwrap(), origin);
    let reopened_hub = SnapshotBridgeHub::open(&chain).unwrap();
    let restored_proof = reopened_hub.probe_ahead(&chain).unwrap();
    assert_eq!(
        restored_proof.verified_tip,
        Some(tip),
        "a process restart re-verifies the durable future link instead of trusting HELLO or losing recovery authority"
    );
    node.note_verified_sync_height(tip.height());
    let sync = crate::api::sync_status(&node, origin.height());
    assert!(!sync.synced);
    assert_eq!(sync.behind_by, target);
    assert!(node.sync_continues_after(origin.height()));
    // Equal and older proof reports cannot lower the authenticated tip or override a newer head.
    node.note_verified_sync_height(target - 1);
    assert_eq!(node.verified_sync_height(), Some(target));
    grow(&mut engine.write().unwrap(), target);
    assert_eq!(chain.finalized_head().unwrap(), tip);
    let old = hub.pulled(&chain, origin, &bytes).unwrap();
    if let Some(tip) = old.verified_tip {
        node.note_verified_sync_height(tip.height());
    }
    let sync = crate::api::sync_status(&node, target);
    assert!(sync.synced);
    assert_eq!(sync.behind_by, 0);
    assert!(!node.sync_continues_after(target));
    drop(node);
    drop(engine);
    drop(chain);
    drop(source_engine);
    drop(source);
    let _ = std::fs::remove_dir_all(local_path);
    let _ = std::fs::remove_dir_all(source_path);
}
