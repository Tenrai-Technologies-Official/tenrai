//! Sync height updates only after a distant cut's certificate passes the local committee check.
use crate::chain::bootstrap::ChainStore;
use crate::chain::follow::CutAnnouncement;
use crate::chain::{
    engine::tests::{directory, manifest, seats},
    engine::{CutEngine, EngineLock},
    snapshot_bridge_tests::grow,
};
use crate::p2p::host::{AheadCut, NodeHost};
use std::sync::Arc;
use tenrai_primitives::{Hash384, params::node::SYNC_GRACE_CUTS};
use tenrai_traidag::{CutCandidate, CutCommitment};

const AHEAD: u64 = SYNC_GRACE_CUTS + 10;

fn under_validator_set(cut: &CutAnnouncement, set: Hash384) -> CutAnnouncement {
    let named = cut.candidate.commitment();
    let commitment = CutCommitment::new(
        named.chain_id(),
        named.protocol_version(),
        named.height(),
        named.pacing_slot(),
        named.previous_cut_id(),
        named.execution_id(),
        named.registration_root(),
        named.post_state_root(),
        set,
        named.params_hash(),
        named.transition_id(),
        named.availability_outcome_id(),
        named.availability_certificate_id(),
        named.parent_precommit_receipt_id(),
    );
    let mut changed = cut.clone();
    changed.candidate = CutCandidate::new(commitment, cut.candidate.state()).unwrap();
    changed
}

#[test]
fn a_later_cut_of_the_known_set_shows_how_far_behind_and_closes_mining() {
    let source_path = directory("ahead-certificate-source");
    let local_path = directory("ahead-certificate-local");
    let manifest = manifest();
    let source = ChainStore::open(&source_path, &manifest).unwrap();
    let source_engine = Arc::new(EngineLock::new(
        CutEngine::new(source.clone(), seats()).unwrap(),
    ));
    grow(&mut source_engine.write().unwrap(), AHEAD);
    let source_node = NodeHost::new(Arc::clone(&source_engine));
    let cut = |height: u64| -> CutAnnouncement {
        source_node
            .cuts_from(height, 1)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    };
    let chain = ChainStore::open(&local_path, &manifest).unwrap();
    let engine = Arc::new(EngineLock::new(
        CutEngine::new(chain.clone(), seats()).unwrap(),
    ));
    let node = NodeHost::new(Arc::clone(&engine));

    assert_eq!(
        node.check_ahead_cut(&cut(SYNC_GRACE_CUTS)).unwrap(),
        AheadCut::Unchecked,
        "a cut within the sync grace is left to the ordinary sync"
    );
    let far = cut(AHEAD);
    let mut wrong = far.clone();
    wrong.certificate = cut(AHEAD - 1).certificate;
    assert_eq!(node.check_ahead_cut(&wrong).unwrap(), AheadCut::Refused);
    assert_eq!(
        node.check_ahead_cut(&under_validator_set(&far, Hash384([99; 48])))
            .unwrap(),
        AheadCut::OtherSet
    );
    assert_eq!(node.verified_sync_height(), None);
    let sync = crate::api::sync_status(&node, 0);
    assert_eq!(sync.behind_by, 0, "nothing unverified moves the status");

    assert_eq!(
        node.check_ahead_cut(&far).unwrap(),
        AheadCut::Verified(AHEAD)
    );
    let sync = crate::api::sync_status(&node, 0);
    assert!(!sync.synced);
    assert_eq!(sync.best_peer_height, Some(AHEAD));
    assert_eq!(sync.behind_by, AHEAD);
    assert!(
        sync.behind_by > SYNC_GRACE_CUTS,
        "beyond the mining grace, so the node hands out no work"
    );
    assert_eq!(
        node.check_ahead_cut(&far).unwrap(),
        AheadCut::Unchecked,
        "a verified height is not checked twice"
    );

    drop(node);
    drop(engine);
    drop(chain);
    drop(source_node);
    drop(source_engine);
    drop(source);
    let _ = std::fs::remove_dir_all(local_path);
    let _ = std::fs::remove_dir_all(source_path);
}
