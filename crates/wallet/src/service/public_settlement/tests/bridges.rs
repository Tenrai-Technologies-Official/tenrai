//! Bounded forward polls keep authenticated epoch progress, not an ever-growing bridge list.
use super::super::*;
use super::{fixture::*, http::Reply};
use serde_json::json;
use tenrai_traidag::{
    CertifiedSnapshotBridgeLink, EpochSnapshot, EpochSnapshotOrigin, EpochState, FinalizedCutProof,
    SnapshotBridgeBody, SnapshotBridgeCertificate, SnapshotBridgeSignature, UtxoMap,
    UtxoMemoryNodeStore, next_snapshot_bridge_anchor_height,
};
pub(super) fn chain(count: usize) -> (Proofs, Vec<Reply>) {
    chain_answered(count, false)
}

/// As `chain`, with every link in one answer, as a node serves a long chain at once.
pub(super) fn chain_in_one_answer(count: usize) -> (Proofs, Vec<Reply>) {
    chain_answered(count, true)
}

fn chain_answered(count: usize, one_answer: bool) -> (Proofs, Vec<Reply>) {
    let mut basis = Basis::new();
    let sent = basis.sent();
    let (mut map, mut nodes) = (UtxoMap::empty(), UtxoMemoryNodeStore::default());
    for index in 0..sent.spends.len() {
        let update = map.insert(&nodes, input(&sent, index)).unwrap();
        map = map.apply_to_memory_store(&mut nodes, &update).unwrap();
    }
    let (mut source, mut source_head, mut snapshot) =
        (basis.base, basis.genesis_head, basis.snapshot.clone());
    let mut replies = Vec::new();
    let mut tracker = FinalityTracker::from_trust_root(basis.trust).unwrap();
    let limits = CertifiedSnapshotBridgeLimits::new(1, MAX_PROOF_BYTES).unwrap();
    let all = CertifiedSnapshotBridgeLimits::new(
        tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
        MAX_PROOF_BYTES,
    )
    .unwrap();
    let (first, first_head) = (source, source_head);
    let mut links = Vec::new();
    for index in 0..count {
        let height = next_snapshot_bridge_anchor_height(basis.rules, source_head.height()).unwrap();
        let epoch = basis
            .rules
            .at(height)
            .epoch_rules()
            .epoch_at_finalized_height(height);
        let next_epoch = epoch + 1;
        let next = EpochSnapshot::from_committee(
            basis.rules,
            next_epoch,
            0,
            EpochSnapshotOrigin::Finalized {
                height: basis
                    .rules
                    .at(height)
                    .epoch_rules()
                    .snapshot_source_height(next_epoch)
                    .unwrap(),
                cut_id: Hash384([91; 48]),
                state_root: Hash384([92; 48]),
            },
            basis.base.validator_registry_root(),
            basis.base.stake_state_root(),
            &basis.committee,
        )
        .unwrap();
        let empty = EpochState::empty();
        let mut overlay = empty.overlay(basis.rules, &basis.epoch_nodes);
        overlay.insert(snapshot.clone()).unwrap();
        overlay.insert(next.clone()).unwrap();
        let update = overlay.finish().unwrap();
        basis
            .epoch_nodes
            .0
            .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        let state = basis.state(height, &map, &nodes, update.root());
        let candidate = basis.candidate(state);
        let head = FinalizedHead::from_candidate(candidate);
        let body =
            SnapshotBridgeBody::new(source_head, head, epoch, basis.committee.validator_set_id());
        let range = SnapshotBridgeCertificate::new(
            body,
            vec![
                SnapshotBridgeSignature::sign(body, 0, &basis.validator, [index as u8 + 11; 32])
                    .unwrap(),
            ],
        )
        .unwrap();
        let link = CertifiedSnapshotBridgeLink::new(
            candidate,
            basis.certificate(candidate),
            range,
            basis.witness(source, &snapshot),
        );
        if one_answer {
            links.push(link);
        } else {
            let bridge = CertifiedSnapshotBridge::new(source, vec![link], limits).unwrap();
            let bytes = bridge.encode(basis.rules, limits).unwrap();
            assert_eq!(
                tracker.advance(&bytes).unwrap(),
                height,
                "fixture bridge must authenticate before testing metadata poisoning"
            );
            replies.push(Reply::Bridge(json!({"api_version":1,"source_height":source_head.height(),"target_height":height,"bytes":hex::encode(bytes)})));
        }
        source = state;
        source_head = head;
        snapshot = next;
    }
    if one_answer {
        let bridge = CertifiedSnapshotBridge::new(first, links, all).unwrap();
        let bytes = bridge.encode(basis.rules, all).unwrap();
        assert_eq!(tracker.advance(&bytes).unwrap(), source_head.height());
        replies.push(Reply::Bridge(json!({"api_version":1,"source_height":first_head.height(),"target_height":source_head.height(),"bytes":hex::encode(bytes)})));
    }
    let height = source_head.height() + 1;
    let state = basis.state(height, &map, &nodes, source.epoch_state_root());
    let candidate = basis.candidate(state);
    let head = FinalizedHead::from_candidate(candidate);
    let proof = FinalizedCutProof::new(
        candidate,
        basis.certificate(candidate),
        basis.witness(source, &snapshot),
    )
    .encode()
    .unwrap();
    assert_eq!(tracker.verify_cut(&proof).unwrap().head(), head);
    let source = Proofs {
        trust: basis.trust,
        sent,
        head,
        state,
        map,
        nodes,
        cut: json!({"api_version":1,"height":height,"proof":hex::encode(proof)}),
    };
    replies.extend(super::http::replies(&source, true));
    (source, replies)
}
