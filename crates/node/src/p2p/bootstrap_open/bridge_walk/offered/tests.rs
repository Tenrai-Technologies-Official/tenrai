use super::*;
use crate::chain::engine::tests::directory;

#[test]
fn durable_hints_are_genesis_bound_bounded_and_keep_each_peer_separate() {
    let root = directory("bridge-offered-hints");
    fs::create_dir_all(&root).unwrap();
    let genesis = Hash384([71; 48]);
    let first = libp2p::PeerId::random();
    let second = libp2p::PeerId::random();
    let peers = [first, second];
    let mut offered = OfferedTargets::open(&root, genesis, genesis, &peers).unwrap();
    offered.heights.insert(first, 10);
    offered.heights.insert(second, 100);
    offered.persist().unwrap();
    drop(offered);
    let mut reopened = OfferedTargets::open(&root, genesis, genesis, &peers).unwrap();
    assert_eq!(reopened.heights.get(&first), Some(&10));
    assert_eq!(reopened.heights.get(&second), Some(&100));
    // A false newer offer can replace only the candidate for that same pinned peer.
    reopened.heights.insert(second, 1_000);
    reopened.persist().unwrap();
    assert_eq!(reopened.heights.get(&first), Some(&10));
    assert!(
        OfferedTargets::open(&root, Hash384([72; 48]), genesis, &peers)
            .unwrap()
            .heights
            .is_empty()
    );
    let current = OfferedTargets::open(&root, genesis, genesis, &[first]).unwrap();
    assert_eq!(current.heights.len(), 1);
    assert!(!current.heights.contains_key(&second));
    let bytes = fs::read(root.join(FILE)).unwrap();
    assert!(decode(&bytes, genesis, Hash384([74; 48])).is_none());
    assert!(bytes.len() as u64 <= MAX_HINT_BYTES);
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode(&extra, genesis, genesis).is_none());
    assert!(decode(&bytes[..bytes.len() - 1], genesis, genesis).is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_hint_rejects_duplicate_and_excessive_peer_rows() {
    let genesis = Hash384([73; 48]);
    let peer = libp2p::PeerId::random();
    let mut heights = BTreeMap::new();
    heights.insert(peer, 7);
    let bytes = encode(genesis, genesis, &heights).unwrap();
    let mut duplicate = bytes.clone();
    duplicate[98] = 2;
    duplicate.extend_from_slice(&bytes[99..]);
    assert!(decode(&duplicate, genesis, genesis).is_none());
    let mut excessive = bytes;
    excessive[98] = MAX_PINNED_SNAPSHOT_PEERS as u8 + 1;
    assert!(decode(&excessive, genesis, genesis).is_none());
}

fn candidate(height: u64, rules: RuleSchedule, genesis: &GenesisState) -> PeerBootstrapTarget {
    let mut bytes = genesis.descriptor().finalized_head().encode();
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..74].copy_from_slice(&height.to_be_bytes());
    let head = FinalizedHead::decode_record(&bytes).unwrap().into_head();
    let trusted = TrustedFinalizedCheckpoint::for_test(genesis.descriptor().genesis_id(), head);
    PeerBootstrapTarget::new(
        rules,
        genesis.clone(),
        trusted,
        crate::chain::snapshot_limits::bootstrap_package_limits().unwrap(),
        crate::chain::snapshot_limits::snapshot_semantic_limits().unwrap(),
    )
}

#[test]
fn an_honest_older_package_survives_many_unoffered_targets_and_a_hostile_newer_hint_across_restart()
{
    let root = directory("bridge-offered-long-stall");
    fs::create_dir_all(&root).unwrap();
    let (rules, genesis) = crate::chain::engine::tests::manifest().build().unwrap();
    let descriptor = genesis.descriptor();
    let honest = libp2p::PeerId::random();
    let hostile = libp2p::PeerId::random();
    let peers = [honest, hostile];
    let source = descriptor.finalized_head().cut_id();
    let mut offered = OfferedTargets::open(&root, descriptor.genesis_id(), source, &peers).unwrap();
    offered
        .record(candidate(10, rules, &genesis), &[honest])
        .unwrap();
    for height in 11..=24 {
        offered
            .record(candidate(height, rules, &genesis), &[hostile])
            .unwrap();
    }
    drop(offered);
    let mut offered = OfferedTargets::open(&root, descriptor.genesis_id(), source, &peers).unwrap();
    // Reconstruct hints only as their matching authenticated bridge targets are replayed.
    for height in 1..=27 {
        offered.replay(candidate(height, rules, &genesis));
    }
    let mut newest = vec![
        candidate(27, rules, &genesis),
        candidate(26, rules, &genesis),
        candidate(25, rules, &genesis),
    ];
    offered.extend_targets(&mut newest);
    assert_eq!(
        newest
            .iter()
            .map(|target| target.snapshot_head().height())
            .collect::<Vec<_>>(),
        vec![27, 26, 25, 24, 10]
    );
    let hints = decode(
        &fs::read(root.join(FILE)).unwrap(),
        descriptor.genesis_id(),
        source,
    )
    .unwrap();
    assert_eq!(hints.len(), 2);
    assert_eq!(hints[&honest], 10);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn semantic_peer_corruption_retries_but_sink_io_and_local_corruption_stop() {
    use tenrai_traidag::{DirectBootstrapSinkError as Direct, SnapshotPayloadSinkError as Payload};
    use tenrai_traidag_storage::{
        BootstrapRecoveryStreamError as Stream,
        LocalMaskedBootstrapBundlePackageSinkVerificationError as Verify,
        RocksSnapshotStateNodeSinkError as Sink,
    };
    let failure = |error| {
        PeerBootstrapInstallError::Chain(ChainStoreError::LocalPeerSnapshotVerification(
            Verify::Recovery(Stream::Direct(Direct::Snapshot(Payload::Closure(error)))),
        ))
    };
    assert!(semantic_failure_allows_older_target(&failure(
        Sink::ClosureMismatch
    )));
    assert!(!semantic_failure_allows_older_target(&failure(Sink::Io(
        io::Error::other("disk failed")
    ))));
    assert!(!semantic_failure_allows_older_target(&failure(
        Sink::LocalMask
    )));
    assert!(semantic_failure_allows_older_target(
        &PeerBootstrapInstallError::Target(tenrai_traidag::SnapshotTargetError::Committee)
    ));
}

#[test]
fn local_metadata_pressure_is_not_a_peer_semantic_failure() {
    use tenrai_traidag_storage::{
        BootstrapContinuationModelError as Model, BootstrapMetadataAdmissionError as Memory,
        BootstrapRecoveryError as Recovery, BootstrapRecoveryStreamError as Stream,
        LocalMaskedBootstrapBundlePackageSinkVerificationError as Verify,
    };
    let error = PeerBootstrapInstallError::Chain(ChainStoreError::LocalPeerSnapshotVerification(
        Verify::Recovery(Stream::Recovery(Recovery::Continuation(
            Model::MetadataAdmission(Memory::Busy),
        ))),
    ));
    assert!(!semantic_failure_allows_older_target(&error));
}

#[test]
fn all_configured_peer_hints_fit_one_small_bundle_and_rotation_removes_old_peers() {
    let root = directory("bridge-offered-48-hints");
    fs::create_dir_all(&root).unwrap();
    let genesis = Hash384([92; 48]);
    let peers = (0..MAX_PINNED_SNAPSHOT_PEERS)
        .map(|_| libp2p::PeerId::random())
        .collect::<Vec<_>>();
    let mut offered = OfferedTargets::open(&root, genesis, genesis, &peers).unwrap();
    for (index, peer) in peers.iter().enumerate() {
        offered.heights.insert(*peer, index as u64 + 1);
    }
    offered.persist().unwrap();
    let bytes = fs::read(root.join(FILE)).unwrap();
    assert!(bytes.len() < 4_096);
    assert_eq!(
        decode(&bytes, genesis, genesis).unwrap().len(),
        MAX_PINNED_SNAPSHOT_PEERS
    );
    drop(offered);
    let kept = OfferedTargets::open(&root, genesis, genesis, &peers[40..]).unwrap();
    assert_eq!(kept.heights.len(), 8);
    assert_eq!(
        decode(&fs::read(root.join(FILE)).unwrap(), genesis, genesis)
            .unwrap()
            .len(),
        8
    );
    fs::remove_dir_all(root).unwrap();
}
